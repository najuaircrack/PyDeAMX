"""Executable expression recovery, with conservative per-function fallback.

Addresses retain their original DAT-relative domain. Addresses of new Pawn
locals are converted into that same domain by __d_reference. This lets ordinary
local expressions coexist with exact raw-memory operations and the explicit
backend, without guessing whether an integer is a pointer.
"""
from collections import Counter
from dataclasses import dataclass, field

from .analysis import identifier
from .ir import Expr, Statement, RecoveryError, binary, build_cfg, const, name, negate
from .opcodes import signed
from .stack import analyze_stack


def local(offset):
    return Expr('local', (signed(offset),))


def frame_address(offset):
    return Expr('frameaddr', (signed(offset),))


def call(key, arguments):
    return Expr('call', (key, tuple(arguments)))


def has_effect(expr):
    return any(e.op in ('call', 'load', 'byte', 'row_pointer', '/', '%', 'udiv', 'umod') for e in expr.walk())


def memory_read(expr):
    return any(e.op in ('local', 'global', 'load', 'byte', 'row_pointer') for e in expr.walk())


def composes_row_read(value, destinations, target):
    """A row read can feed an enclosing read without reordering other effects."""
    if value.op != 'row_pointer': return False
    for expression in destinations:
        for node in expression.walk():
            if node.op in ('call', '/', '%', 'udiv', 'umod'): return False
            if node.op in ('load', 'byte', 'row_pointer') and target not in set(node.walk()): return False
    return True


@dataclass
class RecoveredFunction:
    function: object
    blocks: dict
    stack: object
    aliases: dict = field(default_factory=dict)
    escaped: set = field(default_factory=set)
    calls: set = field(default_factory=set)
    native_calls: set = field(default_factory=set)
    live_phis: set = field(default_factory=set)
    phis_ready: bool = False
    temporaries: set = field(default_factory=set)
    structured_loops: int = 0
    structured_branches: int = 0
    names: dict = field(default_factory=dict)


class Lifter:
    def __init__(self, program, function, data_layout=None):
        self.p, self.fn = program, function
        self.data_layout = data_layout
        blocks = build_cfg(program, function)
        if len(blocks) > 4096 or len(function.instructions) > 100000:
            raise RecoveryError('procedure exceeds the readable-pass complexity budget')
        self.result = RecoveredFunction(function, blocks, analyze_stack(program, function, blocks))
        self.definitions = {}
        self.serial = 0

    def snapshot(self, expr):
        self.serial += 1
        target = name(f'value_{self.ins.address:X}_{self.serial}')
        self.block.statements.append(Statement('assign', target, expr, self.ins.address))
        self.definitions[target] = expr
        return target

    def bounded(self, expr):
        for count, _ in enumerate(expr.walk()):
            if count >= 80: return self.snapshot(expr)
        return expr

    def frame(self, offset):
        offset = signed(offset)
        if offset % 4 or offset in (0, 4, 8):
            raise RecoveryError(f'observed frame/control slot {offset} at 0x{self.ins.address:X}')
        if offset >= 12:
            if (offset - 12) // 4 >= len(self.fn.parameters):
                raise RecoveryError(f'unknown parameter slot {offset} at 0x{self.ins.address:X}')
        elif offset < self.sp or offset < self.result.stack.minimum:
            raise RecoveryError(f'frame access outside active allocation at 0x{self.ins.address:X}')
        self.result.aliases.setdefault(offset, '')
        return local(offset)

    def read_frame(self, offset):
        target = self.frame(offset)
        return self.known.get(signed(offset)) or self.snapshot(target)

    def write_frame(self, offset, value):
        target = self.frame(offset)
        self.block.statements.append(Statement('assign', target, value, self.ins.address))
        self.known[signed(offset)] = value

    def address(self, offset):
        self.frame(offset)
        # Raw frame-address arithmetic or a callee can alias any allocated
        # cell. Retain those stores even when no direct frame load references it.
        self.result.escaped.update(range(self.result.stack.minimum, 0, 4))
        self.result.escaped.add(signed(offset))
        return frame_address(offset)

    def read(self, address, size=4):
        if size == 4 and self.data_layout is not None:
            header = self.data_layout.header_reference(address, self.definitions)
            if header:
                # Capture the row pointer at the original header-load time.
                # Any user of the raw offset still receives pointer-address;
                # the compiler idiom offset+address cancels back to the pointer.
                pointer = self.snapshot(Expr('row_pointer', tuple(header)))
                return binary('-', pointer, address)
        if address.op == 'const':
            value = address.args[0]
            if value < 0 or value + size > self.p.amx.memory_size:
                raise RecoveryError(f'invalid absolute memory access at 0x{self.ins.address:X}')
            if size == 4 and value % 4 == 0:
                return self.snapshot(Expr('global', (value,)))
        if address.op == 'frameaddr' and size == 4:
            return self.read_frame(address.args[0])
        return self.snapshot(Expr('load' if size == 4 else 'byte', (address,) if size == 4 else (address, size)))

    def write(self, address, value, size=4):
        if address.op == 'frameaddr' and size == 4:
            self.write_frame(address.args[0], value)
            return
        if address.op == 'const' and (address.args[0] < 0 or address.args[0] + size > self.p.amx.memory_size):
            raise RecoveryError(f'invalid absolute memory store at 0x{self.ins.address:X}')
        target = Expr('global', (address.args[0],)) if address.op == 'const' and size == 4 and address.args[0] % 4 == 0 else Expr('load' if size == 4 else 'byte', (address,) if size == 4 else (address, size))
        self.block.statements.append(Statement('assign', target, value, self.ins.address))
        self.known.clear()

    def push(self, value):
        self.sp -= 4
        self.write_frame(self.sp, value)

    def pop(self):
        value = self.read_frame(self.sp)
        self.known.pop(self.sp, None)
        self.sp += 4
        return value

    def recover(self):
        for block in self.result.blocks.values():
            self.block = block
            self.known = {}
            self.sp = self.result.stack.before[block.instructions[0].address]
            pri, alt = (Expr('undefined', (reg + ' on entry',)) if block.address == self.fn.start else Expr('phi', (block.address, reg)) for reg in ('pri', 'alt'))
            for ins in block.instructions:
                self.ins = ins
                if block.kind == 'fault' and ins is block.instructions[-1]:
                    break  # Retain the CFG's proven fault and earlier effects.
                op, args = ins.opcode, ins.operands
                x = signed(args[0]) if args else 0
                if op in (1, 2, 3, 4, 5, 6, 7, 8):
                    value = self.read(const(x)) if op in (1, 2, 5, 6) else self.read_frame(x)
                    if op >= 5: value = self.read(value)
                    if op % 2: pri = value
                    else: alt = value
                elif op in (9, 10): pri = self.read(pri, x if op == 10 else 4)
                elif op in (11, 12):
                    if op == 11: pri = const(x)
                    else: alt = const(x)
                elif op in (13, 14):
                    if op == 13: pri = self.address(x)
                    else: alt = self.address(x)
                elif 15 <= op <= 22:
                    value = pri if op % 2 else alt
                    if op in (17, 18): self.write_frame(x, value)
                    else:
                        address = const(x) if op in (15, 16, 19, 20) else self.read_frame(x)
                        if op in (19, 20): address = self.read(address)
                        self.write(address, value)
                elif op in (23, 24): self.write(alt, pri, x if op == 24 else 4)
                elif op in (25, 26, 27, 28):
                    pri = binary('+', alt, binary('<<', pri, const(x if op in (26, 28) else 2)))
                    if op in (25, 26): pri = self.read(pri)
                elif op in (29, 30):
                    if x not in (1, 2, 4): raise RecoveryError(f'invalid alignment at 0x{ins.address:X}')
                    if x < 4:
                        if op == 29: pri = binary('^', pri, const(4 - x))
                        else: alt = binary('^', alt, const(4 - x))
                elif op in (33, 34, 35):
                    if op == 33: pri = alt
                    elif op == 34: alt = pri
                    else: pri, alt = alt, pri
                elif op in (36, 37): self.push(pri if op == 36 else alt)
                elif op == 38:
                    for _ in range(x): self.push(pri)
                elif op in (39, 40, 41, 133):
                    self.push(const(x) if op == 39 else self.read(const(x)) if op == 40 else self.read_frame(x) if op == 41 else self.address(x))
                elif op in (42, 43):
                    if op == 42: pri = self.pop()
                    else: alt = self.pop()
                elif op == 44:
                    alt = frame_address(self.sp)
                    self.sp += x
                    self.known = {k: v for k, v in self.known.items() if k >= self.sp}
                elif op == 46:
                    if ins.address != self.fn.start: raise RecoveryError('nested PROC changes the frame')
                elif op == 48: block.value = pri
                elif op in (49, 123, 135):
                    argc = self.result.stack.arguments[ins.address]
                    first = self.sp + (0 if op == 135 else 4)
                    arguments = [self.read_frame(first + 4 * n) for n in range(argc)]
                    if op == 49:
                        callee = next((f for f in self.p.functions if f.start == args[0]), None)
                        if callee is None or len(callee.parameters) != argc or any(i.opcode == 47 for i in callee.instructions):
                            raise RecoveryError(f'call at 0x{ins.address:X} needs a nonstandard or variadic script ABI')
                        key = ('function', args[0], argc)
                        self.result.calls.add(args[0])
                        alt = Expr('undefined', ('ALT after script call',))
                    else:
                        native = self.p.amx.natives[args[0]]
                        proto = self.p.includes.natives.get(native)
                        if native in ('numargs', 'getarg', 'setarg', 'heapspace'):
                            raise RecoveryError(f'{native} observes the original VM frame')
                        if proto is None or (argc != len(proto.parameters) and not (proto.variadic and argc >= len(proto.parameters))):
                            raise RecoveryError(f'unresolved native argument shape for {native} at 0x{ins.address:X}')
                        key = ('native', args[0], argc)
                        self.result.native_calls.add(key)
                    pri = self.snapshot(call(key, arguments))
                    self.known.clear()
                    if op in (49, 135): self.sp += 4 * argc + (4 if op == 49 else 0)
                elif op in (51, 52): pass
                elif 53 <= op <= 64:
                    block.condition = negate(pri) if op == 53 else pri if op == 54 else binary({55: '==', 56: '!=', 57: 'u<', 58: 'u<=', 59: 'u>', 60: 'u>=', 61: '<', 62: '<=', 63: '>', 64: '>='}[op], pri, alt)
                elif 65 <= op <= 71:
                    operator = '<<' if op in (65, 68, 69) else '>>>' if op in (66, 70, 71) else '>>'
                    count = const(x) if op >= 68 else alt
                    if op in (69, 71): alt = binary(operator, alt, count)
                    else: pri = binary(operator, pri, count)
                elif op in (72, 75): pri = binary('*', pri, alt)
                elif op in (73, 74, 76, 77):
                    left, right = (pri, alt) if op in (73, 76) else (alt, pri)
                    pri = self.snapshot(binary('/' if op in (73, 74) else 'udiv', left, right))
                    alt = self.snapshot(binary('%' if op in (73, 74) else 'umod', left, right))
                elif op in (78, 79, 80, 81, 82, 83):
                    pri = binary({78: '+', 79: '-', 80: '-', 81: '&', 82: '|', 83: '^'}[op], alt if op == 80 else pri, pri if op == 80 else alt)
                elif op in (84, 85, 86): pri = negate(pri) if op == 84 else Expr('neg' if op == 85 else '~', (pri,))
                elif op in (87, 88): pri = binary('+' if op == 87 else '*', pri, const(x))
                elif op in (89, 90):
                    if op == 89: pri = const(0)
                    else: alt = const(0)
                elif op in (91, 92):
                    if op == 91: self.write(const(x), const(0))
                    else: self.write_frame(x, const(0))
                elif op in (93, 94):
                    value = pri if op == 93 else alt
                    sign_mask = binary('*', binary('>>>', binary('&', value, const(128)), const(7)), const(-256))
                    value = binary('|', value, sign_mask)
                    if op == 93: pri = value
                    else: alt = value
                elif 95 <= op <= 106:
                    pri = binary('==', pri if op == 105 else alt, const(x)) if op >= 105 else binary({95: '==', 96: '!=', 97: 'u<', 98: 'u<=', 99: 'u>', 100: 'u>=', 101: '<', 102: '<=', 103: '>', 104: '>='}[op], pri, alt)
                elif op in (107, 108, 112, 113):
                    if op in (107, 112): pri = binary('+' if op == 107 else '-', pri, const(1))
                    else: alt = binary('+' if op == 108 else '-', alt, const(1))
                elif op in (109, 110, 111, 114, 115, 116):
                    operator = '+' if op <= 111 else '-'
                    if op in (110, 115): self.write_frame(x, binary(operator, self.read_frame(x), const(1)))
                    else:
                        address = pri if op in (111, 116) else const(x)
                        self.write(address, binary(operator, self.read(address), const(1)))
                elif op in (117, 118, 119):
                    if x < 0 or x > self.p.amx.memory_size: raise RecoveryError(f'unbounded memory operation at 0x{ins.address:X}')
                    expression = call(('helper', {117: '__d_copy', 118: '__d_compare', 119: '__d_fill'}[op], 3), [alt, pri, const(x)])
                    if op == 118: pri = self.snapshot(expression)
                    else: block.statements.append(Statement('expression', value=expression, address=ins.address))
                    self.known.clear()
                elif op == 120:
                    if x: block.kind, block.value = 'fault', const(x)
                    else: block.value = pri
                elif op == 121: block.statements.append(Statement('bounds', const(x), pri, ins.address))
                elif op in (124, 125, 126, 127, 134, 136, 137): pass
                elif op == 129: block.value = pri
                elif op in (131, 132):
                    value = self.read_frame(self.sp)
                    self.write_frame(self.sp, pri if op == 131 else alt)
                    if op == 131: pri = value
                    else: alt = value
                elif 138 <= op <= 153:
                    mode = (op - 138) % 4
                    for value in args:
                        self.push(const(value) if mode == 0 else self.read(const(value)) if mode == 1 else self.read_frame(value) if mode == 2 else self.address(value))
                elif op in (154, 155):
                    pri, alt = [self.read(const(value)) if op == 154 else self.read_frame(value) for value in args]
                elif op in (156, 157):
                    if op == 156: self.write(const(x), const(args[1]))
                    else: self.write_frame(x, const(args[1]))
                else: raise RecoveryError(f'{ins.name} at 0x{ins.address:X} requires the explicit backend')
                pri, alt = self.bounded(pri), self.bounded(alt)
            block.outputs = {'pri': pri, 'alt': alt}
            if block.kind in ('fallthrough', 'data'):
                raise RecoveryError(f'nonstandard procedure termination at 0x{block.address:X}')
        self.simplify_phis()
        inline_immutable_parameters(self.result)
        optimize(self.result)
        self.check_live_values()
        self.assign_names()
        return self.result

    def simplify_phis(self):
        blocks = self.result.blocks
        replacements = {}
        for _ in range(len(blocks) * 2 + 1):
            changed = False
            for address, block in blocks.items():
                for register in ('pri', 'alt'):
                    phi = Expr('phi', (address, register))
                    if phi in replacements or address == self.fn.start: continue
                    values = {blocks[p].outputs[register].replace(replacements) for p in block.predecessors} - {phi}
                    if len(values) == 1:
                        value = values.pop()
                        if phi not in set(value.walk()):
                            replacements[phi] = value
                            changed = True
            if not changed: break
            replacements = {k: v.replace(replacements) for k, v in replacements.items()}
        for block in blocks.values(): block.replace(replacements)
        # Dead snapshots may contain an undefined register. Remove those before
        # diagnosing live undefined values, rather than rejecting harmless ALT.
        eliminate_dead_temporaries(self.result)
        self.check_live_values(check_undefined=False)

    def check_live_values(self, check_undefined=True):
        blocks = self.result.blocks
        live, pending = set(), []
        for block in blocks.values():
            for statement in block.statements: pending.extend(statement.expressions())
            pending.extend(e for e in (block.condition, block.value) if e is not None)
        while pending:
            expression = pending.pop()
            for expr in expression.walk():
                if check_undefined and expr.op == 'undefined': raise RecoveryError('live ' + expr.args[0])
                if expr.op != 'phi' or expr in live: continue
                live.add(expr)
                address, register = expr.args
                pending.extend(blocks[p].outputs[register] for p in blocks[address].predecessors)
        self.result.live_phis = live
        self.result.phis_ready = True

    def assign_names(self):
        used = set()
        symbols = self.p.debug.locals.get(self.fn.start, [])
        for offset in sorted(self.result.aliases, reverse=True):
            if offset >= 12:
                candidate = self.fn.parameters[(offset - 12) // 4].name
            else:
                matches = [s for s in symbols if s.address == offset]
                candidate = matches[0].name if matches else f'local_{-offset // 4}'
            candidate = identifier(candidate, f'local_{abs(offset) // 4}')
            if candidate in used or candidate.startswith(('value_', '__h_', '__d_')):
                candidate = f'local_{abs(offset) // 4}'
            used.add(candidate)
            self.result.aliases[offset] = candidate


def relevant_expressions(recovered):
    for block in recovered.blocks.values():
        for statement in block.statements:
            if statement.target is not None and statement.target.op != 'name': yield statement.target
            if statement.value is not None: yield statement.value
        yield from (e for e in (block.condition, block.value) if e is not None)
    for phi in recovered.live_phis:
        address, register = phi.args
        for predecessor in recovered.blocks[address].predecessors:
            yield recovered.blocks[predecessor].outputs[register]


def eliminate_dead_temporaries(recovered):
    # Before phi liveness is established, outputs are roots. This may retain a
    # harmless temporary for one more pass but never drops a reaching value.
    for _ in range(64):
        used = set().union(*(e.names() for e in relevant_expressions(recovered)))
        if not recovered.phis_ready:
            for block in recovered.blocks.values():
                used.update(set().union(*(e.names() for e in block.outputs.values())))
        changed = False
        for block in recovered.blocks.values():
            retained = []
            for statement in block.statements:
                if statement.kind == 'assign' and statement.target.op == 'name' and statement.target.args[0] not in used:
                    if has_effect(statement.value):
                        statement.kind, statement.target = 'expression', None
                        retained.append(statement)
                    changed = True
                else: retained.append(statement)
            block.statements = retained
        if not changed: break


def inline_immutable_parameters(recovered):
    """A by-value parameter with no writes or escaped address is a stable read.

    These copies can disappear even across branches/calls and with many uses.
    Reference parameters still hold a stable pointer; pointed-to loads are not
    substituted by this rule.
    """
    written = {s.target.args[0] for b in recovered.blocks.values() for s in b.statements
               if s.kind == 'assign' and s.target.op == 'local'}
    replacements = {}
    for block in recovered.blocks.values():
        for statement in block.statements:
            if statement.kind != 'assign' or statement.target.op != 'name': continue
            value = statement.value
            if value.op == 'local' and value.args[0] >= 12 and value.args[0] not in written | recovered.escaped:
                replacements[statement.target] = value
    for block in recovered.blocks.values():
        block.statements = [s for s in block.statements if s.target not in replacements]
        block.replace(replacements)


def read_barrier(value, statement, recovered):
    """Do not postpone a read past an operation that could change its value."""
    reads = [e for e in value.walk() if e.op in ('local', 'global', 'load', 'byte', 'row_pointer')]
    if not reads: return False
    if all(e.op == 'local' and e.args[0] not in recovered.escaped for e in reads):
        return statement.kind == 'assign' and statement.target in reads
    return statement.kind != 'assign' or statement.target.op != 'name' or has_effect(statement.value)


def optimize(recovered):
    # Removing argument-stack stores exposes copies that were previously live.
    # Iterate both passes together, rather than leaving their debris in Pawn.
    for _ in range(8):
        before = sum(len(b.statements) for b in recovered.blocks.values())
        coalesce_local_copies(recovered)
        inline_local_copies(recovered)
        inline_temporaries(recovered)
        eliminate_dead_stores(recovered)
        eliminate_dead_temporaries(recovered)
        coalesce_local_copies(recovered)
        if sum(len(b.statements) for b in recovered.blocks.values()) == before: break
    recovered.temporaries = {s.target.args[0] for b in recovered.blocks.values() for s in b.statements if s.kind == 'assign' and s.target.op == 'name'}


def inline_local_copies(recovered):
    """Remove single-definition scalar copies whose source cannot change.

    Compiler argument slots often copy a branch-assigned local immediately
    before a call. Keep snapshots that escape, cross blocks, or outlive a write
    to the source; only the redundant copy can disappear.
    """
    writes = Counter(s.target for b in recovered.blocks.values() for s in b.statements
                     if s.kind == 'assign' and s.target.op == 'local')
    reads = {}
    for address, block in recovered.blocks.items():
        expressions = [s.value for s in block.statements if s.value is not None]
        expressions += [s.target for s in block.statements if s.target is not None and
                        (s.kind != 'assign' or s.target.op not in ('local', 'name'))]
        expressions += [e for e in (block.condition, block.value) if e is not None]
        expressions += [block.outputs[r] for successor in block.successors for r in ('pri', 'alt')
                        if Expr('phi', (successor, r)) in recovered.live_phis]
        reads[address] = {e for expression in expressions for e in expression.walk() if e.op == 'local'}
    for address, block in recovered.blocks.items():
        for index in range(len(block.statements) - 1, -1, -1):
            statement = block.statements[index]
            target, source = statement.target, statement.value
            if (statement.kind != 'assign' or target.op != 'local' or source.op != 'local' or
                    target == source or target.args[0] >= 0 or writes[target] != 1 or
                    target.args[0] in recovered.escaped or source.args[0] in recovered.escaped): continue
            if any(target in used for other, used in reads.items() if other != address): continue
            # Restrict this pass to a suffix with no source writes. Calls cannot
            # change either unescaped scalar, including inside the final use.
            if any(s.kind == 'assign' and s.target == source for s in block.statements[index + 1:]): continue
            if any(target in set(e.walk()) for s in block.statements[:index] for e in s.expressions()): continue
            replacement = {target: source}
            for following in block.statements[index + 1:]: following.replace(replacement)
            if block.condition: block.condition = block.condition.replace(replacement)
            if block.value: block.value = block.value.replace(replacement)
            block.outputs = {key: value.replace(replacement) for key, value in block.outputs.items()}
            block.statements.pop(index)


def coalesce_local_copies(recovered):
    """Use a scalar local for an immediately preceding snapshot of its value."""
    writes = Counter(s.target.args[0] for b in recovered.blocks.values() for s in b.statements
                     if s.kind == 'assign' and s.target.op == 'local')
    replacements = {}
    for block in recovered.blocks.values():
        removed = set()
        for index in range(1, len(block.statements)):
            previous, statement = block.statements[index - 1:index + 1]
            if (previous.kind != 'assign' or previous.target.op != 'name' or
                    statement.kind != 'assign' or statement.target.op != 'local' or
                    statement.value != previous.target): continue
            offset = statement.target.args[0]
            if offset >= 0 or offset in recovered.escaped or writes[offset] != 1: continue
            replacements[previous.target] = statement.target
            removed.add(index)
        block.statements = [s for i, s in enumerate(block.statements) if i not in removed]
    for block in recovered.blocks.values(): block.replace(replacements)


def inline_temporaries(recovered):
    """Inline single uses without moving reads/calls across writes or calls."""
    for _ in range(12):
        counts = Counter(e.args[0] for expression in relevant_expressions(recovered) for e in expression.walk() if e.op == 'name')
        changed = False
        for block in recovered.blocks.values():
            statements = block.statements
            for index in range(len(statements) - 1, -1, -1):
                statement = statements[index]
                if statement.kind != 'assign' or statement.target.op != 'name': continue
                target, value = statement.target, statement.value
                if counts[target.args[0]] != 1: continue
                destinations = [(j, s) for j, s in enumerate(statements[index + 1:], index + 1)
                                if any(target in set(e.walk()) for e in s.expressions())]
                terminal = [e for e in (block.condition, block.value) if e is not None]
                terminal += [block.outputs[reg] for successor in block.successors for reg in ('pri', 'alt') if Expr('phi', (successor, reg)) in recovered.live_phis]
                end_use = any(target in set(e.walk()) for e in terminal)
                if len(destinations) + int(end_use) != 1: continue
                end = destinations[0][0] if destinations else len(statements)
                between = statements[index + 1:end]
                if any(read_barrier(value, s, recovered) or
                       has_effect(value) and (s.kind != 'assign' or s.target.op != 'name' or has_effect(s.value))
                       for s in between):
                    continue
                destination_exprs = destinations[0][1].expressions() if destinations else terminal
                # A nested call may run before an argument expression in Pawn.
                # Only non-escaped locals are safe to re-read in that context.
                if memory_read(value) and any(has_effect(e) for e in destination_exprs):
                    reads = [e for e in value.walk() if e.op in ('local', 'global', 'load', 'byte', 'row_pointer')]
                    if any(e.op != 'local' or e.args[0] in recovered.escaped for e in reads) and not composes_row_read(value, destination_exprs, target):
                        continue
                if has_effect(value) and any(has_effect(e) for e in destination_exprs) and not composes_row_read(value, destination_exprs, target): continue
                if sum(1 for e in value.walk()) + sum(sum(1 for _ in e.walk()) for e in destination_exprs) > 100: continue
                replacement = {target: value}
                if destinations: destinations[0][1].replace(replacement)
                else:
                    if block.condition: block.condition = block.condition.replace(replacement)
                    if block.value: block.value = block.value.replace(replacement)
                    block.outputs = {k: e.replace(replacement) for k, e in block.outputs.items()}
                statements.pop(index)
                changed = True
        eliminate_dead_temporaries(recovered)
        if not changed: break


def eliminate_dead_stores(recovered):
    # Only unaliased scalar slots can participate in dead-store elimination.
    # Address-taken frames are retained as contiguous Pawn arrays.
    live_in = {a: set() for a in recovered.blocks}
    use, definitions = {}, {}
    for address, block in recovered.blocks.items():
        read, written = set(), set()
        expressions = []
        for statement in block.statements:
            exprs = [statement.value] if statement.value is not None else []
            if statement.target is not None and statement.target.op not in ('local', 'name'): exprs.append(statement.target)
            for expression in exprs:
                read.update(e.args[0] for e in expression.walk() if e.op == 'local' and e.args[0] not in written)
            if statement.target is not None and statement.target.op == 'local': written.add(statement.target.args[0])
        expressions.extend(e for e in (block.condition, block.value) if e is not None)
        expressions.extend(block.outputs[r] for s in block.successors for r in ('pri', 'alt') if Expr('phi', (s, r)) in recovered.live_phis)
        for expression in expressions:
            read.update(e.args[0] for e in expression.walk() if e.op == 'local' and e.args[0] not in written)
        use[address], definitions[address] = read, written
    for _ in range(len(recovered.blocks) + 1):
        changed = False
        for address, block in reversed(list(recovered.blocks.items())):
            outgoing = set().union(*(live_in[s] for s in block.successors))
            new = use[address] | (outgoing - definitions[address])
            if new != live_in[address]: live_in[address] = new; changed = True
        if not changed: break
    for address, block in recovered.blocks.items():
        live = set().union(*(live_in[s] for s in block.successors)) | recovered.escaped
        for expression in [e for e in (block.condition, block.value) if e is not None] + [block.outputs[r] for s in block.successors for r in ('pri', 'alt') if Expr('phi', (s, r)) in recovered.live_phis]:
            live.update(e.args[0] for e in expression.walk() if e.op == 'local')
        retained = []
        for statement in reversed(block.statements):
            target = statement.target
            if statement.kind == 'assign' and target.op == 'local':
                offset = target.args[0]
                if offset not in live and offset < 0:
                    if not has_effect(statement.value): continue
                    statement.kind, statement.target = 'expression', None
                live.discard(offset)
                live.update(recovered.escaped)
            expressions = [statement.value] if statement.value is not None else []
            if statement.target is not None and statement.target.op not in ('local', 'name'):
                expressions.append(statement.target)
            for expression in expressions:
                live.update(e.args[0] for e in expression.walk() if e.op == 'local')
            retained.append(statement)
        block.statements = list(reversed(retained))
