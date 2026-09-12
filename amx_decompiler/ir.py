"""Expression and statement IR for actual Pawn source reconstruction."""
from dataclasses import dataclass, field
from .opcodes import signed


@dataclass(frozen=True)
class Expr:
    op: str
    args: tuple = ()

    def walk(self):
        yield self
        for arg in self.args:
            if isinstance(arg, Expr):
                yield from arg.walk()
            elif isinstance(arg, tuple):
                for value in arg:
                    if isinstance(value, Expr):
                        yield from value.walk()

    def replace(self, replacements):
        if self in replacements:
            return replacements[self]
        args = tuple(arg.replace(replacements) if isinstance(arg, Expr) else
                     tuple(v.replace(replacements) if isinstance(v, Expr) else v for v in arg)
                     if isinstance(arg, tuple) else arg for arg in self.args)
        return Expr(self.op, args)

    def names(self):
        return {e.args[0] for e in self.walk() if e.op == 'name'}


def const(value):
    return Expr('const', (signed(value),))


def name(value):
    return Expr('name', (value,))


def binary(op, left, right):
    # Byte addresses and relative offsets are 32-bit cells. These cancellation
    # identities are exact modulo 2**32, including wrapped pointer arithmetic.
    if op == '+' and left.op == '-' and left.args[1] == right: return left.args[0]
    if op == '+' and right.op == '-' and right.args[1] == left: return right.args[0]
    if left.op == right.op == 'const':
        a, b = left.args[0], right.args[0]
        if op == '+': return const(a + b)
        if op == '-': return const(a - b)
        if op == '*': return const(a * b)
        if op == '&': return const(a & b)
        if op == '|': return const(a | b)
        if op == '^': return const(a ^ b)
        if op == '<<': return const(a << (b & 31))
    if op in ('+', '-') and right == const(0): return left
    if op == '+' and left == const(0): return right
    if op == '*' and right == const(1): return left
    if op == '*' and left == const(1): return right
    if op == '*' and (left == const(0) or right == const(0)): return const(0)
    return Expr(op, (left, right))


def negate(expr):
    reverse = {'==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>'}
    if expr.op == '!': return expr.args[0]
    if expr.op in reverse: return Expr(reverse[expr.op], expr.args)
    if expr.op == 'const': return const(not expr.args[0])
    return Expr('!', (expr,))


def divided(expr, denominator):
    """Divide a byte offset, simplifying only identities valid for cell math."""
    if expr.op == 'const' and expr.args[0] % denominator == 0:
        return const(expr.args[0] // denominator)
    if expr.op in ('+', '-'):
        a, b = (divided(x, denominator) for x in expr.args)
        if a is not None and b is not None: return binary(expr.op, a, b)
    if expr.op == '*':
        a, b = expr.args
        if a.op == 'const' and a.args[0] % denominator == 0:
            return binary('*', const(a.args[0] // denominator), b)
        if b.op == 'const' and b.args[0] % denominator == 0:
            return binary('*', a, const(b.args[0] // denominator))
    if expr.op == '<<' and expr.args[1] == const(2) and denominator == 4:
        return expr.args[0]
    return None


@dataclass
class Statement:
    kind: str
    target: Expr | None = None
    value: Expr | None = None
    address: int = 0

    def expressions(self):
        return [e for e in (self.target, self.value) if e is not None]

    def replace(self, replacements):
        if self.target: self.target = self.target.replace(replacements)
        if self.value: self.value = self.value.replace(replacements)


@dataclass
class Block:
    address: int
    instructions: list
    successors: tuple = ()
    predecessors: set = field(default_factory=set)
    statements: list = field(default_factory=list)
    kind: str = 'jump'
    condition: Expr | None = None
    value: Expr | None = None
    cases: list = field(default_factory=list)
    inputs: dict = field(default_factory=dict)
    outputs: dict = field(default_factory=dict)

    def expressions(self):
        for stmt in self.statements:
            yield from stmt.expressions()
        if self.condition: yield self.condition
        if self.value: yield self.value
        yield from self.outputs.values()

    def replace(self, replacements):
        for stmt in self.statements: stmt.replace(replacements)
        if self.condition: self.condition = self.condition.replace(replacements)
        if self.value: self.value = self.value.replace(replacements)
        self.outputs = {k: v.replace(replacements) for k, v in self.outputs.items()}


class RecoveryError(ValueError):
    pass


def build_cfg(program, function):
    instructions = {i.address: i for i in function.instructions}
    leaders = {function.start}
    for ins in function.instructions:
        if 51 <= ins.opcode <= 64:
            leaders.add(ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0])
            leaders.add(ins.end)
        elif ins.opcode == 129:
            table = program.instructions[ins.operands[0]].operands
            leaders.update(table[1::2])
            leaders.add(ins.end)
        elif ins.opcode in (47, 48, 120, 130):
            leaders.add(ins.end)
    blocks = {}
    block = None
    for ins in function.instructions:
        if ins.address in leaders:
            block = Block(ins.address, [])
            blocks[ins.address] = block
        block.instructions.append(ins)
    for block in blocks.values():
        last = block.instructions[-1]
        if 53 <= last.opcode <= 64:
            block.kind = 'branch'
            block.successors = (last.operands[0], last.end)
        elif last.opcode in (51, 52):
            block.successors = (last.operands[0] if last.opcode == 51 else last.end + signed(last.operands[0]),)
        elif last.opcode == 129:
            table = program.instructions[last.operands[0]].operands
            block.kind = 'switch'
            block.cases = list(zip(table[2::2], table[3::2]))
            block.successors = tuple(dict.fromkeys([table[1], *table[3::2]]))
        elif last.opcode in (47, 48):
            block.kind = 'return'
        elif last.opcode == 120:
            block.kind = 'halt'
        elif last.opcode == 130:
            block.kind = 'data'
        elif last.end < function.end:
            block.successors = (last.end,)
        else:
            block.kind = 'fallthrough'
    reachable, pending = set(), [function.start]
    while pending:
        address = pending.pop()
        if address in reachable: continue
        if address not in blocks:
            raise RecoveryError(f'branch leaves procedure at 0x{address:X}')
        reachable.add(address)
        # Proven faults terminate this path before dead trap instructions can
        # poison stack analysis. Keep preceding stores/calls and every other
        # reachable branch. Absolute operands are DAT-relative, never locals.
        for index, ins in enumerate(blocks[address].instructions):
            fault = None
            if ins.opcode == 44 and (signed(ins.operands[0]) % 4 or abs(signed(ins.operands[0])) > program.amx.stack_size):
                fault = 3
            elif ins.opcode in (1, 2, 5, 6, 15, 16, 19, 20, 40, 91, 109, 114, 156):
                if ins.operands[0] + 4 > program.amx.memory_size:
                    fault = 5
            if fault is not None:
                blocks[address].instructions = blocks[address].instructions[:index + 1]
                blocks[address].kind = 'fault'
                blocks[address].value = const(fault)
                blocks[address].successors = ()
                break
        pending.extend(blocks[address].successors)
    blocks = {a: b for a, b in blocks.items() if a in reachable}
    for block in blocks.values():
        for successor in block.successors: blocks[successor].predecessors.add(block.address)
    return blocks


def dominators(blocks, entry, reverse=False):
    universe = set(blocks)
    if reverse:
        universe.add(-1)
        predecessors = {a: set(b.successors) or {-1} for a, b in blocks.items()}
        predecessors[-1] = set()
        root = -1
    else:
        predecessors = {a: b.predecessors for a, b in blocks.items()}
        root = entry
    # Nodes in an infinite component have no path to the synthetic exit.
    # Giving them the whole universe invents postdominators and can turn a
    # non-terminating region into a terminating structured statement.
    reachable = {root}
    pending = [root]
    children = {a: set() for a in universe}
    for address, pred in predecessors.items():
        for parent in pred: children[parent].add(address)
    while pending:
        for address in children[pending.pop()] - reachable:
            reachable.add(address)
            pending.append(address)
    result = {a: {a} if a == root or a not in reachable else reachable.copy() for a in universe}
    for _ in range(len(universe) + 1):
        changed = False
        for address in sorted(universe):
            if address == root: continue
            if address not in reachable: continue
            pred = predecessors[address]
            value = {address} | (set.intersection(*(result[p] for p in pred)) if pred else set())
            if value != result[address]: result[address] = value; changed = True
        if not changed: break
    return result
