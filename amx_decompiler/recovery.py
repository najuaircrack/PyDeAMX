"""Readable Pawn emission, including explicit fallbacks and recovery coverage."""
import bisect
import re
import struct

from .analysis import identifier
from .highlevel import Lifter, has_effect, relevant_expressions
from .ir import Expr, RecoveryError, binary, build_cfg, const, divided
from .opcodes import signed, AMXError
from .pawn import PawnEmitter, cell, comment
from .structured import StructuredWriter
from .dependencies import IncludePlan
from .libraries import LibraryMatches
from .data import DataLayout
from .naming import infer_names
from .literals import LiteralFormats


class ExpressionRenderer:
    BINARY_OPERATORS = frozenset(('+', '-', '*', '/', '%', '&', '|', '^', '<<', '>>', '>>>',
                                  '==', '!=', '<', '<=', '>', '>='))
    COMPOUND_OPERATORS = BINARY_OPERATORS - {'==', '!=', '<', '<=', '>', '>='}

    def __init__(self, emitter, recovered):
        self.e, self.r = emitter, recovered

    constant = staticmethod(cell)

    def global_(self, offset):
        segments = self.e.memory_segments
        index = bisect.bisect_right(self.e.segment_starts, offset) - 1
        if index >= 0:
            start, end, name, scalar = segments[index]
            if start <= offset and offset + 4 <= end and (offset - start) % 4 == 0:
                shape = self.e.memory_objects.get(start)
                if shape and len(shape.dimensions) > 1:
                    return f'__d_read({cell(offset)})'
                return name if scalar else f'{name}[{(offset - start) // 4}]'
        return f'__d_read({cell(offset)})'

    def segment(self, offset):
        index = bisect.bisect_right(self.e.segment_starts, offset) - 1
        if index >= 0:
            segment = self.e.memory_segments[index]
            if segment[0] <= offset < segment[1]: return segment
        return None

    def pointer_argument(self, value, array=False):
        if value.op == 'frameaddr':
            if not array: return self.r.aliases.get(value.args[0])
            if value.args[0] == self.r.stack.minimum: return '__h_frame'
        if value.op == 'const':
            segment = self.segment(value.args[0])
            if segment:
                start, end, name, scalar = segment
                shape = self.e.memory_objects.get(start)
                if shape and len(shape.dimensions) > 1: return None
                if array:
                    if value.args[0] == start and not scalar: return name
                elif value.args[0] % 4 == 0: return self.global_(value.args[0])
        if array:
            path = self.array_path(value)
            if path and len(path[0].dimensions) - len(path[2]) == 1:
                return self.path_text(path)
        return None

    def array_path(self, expression):
        """Only expand explicit row reads; captured SSA pointers stay captured."""
        if expression.op == 'const':
            shape = self.e.memory_objects.get(expression.args[0])
            if shape:
                return shape, self.segment(shape.start)[2], ()
        if expression.op == 'row_pointer':
            base, index = expression.args
            path = self.array_path(base)
            # Pawn can fold constant multidimensional indexing to an absolute
            # address, omitting a header read required by the original program.
            if path and index.op != 'const' and len(path[2]) + 1 < len(path[0].dimensions):
                return path[0], path[1], (*path[2], index)
        return None

    def path_text(self, path):
        return path[1] + ''.join('[' + self.expression(index) + ']' for index in path[2])

    def row_pointer(self, expression):
        path = self.array_path(expression)
        if path:
            remaining = path[0].dimensions[len(path[2]):]
            helper = self.e.pointer_helper(remaining)
            return helper + '(' + self.path_text(path) + ')'
        base, index = expression.args
        return f'__d_row_pointer({self.expression(base)}, {self.expression(index)})'

    def indexed(self, address, packed=False):
        """Recognize aligned constant array bases without guessing dimensions."""
        if packed:
            if address.op != '^' or address.args[1] != const(3): return None
            address = address.args[0]
        # A syntactic row path preserves each original indirection read. Never
        # re-expand a temporary across a store or a call that may mutate headers.
        candidates = [(address, const(0))]
        if address.op == '+': candidates += [address.args, address.args[::-1]]
        for base, offset in candidates:
            path = self.array_path(base)
            if path and len(path[0].dimensions) - len(path[2]) == 1:
                index = offset if packed else divided(offset, 4)
                if index is not None:
                    return self.path_text(path) + ('{' if packed else '[') + self.expression(index) + ('}' if packed else ']')
        if address.op == '+':
            left, right = address.args
            if left.op == 'const': base, offset = left.args[0], right
            elif right.op == 'const': base, offset = right.args[0], left
            else: return None
        elif address.op == 'const': base, offset = address.args[0], const(0)
        else: return None
        segment = self.segment(base)
        if not segment or segment[3] or base % 4: return None
        start, _, name, _ = segment
        shape = self.e.memory_objects.get(start)
        if shape and len(shape.dimensions) > 1: return None
        offset = binary('+', const(base - start), offset)
        if not packed:
            offset = divided(offset, 4)
            if offset is None: return None
        return name + ('{' if packed else '[') + self.expression(offset) + ('}' if packed else ']')

    def expression(self, expr, number_format=None):
        op, args = expr.op, expr.args
        if op == 'const':
            if number_format == 'colour': return f'0x{args[0] & 0xFFFFFFFF:08X}'
            if number_format == 'address' and args[0]: return f'0x{args[0] & 0xFFFFFFFF:X}'
            return cell(args[0])
        if op == 'name': return self.r.names.get(expr, args[0])
        if op == 'local': return self.r.aliases[args[0]]
        if op == 'phi': return self.r.names.get(expr, f'value_{args[0]:X}_{args[1]}')
        if op == 'frameaddr':
            if args[0] not in self.r.aliases:
                raise RecoveryError('live address of a frame/control slot has no source variable')
            return f'__d_reference({self.r.aliases[args[0]]})'
        if op == 'global': return self.global_(args[0])
        if op == 'row_pointer': return self.row_pointer(expr)
        if op == 'load': return self.indexed(args[0]) or f'__d_read({self.expression(args[0])})'
        if op == 'byte': return (self.indexed(args[0], packed=True) if args[1] == 1 else None) or f'__d_byte({self.expression(args[0])}, {args[1]})'
        if op == 'call':
            key, values = args
            rendered = [self.expression(v, self.e.literal_formats.argument(key, i)) for i, v in enumerate(values)]
            if key[0] == 'native':
                proto = self.e.p.includes.natives[self.e.amx.natives[key[1]]]
                direct = True
                direct_arguments = rendered.copy()
                for index, value in enumerate(values):
                    parameter = proto.parameters[index] if index < len(proto.parameters) else None
                    if parameter is None or parameter.pointer:
                        pointer = self.pointer_argument(value, array=bool(parameter and parameter.dimensions))
                        if pointer is None: direct = False
                        else: direct_arguments[index] = pointer
                for index, (parameter, value) in enumerate(zip(proto.parameters, values)):
                    if parameter.tag == 'Float' and not parameter.pointer and value.op == 'const':
                        number = struct.unpack('<f', struct.pack('<I', value.args[0] & 0xFFFFFFFF))[0]
                        # Only replace finite, exactly round-trippable float cells.
                        if number == number and abs(number) != float('inf'):
                            rendered[index] = '_:' + repr(number)
                            direct_arguments[index] = rendered[index]
                target = self.e.direct_native_names[key[1]] if direct else self.e.native_names[key]
                external = self.e.amx.natives[key[1]] in self.e.include_plan.natives
                if direct and external:
                    for index, parameter in enumerate(proto.parameters):
                        if parameter.tag and not parameter.pointer and re.fullmatch(r'\w+', parameter.tag):
                            direct_arguments[index] = parameter.tag + ':(' + rendered[index] + ')'
                if direct: rendered = direct_arguments
                else:
                    for index, value in enumerate(values):
                        parameter = proto.parameters[index] if index < len(proto.parameters) else None
                        if (parameter is None or parameter.pointer) and value.op == 'const':
                            pointer = self.pointer_argument(value, array=True)
                            if pointer: rendered[index] = f'__d_pointer({pointer})'
            elif key[0] == 'function': target = self.e.function_names[key[1]]
            else: target = key[1]
            expression = target + '(' + ', '.join(rendered) + ')'
            if key[0] == 'native' and direct and external and proto.return_tag:
                expression = '(_:' + expression + ')'
            return expression
        if op in ('!', 'neg', '~'):
            return ('-' if op == 'neg' else op) + '(' + self.expression(args[0], number_format if op == '~' else None) + ')'
        if op in ('u<', 'u<=', 'u>', 'u>='):
            a, b = map(self.expression, args)
            if op in ('u>', 'u<='): a, b = b, a
            return ('!' if op in ('u<=', 'u>=') else '') + f'__d_uless({a}, {b})'
        if op in ('udiv', 'umod'):
            return f'__d_{op}({self.expression(args[0])}, {self.expression(args[1])})'
        if op in self.BINARY_OPERATORS:
            style = number_format if op in ('+', '-', '&', '|', '^') else None
            left, right = args
            if style == 'address' and op == '+' and right.op == 'const' and left.op != 'const':
                left, right = right, left
            return '(' + self.expression(left, style) + ' ' + op + ' ' + self.expression(right, style) + ')'
        raise RecoveryError(f'cannot emit expression {op}')

    def unparenthesized(self, expression, number_format=None):
        """Drop only the outer binary grouping where the caller provides a boundary."""
        rendered = self.expression(expression, number_format)
        return rendered[1:-1] if expression.op in self.BINARY_OPERATORS else rendered

    def compound_statement(self, target, value, style):
        """Shorten a proven self-update without changing an address or read time."""
        if target.op not in ('local', 'global', 'name', 'phi') or value.op not in self.COMPOUND_OPERATORS:
            return None
        if value.args[0] == target:
            operand = value.args[1]
        elif (value.op in ('+', '*', '&', '|', '^') and value.args[1] == target and
              not has_effect(value.args[0])):
            operand = value.args[0]
        else:
            return None
        mutable = target.op == 'global' or target.op == 'local' and target.args[0] in self.r.escaped
        if mutable and has_effect(operand):
            return None
        if target.op == 'global' and self.global_(target.args[0]).startswith('__d_read('):
            return None
        destination = self.expression(target)
        if value.op in ('+', '-') and operand.op == 'const' and abs(operand.args[0]) == 1:
            increment = (value.op == '+') == (operand.args[0] == 1)
            return ('++' if increment else '--') + destination + ';'
        operand_style = style if value.op in ('+', '-', '&', '|', '^') else None
        return f'{destination} {value.op}= {self.unparenthesized(operand, operand_style)};'

    def statement(self, statement):
        style = self.e.literal_formats.symbol(self.r.function.start, statement.target) if statement.target else None
        value = self.unparenthesized(statement.value, style)
        if statement.kind == 'bounds':
            return f'if (__d_uless({self.expression(statement.target)}, {value})) return __d_fault(4);'
        if statement.kind == 'expression': return value + ';'
        target = statement.target
        compound = self.compound_statement(target, statement.value, style)
        if compound:
            return compound
        if target.op == 'global' and self.global_(target.args[0]).startswith('__d_read('):
            return f'__d_write({cell(target.args[0])}, {value});'
        if target.op in ('load', 'byte'):
            indexed = self.indexed(target.args[0], packed=target.op == 'byte') if target.op == 'load' or target.args[1] == 1 else None
            if indexed: return indexed + ' = ' + value + ';'
            if target.op == 'load': return f'__d_write({self.expression(target.args[0])}, {value});'
            return f'__d_setbyte({self.expression(target.args[0])}, {value}, {target.args[1]});'
        return self.expression(target) + ' = ' + value + ';'


class RecoveryEmitter(PawnEmitter):
    """Recover each procedure independently; never fabricate a failed body."""
    def __init__(self, program, include_plan=None, libraries=None):
        super().__init__(program)
        self.include_plan = include_plan or IncludePlan()
        self.external_publics = self.include_plan.public_variables
        self.libraries = libraries or LibraryMatches()
        self.data_layout = DataLayout(program)
        self.pointer_helpers = set()
        self.recovered = {}
        self.failures = {}
        self.function_names = {}
        self.native_names = {}
        self.direct_native_names = {}
        self.coverage = {}
        used = set(self.amx.publics.values()) | set(self.amx.pubvars.values()) | set(self.amx.natives)
        for fn in program.functions:
            candidate = identifier(fn.name, f'function_{fn.start:X}')
            if candidate in used or candidate.startswith('__d_'):
                candidate = '__h_' + candidate.lstrip('@')[:46] + f'_{fn.start:X}'
            if fn.start in self.libraries.origins:
                candidate = f'__h_recovered_{fn.start:X}'
            if fn.start in self.libraries.replacements:
                candidate = f'__h_library_{fn.start:X}'
            used.add(candidate)
            self.function_names[fn.start] = candidate

    def prepare(self):
        for fn in self.p.functions:
            if fn.start in self.libraries.replacements: continue
            try: self.recovered[fn.start] = Lifter(self.p, fn, self.data_layout).recover()
            except (RecoveryError, RecursionError) as error: self.failures[fn.start] = str(error)
        reserved = (set(self.function_names.values()) | set(self.amx.publics.values()) |
                    set(self.amx.pubvars.values()) | set(self.amx.natives) |
                    {s.name for s in self.p.debug.globals.values()})
        self.name_recovery = infer_names(self.p, self.recovered, reserved)
        self.literal_formats = LiteralFormats(self.p, self.recovered)
        keys = set().union(*(r.native_calls for r in self.recovered.values()))
        used = set(self.function_names.values()) | set(self.amx.publics.values()) | set(self.amx.pubvars.values())
        for key in sorted(keys):
            native = self.amx.natives[key[1]]
            candidate = identifier(native, f'__h_call_{key[1]}')
            if key[1] not in self.direct_native_names:
                if candidate in used or candidate.startswith('__d_'): candidate = f'__h_typed_{key[1]}'
                used.add(candidate)
                self.direct_native_names[key[1]] = candidate
            self.native_names[key] = f'__h_call_{native[:35]}_{key[2]}'

    def native_facades(self):
        for index in sorted({k[1] for k in self.native_names}):
            self.add(f'native __h_import_{index}(...) = {self.amx.natives[index]};')
            proto = self.p.includes.natives[self.amx.natives[index]]
            declarations = []
            for n, p in enumerate(proto.parameters):
                declarations.append(('const ' if p.const and p.dimensions else '') + ('&' if p.reference and not p.dimensions else '') + identifier(p.name, f'arg{n}') + ('[]' if p.dimensions else ''))
            if proto.variadic: declarations.append('...')
            name = self.direct_native_names[index]
            alias = ' = ' + self.amx.natives[index] if name != self.amx.natives[index] else ''
            if self.amx.natives[index] not in self.include_plan.natives:
                self.add(f'native {name}(' + ', '.join(declarations) + ')' + alias + ';')
        self.add('')
        for key, target in sorted(self.native_names.items()):
            _, index, argc = key
            proto = self.p.includes.natives[self.amx.natives[index]]
            parameters = []
            for n in range(argc):
                parameter = proto.parameters[n] if n < len(proto.parameters) else None
                candidate = identifier(parameter.name, f'arg{n}') if parameter else f'vararg{n - len(proto.parameters)}'
                if candidate in parameters: candidate = f'arg{n}'
                parameters.append(candidate)
            self.add('// Native ABI from ' + comment(proto.origin) + '. Pointer parameters are DAT-relative byte addresses.',
                     '#pragma naked', f'stock {target}(' + ', '.join(parameters) + ')', '{', '    #emit proc')
            for n in range(argc - 1, -1, -1):
                parameter = proto.parameters[n] if n < len(proto.parameters) else None
                pointer = parameter.pointer if parameter else True
                if pointer:
                    self.add('    #emit load.s.pri ' + parameters[n], f'    #emit const.alt {self.base}',
                             '    #emit add', '    #emit push.pri')
                else: self.add('    #emit push.s ' + parameters[n])
            self.add(f'    #emit push.c {argc * 4}', f'    #emit sysreq.c __h_import_{index}',
                     f'    #emit stack {argc * 4 + 4}', '    #emit retn', '}', '')

    def parameter_names(self, fn):
        result = []
        for i, parameter in enumerate(fn.parameters):
            candidate = identifier(parameter.name, f'arg{i}')
            if candidate in result: candidate = f'arg{i}'
            result.append(candidate)
        return result

    def library_bridges(self):
        for address, info in sorted(self.libraries.replacements.items()):
            prototype = info['prototype']
            self.add('// Verified include-provided function: ' + comment(info['origin'] + ':' + info['name']),
                     '#pragma naked', f'stock {self.function_names[address]}(' + ', '.join(f'arg{i}' for i in range(len(prototype.parameters))) + ')',
                     '{', '    #emit proc')
            for i in range(len(prototype.parameters) - 1, -1, -1):
                if prototype.parameters[i].pointer:
                    self.add(f'    #emit load.s.pri arg{i}', f'    #emit const.alt {self.base}', '    #emit add', '    #emit push.pri')
                else: self.add(f'    #emit push.s arg{i}')
            self.add(f'    #emit push.c {4 * len(prototype.parameters)}', f'    #emit call {info["name"]}', '    #emit retn', '}', '')

    def readable_wrappers(self):
        for fn in self.p.functions:
            main = fn.start == self.amx.header['cip']
            if not fn.public and not main: continue
            names = self.parameter_names(fn)
            command = fn.public and fn.name.startswith('pc_cmd_')
            raw_name = fn.name if fn.public else 'main'
            name = f'CMD:{fn.name[7:]}' if command else raw_name
            if not command and identifier(name, '') != name:
                raise AMXError(f'invalid public source identifier {name}')
            declarations, values = [], []
            external = fn.name in self.include_plan.callbacks
            callback = self.p.includes.callbacks.get(fn.name) if external else None
            if callback and callback.generated:
                continue
            for parameter, pn in zip(fn.parameters, names):
                tag = parameter.tag + ':' if external and parameter.tag and re.fullmatch(r'\w+', parameter.tag) else ''
                declarations.append(('&' if parameter.reference and not parameter.dimensions else '') + tag + pn + ('[]' if parameter.dimensions else ''))
                values.append(f'__d_pointer({pn})' if parameter.dimensions else f'__d_reference({pn})' if parameter.reference else '_:' + pn if tag else pn)
            signature = (callback.return_tag + ':' if callback and callback.return_tag else '') + name + '(' + ', '.join(declarations) + ')'
            if fn.public and not external: self.add('forward ' + signature + ';')
            return_tag = callback.return_tag + ':' if callback and callback.return_tag else ''
            self.add(('public ' if fn.public else '') + signature, '{', '    __d_keep_memory();',
                     f'    return {return_tag}{self.function_names[fn.start]}(' + ', '.join(values) + ');', '}', '')

    def bridge(self, fn):
        names = self.parameter_names(fn)
        self.add('// Explicit recovery: ' + comment(self.failures[fn.start]),
                 f'stock {self.function_names[fn.start]}(' + ', '.join(names) + ')', '{',
                 '    new savedPri = __d_pri, savedAlt = __d_alt, savedStk = __d_stk;',
                 '    new savedFrm = __d_frm, savedHea = __d_hea, savedTmp = __d_tmp;')
        for pn in reversed(names): self.add(f'    __d_push({pn});')
        self.add(f'    __d_push({len(names) * 4});', '    __d_push(0);', f'    __d_exec_{fn.start:X}();',
                 '    new result = __d_pri;', '    __d_pri = savedPri; __d_alt = savedAlt; __d_stk = savedStk;',
                 '    __d_frm = savedFrm; __d_hea = savedHea; __d_tmp = savedTmp;', '    return result;', '}', '')

    def high_function(self, recovered):
        fn = recovered.function
        names = self.parameter_names(fn)
        for i, pn in enumerate(names):
            if 12 + 4 * i in recovered.aliases: recovered.aliases[12 + 4 * i] = pn
        renderer = ExpressionRenderer(self, recovered)
        body = StructuredWriter(recovered, renderer).emit()
        used_offsets = set()
        expressions = list(relevant_expressions(recovered))
        expressions.extend(s.target for b in recovered.blocks.values() for s in b.statements if s.target is not None)
        for expression in expressions:
            used_offsets.update(e.args[0] for e in expression.walk() if e.op in ('local', 'frameaddr') and e.args[0] < 0)
        # Outputs used only by dead phis should not force extra declarations.
        aliases = {o: n for o, n in recovered.aliases.items() if o < 0 and o in used_offsets}
        lines = [f'// {comment(fn.name)}; original code 0x{fn.start:X}..0x{fn.end:X}.',
                 f'stock {self.function_names[fn.start]}(' + ', '.join(names) + ')', '{']
        if recovered.escaped:
            count = -recovered.stack.minimum // 4
            if count:
                lines += [f'    new __h_frame[{count}];', '    // Contiguous storage preserves local-array and by-reference aliases.']
                for offset, alias in sorted(aliases.items(), reverse=True):
                    lines.append(f'    #define {alias} __h_frame[{(offset - recovered.stack.minimum) // 4}]')
        else:
            if aliases: lines.append('    new ' + ', '.join(aliases.values()) + ';')
        temporaries = {renderer.expression(Expr('name', (n,))) for n in recovered.temporaries}
        temporaries.update(renderer.expression(p) for p in recovered.live_phis)
        for start in range(0, len(temporaries), 8):
            lines.append('    new ' + ', '.join(sorted(temporaries)[start:start + 8]) + ';')
        lines.extend(body)
        if recovered.escaped:
            for alias in aliases.values(): lines.append(f'    #undef {alias}')
        lines += ['}', '']
        return lines

    def reachable_functions(self):
        roots = set(self.amx.publics)
        if self.amx.header['cip'] != 0xFFFFFFFF: roots.add(self.amx.header['cip'])
        dynamic = any(i.opcode in (50, 128) or i.opcode == 32 and i.operands[0] == 6 for i in self.p.instructions.values())
        if dynamic: return set(self.functions)
        pending = list(roots)
        reachable = set()
        while pending:
            address = pending.pop()
            if address in reachable or address not in self.functions: continue
            reachable.add(address)
            fn = self.functions[address]
            try:
                cfg = build_cfg(self.p, fn)
                instructions = [i for b in cfg.values() for i in b.instructions]
                falls_through = any(b.kind == 'fallthrough' for b in cfg.values())
            except RecoveryError:
                instructions = fn.instructions
                falls_through = fn.instructions[-1].opcode not in (47, 48, 51, 52, 120, 129)
            for ins in instructions:
                if ins.opcode == 49 or 51 <= ins.opcode <= 64:
                    target = ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0]
                    if target in self.functions and target != address: pending.append(target)
            if falls_through:
                pending.append(fn.end)
        return reachable

    def emit(self):
        self.prepare()
        self.add('// DeAMX Python: executable expressions and structured control flow.',
                 f'// Input: {comment(self.amx.path.name)}; SHA-256: {self.amx.sha256}',
                 '// Names come from surviving debug/include metadata, otherwise stable generated names.',
                 '// Raw memory operations remain explicit where source-level array shapes are not proven.',
                 '#pragma option -d0', '#pragma option -O0', '#pragma rational Float',
                 '#pragma tabsize 4', '#pragma dynamic 32768', '')
        self.add(*[f'#include <{header}>' for header in self.include_plan.headers], '')
        if self.p.unsupported:
            self.add('#error Recovery has unresolved semantics; inspect the JSON report before building.')
            self.add(*['// ' + comment(s) for s in self.p.unsupported])
        self.support_start = len(self.lines)
        self.memory()
        self.segment_starts = [s[0] for s in self.memory_segments]
        self.runtime()
        self.add('#pragma naked', 'stock __h_halt(value)', '{', '    #emit proc', '    #emit load.s.pri value', '    #emit halt 0', '}', '')
        reachable = self.reachable_functions()
        bodies = {}
        for address in sorted(reachable & self.recovered.keys()):
            try: bodies[address] = self.high_function(self.recovered[address])
            except (RecoveryError, RecursionError) as error:
                self.failures[address] = str(error)
                del self.recovered[address]
        self.array_helpers()
        fallback = reachable - self.recovered.keys() - self.libraries.replacements.keys()
        # Explicit callees must keep their original register/call behavior all
        # the way down, including functions also used by readable callers.
        explicit = set(fallback)
        pending = list(fallback)
        while pending:
            fn = self.functions[pending.pop()]
            targets = {i.operands[0] for i in fn.instructions if i.opcode == 49 or 51 <= i.opcode <= 64}
            if fn.instructions[-1].opcode not in (47, 48, 51, 52, 120, 129): targets.add(fn.end)
            for target in targets & self.functions.keys() - explicit:
                explicit.add(target)
                pending.append(target)
        self.native_facades()
        self.library_bridges()
        if explicit: self.native_helpers()
        for address in sorted(self.libraries.origins.keys() & bodies.keys()):
            self.add('// Library provenance is known; replacement is not verified. Preserved in recovery support.', *bodies.pop(address))
        self.support_end = len(self.lines)
        self.readable_wrappers()
        for address in sorted(reachable):
            if address in bodies: self.add(*bodies[address])
            elif address in self.libraries.replacements or address in self.libraries.origins and address in self.recovered: continue
            else: self.bridge(self.functions[address])
        self.explicit_start = len(self.lines)
        if explicit:
            self.add('stock __d_dispatch(address)', '{', '    switch (address)', '    {')
            for address in sorted(explicit): self.add(f'        case {address}: return __d_exec_{address:X}();')
            self.add('    }', '    return __d_fault(6);', '}', '')
            self.emit_functions([self.functions[a] for a in sorted(explicit)])
        self.coverage = {
            'reachable_functions': len(reachable), 'readable_functions': len(reachable & self.recovered.keys()),
            'explicit_fallback_functions': len(fallback), 'unreachable_regions': len(self.functions.keys() - reachable),
            'verified_library_functions': len(reachable & self.libraries.replacements.keys()),
            'structured_loops': sum(r.structured_loops for a, r in self.recovered.items() if a in reachable),
            'structured_branches': sum(r.structured_branches for a, r in self.recovered.items() if a in reachable),
            'data_layout': self.data_layout.report(),
            'name_recovery': self.name_recovery,
            'functions': [{'start': fn.start, 'name': fn.name,
                           'recovery': 'unreachable; retained in disassembly' if fn.start not in reachable else 'verified include-provided function' if fn.start in self.libraries.replacements else 'readable expressions and control flow' if fn.start in self.recovered else 'explicit fallback',
                           'reason': self.failures.get(fn.start)} for fn in self.p.functions],
        }
        return '\n'.join(self.lines)

    def pointer_helper(self, dimensions):
        if len(dimensions) == 1: return '__d_pointer'
        self.pointer_helpers.add(tuple(dimensions[1:]))
        return '__d_pointer_' + '_'.join(map(str, dimensions[1:]))

    def array_helpers(self):
        self.add('stock __d_row_pointer(base, index)', '{', '    new address = base + index * 4;',
                 '    return __d_read(address) + address;', '}', '')
        for shape in sorted(self.pointer_helpers):
            name = '__d_pointer_' + '_'.join(map(str, shape))
            dimensions = '[]' + ''.join(f'[{n}]' for n in shape)
            self.add('#pragma naked', f'stock {name}(const value{dimensions})', '{',
                     '    #emit proc', '    #emit load.s.pri value', f'    #emit const.alt {self.base}',
                     '    #emit sub', '    #emit retn', '}', '')

    def emit_project(self, runtime_name):
        if not re.fullmatch(r'[A-Za-z0-9_. -]+', runtime_name):
            raise ValueError('output filename cannot be represented in a Pawn #include')
        self.emit()
        support = ['// Generated AMX data and recovery helpers. This file is part of the recovered project.']
        support += self.lines[self.support_start:self.support_end] + self.lines[self.explicit_start:]
        main = self.lines[:self.support_start] + [f'#include "{runtime_name}"', ''] + self.lines[self.support_end:self.explicit_start]
        return '\n'.join(main), '\n'.join(support)
