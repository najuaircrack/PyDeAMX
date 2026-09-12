"""Bounded symbolic expression notes for the explicit recovery backend.

Notes never replace executable instructions. Merging paths drops uncertain
register expressions, so a pretty expression cannot silently alter behavior.
"""
import struct
from .opcodes import signed
from .pawn import pawn_string, cell


def expression_notes(program, function):
    amx = program.amx
    notes = {}
    stack = {}
    sp = 0
    pri, alt = 'PRI', 'ALT'
    functions = {fn.start: fn for fn in program.functions}
    parameters = function.parameters
    symbols = program.debug.locals.get(function.start, [])

    def text(value):
        return cell(value) if isinstance(value, int) else value

    def bounded(value):
        return value if len(value) < 512 else 'PRI'

    def local(offset, at):
        offset = signed(offset)
        matches = [s for s in symbols if s.address == offset and s.start <= at <= s.end]
        if matches:
            return min(matches, key=lambda s: s.end - s.start).name
        if offset >= 12 and (offset - 12) // 4 < len(parameters):
            return parameters[(offset - 12) // 4].name
        return f'local_{abs(offset) // 4}' if offset < 0 else f'frame[{offset}]'

    def global_(address):
        symbol = program.debug.globals.get(address)
        return symbol.name if symbol else f'data[{address // 4}]' if address % 4 == 0 else f'read_cell({cell(address)})'

    def value_for(value, parameter=None, variadic=False):
        if not isinstance(value, int):
            return value
        if parameter and parameter.dimensions:
            string = amx.string(value)
            return pawn_string(string) if string is not None else global_(value)
        if parameter and parameter.reference:
            return '&' + global_(value)
        if parameter and parameter.tag == 'Float':
            return repr(struct.unpack('<f', struct.pack('<I', value))[0])
        if parameter and parameter.tag == 'bool' and value in (0, 1):
            return 'true' if value else 'false'
        if parameter and ('colour' in parameter.name.lower() or 'color' in parameter.name.lower()):
            return f'0x{value:08X}'
        if variadic:
            string = amx.string(value)
            if string and all(c >= 32 or c in (9, 10, 13) for c in string):
                return pawn_string(string)
            return '&' + global_(value)
        return cell(value)

    for ins in function.instructions:
        op, args, at = ins.opcode, ins.operands, ins.address
        if at in function.blocks and at != function.start:
            pri, alt = 'PRI', 'ALT'
            stack = {}
        x = args[0] if args else None
        if op in (1, 2):
            if op == 1: pri = global_(x)
            else: alt = global_(x)
        elif op in (3, 4):
            if op == 3: pri = local(x, at)
            else: alt = local(x, at)
        elif op in (11, 12):
            if op == 11: pri = x
            else: alt = x
        elif op in (13, 14):
            if op == 13: pri = '&' + local(x, at)
            else: alt = '&' + local(x, at)
        elif op == 33: pri = alt
        elif op == 34: alt = pri
        elif op == 35: pri, alt = alt, pri
        elif op in (36, 37, 39, 40, 41, 133) or 138 <= op <= 153:
            if 138 <= op <= 153:
                mode = (op - 138) % 4
                values = [v if mode == 0 else global_(v) if mode == 1 else local(v, at) if mode == 2 else '&' + local(v, at) for v in args]
            else:
                values = [pri if op == 36 else alt if op == 37 else x if op == 39 else global_(x) if op == 40 else local(x, at) if op == 41 else '&' + local(x, at)]
            for value in values:
                sp -= 4
                stack[sp] = value
        elif op in (42, 43):
            value = stack.pop(sp, 'stack_value')
            sp += 4
            if op == 42: pri = value
            else: alt = value
        elif op == 44:
            sp += signed(x)
            stack = {offset: value for offset, value in stack.items() if offset >= sp}
        elif op in (49, 123, 135):
            native = op != 49
            callee = amx.natives[x] if native else functions[x].name
            proto = program.includes.natives.get(callee) if native else functions[x]
            params = proto.parameters if proto else []
            count = args[1] if op == 135 else stack.get(sp)
            rendered = []
            if isinstance(count, int) and 0 <= count <= 512 and count % 4 == 0:
                for i in range(count // 4):
                    parameter = params[i] if i < len(params) else None
                    val = stack.get(sp + i * 4 + (0 if op == 135 else 4), parameter.name if parameter else f'arg{i}')
                    rendered.append(value_for(val, parameter, native and bool(proto and proto.variadic) and i >= len(params)))
                if op in (49, 135):
                    sp += count + (0 if op == 135 else 4)
            else:
                rendered = ['/* arguments at CFG merge */']
            pri = bounded(callee + '(' + ', '.join(rendered) + ')')
            alt = 'ALT'
            notes[at] = text(pri) + ';'
        elif op in (15, 16, 17, 18):
            destination = global_(x) if op in (15, 16) else local(x, at)
            notes[at] = f'{destination} = {text(pri if op % 2 else alt)};'
        elif op in (72, 78, 79, 80, 81, 82, 83, 95, 96, 101, 102, 103, 104):
            operator = {72: '*', 78: '+', 79: '-', 80: '-', 81: '&', 82: '|', 83: '^',
                        95: '==', 96: '!=', 101: '<', 102: '<=', 103: '>', 104: '>='}[op]
            left, right = (alt, pri) if op == 80 else (pri, alt)
            pri = bounded(f'({text(left)} {operator} {text(right)})')
        elif op in (84, 85, 86): pri = bounded({84: '!', 85: '-', 86: '~'}[op] + '(' + text(pri) + ')')
        elif op in (87, 88): pri = bounded(f'({text(pri)} {"+" if op == 87 else "*"} {cell(x)})')
        elif op in (89, 90):
            if op == 89: pri = 0
            else: alt = 0
        elif op in (47, 48): notes[at] = f'return {text(pri)};'
        elif op in (46, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 120, 121, 129, 130, 134, 137):
            pass
        else:
            # Unknown dataflow must not inherit an attractive stale expression.
            pri, alt = 'PRI', 'ALT'
    return notes
