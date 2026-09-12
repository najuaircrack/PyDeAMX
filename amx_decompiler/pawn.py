"""Compilable, explicit Pawn lowering for instructions that need VM semantics.

This is intentionally a distinct fidelity tier from idiomatic source recovery.
Memory, the original frame and branch structure are explicit; no interpreter
loop or embedded AMX binary is used in the generated program.
"""
import json
import re
import struct
import math
from .analysis import identifier
from .opcodes import signed, AMXError
from .data import string_bytes


def cell(n):
    n = signed(n)
    return f'0x{n & 0xFFFFFFFF:08X}' if n == -2147483648 else str(n)


def comment(text):
    return str(text).replace('\r', ' ').replace('\n', ' ').replace('*/', '* /')


def pawn_string(raw):
    return '"' + ''.join(chr(x) if 32 <= x < 127 and chr(x) not in '\\"' else
                         {'\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t'}.get(chr(x), f'\\{x:03d};') for x in raw) + '"'


class PawnEmitter:
    def __init__(self, program):
        self.p = program
        self.amx = program.amx
        self.functions = {f.start: f for f in program.functions}
        self.prefix = '__d_'
        if any(n.startswith(self.prefix) for n in self.amx.publics.values()):
            raise AMXError('public identifier conflicts with the reserved __d_ recovery prefix')
        self.lines = []
        self.base = None
        self.memory_names = []
        self.memory_segments = []
        self.external_publics = {}
        self.memory_objects = {}

    def add(self, *lines):
        self.lines.extend(lines)

    def memory(self):
        publics = self.amx.pubvars
        splits = {0, *publics, *[x + 4 for x in publics], self.amx.memory_size}
        symbols = {a: s for a, s in self.p.debug.globals.items() if 0 <= a < len(self.amx.data) and a % 4 == 0}
        splits.update(symbols)
        strings = {}
        inspected = set()
        # Split plausible compiler string literals from large anonymous data
        # blocks. This changes presentation, never the original cell layout.
        for ins in self.p.instructions.values():
            if ins.opcode not in (11, 12, 39, 138, 142, 146, 150):
                continue
            for address in ins.operands:
                if address in inspected or address in publics:
                    continue
                inspected.add(address)
                value = self.amx.string(address, limit=2048)
                if value and len(value) >= 4 and all(x >= 32 or x in (9, 10, 13) for x in value):
                    packed = self.amx.cell(address) > 255
                    size = ((len(value) + 4) // 4) * 4 if packed else (len(value) + 1) * 4
                    if self.amx.data[address:address + size] != string_bytes(value, packed):
                        continue  # Preserve nonzero bytes after a packed NUL.
                    strings[address] = (value, packed, size)
                    splits.update((address, address + size))
        arrays = getattr(getattr(self, 'data_layout', None), 'arrays', {})
        # Large zero-filled regions need no literal initializer. Splitting at
        # exact cell boundaries preserves every byte and public-variable offset.
        zero_start = None
        for offset in range(0, len(self.amx.data) + 4, 4):
            zero = offset < len(self.amx.data) and self.amx.data[offset:offset + 4] == b'\0\0\0\0'
            if zero and zero_start is None: zero_start = offset
            elif not zero and zero_start is not None:
                if offset - zero_start >= 128:
                    splits.update((zero_start, offset))
                zero_start = None
        if arrays:
            intervals = sorted((a.start, a.end) for a in arrays.values())
            filtered, position = set(), 0
            for boundary in sorted(splits):
                while position < len(intervals) and intervals[position][1] <= boundary: position += 1
                if position == len(intervals) or not intervals[position][0] < boundary < intervals[position][1]: filtered.add(boundary)
            splits = filtered | {a for pair in intervals for a in pair}
        starts = sorted(splits)
        used = set(publics.values())
        data_cells = list(struct.iter_unpack('<I', self.amx.data))
        for start, end in zip(starts, starts[1:]):
            if end <= start:
                continue
            name = publics.get(start, f'__d_array_{start:X}' if start in arrays else f'__d_memory_{start:X}')
            if start in symbols and start not in publics:
                recovered = identifier(symbols[start].name, f'global_{start:X}')
                name = recovered if recovered not in used and not recovered.startswith('__d_') else f'global_{start:X}'
            elif start in strings and start not in publics and start not in arrays:
                name = f'__d_string_{start:X}'
            used.add(name)
            if identifier(name, '') != name:
                raise AMXError(f'public variable name is not representable in Pawn: {name!r}')
            self.base = self.base or name
            self.memory_names.append(name)
            self.memory_segments.append((start, end, name, start in publics))
            if start in arrays: self.memory_objects[start] = arrays[start]
            values = [x[0] for x in data_cells[start // 4:min(end, len(self.amx.data)) // 4]]
            while values and values[-1] == 0:
                values.pop()
            count = (end - start) // 4
            if start in publics:
                if start not in self.external_publics:
                    self.add(f'new public {name} = {cell(values[0] if values else 0)};')
            else:
                self.add(f'// Original DAT + 0x{start:X}; {count} cells, including reserved heap/stack where applicable.')
                if start in arrays:
                    self.emit_array(name, arrays[start])
                elif start in strings and strings[start][2] == end - start and len(pawn_string(strings[start][0])) <= 240:
                    value, packed, _ = strings[start]
                    self.add(f'new {name}[{count}] = {"!" if packed else ""}{pawn_string(value)};')
                elif values:
                    self.add(f'new {name}[{count}] = {{')
                    for i in range(0, len(values), 12):
                        self.add('    ' + ', '.join(cell(v) for v in values[i:i + 12]) + (',' if i + 12 < len(values) else ''))
                    self.add('};')
                else:
                    self.add(f'new {name}[{count}];')
                self.add(f'#pragma unused {name}')
        self.add('', '// Original register state. Pointers in recovered code are byte offsets into the memory above.',
                 f'new __d_pri, __d_alt, __d_stk = {self.amx.memory_size - 4}, __d_frm, __d_hea = {len(self.amx.data)}, __d_tmp;', '')
        for address, sym in sorted(self.p.debug.globals.items()):
            self.add(f'// DAT+0x{address & 0xFFFFFFFF:X}: {comment(sym.name)}' + ''.join(f'[{d[1]}]' for d in sym.dimensions))

    def emit_array(self, name, array):
        dimensions = ''.join(f'[{n}]' for n in array.dimensions)
        values = [v[0] for v in struct.iter_unpack('<I', self.amx.data[array.leaf_start:array.end])]
        self.add('// Shape: ' + comment(array.evidence) + (f'; original tag {comment(array.tag)}' if array.tag else ''))
        if not any(values):
            self.add(f'new {name}{dimensions};')
            return

        def initializer(offset, level):
            width = array.dimensions[level]
            stride = math.prod(array.dimensions[level + 1:])
            used = width
            while used and not any(values[offset + (used - 1) * stride:offset + used * stride]): used -= 1
            if level == len(array.dimensions) - 1:
                address = array.leaf_start + offset * 4
                string = self.amx.string(address, limit=width * 4)
                if string and all(32 <= c < 127 or c in (9, 10, 13) for c in string):
                    packed = self.amx.cell(address) > 255
                    encoded = string_bytes(string, packed)
                    original = self.amx.data[address:address + width * 4]
                    literal = pawn_string(string)
                    if len(literal) <= 240 and len(encoded) <= len(original) and encoded.ljust(len(original), b'\0') == original:
                        return ('!' if packed else '') + literal
                cells = [cell(v) for v in values[offset:offset + max(used, 1)]]
                if len(cells) <= 12: return '{' + ', '.join(cells) + '}'
                return '{\n' + ',\n'.join('    ' * (level + 1) + ', '.join(cells[i:i + 12])
                                          for i in range(0, len(cells), 12)) + '\n' + '    ' * level + '}'
            # Pawn permits omitted trailing cells, but every nested row must
            # be present once a multidimensional initializer is supplied.
            return '{\n' + ',\n'.join('    ' * (level + 1) + initializer(offset + i * stride, level + 1)
                                      for i in range(width)) + '\n' + '    ' * level + '}'

        self.add(f'new {name}{dimensions} = ' + initializer(0, 0) + ';')

    def runtime(self):
        base = self.base
        self.add('stock __d_keep_memory()', '{')
        for name in self.memory_names:
            self.add(f'    #emit const.pri {name}')
        self.add('    return 0;', '}', '')
        primitives = {
            '__d_read(address)': ['load.s.pri address', f'const.alt {base}', 'add', 'load.i'],
            '__d_write(address, value)': ['load.s.pri address', f'const.alt {base}', 'add', 'move.alt', 'load.s.pri value', 'stor.i'],
            '__d_physical(address)': ['load.s.pri address', f'const.alt {base}', 'add'],
            '__d_pointer(const value[])': ['load.s.pri value', f'const.alt {base}', 'sub'],
            '__d_reference(&value)': ['load.s.pri value', f'const.alt {base}', 'sub'],
            '__d_ushr(value, count)': ['load.s.pri value', 'load.s.alt count', 'shr'],
            '__d_sshr(value, count)': ['load.s.pri value', 'load.s.alt count', 'sshr'],
            '__d_uless(a, b)': ['load.s.pri a', 'load.s.alt b', 'less'],
            '__d_udiv(a, b)': ['load.s.pri a', 'load.s.alt b', 'udiv'],
            '__d_umod(a, b)': ['load.s.pri a', 'load.s.alt b', 'udiv', 'move.pri'],
        }
        for signature, instructions in primitives.items():
            self.add('#pragma naked', f'stock {signature}', '{', '    #emit proc')
            self.add(*['    #emit ' + s for s in instructions], '    #emit retn', '}', '')
        # Preserve compiler/runtime support instructions with literal #emit
        # operands.  Pawn cannot encode a dynamic HALT/LCTRL/SCTRL operand.
        halt_codes = {3, 4, 5, 6}
        halt_codes.update(ins.operands[0] for ins in self.p.instructions.values()
                          if ins.opcode == 120 and ins.operands[0] not in (0,))
        fault = ['stock __d_fault(code)', '{', '    switch (code)', '    {']
        for code in sorted(halt_codes):
            fault += [f'        case {code}: {{', f'            #emit halt {code}', '        }']
        fault += ['        default: {', '            #emit halt 6', '        }',
                  '    }', '    return 0;', '}', '']
        self.add(*fault)
        for register in range(7):
            self.add('#pragma naked', f'stock __d_lctrl_{register}()', '{', '    #emit proc',
                     f'    #emit lctrl {register}', '    #emit retn', '}', '')
            self.add('#pragma naked', f'stock __d_sctrl_{register}(value)', '{', '    #emit proc',
                     '    #emit load.s.pri value', f'    #emit sctrl {register}', '    #emit retn', '}', '')
        self.add('''stock __d_push(value)
{
    __d_stk -= 4;
    if (__d_stk < __d_hea + 64) return __d_fault(3);
    __d_write(__d_stk, value);
    return 1;
}
stock __d_push(value)
{
    __d_stk -= 4;
    if (__d_stk < __d_hea + 64) return __d_fault(3);
    __d_write(__d_stk, value);
    return 1;
}
stock __d_pop()
{
    new value = __d_read(__d_stk);
    __d_stk += 4;
    return value;
}
stock __d_byte(address, size)
{
    new value = __d_read(address);
    if (size == 1) return value & 0xFF;
    if (size == 2) return value & 0xFFFF;
    return value;
}
stock __d_setbyte(address, value, size)
{
    new mask = size == 1 ? 0xFF : (size == 2 ? 0xFFFF : 0xFFFFFFFF);
    return __d_write(address, (__d_read(address) & ~mask) | (value & mask));
}
stock __d_copy(destination, source, size)
{
    for (new i; i < size; ++i) __d_setbyte(destination + i, __d_byte(source + i, 1), 1);
    return 1;
}
stock __d_compare(a, b, size)
{
    for (new i; i < size; ++i)
    {
        new difference = __d_byte(a + i, 1) - __d_byte(b + i, 1);
        if (difference) return difference;
    }
    return 0;
}
stock __d_fill(address, value, size)
{
    for (new i; i + 4 <= size; i += 4) __d_write(address + i, value);
    return 1;
}''', '')

    def native_helpers(self):
        for index, name in enumerate(self.amx.natives):
            if name in ('numargs', 'getarg', 'setarg', 'heapspace'):
                continue
            if identifier(name, '') != name:
                raise AMXError(f'native name cannot be represented in Pawn: {name!r}')
            proto = self.p.includes.natives.get(name)
            self.add(f'// {name}: {comment(proto.origin if proto else "unresolved ABI")}', f'native __d_native_{index}(...) = {name};')
        for index, name in enumerate(self.amx.natives):
            if name in ('numargs', 'getarg', 'setarg', 'heapspace'):
                continue
            proto = self.p.includes.natives.get(name)
            if not proto:
                continue
            refs = [str(i) for i, param in enumerate(proto.parameters, 1) if param.pointer]
            pointer = ' || '.join('index == ' + i for i in refs)
            if proto.variadic:
                pointer += (' || ' if pointer else '') + f'index > {len(proto.parameters)}'
            self.add('', f'stock __d_invoke_{index}(bytes)', '{', '    new result, saved, value, index;',
                     '    #emit lctrl 4', '    #emit stor.s.pri saved',
                     '    for (index = bytes / 4; index > 0; --index)', '    {',
                     '        value = __d_read(__d_stk + 4 * index);')
            if pointer:
                # A following #emit is processed by Pawn's lexer while an
                # unbraced if is still looking for else. Keep the push out of
                # that conditional by using an expression instead.
                self.add(f'        value = ({pointer}) ? __d_physical(value) : value;')
            self.add('        #emit push.s value', '    }', '    #emit push.s bytes',
                     f'    #emit sysreq.c __d_native_{index}', '    #emit stor.s.pri result',
                     '    #emit load.s.pri saved', '    #emit sctrl 4', '    return result;', '}')
        self.add('', 'stock __d_native(index)', '{', '    new bytes = __d_read(__d_stk);',
                 '    if (bytes < 0 || bytes % 4 || bytes > 512) return __d_fault(5);', '    switch (index)', '    {')
        for index, name in enumerate(self.amx.natives):
            if name == 'numargs':
                expression = '__d_read(__d_frm + 8) / 4'
            elif name == 'heapspace':
                expression = '__d_stk - __d_hea'
            elif name == 'getarg':
                expression = '__d_read(__d_read(__d_frm + 12 + 4 * __d_read(__d_stk + 4)) + 4 * __d_read(__d_stk + 8))'
            elif name == 'setarg':
                self.add(f'        case {index}:', '        {', '            new address = __d_read(__d_frm + 12 + 4 * __d_read(__d_stk + 4)) + 4 * __d_read(__d_stk + 8);',
                         '            __d_write(address, __d_read(__d_stk + 12));', '            return 1;', '        }')
                continue
            elif name in self.p.includes.natives:
                expression = f'__d_invoke_{index}(bytes)'
            else:
                expression = '__d_fault(6)'
            self.add(f'        case {index}: return {expression}; // {comment(name)}')
        self.add('    }', '    return __d_fault(6);', '}', '')

    def public_wrappers(self):
        for fn in self.p.functions:
            main = fn.start == self.amx.header['cip']
            if not fn.public and not main:
                continue
            name = 'main' if main and not fn.public else fn.name
            if identifier(name, '') != name:
                raise AMXError(f'public name cannot be represented in Pawn: {name!r}')
            args = []
            for i, p in enumerate(fn.parameters):
                pn = identifier(p.name, f'arg{i}')
                # The wrapper forwards an address; its public ABI does not
                # depend on array ranks or compiler-only tag names.
                args.append(('&' if p.reference and not p.dimensions else '') + pn + ('[]' if p.dimensions else ''))
            signature = name + '(' + ', '.join(args) + ')'
            if fn.public:
                self.add('forward ' + signature + ';')
            self.add(('public ' if fn.public else '') + signature, '{',
                     '    __d_keep_memory(); // Keep every original data segment in the compiled image.',
                     '    new savedPri = __d_pri, savedAlt = __d_alt, savedStk = __d_stk;',
                     '    new savedFrm = __d_frm, savedHea = __d_hea, savedTmp = __d_tmp;')
            for i in range(len(fn.parameters) - 1, -1, -1):
                p = fn.parameters[i]
                pn = identifier(p.name, f'arg{i}')
                value = f'__d_pointer({pn})' if p.dimensions else f'__d_reference({pn})' if p.reference else pn
                self.add(f'    __d_push({value});')
            self.add(f'    __d_push({4 * len(fn.parameters)});', '    __d_push(0);', f'    __d_exec_{fn.start:X}();',
                     '    new result = __d_pri;',
                     '    __d_pri = savedPri; __d_alt = savedAlt; __d_stk = savedStk;',
                     '    __d_frm = savedFrm; __d_hea = savedHea; __d_tmp = savedTmp;',
                     '    return result;', '}', '')

    def transfer(self, fn, address):
        if fn.start <= address < fn.end:
            return f'goto L_{address:X};'
        return f'return __d_dispatch({address});'

    def lower(self, fn, ins):
        op, args = ins.opcode, ins.operands
        x = cell(args[0]) if args else None
        y = cell(args[1]) if len(args) > 1 else None
        p, a, s, f, h, t = '__d_pri', '__d_alt', '__d_stk', '__d_frm', '__d_hea', '__d_tmp'
        read = lambda address: f'__d_read({address})'
        write = lambda address, value: f'__d_write({address}, {value});'
        if op in (1, 2, 3, 4, 5, 6, 7, 8):
            address = x if op in (1, 2, 5, 6) else f'{f} + {x}'
            if op >= 5:
                address = read(address)
            return [f'{p if op % 2 else a} = {read(address)};']
        if op == 9: return [f'{p} = {read(p)};']
        if op == 10: return [f'{p} = __d_byte({p}, {x});']
        if op in (11, 12): return [f'{p if op == 11 else a} = {x};']
        if op in (13, 14): return [f'{p if op == 13 else a} = {f} + {x};']
        if 15 <= op <= 22:
            address = x if op in (15, 16, 19, 20) else f'{f} + {x}'
            if op >= 19: address = read(address)
            return [write(address, p if op % 2 else a)]
        if op == 23: return [write(a, p)]
        if op == 24: return [f'__d_setbyte({a}, {p}, {x});']
        if op in (25, 26, 27, 28):
            expression = f'{a} + ({p} << {x if op in (26, 28) else 2})'
            return [f'{p} = {read(expression) if op in (25, 26) else expression};']
        if op in (29, 30):
            return [f'{p if op == 29 else a} ^= {4 - args[0]};'] if args[0] < 4 else []
        if op == 31:
            register = args[0]
            return [f'{p} = __d_lctrl_{register}();'] if 0 <= register <= 6 else ['return __d_fault(6);']
        if op == 32:
            register = args[0]
            return [f'__d_sctrl_{register}({p});'] if 0 <= register <= 6 else ['return __d_fault(6);']
        if op == 33: return [f'{p} = {a};']
        if op == 34: return [f'{a} = {p};']
        if op == 35: return [f'{t} = {p}; {p} = {a}; {a} = {t};']
        if op in (36, 37): return [f'__d_push({p if op == 36 else a});']
        if op == 38: return [f'for ({t} = 0; {t} < {x}; ++{t}) __d_push({p});']
        if op in (39, 40, 41, 133):
            value = x if op == 39 else read(x) if op == 40 else read(f'{f} + {x}') if op == 41 else f'{f} + {x}'
            return [f'__d_push({value});']
        if op in (42, 43): return [f'{p if op == 42 else a} = __d_pop();']
        if op == 44:
            if signed(args[0]) % 4 or abs(signed(args[0])) > self.amx.stack_size:
                return ['return __d_fault(3); // Invalid original STACK instruction; do not allocate from an operand.']
            return [f'{a} = {s}; {s} += {x};', f'if ({s} < {h} + 64 || {s} > {self.amx.memory_size - 4}) return __d_fault(3);']
        if op == 45: return [f'{a} = {h}; {h} += {x};', f'if ({h} < {len(self.amx.data)} || {h} + 64 > {s}) return __d_fault(3);']
        if op == 46: return [f'__d_push({f}); {f} = {s};']
        if op in (47, 48):
            return [f'{s} = {f}; {f} = __d_pop();', '__d_pop(); // Saved original return address; the host call returns below.'] + ([f'{s} += __d_read({s}) + 4;'] if op == 48 else []) + ['return 1;']
        if op == 49: return [f'__d_push({ins.end});', f'__d_exec_{args[0]:X}();']
        if op in (50, 128, 158, 159): return ['return __d_fault(6); // Unsupported runtime code/native address.']
        if op in (51, 52):
            target = args[0] if op == 51 else ins.end + signed(args[0])
            return [self.transfer(fn, target)]
        if 53 <= op <= 64:
            conditions = {53: f'!{p}', 54: p, 55: f'{p} == {a}', 56: f'{p} != {a}',
                          57: f'__d_uless({p}, {a})', 58: f'!__d_uless({a}, {p})',
                          59: f'__d_uless({a}, {p})', 60: f'!__d_uless({p}, {a})',
                          61: f'{p} < {a}', 62: f'{p} <= {a}', 63: f'{p} > {a}', 64: f'{p} >= {a}'}
            return [f'if ({conditions[op]}) {self.transfer(fn, args[0])}']
        if 65 <= op <= 71:
            reg = a if op in (69, 71) else p
            shift = x if op >= 68 else a
            value = f'{reg} << {shift}' if op in (65, 68, 69) else f'__d_sshr({reg}, {shift})' if op == 67 else f'__d_ushr({reg}, {shift})'
            return [f'{reg} = {value};']
        if op in (72, 75): return [f'{p} *= {a};']
        if op in (73, 74, 76, 77):
            left, right = (p, a) if op in (73, 76) else (a, p)
            div = f'{t} / {right}' if op in (73, 74) else f'__d_udiv({t}, {right})'
            mod = f'{t} % {right}' if op in (73, 74) else f'__d_umod({t}, {right})'
            # Compute remainder first when PRI is the divisor.
            if op in (74, 77):
                return [f'{t} = {left}; {a} = {mod}; {p} = {div};']
            return [f'{t} = {left}; {p} = {div}; {a} = {mod};']
        if op in (78, 79, 80, 81, 82, 83):
            operator = {78: '+', 79: '-', 80: '-', 81: '&', 82: '|', 83: '^'}[op]
            return [f'{p} = {a if op == 80 else p} {operator} {p if op == 80 else a};']
        if op in (84, 85, 86): return [f'{p} = ' + {84: '!', 85: '-', 86: '~'}[op] + p + ';']
        if op in (87, 88): return [f'{p} ' + ('+=' if op == 87 else '*=') + f' {x};']
        if op in (89, 90): return [f'{p if op == 89 else a} = 0;']
        if op in (91, 92): return [write(x if op == 91 else f'{f} + {x}', '0')]
        if op in (93, 94):
            reg = p if op == 93 else a
            return [f'{reg} = ({reg} & 0x7F) - ({reg} & 0x80);']
        if 95 <= op <= 104:
            expressions = {95: f'{p} == {a}', 96: f'{p} != {a}', 97: f'__d_uless({p}, {a})',
                           98: f'!__d_uless({a}, {p})', 99: f'__d_uless({a}, {p})', 100: f'!__d_uless({p}, {a})',
                           101: f'{p} < {a}', 102: f'{p} <= {a}', 103: f'{p} > {a}', 104: f'{p} >= {a}'}
            return [f'{p} = {expressions[op]};']
        if op in (105, 106): return [f'{p} = {p if op == 105 else a} == {x};']
        if 107 <= op <= 116:
            inc = '+' if op <= 111 else '-'
            mode = (op - 107) % 5
            if mode in (0, 1): return [f'{p if mode == 0 else a} {inc}= 1;']
            address = x if mode == 2 else f'{f} + {x}' if mode == 3 else p
            return [write(address, read(address) + f' {inc} 1')]
        if op == 117: return [f'__d_copy({a}, {p}, {x});']
        if op == 118: return [f'{p} = __d_compare({a}, {p}, {x});']
        if op == 119: return [f'__d_fill({a}, {p}, {x});']
        if op == 120: return ['return 1;'] if args[0] == 0 else [f'return __d_fault({x});']
        if op == 121: return [f'if (__d_uless({x}, {p})) return __d_fault(4);']
        if op in (122, 123): return [f'{p} = __d_native({p if op == 122 else x});']
        if op in (124, 125, 126, 127, 130, 134, 136, 137): return []
        if op == 129:
            table = self.p.instructions[args[0]].operands
            grouped = {}
            for value, target in zip(table[2::2], table[3::2]):
                grouped.setdefault(target, []).append(value)
            lines = [f'switch ({p})', '{']
            for target, values in grouped.items():
                lines.append('    case ' + ', '.join(cell(v) for v in values) + ': ' + self.transfer(fn, target))
            lines += ['    default: ' + self.transfer(fn, table[1]), '}']
            return lines
        if op in (131, 132):
            reg = p if op == 131 else a
            return [f'{t} = __d_read({s}); __d_write({s}, {reg}); {reg} = {t};']
        if op == 135: return [f'__d_push({y});', f'{p} = __d_native({x});', f'{s} += {signed(args[1]) + 4};']
        if 138 <= op <= 153:
            mode = (op - 138) % 4
            return [f'__d_push({cell(v) if mode == 0 else read(cell(v)) if mode == 1 else read(f"{f} + {cell(v)}") if mode == 2 else f"{f} + {cell(v)}"});' for v in args]
        if op in (154, 155):
            offset = '' if op == 154 else f'{f} + '
            return [f'{p} = {read(offset + x)}; {a} = {read(offset + y)};']
        if op in (156, 157): return [write(x if op == 156 else f'{f} + {x}', y)]
        raise AMXError(f'no lowering for {ins.text()}')

    def native_comment(self, ins, recent):
        if ins.opcode not in (123, 135):
            return None
        name = self.amx.natives[ins.operands[0]]
        constants = []
        for old in reversed(recent):
            if old.opcode == 39:
                constants.append(old.operands[0])
            elif old.opcode in (137, 134):
                continue
            else:
                break
        if ins.opcode == 123 and constants:
            size = constants.pop(0)
        elif ins.opcode == 135:
            size = ins.operands[1]
        else:
            return name + '(arguments in original stack frame)'
        proto = self.p.includes.natives.get(name)
        rendered = []
        for i in range(min(size // 4, 128)):
            if i >= len(constants):
                rendered.append(proto.parameters[i].name if proto and i < len(proto.parameters) else f'arg{i}')
                continue
            value = constants[i]
            param = proto.parameters[i] if proto and i < len(proto.parameters) else None
            string = self.amx.string(value) if param and param.dimensions else None
            if string is not None:
                rendered.append(pawn_string(string))
            elif param and param.tag == 'Float':
                rendered.append(repr(struct.unpack('<f', struct.pack('<I', value))[0]))
            else:
                rendered.append(cell(value))
        return name + '(' + ', '.join(rendered) + ')'

    def emit(self):
        from .readable import expression_notes
        self.add('// DeAMX Python: explicit Pawn recovery, retaining original memory and control flow.',
                 f'// Input: {comment(self.amx.path.name)}; SHA-256: {self.amx.sha256}',
                 '// This is compilable low-level source, not a claim of original source-text recovery.',
                 '// See the JSON report for unsupported constructs and validation results.',
                 '// Native declarations are generated from includes; importing the includes here would add duplicate code/data.',
                 '#pragma option -d0', '#pragma option -O0', '#pragma tabsize 4', '#pragma dynamic 32768', '')
        if self.p.unsupported:
            self.add('#error Recovery has unresolved semantics; inspect the JSON report before building.')
            for issue in self.p.unsupported:
                self.add('// ' + comment(issue))
        self.memory()
        self.runtime()
        self.native_helpers()
        self.public_wrappers()
        self.add('stock __d_dispatch(address)', '{', '    switch (address)', '    {')
        for fn in self.p.functions:
            self.add(f'        case {fn.start}: return __d_exec_{fn.start:X}();')
        self.add('    }', '    return __d_fault(6);', '}', '')
        self.emit_functions(self.p.functions)
        return '\n'.join(self.lines)

    def emit_functions(self, functions):
        from .readable import expression_notes
        for fn in functions:
            notes = expression_notes(self.p, fn)
            self.add(f'// {comment(fn.name)} -- original code 0x{fn.start:X}..0x{fn.end:X}',
                     '// Parameters: ' + ', '.join(comment(p.name + ("[]" if p.dimensions else "")) for p in fn.parameters))
            for local in self.p.debug.locals.get(fn.start, []):
                self.add(f'// Frame {signed(local.address):+d}: {comment(local.name)}; scope 0x{local.start:X}..0x{local.end:X}')
            self.add(f'stock __d_exec_{fn.start:X}()', '{')
            targets = set()
            for ins in fn.instructions:
                if 51 <= ins.opcode <= 64:
                    targets.add(ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0])
                elif ins.opcode == 129:
                    targets.update(self.p.instructions[ins.operands[0]].operands[1::2])
            recent = []
            for ins in fn.instructions:
                if ins.address in targets:
                    self.add(f'L_{ins.address:X}:')
                    recent = []
                annotation = notes.get(ins.address) or self.native_comment(ins, recent)
                if annotation:
                    self.add('    // Recovered expression: ' + comment(annotation))
                self.add('    // ' + ins.text())
                self.add(*['    ' + line for line in self.lower(fn, ins)])
                recent.append(ins)
                if ins.opcode in (47, 48, 51, 52, 129):
                    recent = []
            if fn.instructions and fn.instructions[-1].opcode in (47, 48, 51, 52, 120):
                pass
            elif fn.end < len(self.amx.code):
                self.add(f'    return __d_dispatch({fn.end}); // Preserve fall-through into the next code region.')
            else:
                self.add('    return 1;')
            self.add('}', '')
