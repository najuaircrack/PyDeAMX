"""Small independent AMX interpreter used only for differential verification.

Runs compiler output and original AMX through the same mocked native boundary.
It never loads a plugin or executes native code from the input image.
"""
import struct
from amx_decompiler.opcodes import decode, signed


class VMFault(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(f'AMX fault {code}')


class VM:
    def __init__(self, amx, native=None, budget=2000000):
        self.amx = amx
        self.ins = decode(amx.code)
        self.memory = bytearray(amx.data) + bytearray(amx.memory_size - len(amx.data))
        self.pri = self.alt = self.frm = 0
        self.stk = amx.memory_size - 4
        self.stp = self.stk
        self.hea = len(amx.data)
        self.native = native or (lambda vm, name, args: 0)
        self.budget = budget

    def read(self, address, size=4):
        address &= 0xFFFFFFFF
        if address + size > len(self.memory):
            raise VMFault(5)
        return int.from_bytes(self.memory[address:address + size], 'little')

    def write(self, address, value, size=4):
        address &= 0xFFFFFFFF
        if address + size > len(self.memory):
            raise VMFault(5)
        self.memory[address:address + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, 'little')

    def string(self, address):
        packed = self.read(address) > 255
        out = bytearray()
        for offset in range(0, 32768, 4):
            value = self.read(address + offset)
            chars = value.to_bytes(4, 'big') if packed else (value,)
            for char in chars:
                if char == 0:
                    return out.decode('latin1')
                if char > 255:
                    raise VMFault(5)
                out.append(char)
        raise VMFault(5)

    def push(self, value):
        self.stk -= 4
        if self.stk < self.hea + 64:
            raise VMFault(3)
        self.write(self.stk, value)

    def pop(self):
        value = self.read(self.stk)
        self.stk += 4
        return value

    def invoke(self, name, args=()):
        start = next(a for a, n in self.amx.publics.items() if n == name)
        saved = self.pri, self.alt, self.stk, self.frm, self.hea
        for value in reversed(args):
            self.push(value)
        self.push(len(args) * 4)
        self.push(0)
        try:
            result = self.run(start)
        finally:
            self.pri, self.alt, self.stk, self.frm, self.hea = saved
        return result

    def run(self, cip):
        steps = 0
        while True:
            steps += 1
            if steps > self.budget:
                raise RuntimeError('AMX instruction budget exceeded')
            ins = self.ins[cip]
            op, args = ins.opcode, ins.operands
            cip = ins.end
            x = args[0] if args else 0
            y = args[1] if len(args) > 1 else 0
            if 1 <= op <= 8:
                address = x if op in (1, 2, 5, 6) else self.frm + signed(x)
                if op >= 5: address = self.read(address)
                if op % 2: self.pri = self.read(address)
                else: self.alt = self.read(address)
            elif op == 9: self.pri = self.read(self.pri)
            elif op == 10: self.pri = self.read(self.pri, x)
            elif op == 11: self.pri = x
            elif op == 12: self.alt = x
            elif op == 13: self.pri = self.frm + signed(x)
            elif op == 14: self.alt = self.frm + signed(x)
            elif 15 <= op <= 22:
                address = x if op in (15, 16, 19, 20) else self.frm + signed(x)
                if op >= 19: address = self.read(address)
                self.write(address, self.pri if op % 2 else self.alt)
            elif op == 23: self.write(self.alt, self.pri)
            elif op == 24: self.write(self.alt, self.pri, x)
            elif op in (25, 26, 27, 28):
                self.pri = self.alt + (self.pri << (x if op in (26, 28) else 2))
                if op in (25, 26): self.pri = self.read(self.pri)
            elif op == 29:
                if x < 4: self.pri ^= 4 - x
            elif op == 30:
                if x < 4: self.alt ^= 4 - x
            elif op == 31: self.pri = {0: self.amx.header['cod'], 1: self.amx.header['dat'], 2: self.hea, 3: self.stp, 4: self.stk, 5: self.frm, 6: cip}[x]
            elif op == 32:
                if x == 2: self.hea = self.pri
                elif x == 4: self.stk = self.pri
                elif x == 5: self.frm = self.pri
                elif x == 6: cip = self.pri
            elif op == 33: self.pri = self.alt
            elif op == 34: self.alt = self.pri
            elif op == 35: self.pri, self.alt = self.alt, self.pri
            elif op == 36: self.push(self.pri)
            elif op == 37: self.push(self.alt)
            elif op == 38:
                if x > 100000: raise VMFault(3)
                for _ in range(x): self.push(self.pri)
            elif op == 39: self.push(x)
            elif op == 40: self.push(self.read(x))
            elif op == 41: self.push(self.read(self.frm + signed(x)))
            elif op == 42: self.pri = self.pop()
            elif op == 43: self.alt = self.pop()
            elif op == 44:
                self.alt = self.stk
                self.stk += signed(x)
                if self.stk < self.hea + 64 or self.stk > self.stp: raise VMFault(3)
            elif op == 45:
                self.alt = self.hea
                self.hea += signed(x)
                if self.hea + 64 > self.stk or self.hea < len(self.amx.data): raise VMFault(3)
            elif op == 46: self.push(self.frm); self.frm = self.stk
            elif op in (47, 48):
                self.stk = self.frm
                self.frm = self.pop()
                cip = self.pop()
                if op == 48: self.stk += self.read(self.stk) + 4
            elif op in (49, 50): self.push(cip); cip = x if op == 49 else self.pri
            elif op == 51: cip = x
            elif op == 52: cip += signed(x)
            elif 53 <= op <= 64:
                p, a = self.pri, self.alt
                test = {53: p == 0, 54: p != 0, 55: p == a, 56: p != a, 57: p < a,
                        58: p <= a, 59: p > a, 60: p >= a, 61: signed(p) < signed(a),
                        62: signed(p) <= signed(a), 63: signed(p) > signed(a), 64: signed(p) >= signed(a)}[op]
                if test: cip = x
            elif op in (65, 68): self.pri <<= (x if op == 68 else self.alt) & 31
            elif op == 69: self.alt <<= x & 31
            elif op in (66, 70): self.pri >>= (x if op == 70 else self.alt) & 31
            elif op == 67: self.pri = signed(self.pri) >> (self.alt & 31)
            elif op == 71: self.alt >>= x & 31
            elif op in (72, 75): self.pri *= self.alt
            elif op in (73, 74, 76, 77):
                p, a = self.pri, self.alt
                if op in (73, 74): p, a = signed(p), signed(a)
                if op in (74, 77): p, a = a, p
                if a == 0: raise VMFault(11)
                self.pri, self.alt = divmod(p, a)
            elif op == 78: self.pri += self.alt
            elif op == 79: self.pri -= self.alt
            elif op == 80: self.pri = self.alt - self.pri
            elif op == 81: self.pri &= self.alt
            elif op == 82: self.pri |= self.alt
            elif op == 83: self.pri ^= self.alt
            elif op == 84: self.pri = int(not self.pri)
            elif op == 85: self.pri = -self.pri
            elif op == 86: self.pri = ~self.pri
            elif op == 87: self.pri += x
            elif op == 88: self.pri *= x
            elif op == 89: self.pri = 0
            elif op == 90: self.alt = 0
            elif op == 91: self.write(x, 0)
            elif op == 92: self.write(self.frm + signed(x), 0)
            elif op == 93:
                if self.pri & 128: self.pri |= ~255
            elif op == 94:
                if self.alt & 128: self.alt |= ~255
            elif 95 <= op <= 104:
                p, a = self.pri, self.alt
                self.pri = int({95: p == a, 96: p != a, 97: p < a, 98: p <= a, 99: p > a, 100: p >= a,
                                101: signed(p) < signed(a), 102: signed(p) <= signed(a),
                                103: signed(p) > signed(a), 104: signed(p) >= signed(a)}[op])
            elif op == 105: self.pri = int(self.pri == x)
            elif op == 106: self.pri = int(self.alt == x)
            elif 107 <= op <= 116:
                delta = 1 if op <= 111 else -1
                mode = (op - 107) % 5
                if mode == 0: self.pri += delta
                elif mode == 1: self.alt += delta
                else:
                    address = x if mode == 2 else self.frm + signed(x) if mode == 3 else self.pri
                    self.write(address, self.read(address) + delta)
            elif op == 117:
                self.memory[self.alt:self.alt + x] = self.memory[self.pri:self.pri + x]
            elif op == 118:
                self.pri = next((a - b for a, b in zip(self.memory[self.alt:self.alt+x], self.memory[self.pri:self.pri+x]) if a != b), 0)
            elif op == 119:
                for offset in range(0, x - 3, 4): self.write(self.alt + offset, self.pri)
            elif op == 120:
                if x: raise VMFault(x)
                return signed(self.pri)
            elif op == 121:
                if self.pri > x: raise VMFault(4)
            elif op in (122, 123, 135):
                index = self.pri if op == 122 else x
                if op == 135: self.push(y)
                size = self.read(self.stk)
                if size > 4096: raise VMFault(5)
                params = [self.read(self.stk + i) for i in range(4, size + 4, 4)]
                self.pri = self.native(self, self.amx.natives[index], params)
                if op == 135: self.stk += y + 4
            elif op in (124, 125, 126, 127, 134, 136, 137): pass
            elif op == 128: cip = self.pri
            elif op == 129:
                table = self.ins[x].operands
                cip = table[1]
                for value, target in zip(table[2::2], table[3::2]):
                    if self.pri == value: cip = target; break
            elif op == 130: raise VMFault(6)
            elif op in (131, 132):
                value = self.read(self.stk)
                self.write(self.stk, self.pri if op == 131 else self.alt)
                if op == 131: self.pri = value
                else: self.alt = value
            elif op == 133: self.push(self.frm + signed(x))
            elif 138 <= op <= 153:
                mode = (op - 138) % 4
                for value in args:
                    self.push(value if mode == 0 else self.read(value) if mode == 1 else self.read(self.frm + signed(value)) if mode == 2 else self.frm + signed(value))
            elif op == 154: self.pri, self.alt = self.read(x), self.read(y)
            elif op == 155: self.pri, self.alt = self.read(self.frm + signed(x)), self.read(self.frm + signed(y))
            elif op == 156: self.write(x, y)
            elif op == 157: self.write(self.frm + signed(x), y)
            else: raise NotImplementedError(ins.text())
            self.pri &= 0xFFFFFFFF
            self.alt &= 0xFFFFFFFF
