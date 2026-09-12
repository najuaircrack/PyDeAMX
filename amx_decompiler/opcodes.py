"""32-bit Pawn 3.x / open.mp instructions, including macro instructions."""
from dataclasses import dataclass
import struct


class AMXError(ValueError):
    pass


NAMES = '''none load.pri load.alt load.s.pri load.s.alt lref.pri lref.alt
lref.s.pri lref.s.alt load.i lodb.i const.pri const.alt addr.pri addr.alt
stor.pri stor.alt stor.s.pri stor.s.alt sref.pri sref.alt sref.s.pri sref.s.alt
stor.i strb.i lidx lidx.b idxaddr idxaddr.b align.pri align.alt lctrl sctrl
move.pri move.alt xchg push.pri push.alt push.r push.c push push.s pop.pri
pop.alt stack heap proc ret retn call call.pri jump jrel jzer jnz jeq jneq
jless jleq jgrtr jgeq jsless jsleq jsgrtr jsgeq shl shr sshr shl.c.pri
shl.c.alt shr.c.pri shr.c.alt smul sdiv sdiv.alt umul udiv udiv.alt add sub
sub.alt and or xor not neg invert add.c smul.c zero.pri zero.alt zero zero.s
sign.pri sign.alt eq neq less leq grtr geq sless sleq sgrtr sgeq eq.c.pri
eq.c.alt inc.pri inc.alt inc inc.s inc.i dec.pri dec.alt dec dec.s dec.i
movs cmps fill halt bounds sysreq.pri sysreq.c file line symbol srange
jump.pri switch casetbl swap.pri swap.alt push.adr nop sysreq.n symtag break
push2.c push2 push2.s push2.adr push3.c push3 push3.s push3.adr push4.c push4
push4.s push4.adr push5.c push5 push5.s push5.adr load.both load.s.both
const const.s sysreq.d sysreq.nd'''.split()
ARITY = [0] * len(NAMES)
for i in list(range(1, 9)) + list(range(10, 23)) + [24, 26, 28, 29, 30, 31, 32, 38, 39, 40, 41, 44, 45, 49] + list(range(51, 65)) + list(range(68, 72)) + [87, 88, 91, 92, 105, 106, 109, 110, 114, 115, 117, 118, 119, 120, 121, 123, 129, 133, 136, 158]:
    ARITY[i] = 1
for i in [125, 127, 135, 154, 155, 156, 157, 159]:
    ARITY[i] = 2
for i in range(138, 154):
    ARITY[i] = (i - 138) // 4 + 2
BRANCHES = set(range(51, 65)) | {129}
TERMINATORS = {47, 48, 50, 51, 52, 120, 128, 129}


def signed(n: int) -> int:
    n &= 0xFFFFFFFF
    return n - 0x100000000 if n & 0x80000000 else n


@dataclass(frozen=True, slots=True)
class Instruction:
    address: int
    opcode: int
    operands: tuple[int, ...]
    size: int

    @property
    def name(self):
        return NAMES[self.opcode] if self.opcode < len(NAMES) else f'unknown_{self.opcode}'

    @property
    def end(self):
        return self.address + self.size

    def text(self):
        return f'{self.address:08X}  {self.name:13s} ' + ' '.join(f'0x{x:08X}' for x in self.operands)


def decode(code: bytes) -> dict[int, Instruction]:
    """Walk actual instruction boundaries. Never search raw operands for PROC."""
    out = {}
    address = 0
    while address < len(code):
        if address + 4 > len(code):
            raise AMXError(f'truncated instruction at {address:08X}')
        opcode = struct.unpack_from('<I', code, address)[0]
        if opcode == 0 or opcode >= len(NAMES):
            raise AMXError(f'unknown opcode {opcode} at {address:08X}; refusing to guess its length')
        count = ARITY[opcode]
        if opcode in (124, 126, 130):
            if address + 8 > len(code):
                raise AMXError(f'truncated {NAMES[opcode]} at {address:08X}')
            extra = struct.unpack_from('<I', code, address + 4)[0]
            if opcode == 130:
                count = 2 + 2 * extra  # count, default, (value, destination)*count
            else:
                if extra % 4:
                    raise AMXError(f'unaligned embedded debug record at {address:08X}')
                count = 1 + extra // 4
        size = 4 + 4 * count
        if address + size > len(code):
            raise AMXError(f'truncated {NAMES[opcode]} at {address:08X}')
        args = struct.unpack_from(f'<{count}I', code, address + 4) if count else ()
        out[address] = Instruction(address, opcode, args, size)
        address += size
    return out
