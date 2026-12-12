"""Bounded AMX image reader; compact bytes never extend into debug metadata."""
from array import array
from dataclasses import dataclass
from pathlib import Path
import hashlib
import struct
import sys

from .opcodes import AMXError


@dataclass(slots=True)
class AMX:
    path: Path
    header: dict
    code: bytes
    data: bytes
    publics: dict[int, str]
    natives: list[str]
    pubvars: dict[int, str]
    tags: dict[int, str]
    libraries: list[str]
    debug_bytes: bytes
    sha256: str

    @property
    def memory_size(self):
        return self.header['stp'] - self.header['dat']

    @property
    def stack_size(self):
        return self.header['stp'] - self.header['hea']

    def cell(self, address):
        if address < 0 or address + 4 > len(self.data):
            raise AMXError(f'DAT address outside image: {address}')
        return struct.unpack_from('<I', self.data, address)[0]

    def string(self, address, limit=8192):
        if address < 0 or address % 4 or address + 4 > len(self.data):
            return None
        packed = self.cell(address) > 255
        out = bytearray()
        for position in range(address, min(len(self.data), address + limit * 4), 4):
            cell = self.cell(position)
            chars = cell.to_bytes(4, 'big') if packed else (cell,)
            for char in chars:
                if char == 0:
                    return bytes(out)
                if char > 255:
                    return None
                out.append(char)
                if len(out) >= limit:
                    return None
        return None


def load_amx(path: str | Path, max_bytes: int = 512 * 1024 * 1024) -> AMX:
    path = Path(path)
    if max_bytes < 0:
        raise ValueError('max_bytes must be nonnegative')
    if path.stat().st_size > max_bytes:
        raise AMXError(f'input exceeds the {max_bytes}-byte resource limit')
    chunks, length = [], 0
    with path.open('rb') as stream:
        while chunk := stream.read(min(65536, max_bytes - length + 1)):
            length += len(chunk)
            if length > max_bytes:
                raise AMXError(f'input exceeds the {max_bytes}-byte resource limit')
            chunks.append(chunk)
    raw = b''.join(chunks)
    if len(raw) < 56:
        raise AMXError('truncated AMX header')
    values = struct.unpack_from('<IHBBHH11I', raw)
    keys = 'size magic file_version amx_version flags defsize cod dat hea stp cip publics natives libraries pubvars tags nametable'.split()
    h = dict(zip(keys, values))
    if h['magic'] != 0xF1E0:
        raise AMXError('expected a little-endian 32-bit Pawn AMX (magic F1E0)')
    if not 6 <= h['file_version'] <= 11 or h['defsize'] != 8:
        raise AMXError('unsupported AMX version or definition record size')
    if not 56 <= h['cod'] <= h['size'] <= len(raw):
        raise AMXError('invalid image/code size')
    if not h['cod'] <= h['dat'] <= h['hea'] <= h['stp'] <= max_bytes:
        raise AMXError('invalid segment order or excessive expanded memory size')
    if any(h[k] % 4 for k in ('cod', 'dat', 'hea', 'stp')):
        raise AMXError('unaligned AMX segment')
    offsets = [h[k] for k in ('publics', 'natives', 'libraries', 'pubvars', 'tags', 'nametable')]
    if offsets[0] < 56 or offsets[-1] + 2 > h['cod']:
        raise AMXError('definition tables outside header')
    if any(b < a or (b - a) % 8 for a, b in zip(offsets, offsets[1:])):
        raise AMXError('invalid definition table layout')

    tables = []
    for start, end in zip(offsets, offsets[1:]):
        table = []
        for position in range(start, end, 8):
            address, name_offset = struct.unpack_from('<II', raw, position)
            if not h['nametable'] + 2 <= name_offset < h['cod']:
                raise AMXError('invalid name offset')
            name_end = raw.find(b'\0', name_offset, h['cod'])
            if name_end < 0:
                raise AMXError('unterminated table name')
            table.append((address, raw[name_offset:name_end].decode('latin1')))
        tables.append(table)
    expanded = h['hea'] - h['cod']
    code_size = h['dat'] - h['cod']
    if h['cip'] != 0xFFFFFFFF and (h['cip'] % 4 or h['cip'] >= code_size):
        raise AMXError('entry point at header offset 0x1C is outside aligned code')
    for label, table in (('public', tables[0]), ('public variable', tables[3])):
        addresses, names = set(), set()
        for address, name in table:
            if address in addresses or name in names:
                raise AMXError(f'duplicate {label} entry {name!r} at address 0x{address:X}; aliases are not supported')
            addresses.add(address)
            names.add(name)
    if h['flags'] & 4:
        cells = array('I')
        position = h['cod']
        while len(cells) < expanded // 4:
            value = 0
            for n in range(5):
                if position >= h['size']:
                    raise AMXError('truncated compact image (debug bytes excluded)')
                byte = raw[position]
                position += 1
                if n == 0:
                    value = -1 if byte & 0x40 else 0
                value = value * 128 + (byte & 127)
                if byte < 128:
                    # Pawn decodes into a 32-bit unsigned cell. Its compactor
                    # also writes five-byte positive representations of values
                    # with bit 31 set; truncate exactly as the runtime does.
                    cells.append(value & 0xFFFFFFFF)
                    break
            else:
                raise AMXError('compact cell exceeds five bytes')
        if position != h['size']:
            raise AMXError('extra compact bytes after code/data')
        if sys.byteorder != 'little':
            cells.byteswap()
        memory = cells.tobytes()
    else:
        if h['hea'] > h['size']:
            raise AMXError('truncated uncompressed image')
        memory = raw[h['cod']:h['hea']]
    amx = AMX(path, h, memory[:code_size], memory[code_size:], dict(tables[0]),
              [n for _, n in tables[1]], dict(tables[3]), dict(tables[4]),
              [n for _, n in tables[2]], raw[h['size']:], hashlib.sha256(raw).hexdigest())
    if any(a % 4 or a >= code_size for a in amx.publics):
        raise AMXError('public entry outside code')
    if any(a % 4 or a >= len(amx.data) for a in amx.pubvars):
        raise AMXError('public variable outside data')
    return amx
