"""Byte-validated global data layouts, including Pawn indirection vectors."""
from dataclasses import dataclass
import math

from .ir import const, divided
from .opcodes import signed


def string_bytes(value, packed=False):
    if not packed:
        return b''.join(int(c).to_bytes(4, 'little') for c in value + b'\0')
    raw = value + b'\0'
    raw += bytes((-len(raw)) % 4)
    return b''.join(int.from_bytes(raw[i:i + 4], 'big').to_bytes(4, 'little') for i in range(0, len(raw), 4))


@dataclass(frozen=True)
class DataArray:
    start: int
    dimensions: tuple
    evidence: str
    tag: str | None = None

    @property
    def header_cells(self):
        return sum(math.prod(self.dimensions[:n]) for n in range(1, len(self.dimensions)))

    @property
    def cells(self):
        return self.header_cells + math.prod(self.dimensions)

    @property
    def end(self):
        return self.start + self.cells * 4

    @property
    def leaf_start(self):
        return self.start + self.header_cells * 4

    def leaf_indices(self, address):
        if address < self.leaf_start or address >= self.end or address % 4: return None
        index = (address - self.leaf_start) // 4
        result = []
        for level in range(len(self.dimensions)):
            stride = math.prod(self.dimensions[level + 1:])
            result.append(index // stride)
            index %= stride
        return tuple(result)

    def matches(self, amx):
        if not self.dimensions or len(self.dimensions) > 8 or any(n <= 0 for n in self.dimensions): return False
        if self.start < 0 or self.start % 4 or self.end > len(amx.data): return False
        position = 0
        for level in range(len(self.dimensions) - 1):
            count = math.prod(self.dimensions[:level + 1])
            width = self.dimensions[level + 1]
            for i in range(count):
                if amx.cell(self.start + 4 * (position + i)) != 4 * (count + i * (width - 1)):
                    return False
            position += count
        return True


def infer_array(amx, start, max_rank=8):
    """Infer a uniform vector tree; never allocate using unchecked dimensions."""
    if start < 0 or start % 4 or start + 8 > len(amx.data): return None
    first = amx.cell(start)
    if first % 4 or first < 8: return None
    rows = first // 4
    if rows * 4 > len(amx.data) - start: return None
    dimensions, position, count = [rows], 0, rows
    candidate = None
    for _ in range(max_rank - 1):
        if start + 4 * (position + count) > len(amx.data): break
        if count < 2 or amx.cell(start + position * 4) != count * 4: break
        difference = signed(amx.cell(start + (position + 1) * 4)) - count * 4
        if difference < 0 or difference % 4: break
        width = difference // 4 + 1
        next_dimensions = (*dimensions, width)
        next_candidate = DataArray(start, next_dimensions, 'validated relative indirection vectors')
        if not next_candidate.matches(amx): break
        candidate = next_candidate
        dimensions.append(width)
        position += count
        count *= width
    return candidate


class DataLayout:
    def __init__(self, program):
        self.program = program
        self.arrays = {}
        self.rejected = []
        occupied = []
        amx = program.amx
        for address, symbol in sorted(program.debug.globals.items()):
            if symbol.ident not in (3, 4) or not symbol.dimensions: continue
            dimensions = tuple(d[1] for d in symbol.dimensions)
            array = DataArray(address, dimensions, 'debug dimensions and validated data bytes', program.debug.tag_name(symbol.tag))
            if not array.matches(amx):
                self.rejected.append({'start': address, 'name': symbol.name, 'reason': 'debug shape does not match initialized data'})
                continue
            if any(array.start < end and start < array.end for start, end in occupied): continue
            if any(array.start <= p < array.end for p in amx.pubvars): continue
            self.arrays[address] = array
            occupied.append((address, array.end))
        constants = {v for i in program.instructions.values() if i.opcode in (11, 12, 39, 138, 142, 146, 150) for v in i.operands}
        # Only constants referenced by code are candidates. A numeric payload
        # is never scanned exhaustively as a tree of imaginary pointers.
        for address in sorted(constants):
            if any(start <= address < end for start, end in occupied): continue
            array = infer_array(amx, address)
            if array is None or any(array.start <= p < array.end for p in amx.pubvars): continue
            if any(array.start < end and start < array.end for start, end in occupied): continue
            # Do not absorb a separately named debug object into an inferred
            # shape merely because its values resemble an offset vector.
            if any(array.start < p < array.end for p in program.debug.globals): continue
            self.arrays[address] = array
            occupied.append((address, array.end))

    def pointer_type(self, expression, definitions, active=None):
        active = set() if active is None else active
        if expression in active or len(active) > 64: return None
        active = active | {expression}
        if expression.op == 'const':
            array = self.arrays.get(expression.args[0])
            return (array, 0) if array else None
        if expression.op == 'name' and expression in definitions:
            return self.pointer_type(definitions[expression], definitions, active)
        if expression.op == 'row_pointer':
            parent = self.pointer_type(expression.args[0], definitions, active)
            if parent and parent[1] + 1 < len(parent[0].dimensions):
                return parent[0], parent[1] + 1
        return None

    def header_reference(self, address, definitions):
        parent = self.pointer_type(address, definitions)
        if parent and len(parent[0].dimensions) - parent[1] >= 2:
            return address, const(0)
        if address.op == '+':
            for base, offset in (address.args, address.args[::-1]):
                parent = self.pointer_type(base, definitions)
                index = divided(offset, 4)
                if parent and len(parent[0].dimensions) - parent[1] >= 2 and index is not None:
                    return base, index
        return None

    def report(self):
        return {'arrays': [{'start': a.start, 'end': a.end, 'dimensions': a.dimensions,
                            'header_cells': a.header_cells, 'tag': a.tag, 'evidence': a.evidence}
                           for a in sorted(self.arrays.values(), key=lambda a: a.start)],
                'rejected_debug_shapes': self.rejected,
                'limits': 'Inferred shapes describe byte-equivalent layouts; stripped typedefs, enums and original declarations are not unique.'}
