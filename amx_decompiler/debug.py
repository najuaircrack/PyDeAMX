"""AMX_DBG symbols, with bounded recovery of wrapped 16-bit record counts."""
from dataclasses import dataclass, field
import bisect
import struct
from .opcodes import AMXError


@dataclass(slots=True)
class Symbol:
    address: int
    tag: int
    start: int
    end: int
    ident: int
    scope: int
    dimensions: list
    name: str


@dataclass
class DebugInfo:
    files: list = field(default_factory=list)
    lines: list = field(default_factory=list)
    symbols: list = field(default_factory=list)
    tags: dict = field(default_factory=dict)
    functions: dict = field(default_factory=dict)
    locals: dict = field(default_factory=dict)
    globals: dict = field(default_factory=dict)
    warning: str | None = None

    def tag_name(self, tag):
        name = self.tags.get(tag & 0xFFFF)
        return name if name not in (None, '_', '') else None


def load_debug(raw, code_size):
    dbg = DebugInfo()
    if not raw:
        dbg.warning = 'No debug symbols; private identifiers and source structure were stripped.'
        return dbg
    try:
        if len(raw) < 22:
            raise AMXError('truncated debug header')
        size, magic, fv, av, flags, nf, nl, ns, nt, na, nst = struct.unpack_from('<IHBB7H', raw)
        if magic != 0xF1EF or size < 22 or size > len(raw):
            raise AMXError('invalid debug header')
        raw = raw[:size]

        def string(pos):
            end = raw.find(b'\0', pos)
            if end < 0 or end - pos > 4096:
                raise AMXError('unterminated debug name')
            return raw[pos:end].decode('latin1'), end + 1

        pos = 22
        files = []
        for _ in range(nf):
            address = struct.unpack_from('<I', raw, pos)[0]
            name, pos = string(pos + 4)
            files.append((address, name))
        files_end = pos

        def tail(pos, symbol_count, tag_count):
            symbols = []
            for _ in range(symbol_count):
                address, tag, start, end, ident, scope, dim = struct.unpack_from('<iHII BBH', raw, pos)
                if ident > 11 or scope > 2 or dim > 16:
                    raise AMXError('implausible debug symbol')
                name, pos = string(pos + 18)
                if not name or any(ord(c) < 32 for c in name):
                    raise AMXError('invalid debug identifier')
                dims = []
                for _ in range(dim):
                    dims.append(struct.unpack_from('<HI', raw, pos))
                    pos += 6
                symbols.append(Symbol(address, tag, start, end, ident, scope, dims, name))
            tags = {}
            for _ in range(tag_count):
                tag = struct.unpack_from('<H', raw, pos)[0]
                name, pos = string(pos + 2)
                tags[tag] = name
            for _ in range(na):
                _, pos = string(pos + 6)
            for _ in range(nst):
                _, pos = string(pos + 4)
            if pos != size:
                raise AMXError('debug tables do not consume the chunk')
            return symbols, tags

        recovered = None
        for line_count in range(nl, min((size - files_end) // 8, nl + 64 * 65536) + 1, 65536):
            pos = files_end + 8 * line_count
            for symbol_count in range(ns, min((size - pos) // 19, ns + 16 * 65536) + 1, 65536):
                try:
                    symbols, tags = tail(pos, symbol_count, nt)
                    recovered = line_count, symbols, tags
                    break
                except (AMXError, struct.error, IndexError):
                    continue
            if recovered:
                break
        if not recovered:
            raise AMXError('could not resolve debug record counts')
        line_count, dbg.symbols, dbg.tags = recovered
        dbg.files = sorted(files)
        dbg.lines = list(struct.iter_unpack('<II', raw[files_end:files_end + 8 * line_count]))
        for sym in dbg.symbols:
            if sym.ident == 9:
                if not 0 <= sym.start <= sym.address < sym.end <= code_size:
                    continue
                # Compiler-generated records can span the entire image and
                # share an entry with a real function (e.g. open.mp's @timer).
                # Prefer the most specific valid scope, independent of table
                # order; an @ prefix alone does not make a name synthetic.
                previous = dbg.functions.get(sym.start)
                if previous is None or sym.end < previous.end:
                    dbg.functions[sym.start] = sym
            elif sym.scope in (0, 2) and sym.ident in (1, 2, 3, 4):
                dbg.globals.setdefault(sym.address, sym)
        starts = sorted(dbg.functions)
        for sym in dbg.symbols:
            if sym.scope == 1:
                i = bisect.bisect_right(starts, sym.start) - 1
                if i >= 0:
                    dbg.locals.setdefault(starts[i], []).append(sym)
    except (AMXError, struct.error, IndexError) as error:
        return DebugInfo(warning=f'Debug information could not be recovered: {error}')
    return dbg
