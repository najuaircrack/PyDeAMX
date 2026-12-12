"""Deterministic include indexing, preserving ABI-relevant argument shapes."""
from dataclasses import dataclass, field
from pathlib import Path
import re


QUOTED_LITERAL = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''


def mask_literals(source: str) -> str:
    """Keep offsets and lines while hiding declarations inside quoted text."""
    return re.sub(QUOTED_LITERAL, lambda match: ''.join('\n' if char == '\n' else ' ' for char in match[0]), source)


def strip_comments(source):
    # Keep strings intact: // inside a URL or /* inside a default is not a comment.
    pattern = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/'
    return re.sub(pattern, lambda m: m[0] if m[0][0] in '\"\'' else '\n' * m[0].count('\n') + ' ', source)


def split_top(source, separator=','):
    out, start, depth, quote, escaped = [], 0, 0, None, False
    for i, char in enumerate(source):
        if quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = None
        elif char in '\"\'':
            quote = char
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == separator and not depth:
            out.append(source[start:i].strip())
            start = i + 1
    out.append(source[start:].strip())
    return out


@dataclass
class Parameter:
    name: str
    tag: str | None = None
    reference: bool = False
    dimensions: list[str] = field(default_factory=list)
    const: bool = False
    default: str | None = None

    @property
    def pointer(self):
        return self.reference or bool(self.dimensions)


@dataclass
class Prototype:
    name: str
    parameters: list[Parameter]
    return_tag: str | None = None
    variadic: bool = False
    origin: str = ''
    alias: bool = False
    generated: bool = False


@dataclass
class IncludeIndex:
    natives: dict = field(default_factory=dict)
    callbacks: dict = field(default_factory=dict)
    files: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    roots: list = field(default_factory=list)

    def add(self, table, prototype):
        old = table.get(prototype.name)
        if old:
            old_abi = ([p.pointer for p in old.parameters], old.variadic)
            new_abi = ([p.pointer for p in prototype.parameters], prototype.variadic)
            if old_abi != new_abi and not old.alias and not prototype.alias:
                self.conflicts.append({'name': prototype.name, 'first': old.origin,
                                       'other': prototype.origin, 'reason': 'different argument ABI'})
            rank = lambda p: (not p.alias, Path(p.origin).name.startswith('omp_'))
            if rank(prototype) <= rank(old):
                return
        table[prototype.name] = prototype


def parse_declarations(source, origin='', index=None):
    index = index or IncludeIndex()
    source = strip_comments(source)
    searchable = mask_literals(source)
    pattern = re.compile(r'\b(native|forward)\s+([^;{}()\n]+)\(')
    for match in pattern.finditer(searchable):
        position, start, depth, quote, escape = match.end(), match.end(), 1, None, False
        while position < len(source) and depth:
            char = source[position]
            if quote:
                if escape:
                    escape = False
                elif char == '\\':
                    escape = True
                elif char == quote:
                    quote = None
            elif char in '\"\'':
                quote = char
            elif char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
            position += 1
        if depth:
            continue
        header = match[2].strip()
        # Pawn permits numeric return tags such as `native [3]foo(...)`.
        # They carry type metadata, but the declaration name and parameter
        # ABI are still recoverable when the tag has no symbolic spelling.
        nm = re.fullmatch(r'(?:(\w+):\s*)?(?:\[\d+\]\s*)?([\w@]+)', header)
        if not nm:
            continue
        parameters, variadic, valid = [], False, True
        declarations = split_top(source[start:position - 1]) if source[start:position - 1].strip() else []
        for number, declaration in enumerate(declarations):
            if not declaration:
                valid = False
                break
            if re.fullmatch(r'(?:(?:\w+|\{[\w,\s]+\})\s*:\s*)?\.\.\.', declaration):
                variadic = True
                if number != len(declarations) - 1: valid = False
                continue
            default_split = split_top(declaration, '=')
            decl = default_split[0]
            default = '='.join(default_split[1:]) if len(default_split) > 1 else None
            dimensions = re.findall(r'\[([^]]*)\]', decl)
            is_const = bool(re.search(r'\bconst\b', decl))
            byref = '&' in decl
            decl = re.sub(r'\bconst\b|&|\[[^]]*\]', ' ', decl).strip()
            tags = decl.rsplit(':', 1)
            tag = tags[0].strip() if len(tags) > 1 else None
            name = tags[-1].strip()
            if not re.fullmatch(r'[A-Za-z_@][\w@]*', name):
                valid = False
                break
            parameters.append(Parameter(name, tag, byref, dimensions, is_const, default))
        if not valid:
            continue
        proto = Prototype(nm[2] if nm.lastindex == 2 else nm[1], parameters,
                          nm[1] if nm.lastindex == 2 else None, variadic, origin)
        table = index.natives if match[1] == 'native' else index.callbacks
        index.add(table, proto)
        alias = re.match(r'\s*=\s*([\w@]+)\s*;', searchable[position:])
        if match[1] == 'native' and alias and alias[1] != proto.name:
            index.add(table, Prototype(alias[1], parameters, proto.return_tag, variadic, origin, True))
    # YSI, sscanf and weapon-config generate chained callback publics through
    # `CHAIN_FORWARD:Name(args) = value;`.  Treat those as include-owned
    # callbacks so recovery does not emit a duplicate public wrapper.
    for match in re.finditer(r'\bCHAIN_FORWARD:\s*([A-Za-z_@][\w@]*)\s*\(([^)]*)\)\s*=\s*[^;]+;', searchable):
        generated = parse_declarations(f'forward {match[1]}({match[2]});', origin)
        proto = generated.callbacks.get(match[1])
        if proto:
            proto.generated = True
            index.add(index.callbacks, proto)
    return index


def scan_includes(roots):
    index = IncludeIndex()
    for root in roots:
        root = Path(root)
        if not root.is_dir():
            raise ValueError(f'include directory does not exist: {root}')
        index.roots.append(root.resolve())
        for path in sorted(root.rglob('*')):
            if path.is_file() and path.suffix.lower() in ('.inc', '.pwn', '.pawn'):
                text = path.read_bytes().decode('utf-8-sig', errors='replace')
                parse_declarations(text, path.relative_to(root).as_posix(), index)
                index.files.append(str(path))
    # Some plugin natives are intentionally declared by the server/plugin
    # rather than shipped with a Pawn include.  Keep their known ABI so they
    # remain native calls in recovered source instead of becoming a fatal
    # missing-signature diagnostic.  A real include declaration always wins.
    if 'WP_Hash' not in index.natives:
        index.natives['WP_Hash'] = Prototype(
            'WP_Hash',
            [Parameter('buffer', dimensions=['']), Parameter('len'),
             Parameter('password', dimensions=[''], const=True)],
            origin='builtin:plugin-signatures',
        )
    return index
