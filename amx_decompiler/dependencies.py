"""Recover include boundaries without copying library source into a gamemode."""
from dataclasses import dataclass, field
from pathlib import Path
import re

from .includes import mask_literals, parse_declarations, strip_comments


@dataclass
class IncludePlan:
    headers: list = field(default_factory=list)
    natives: set = field(default_factory=set)
    callbacks: set = field(default_factory=set)
    public_variables: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)

    def report(self):
        return {'directives': [f'#include <{name}>' for name in self.headers],
                'resolved_files': sorted(self.files), 'provided_natives': sorted(self.natives),
                'provided_callbacks': sorted(self.callbacks),
                'provided_public_variables': self.public_variables,
                'warnings': self.warnings,
                'provenance': 'Include graph and surviving AMX/debug metadata; original preprocessor text is not recoverable.'}


def resolve_include(name, roots, parent=None):
    name = name.replace('\\', '/')
    if not name.endswith(('.inc', '.pwn', '.pawn')): name += '.inc'
    candidates = ([parent / name] if parent else []) + [Path(root) / name for root in roots]
    for candidate in candidates:
        if candidate.is_file(): return candidate.resolve()
    return None


def include_plan(amx, index, headers=None):
    plan = IncludePlan()
    if headers is None:
        # Rebuild the include surface from declarations that survived into the
        # AMX.  This keeps matched natives/callbacks as real include APIs and
        # avoids emitting duplicate public wrappers in recovered source.
        selected = set()
        if '__OPEN_MP_VERSION' in amx.pubvars.values() and resolve_include('open.mp', index.roots):
            selected.add('open.mp')
        names = set(amx.natives) | set(amx.publics.values())
        for name in names:
            prototype = index.natives.get(name) or index.callbacks.get(name)
            if not prototype or prototype.origin.startswith('builtin:'):
                continue
            origin = prototype.origin.replace('\\', '/')
            for suffix in ('.inc', '.pwn', '.pawn'):
                if origin.endswith(suffix):
                    origin = origin[:-len(suffix)]
                    break
            if resolve_include(origin, index.roots):
                selected.add(origin)
        headers = sorted(selected, key=lambda value: (value != 'open.mp', value.lower()))
    plan.headers = list(dict.fromkeys(headers))
    pending = []
    for name in plan.headers:
        if not re.fullmatch(r'[A-Za-z0-9_./\\-]+', name) or '..' in Path(name.replace('\\', '/')).parts:
            raise ValueError(f'invalid include name: {name!r}')
        path = resolve_include(name, index.roots)
        if path is None: raise ValueError(f'cannot find include {name!r} under the supplied -I roots')
        pending.append(path)
    visited, public_values = set(), {}
    while pending:
        path = pending.pop()
        if path in visited: continue
        visited.add(path)
        text = strip_comments(path.read_bytes().decode('utf-8-sig', errors='replace'))
        origin = next((path.relative_to(root).as_posix() for root in index.roots if path.is_relative_to(root)), path.name)
        plan.files[origin] = str(path)
        declarations = parse_declarations(text, origin)
        plan.natives.update(declarations.natives)
        plan.callbacks.update(declarations.callbacks)
        for match in re.finditer(r'\bpublic\s+(?:const\s+)?([\w@]+)\s*=\s*(0[xX][0-9A-Fa-f]+|[0-9]+)\s*;', mask_literals(text)):
            public_values[match[1]] = int(match[2], 16 if match[2].lower().startswith('0x') else 10)
        for match in re.finditer(r'^\s*#(?:tryinclude|include)\s*[<"]([^>"\r\n]+)[>"]', text, re.M):
            dependency = resolve_include(match[1], index.roots, path.parent)
            if dependency: pending.append(dependency)
    for address, name in amx.pubvars.items():
        if name in public_values:
            if amx.cell(address) != public_values[name]:
                raise ValueError(f'include version mismatch for {name}: AMX has {amx.cell(address)}, includes declare {public_values[name]}')
            plan.public_variables[address] = name
    return plan
