"""Verify library replacements against compiler-produced bytecode.

Filename/name matches alone never authorize deleting a recovered function.
This first matcher accepts leaf functions without absolute data/control-register
access. More complex library routines stay explicit, with provenance reported.
"""
import bisect
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import subprocess
import time

from .amx import load_amx
from .analysis import analyze, identifier
from .debug import load_debug
from .includes import parse_declarations, strip_comments
from .opcodes import AMXError, signed


@dataclass
class LibraryMatches:
    replacements: dict = field(default_factory=dict)
    origins: dict = field(default_factory=dict)
    diagnostics: list = field(default_factory=list)

    def report(self):
        return {'replacements': [{'address': address, 'name': info['name'], 'include': info['origin'],
                                  'verification': 'matching normalized leaf bytecode, parameter count and initialized include data'}
                                 for address, info in sorted(self.replacements.items())],
                'debug_library_origins': self.origins, 'diagnostics': self.diagnostics,
                'limits': 'Name-only matches are never removed. Non-leaf, mutable-global and control-register-dependent library functions require further verification.'}


def fingerprint(program, function):
    ignored = {124, 125, 126, 127, 134, 136, 137}
    # Keep shared state and VM-layout-dependent routines out of substitution.
    forbidden = {1, 2, 5, 6, 15, 16, 19, 20, 31, 32, 40, 45, 47, 49, 50,
                 91, 109, 114, 120, 122, 128, 139, 143, 147, 151, 154, 156, 158, 159}
    instructions = [i for i in function.instructions if i.opcode not in ignored]
    if any(i.opcode in forbidden for i in instructions): return None
    for ins in instructions:
        if ins.opcode in (3, 4, 7, 8, 13, 14, 17, 18, 21, 22, 41, 92, 110, 115, 133, 155, 157):
            offsets = ins.operands if ins.opcode == 155 else ins.operands[:1]
        elif ins.opcode in (140, 141, 144, 145, 148, 149, 152, 153):
            offsets = ins.operands
        else: offsets = ()
        if any(0 <= signed(offset) <= 8 for offset in offsets): return None
    addresses = [i.address for i in instructions]
    def target(address):
        if not function.start <= address < function.end: raise ValueError('external target')
        return bisect.bisect_left(addresses, address)
    normalized = []
    try:
        for ins in instructions:
            op, args = ins.opcode, list(ins.operands)
            if 51 <= op <= 64:
                args[0] = target(ins.end + signed(args[0]) if op == 52 else args[0])
            elif op == 129: args[0] = target(args[0])
            elif op == 130:
                for i in range(1, len(args), 2): args[i] = target(args[i])
            elif op in (123, 135):
                native = program.amx.natives[args[0]]
                if native in ('numargs', 'getarg', 'setarg', 'heapspace'): return None
                args[0] = native
            normalized.append((op, tuple(args)))
    except ValueError:
        return None
    return tuple(normalized)


def locate_origins(program, plan):
    files = sorted(program.debug.files)
    starts = [address for address, _ in files]
    origins = {}
    for function in program.functions:
        if function.start not in program.debug.functions or not files: continue
        index = bisect.bisect_right(starts, function.start) - 1
        if index < 0: continue
        source = files[index][1].replace('\\', '/').lower()
        matches = [origin for origin in plan.files if source == origin.lower() or source.endswith('/' + origin.lower())]
        if len(matches) == 1: origins[function.start] = matches[0]
    return origins


def match_libraries(program, plan, compiler=None, cache=None, timeout=30, max_probes=64):
    result = LibraryMatches(origins=locate_origins(program, plan))
    if not plan.headers: return result
    if compiler is None:
        if result.origins: result.diagnostics.append('A compiler is required to verify replacing these debug-identified library functions.')
        return result
    candidates = {}
    digest = hashlib.sha256()
    pattern = re.compile(r'\b(?:(?:static|stock)\s+)+((?:\w+:\s*)?[\w@]+\s*\([^;{}]*\))\s*\{')
    for origin, filename in sorted(plan.files.items()):
        raw = Path(filename).read_bytes()
        digest.update(origin.encode('utf-8'))
        digest.update(len(raw).to_bytes(8, 'little'))
        digest.update(raw)
        text = strip_comments(raw.decode('utf-8-sig', errors='replace'))
        for match in pattern.finditer(text):
            prototypes = parse_declarations('forward ' + match[1] + ';', origin).callbacks
            for name, proto in prototypes.items():
                if identifier(name, '') == name and not proto.variadic:
                    candidates[(origin, name)] = proto
    originals = {}
    for function in program.functions:
        if function.public: continue
        key = fingerprint(program, function)
        if key is not None: originals.setdefault(key, []).append(function)
    if not originals: return result
    # Known debug names greatly reduce probes and prevent replacing user code
    # that happens to have the same body as a library function.
    if program.debug.functions:
        candidates = {k: p for k, p in candidates.items() if any(f.name == k[1] and result.origins.get(f.start) == k[0] for f in program.functions)}
    else:
        # Small enum/type-check helpers are not retained gamemode routines.
        candidates = {k: p for k, p in candidates.items() if not k[1].startswith('_@')}
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    compiler = Path(compiler).resolve()
    digest.update(str(compiler).encode())
    with compiler.open('rb') as stream:
        while chunk := stream.read(65536): digest.update(chunk)
    digest.update(repr(plan.headers).encode())
    matches, probes = {}, 0
    deadline = time.monotonic() + 120
    for (origin, name), prototype in sorted(candidates.items()):
        for optimization in (1, 2, 0):
            if probes >= max_probes or time.monotonic() >= deadline: break
            probes += 1
            token = hashlib.sha256((digest.hexdigest() + origin + name + str(optimization)).encode()).hexdigest()[:24]
            source, binary = cache / (token + '.pwn'), cache / (token + '.amx')
            image = reference = None
            if binary.is_file():
                try:
                    image = load_amx(binary)
                    reference = analyze(image, load_debug(image.debug_bytes, len(image.code)), program.includes)
                except (AMXError, OSError):
                    image = reference = None
                    result.diagnostics.append(f'{origin}:{name}: invalid cached probe; recompiling')
            if image is None:
                probe = '\n'.join([f'#include <{h}>' for h in plan.headers]) + '\n'
                probe += '#pragma naked\nforward __deamx_library_probe();\npublic __deamx_library_probe()\n{\n    #emit proc\n'
                probe += '    #emit call ' + name + '\n    #emit retn\n}\n'
                source.write_text(probe, encoding='utf-8')
                command = [str(compiler), str(source.resolve()), '-o' + str(binary.resolve()), '-d2', f'-O{optimization}']
                command += ['-i' + str(root) for root in program.includes.roots]
                try:
                    binary.unlink(missing_ok=True)
                    completed = subprocess.run(command, capture_output=True, text=True, errors='replace', timeout=timeout)
                except subprocess.TimeoutExpired:
                    result.diagnostics.append(f'{origin}:{name}: compiler probe timed out')
                    break
                if completed.returncode or not binary.is_file():
                    result.diagnostics.append(f'{origin}:{name}: standalone include probe did not compile')
                    break
                try:
                    image = load_amx(binary)
                    reference = analyze(image, load_debug(image.debug_bytes, len(image.code)), program.includes)
                except (AMXError, OSError) as error:
                    result.diagnostics.append(f'{origin}:{name}: unusable compiler probe: {error}')
                    break
            if image.data != program.amx.data[:len(image.data)]: continue
            # Include-created state must already be mapped into the recovered
            # image. Otherwise a replacement could mutate a duplicate global.
            if image.pubvars != plan.public_variables or set(image.pubvars) != set(range(0, len(image.data), 4)):
                continue
            function = next((f for f in reference.functions if f.name == name), None)
            if function is None: continue
            key = fingerprint(reference, function)
            for original in originals.get(key, []):
                if len(original.parameters) != len(prototype.parameters): continue
                if program.debug.functions and (original.name != name or result.origins.get(original.start) != origin): continue
                matches.setdefault(original.start, {})[(origin, name)] = {'name': name, 'origin': origin, 'prototype': prototype}
        if probes >= max_probes or time.monotonic() >= deadline:
            result.diagnostics.append(f'Library verification reached its resource budget ({max_probes} probes / 120 seconds); unmatched functions remain recovered.')
            break
    for address, candidates in matches.items():
        if len(candidates) == 1: result.replacements[address] = next(iter(candidates.values()))
        else: result.diagnostics.append(f'0x{address:X}: multiple library bodies match; retained recovered function')
    return result
