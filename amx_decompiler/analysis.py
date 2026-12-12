"""Instruction validation, procedure boundaries, CFGs and typed interfaces."""
from dataclasses import dataclass, field
from bisect import bisect_right
import re
from .opcodes import AMXError, decode, signed, BRANCHES, TERMINATORS
from .includes import Parameter


def identifier(name, fallback):
    reserved = {'assert', 'break', 'case', 'const', 'continue', 'default', 'defined', 'do', 'else', 'enum',
                'exit', 'for', 'forward', 'goto', 'if', 'native', 'new', 'operator', 'public', 'return',
                'sizeof', 'sleep', 'state', 'static', 'stock', 'switch', 'tagof', 'while', 'true', 'false'}
    if re.fullmatch(r'[A-Za-z_@][A-Za-z_0-9@]*', name or '') and len(name) <= 63 and name not in reserved:
        return name
    return fallback


@dataclass
class Function:
    start: int
    end: int
    name: str
    parameters: list
    instructions: list
    public: bool = False
    blocks: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


@dataclass
class Program:
    amx: object
    debug: object
    includes: object
    instructions: dict
    functions: list
    warnings: list
    unsupported: list


def analyze(amx, debug, includes):
    instructions = decode(amx.code)
    warnings, unsupported = [], []
    starts = {a for a, ins in instructions.items() if ins.opcode == 46}
    starts.update(amx.publics)
    starts.update(a for a in debug.functions if a in instructions)
    if amx.header['cip'] != 0xFFFFFFFF:
        starts.add(amx.header['cip'])
    for ins in instructions.values():
        if ins.opcode == 49:
            starts.add(ins.operands[0])
        targets = []
        if ins.opcode in BRANCHES:
            targets.append(ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0])
        elif ins.opcode == 130:
            targets.extend(ins.operands[1::2])
        if ins.opcode == 49:
            targets.append(ins.operands[0])
        for target in targets:
            if target not in instructions:
                raise AMXError(f'{ins.name} at {ins.address:08X} targets non-instruction {target:08X}')
        if ins.opcode == 129 and instructions[ins.operands[0]].opcode != 130:
            raise AMXError(f'switch at {ins.address:08X} does not target CASETBL')
        if ins.opcode in (158, 159):
            unsupported.append(f'{ins.name} at {ins.address:08X}: relocated native pointer requires the original process')
        if ins.opcode in (50, 128):
            unsupported.append(f'{ins.name} at {ins.address:08X}: dynamic code target requires runtime analysis')
        if ins.opcode in (123, 135) and ins.operands[0] >= len(amx.natives):
            raise AMXError(f'invalid native index at {ins.address:08X}')
    for start in starts:
        if start not in instructions:
            raise AMXError(f'function entry {start:08X} is not an instruction boundary')
    if not starts:
        raise AMXError('no recoverable function entries: no PROC, public, call target or main entry')
    # Optimised Pawn and YSI-generated code can share a tail block between
    # procedures.  A direct branch into a region currently owned by another
    # inferred function is an entry point in its own right; promote it before
    # constructing procedures so explicit recovery can dispatch to the exact
    # instruction rather than reporting a false cross-function failure.
    while True:
        ordered_starts = sorted(starts)
        additions = set()
        for ins in instructions.values():
            targets = []
            if ins.opcode in BRANCHES:
                targets.append(ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0])
            for target in targets:
                if target not in instructions:
                    continue
                source_start = ordered_starts[max(0, bisect_right(ordered_starts, ins.address) - 1)]
                target_start = ordered_starts[max(0, bisect_right(ordered_starts, target) - 1)]
                if source_start != target_start and target not in starts:
                    additions.add(target)
        if not additions:
            break
        starts.update(additions)
    starts = sorted(starts)
    ordered = list(instructions.values())
    position = 0
    functions = []
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(amx.code)
        while position < len(ordered) and ordered[position].address < start:
            position += 1
        fnins = []
        while position < len(ordered) and ordered[position].address < end:
            fnins.append(ordered[position])
            position += 1
        sym = debug.functions.get(start)
        name = amx.publics.get(start) or (sym.name if sym else ('main' if start == amx.header['cip'] else f'function_{start:08X}'))
        params = []
        locals_ = debug.locals.get(start, [])
        parameters = sorted((s for s in locals_ if s.address >= 12 and s.address % 4 == 0), key=lambda s: s.address)
        callback = includes.callbacks.get(name)
        if parameters:
            seen = set()
            for p in parameters:
                if p.address not in seen:
                    params.append(Parameter(identifier(p.name, f'arg{len(params)}'), debug.tag_name(p.tag),
                                            p.ident == 2, [str(d[1]) for d in p.dimensions] or ([''] if p.ident == 4 else [])))
                    seen.add(p.address)
        elif callback:
            params = callback.parameters.copy()
        else:
            max_offset = 8
            for ins in fnins:
                if ins.opcode in (3, 4, 7, 8, 13, 14, 17, 18, 21, 22, 41, 92, 110, 115, 133, 155, 157) or ins.name.endswith(('.s', '.adr')) and ins.name.startswith('push'):
                    operands = ins.operands if ins.opcode == 155 or ins.name.startswith('push') else ins.operands[:1]
                    max_offset = max([max_offset] + [x for x in operands if 12 <= x <= 520 and x % 4 == 0])
            params = [Parameter(f'arg{n}') for n in range((max_offset - 8) // 4)]
        fn = Function(start, end, name, params, fnins, start in amx.publics)
        leaders = {start}
        for ins in fnins:
            if ins.opcode in BRANCHES:
                target = ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0]
                if start <= target < end:
                    leaders.add(target)
                if ins.end < end:
                    leaders.add(ins.end)
            elif ins.opcode == 130:
                leaders.update(a for a in ins.operands[1::2] if start <= a < end)
            elif ins.opcode in TERMINATORS and ins.end < end:
                leaders.add(ins.end)
            if ins.opcode == 44 and (signed(ins.operands[0]) % 4 or abs(signed(ins.operands[0])) > amx.stack_size):
                fn.warnings.append(f'{ins.address:08X}: invalid STACK operand; retained with a runtime bounds check')
            if ins.opcode in (3, 4, 7, 8, 13, 14, 17, 18, 21, 22, 110, 115) and (signed(ins.operands[0]) % 4 or abs(signed(ins.operands[0])) > amx.memory_size):
                fn.warnings.append(f'{ins.address:08X}: suspicious frame operand {signed(ins.operands[0])}')
        current = None
        for ins in fnins:
            if ins.address in leaders:
                current = []
                fn.blocks[ins.address] = current
            current.append(ins)
        functions.append(fn)
    for name in amx.natives:
        if name not in includes.natives and name not in ('numargs', 'getarg', 'setarg', 'heapspace'):
            unsupported.append(f'Native {name}: missing include signature; pointer arguments cannot safely be guessed')
    for conflict in includes.conflicts:
        if conflict['name'] in amx.natives:
            unsupported.append(f'Native {conflict["name"]}: conflicting ABIs in {conflict["first"]} and {conflict["other"]}')
    for fn in functions:
        for ins in fn.instructions:
            if 51 <= ins.opcode <= 64:
                target = ins.end + signed(ins.operands[0]) if ins.opcode == 52 else ins.operands[0]
                if not fn.start <= target < fn.end and target not in starts:
                    unsupported.append(f'{ins.name} at {ins.address:08X}: cross-function branch into {target:08X}')
    if debug.warning:
        warnings.append(debug.warning)
    return Program(amx, debug, includes, instructions, functions, warnings, sorted(set(unsupported)))
