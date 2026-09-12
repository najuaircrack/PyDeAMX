"""Bounded constant and stack-shape analysis for source reconstruction."""
from collections import deque
from dataclasses import dataclass

from .ir import RecoveryError
from .opcodes import signed


@dataclass
class StackAnalysis:
    before: dict
    arguments: dict
    minimum: int


def analyze_stack(program, function, blocks):
    """Solve stack depths at joins before allocating any frame variables.

    Unknown cells are None. Only proven constants determine a call's ABI.
    A different depth at an incoming edge is a recovery failure, not a reason
    to guess how many arguments or locals existed in the original source.
    """
    incoming = {function.start: (0, {})}
    pending = deque([function.start])
    before, arguments = {}, {}
    minimum, visits = 0, 0
    while pending:
        visits += 1
        if visits > max(256, len(blocks) * 64):
            raise RecoveryError('stack dataflow exceeded its convergence budget')
        address = pending.popleft()
        sp, memory = incoming[address]
        memory = memory.copy()
        pri = alt = None
        block = blocks[address]
        def read_frame(offset, at):
            if offset < 0 and offset not in memory:
                raise RecoveryError(f'uninitialized frame read at 0x{at:X}; original stack contents matter')
            return memory.get(offset)
        for ins in block.instructions:
            op, args = ins.opcode, ins.operands
            x = signed(args[0]) if args else 0
            before[ins.address] = sp
            if block.kind == 'fault' and ins is block.instructions[-1]:
                break  # CFG proves this instruction faults without completing.
            if op == 44:
                sp += x
                alt = None
                memory = {k: v for k, v in memory.items() if k >= sp}
            elif op in (36, 37, 38, 39, 40, 41, 133) or 138 <= op <= 153:
                if op == 38:
                    if x < 0 or x > min(4096, program.amx.stack_size // 4):
                        raise RecoveryError(f'unbounded PUSH.R at 0x{ins.address:X}')
                    values = [pri] * x
                elif 138 <= op <= 153:
                    mode = (op - 138) % 4
                    values = [signed(v) if mode == 0 else read_frame(signed(v), ins.address) if mode == 2 else ('frame', signed(v)) if mode == 3 else None for v in args]
                else:
                    values = [pri if op == 36 else alt if op == 37 else x if op == 39 else read_frame(x, ins.address) if op == 41 else ('frame', x) if op == 133 else None]
                for value in values:
                    sp -= 4
                    memory[sp] = value
            elif op in (42, 43):
                value = read_frame(sp, ins.address)
                memory.pop(sp, None)
                sp += 4
                if op == 42: pri = value
                else: alt = value
            elif op in (49, 123, 135):
                size = signed(args[1]) if op == 135 else memory.get(sp)
                if not isinstance(size, int) or size < 0 or size % 4 or size > 512:
                    raise RecoveryError(f'call at 0x{ins.address:X} has no proven argument count')
                arguments[ins.address] = size // 4
                if op in (49, 135):
                    sp += size + (4 if op == 49 else 0)
                    memory = {k: v for k, v in memory.items() if k >= sp}
                # A callee can mutate address-taken caller locals. Do not carry
                # their old constants through a call.
                memory = {k: None for k in memory}
                pri = alt = None
            elif op in (11, 12, 89, 90):
                if op in (11, 89): pri = x if op == 11 else 0
                else: alt = x if op == 12 else 0
            elif op in (3, 4):
                if op == 3: pri = read_frame(x, ins.address)
                else: alt = read_frame(x, ins.address)
            elif op in (13, 14):
                if op == 13: pri = ('frame', x)
                else: alt = ('frame', x)
            elif op in (117, 119):
                if isinstance(alt, tuple) and alt[0] == 'frame' and 0 <= x <= program.amx.stack_size:
                    for offset in range(alt[1], alt[1] + x - 3, 4): memory[offset] = None
                else: memory = {k: None for k in memory}
            elif op in (17, 18, 92, 157):
                memory[x] = pri if op == 17 else alt if op == 18 else 0 if op == 92 else signed(args[1])
            elif op in (33, 34, 35):
                if op == 33: pri = alt
                elif op == 34: alt = pri
                else: pri, alt = alt, pri
            elif op in (131, 132):
                value = read_frame(sp, ins.address)
                memory[sp] = pri if op == 131 else alt
                if op == 131: pri = value
                else: alt = value
            elif op not in (46, 47, 48, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
                            120, 121, 124, 125, 126, 127, 129, 130, 134, 136, 137):
                # The constant domain is deliberately conservative. Arithmetic
                # values are reconstructed by the separate expression pass.
                pri = alt = None
                if op in (21, 22, 23, 24, 110, 115, 117, 119):
                    memory = {k: None for k in memory}
            if sp % 4 or sp > 0 or -sp > min(program.amx.stack_size, 1024 * 1024):
                raise RecoveryError(f'invalid or excessive frame depth {sp} at 0x{ins.address:X}')
            minimum = min(minimum, sp)
        for successor in block.successors:
            state = (sp, memory.copy())
            if successor in incoming:
                old_sp, old = incoming[successor]
                if old_sp != sp:
                    raise RecoveryError(f'inconsistent stack depth at 0x{successor:X}: {old_sp} versus {sp}')
                merged = {k: old[k] if old[k] == memory[k] else None for k in old.keys() & memory.keys()}
                if old == merged: continue
                state = (sp, merged)
            incoming[successor] = state
            pending.append(successor)
    return StackAnalysis(before, arguments, minimum)
