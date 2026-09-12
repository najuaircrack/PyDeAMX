import struct
from types import SimpleNamespace
import unittest

from amx_decompiler.analysis import Function
from amx_decompiler.ir import Block, RecoveryError, build_cfg, const, dominators
from amx_decompiler.opcodes import decode
from amx_decompiler.stack import analyze_stack


def program(cells):
    instructions = decode(struct.pack('<' + 'I' * len(cells), *(n & 0xFFFFFFFF for n in cells)))
    function = Function(0, len(cells) * 4, 'Example', [], list(instructions.values()))
    return SimpleNamespace(instructions=instructions, amx=SimpleNamespace(stack_size=4096, memory_size=8192)), function


class IRTests(unittest.TestCase):
    def test_invalid_stack_cuts_off_dead_trap_instructions(self):
        p, f = program([46, 44, 0x7FFFFFFF, 3, 0x7FFFFFFF, 48])
        blocks = build_cfg(p, f)
        self.assertEqual(set(blocks), {0})
        self.assertEqual(blocks[0].kind, 'fault')
        self.assertEqual(len(blocks[0].instructions), 2)

    def test_infinite_component_has_no_invented_postdominator(self):
        blocks = {0: Block(0, [], (4,)), 4: Block(4, [], (4,), {0, 4})}
        post = dominators(blocks, 0, reverse=True)
        self.assertEqual(post[0], {0})
        self.assertEqual(post[4], {4})

    def test_absolute_memory_fault_cuts_off_dead_stack_reads(self):
        for opcode in (1, 2, 5, 6, 15, 16, 19, 20, 40, 91, 109, 114, 156):
            for address in (-4, 8190, 8192):
                with self.subTest(opcode=opcode, address=address):
                    operands = [address, 7] if opcode == 156 else [address]
                    p, f = program([46, opcode, *operands, 3, -4, 48])
                    blocks = build_cfg(p, f)
                    self.assertEqual(blocks[0].kind, 'fault')
                    self.assertEqual(blocks[0].value, const(5))
                    self.assertEqual(len(blocks[0].instructions), 2)
                    self.assertEqual(analyze_stack(p, f, blocks).minimum, 0)

    def test_last_valid_absolute_cell_is_not_a_proven_fault(self):
        p, f = program([46, 1, 8188, 48])
        self.assertEqual(build_cfg(p, f)[0].kind, 'return')

    def test_inconsistent_stack_join_is_not_guessed(self):
        p, f = program([46, 11, 1, 53, 36, 39, 0, 51, 36, 89, 48])
        with self.assertRaisesRegex(RecoveryError, 'inconsistent stack depth'):
            analyze_stack(p, f, build_cfg(p, f))

    def test_uninitialized_frame_read_keeps_explicit_semantics(self):
        p, f = program([46, 44, -4, 3, -4, 44, 4, 48])
        with self.assertRaisesRegex(RecoveryError, 'uninitialized frame read'):
            analyze_stack(p, f, build_cfg(p, f))
