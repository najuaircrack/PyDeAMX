import struct
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.data import DataArray, DataLayout, infer_array, string_bytes
from amx_decompiler.debug import DebugInfo, load_debug
from amx_decompiler.includes import parse_declarations
from amx_decompiler.recovery import RecoveryEmitter
from amx_vm import VM
from test_roundtrip import ROOT, COMPILER, compile_pawn


def memory(cells):
    data = struct.pack('<' + 'I' * len(cells), *(v & 0xFFFFFFFF for v in cells))
    return SimpleNamespace(data=data, cell=lambda address: struct.unpack_from('<I', data, address)[0], pubvars={})


class DataTests(unittest.TestCase):
    def test_layout_bounds_and_malformed_headers(self):
        amx = memory([12, 24, 36] + list(range(12)))
        shape = infer_array(amx, 0)
        self.assertEqual(shape.dimensions, (3, 4))
        self.assertEqual(shape.leaf_indices(32), (1, 1))
        self.assertIsNone(shape.leaf_indices(4))
        for dimensions in ((), (0,), (-1, 4), (2**31, 2**31), (1,) * 9, (4, 3)):
            self.assertFalse(DataArray(0, dimensions, 'test').matches(amx), dimensions)
        self.assertIsNone(infer_array(memory([0x7FFFFFFC, 0]), 0))
        self.assertIsNone(infer_array(memory([12, 24, 37] + [0] * 12), 0))

    def test_debug_shape_is_validated_and_distinct_objects_survive(self):
        amx = memory([12, 24, 36] + list(range(12)))
        debug = DebugInfo()
        debug.globals[0] = SimpleNamespace(ident=3, dimensions=[(0, 3), (0, 5)], tag=0, name='wrong')
        debug.globals[20] = SimpleNamespace(ident=1, dimensions=[], tag=0, name='separate')
        p = SimpleNamespace(amx=amx, debug=debug, instructions={0: SimpleNamespace(opcode=11, operands=(0,))})
        layout = DataLayout(p)
        self.assertFalse(layout.arrays)
        self.assertEqual(len(layout.rejected), 1)

    def test_string_encoding_keeps_packed_padding(self):
        self.assertEqual(string_bytes(b'ABCDE', True), struct.pack('<II', 0x41424344, 0x45000000))
        self.assertNotEqual(string_bytes(b'ABCDE', True), struct.pack('<II', 0x41424344, 0x45005859))
        self.assertEqual(string_bytes(b'AB'), struct.pack('<III', 65, 66, 0))


class ArrayMocks:
    def __init__(self): self.calls = []

    def __call__(self, vm, name, args):
        if name == 'Audit':
            row = (vm.read(args[0]), vm.read(args[0] + 4))
            self.calls.append((name, row, vm.read(args[1])))
            vm.write(args[1], 42)
            return (row[0] + row[1]) & 0xFFFFFFFF
        if name == 'TouchHeader':
            self.calls.append((name, vm.read(args[0])))
            vm.write(args[0], vm.read(args[0]) + 4)
            return 0
        raise AssertionError(name)


@unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler')
class ArrayRoundTripTests(unittest.TestCase):
    def test_arrays_debug_and_stripped_preserve_memory_and_header_reads(self):
        fixture = ROOT / 'tests' / 'fixtures' / 'arrays.pwn'
        includes = parse_declarations(fixture.read_text(), 'arrays.pwn')
        for debug, optimization in ((0, 2), (2, 1), (3, 0)):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                binary = directory / 'original.amx'
                compile_pawn(fixture, binary, f'-d{debug}', f'-O{optimization}')
                original = load_amx(binary)
                program = analyze(original, load_debug(original.debug_bytes, len(original.code)), includes)
                emitter = RecoveryEmitter(program)
                main, support = emitter.emit_project('rebuilt.runtime.inc')
                source = directory / 'rebuilt.pwn'
                source.write_text(main)
                source.with_suffix('.runtime.inc').write_text(support)
                compile_pawn(source, source.with_suffix('.amx'), '-C-')
                rebuilt = load_amx(source.with_suffix('.amx'))
                self.assertEqual(rebuilt.data[:len(original.data)], original.data)
                self.assertFalse(emitter.coverage['explicit_fallback_functions'], emitter.coverage)
                shapes = {a.dimensions for a in emitter.data_layout.arrays.values()}
                self.assertTrue({(3, 4), (2, 2, 5), (3, 2, 4), (2, 12), (3, 3), (2, 100)} <= shapes, shapes)
                scenarios = [('Arrays', [i, j, k]) for i in range(3) for j in range(4) for k in range(5)]
                scenarios += [('Rows', [i, j]) for i in range(3) for j in range(4)]
                scenarios += [('Strings', [i, j]) for i in range(3) for j in range(4)]
                scenarios += [('PackedTail', [])]
                scenarios += [(name, [i]) for name in ('HeaderTiming', 'RawHeader') for i in range(3)]
                scenarios += [('ConstantHeader', [])]
                scenarios += [('DynamicHeader', [i, j]) for i in range(3) for j in range(3)]
                for callback, args in scenarios:
                    with self.subTest(debug=debug, callback=callback, args=args):
                        left, right = ArrayMocks(), ArrayMocks()
                        a, b = VM(original, left), VM(rebuilt, right)
                        self.assertEqual(a.invoke(callback, args), b.invoke(callback, args))
                        self.assertEqual(left.calls, right.calls)
                        self.assertEqual(a.memory[:len(original.data)], b.memory[:len(original.data)])


if __name__ == '__main__':
    unittest.main()
