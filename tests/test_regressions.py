from pathlib import Path
import tempfile
import unittest

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import load_debug
from amx_decompiler.includes import parse_declarations
from amx_decompiler.pawn import PawnEmitter
from amx_decompiler.recovery import RecoveryEmitter
from amx_vm import VM
from test_roundtrip import COMPILER, compile_pawn
from test_inputs import image


@unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler')
class RecoveryRegressionTests(unittest.TestCase):
    def test_sign_opcodes_preserve_upper_bits_when_low_byte_is_positive(self):
        vectors = {0x1234007F: 0x1234007F, 0x12340080: -128, 0xABCD00FF: -1,
                   0xFFFFFF00: -256, 0: 0, 127: 127, 128: -128, 255: -1}
        for code in ((46, 3, 12, 93, 120, 0), (46, 4, 12, 94, 33, 120, 0)):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = root / 'original.amx'
                binary.write_bytes(image(code=code, data=b'\0' * 8))
                original = load_amx(binary)
                for value, expected in vectors.items():
                    self.assertEqual(VM(original).invoke('Example', [value]), expected)
                for emitter_type in (RecoveryEmitter, PawnEmitter):
                    program = analyze(original, load_debug(b'', len(original.code)), parse_declarations(''))
                    source = root / 'recovered.pwn'
                    source.write_text(emitter_type(program).emit())
                    rebuilt = root / 'rebuilt.amx'
                    compile_pawn(source, rebuilt, '-C-')
                    for value, expected in vectors.items():
                        self.assertEqual(VM(load_amx(rebuilt)).invoke('Example', [value]), expected)

    def test_byte_access_at_last_reserved_byte(self):
        for opcode in (10, 24):
            for size in (1, 2):
                with self.subTest(opcode=opcode, size=size), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    # Initialized bytes followed by the 4096-byte reserved region.
                    address = 8 + 4096 - size
                    code = ((46, 11, address, 10, size, 120, 0) if opcode == 10 else
                            (46, 11, 0xA1B2, 12, address, 24, size, 11, address, 10, size, 120, 0))
                    binary = root / 'original.amx'
                    binary.write_bytes(image(code=code, data=b'\0' * 8))
                    original = load_amx(binary)
                    expected = 0 if opcode == 10 else 0xB2 if size == 1 else 0xA1B2
                    self.assertEqual(VM(original).invoke('Example'), expected)
                    for emitter_type in (RecoveryEmitter, PawnEmitter):
                        with self.subTest(backend=emitter_type.__name__):
                            program = analyze(original, load_debug(b'', len(original.code)), parse_declarations(''))
                            source = root / 'recovered.pwn'
                            source.write_text(emitter_type(program).emit())
                            rebuilt = root / 'rebuilt.amx'
                            compile_pawn(source, rebuilt, '-C-')
                            self.assertEqual(VM(load_amx(rebuilt)).invoke('Example'), expected)

    def test_reference_stores_preserve_destination_and_value(self):
        source_text = '''
new values[3] = {11, 22, 33};
stock Store(&destination, value) { destination = value; return destination; }
forward Update(value);
public Update(value) {
    new saved = value;
    Store(values[1], value + 7);
    Store(saved, value + 13);
    return saved + values[0] + values[1] + values[2];
}
'''
        for debug, optimization in ((0, 2), (2, 1), (3, 0)):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source, binary = root / 'input.pwn', root / 'input.amx'
                source.write_text(source_text)
                compile_pawn(source, binary, f'-d{debug}', f'-O{optimization}')
                original = load_amx(binary)
                self.assertTrue(any(i.opcode == 21 for i in analyze(
                    original, load_debug(original.debug_bytes, len(original.code)),
                    parse_declarations(source_text)).instructions.values()))
                for emitter_type in (RecoveryEmitter, PawnEmitter):
                    with self.subTest(backend=emitter_type.__name__):
                        program = analyze(original, load_debug(original.debug_bytes, len(original.code)),
                                          parse_declarations(source_text))
                        recovered = root / 'recovered.pwn'
                        rebuilt = root / 'rebuilt.amx'
                        recovered.write_text(emitter_type(program).emit())
                        compile_pawn(recovered, rebuilt, '-C-')
                        compiled = load_amx(rebuilt)
                        for value in (-100, -1, 0, 1, 100, 0x7FFFFFFF):
                            left, right = VM(original), VM(compiled)
                            self.assertEqual(left.invoke('Update', [value]), right.invoke('Update', [value]))
                            self.assertEqual(left.memory[:len(original.data)], right.memory[:len(original.data)])


if __name__ == '__main__':
    unittest.main()
