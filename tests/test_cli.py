from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import struct

from amx_decompiler.cli import compare_binary_files, main
from test_roundtrip import COMPILER, compile_pawn

class CLITests(unittest.TestCase):
    def make_image(self, root):
        binary = root / 'input.amx'
        code = struct.pack('<3I', 46, 89, 48)
        header = struct.pack('<IHBBHH11I', 84, 0xF1E0, 8, 8, 0, 8,
                             72, 84, 84, 4180, 0xFFFFFFFF, 56, 64, 64, 64, 64, 64)
        binary.write_bytes(header + struct.pack('<II', 0, 66) + b'\x1f\0Score\0' + code)
        return binary

    def run_quietly(self, options):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(options)

    def test_optional_default_include_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.make_image(root)
            with patch('amx_decompiler.cli.DEFAULT_INCLUDES', root / 'absent'):
                self.assertEqual(self.run_quietly([str(binary), '--inspect']), 0)
                self.assertEqual(self.run_quietly([str(binary)]), 0)
                self.assertEqual(self.run_quietly([str(binary), '-I', str(root / 'typo')]), 1)

    def test_timeout_must_be_finite_and_positive(self):
        for value in ('nan', 'inf', '-inf', '0', '-1'):
            with self.subTest(value=value), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(['input.amx', '--timeout=' + value])
            self.assertEqual(error.exception.code, 2)

    def test_output_and_report_failures_are_reported_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            blocker = root / 'file'
            blocker.write_bytes(b'preserve')
            self.assertEqual(self.run_quietly([str(root / 'missing.amx'), '-o', str(blocker / 'out.pwn')]), 1)
            output = root / 'out.pwn'
            output.with_suffix('.pwn.json').mkdir()
            self.assertEqual(self.run_quietly([str(root / 'missing.amx'), '-o', str(output)]), 1)
            self.assertEqual(blocker.read_bytes(), b'preserve')

    def test_hardlink_output_cannot_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.make_image(root)
            original = binary.read_bytes()
            output = root / 'recovered.pwn'
            output.hardlink_to(binary)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main([str(binary), '-o', str(output)])
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(binary.read_bytes(), original)

    def test_generated_files_cannot_alias_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.make_image(root)
            output = root / 'recovered.pwn'
            output.write_bytes(b'preserve')
            output.with_suffix('.runtime.inc').hardlink_to(output)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main([str(binary), '-o', str(output)])
            self.assertEqual(output.read_bytes(), b'preserve')

    def test_stale_binary_is_not_fresh_compiler_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = self.make_image(root)
            output = root / 'recovered.pwn'
            output.with_suffix('.rebuilt.amx').write_bytes(binary.read_bytes())
            with patch('amx_decompiler.cli.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='', stderr='')):
                self.assertEqual(self.run_quietly([str(binary), '-o', str(output), '-I', str(root), '--compiler', 'unused']), 3)
            report = json.loads(output.with_suffix('.pwn.json').read_text())
            self.assertFalse(report['compilation']['success'])
            self.assertIsNone(report['rebuild_byte_identical'])

    def test_compare_complete_binary_including_tail_and_size(self):
        original = b'x' * 65536 + b'debug metadata'
        variants = (original, original[:-1] + b'!', original[:-1],
                    original + b'!', b'y' + original[1:])
        with tempfile.TemporaryDirectory() as directory:
            before, after = Path(directory) / 'before.amx', Path(directory) / 'after.amx'
            before.write_bytes(original)
            for content in variants:
                with self.subTest(length=len(content), content=content[-1:]):
                    after.write_bytes(content)
                    comparison = compare_binary_files(before, after)
                    self.assertEqual(comparison['byte_identical'], content == original)
                    self.assertEqual(comparison['original_sha256'], hashlib.sha256(original).hexdigest())
                    self.assertEqual(comparison['rebuilt_sha256'], hashlib.sha256(content).hexdigest())
                    self.assertEqual(comparison['original_bytes'], len(original))
                    self.assertEqual(comparison['rebuilt_bytes'], len(content))
                    expected = next((i for i, (a, b) in enumerate(zip(original, content)) if a != b),
                                    min(len(original), len(content)) if len(original) != len(content) else None)
                    self.assertEqual(comparison['first_difference_offset'], expected)

    def test_exact_rebuild_requires_compilation(self):
        for options in ([], ['--compiler', 'pawncc', '--inspect']):
            with self.subTest(options=options), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(['input.amx', '--require-byte-identical', *options])
            self.assertEqual(error.exception.code, 2)

    @unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler')
    def test_exact_rebuild_gate_and_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary, output = root / 'input.pwn', root / 'input.amx', root / 'recovered.pwn'
            source.write_text('''forward Score(value);
public Score(value) { return value * 2 + 7; }
''')
            compile_pawn(source, binary, '-d0', '-O2', '-C-')
            original = binary.read_bytes()
            options = [str(binary), '-o', str(output), '-I', str(root), '--compiler', str(COMPILER)]
            for strict, expected in ((False, 0), (True, 4)):
                with self.subTest(strict=strict), redirect_stdout(io.StringIO()):
                    self.assertEqual(main(options + (['--require-byte-identical'] if strict else [])), expected)
                report = json.loads(output.with_suffix('.pwn.json').read_text())
                self.assertTrue(report['compilation']['success'])
                self.assertFalse(report['rebuild_byte_identical'])
                self.assertEqual(report['status'], 'byte_mismatch' if strict else 'emitted')
                self.assertEqual(binary.read_bytes(), original)

            def copy_original(command, **kwargs):
                target = next(arg[2:] for arg in command if arg.startswith('-o'))
                Path(target).write_bytes(original)
                return SimpleNamespace(returncode=0, stdout='', stderr='')

            with patch('amx_decompiler.cli.subprocess.run', side_effect=copy_original), redirect_stdout(io.StringIO()):
                self.assertEqual(main(options + ['--require-byte-identical']), 0)
            report = json.loads(output.with_suffix('.pwn.json').read_text())
            self.assertTrue(report['rebuild_byte_identical'])
            self.assertIsNone(report['binary_comparison']['first_difference_offset'])

    def test_generated_artifact_cannot_overwrite_input(self):
        for suffix in ('.pawn.json', '.runtime.inc', '.rebuilt.amx'):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / ('source' + suffix)
                source.write_bytes(b'original input must survive even a parse failure')
                output = Path(directory) / 'source.pawn'
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main([str(source), '-o', str(output), '--compiler', 'unused-compiler'])
                self.assertEqual(error.exception.code, 2)
                self.assertEqual(source.read_bytes(), b'original input must survive even a parse failure')
                self.assertFalse(output.exists())
