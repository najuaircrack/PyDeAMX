import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import DebugInfo
from amx_decompiler.includes import IncludeIndex, parse_declarations, scan_includes
from amx_decompiler.dependencies import include_plan
from amx_decompiler.opcodes import AMXError


def image(code=(46, 89, 48), publics=((0, 'Example'),), pubvars=(), data=b''):
    names = bytearray(b'\x1f\0')
    tables = bytearray()
    name_start = 56 + 8 * (len(publics) + len(pubvars))
    for address, name in (*publics, *pubvars):
        tables.extend(struct.pack('<II', address, name_start + len(names)))
        names.extend(name.encode('latin1') + b'\0')
    prefix = tables + names
    prefix.extend(bytes((-len(prefix)) % 4))
    cod = 56 + len(prefix)
    code_bytes = struct.pack('<' + 'I' * len(code), *code)
    dat = cod + len(code_bytes)
    end = dat + len(data)
    natives = 56 + 8 * len(publics)
    header = struct.pack('<IHBBHH11I', end, 0xF1E0, 8, 8, 0, 8,
                         cod, dat, end, end + 4096, 0xFFFFFFFF,
                         56, natives, natives, natives, name_start, name_start)
    return header + prefix + code_bytes + data


class InputValidationTests(unittest.TestCase):
    def load(self, raw, **options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.amx'
            path.write_bytes(raw)
            return load_amx(path, **options)

    def test_read_is_bounded_even_if_file_changes(self):
        class GrowingFile(io.BytesIO):
            def read(self, size=-1):
                self.assert_bounded(size)
                return super().read(size)

            def assert_bounded(self, size):
                if not 0 < size <= 65:
                    raise AssertionError(f'unbounded read: {size}')

        with patch.object(Path, 'stat', return_value=SimpleNamespace(st_size=0)), \
                patch.object(Path, 'open', return_value=GrowingFile(b'x' * 100)), \
                self.assertRaisesRegex(AMXError, 'resource limit'):
            load_amx('changing.amx', max_bytes=64)

    def test_duplicate_public_entries_are_not_silently_dropped(self):
        for entries in (((0, 'First'), (0, 'Second')), ((0, 'Same'), (4, 'Same'))):
            with self.subTest(entries=entries), self.assertRaisesRegex(AMXError, 'duplicate public'):
                self.load(image(publics=entries))

    def test_invalid_entry_point_is_rejected_by_reader(self):
        raw = bytearray(image())
        struct.pack_into('<I', raw, 28, 2)
        with self.assertRaisesRegex(AMXError, 'entry point'):
            self.load(raw)

    def test_no_function_entries_has_domain_error(self):
        amx = self.load(image(code=(51, 0), publics=()))
        with self.assertRaisesRegex(AMXError, 'function entr'):
            analyze(amx, DebugInfo(), IncludeIndex())

    def test_include_declarations_ignore_strings(self):
        index = parse_declarations('''
            new text[] = "native Phantom(&value); CHAIN_FORWARD:Fake(x) = 1;";
            native Real(const text[] = "forward Hidden();");
        ''')
        self.assertEqual(set(index.natives), {'Real'})
        self.assertFalse(index.callbacks)

    def test_ellipsis_in_default_is_not_a_variadic_argument(self):
        index = parse_declarations('native Echo(const text[] = "...");')
        proto = index.natives['Echo']
        self.assertFalse(proto.variadic)
        self.assertEqual(len(proto.parameters), 1)
        self.assertTrue(proto.parameters[0].pointer)
        self.assertEqual(proto.parameters[0].default, '"..."')

    def test_unknown_parameter_shape_does_not_shrink_abi(self):
        index = parse_declarations('native Unsafe(first, UNKNOWN(&second), third);')
        self.assertNotIn('Unsafe', index.natives)

    def test_public_include_values_ignore_strings_and_accept_decimal_padding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / 'contract.inc'
            include.write_text('new text[] = "public Marker = 99;";\npublic Marker = 012;\n')
            amx = self.load(image(publics=(), pubvars=((0, 'Marker'),), data=struct.pack('<I', 12)))
            plan = include_plan(amx, scan_includes([root]), ['contract'])
            self.assertEqual(plan.public_variables, {0: 'Marker'})
            include.write_text('new text[] = "public Marker = 99;";\n')
            plan = include_plan(amx, scan_includes([root]), ['contract'])
            self.assertFalse(plan.public_variables)


if __name__ == '__main__':
    unittest.main()
