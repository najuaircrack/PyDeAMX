import struct
import tempfile
import unittest
from pathlib import Path

from amx_decompiler.amx import load_amx
from amx_decompiler.opcodes import AMXError, decode
from amx_decompiler.includes import parse_declarations
from amx_decompiler.debug import load_debug
from amx_decompiler.analysis import analyze

class CoreTests(unittest.TestCase):
    def test_case_table_is_not_scanned_as_instructions(self):
        code = struct.pack('<8I', 130, 2, 28, 46, 28, 137, 28, 48)
        instructions = decode(code)
        self.assertEqual(list(instructions), [0, 28])
        self.assertEqual(instructions[0].size, 28)

    def test_malformed_instruction_fails_closed(self):
        for cells in [(130, 0xFFFFFFFF), (11,), (0xFFFF,)]:
            with self.assertRaises(AMXError):
                decode(struct.pack('<' + 'I' * len(cells), *cells))

    def test_comment_lexer_and_reference_shapes(self):
        index = parse_declarations('''
            // native NotReal();
            native Send(const format[] = "https://test/a,b/*x*/", {Float, _}:...);
            forward Float:Callback(&PlayerText:item, Float:matrix[][3], bool:ok = true);
        ''', 'fixture.inc')
        self.assertNotIn('NotReal', index.natives)
        self.assertEqual(index.natives['Send'].parameters[0].default, '"https://test/a,b/*x*/"')
        self.assertTrue(index.natives['Send'].variadic)
        callback = index.callbacks['Callback']
        self.assertTrue(callback.parameters[0].reference)
        self.assertEqual(callback.parameters[0].tag, 'PlayerText')
        self.assertEqual(callback.parameters[1].dimensions, ['', '3'])

    def test_numeric_native_return_tag_is_indexed(self):
        index = parse_declarations(
            'native [3]amx_encode_value_public_name(const function[], AnyTag:value);',
            'PawnPlus.inc',
        )
        self.assertIn('amx_encode_value_public_name', index.natives)
        self.assertEqual(index.natives['amx_encode_value_public_name'].parameters[0].dimensions, [''])

    def test_chain_forward_is_indexed_as_generated_callback(self):
        index = parse_declarations(
            'CHAIN_FORWARD:Iter_OnVehicleStreamIn(vehicleid, forplayerid) = 1;',
            'YSI_Data/y_foreach/y_foreach_iterators.inc',
        )
        callback = index.callbacks['Iter_OnVehicleStreamIn']
        self.assertTrue(callback.generated)
        self.assertEqual([p.name for p in callback.parameters], ['vehicleid', 'forplayerid'])

    def test_short_header_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.amx'
            path.write_bytes(b'\0' * 40)
            with self.assertRaisesRegex(AMXError, 'truncated'):
                load_amx(path)

    def test_wrapped_debug_line_count(self):
        lines = b''.join(struct.pack('<II', 0, i) for i in range(65536))
        symbol = struct.pack('<iHIIBBH', 0, 0, 0, 4, 9, 0, 0) + b'Example\0'
        size = 22 + len(lines) + len(symbol)
        header = struct.pack('<IHBB7H', size, 0xF1EF, 8, 8, 0, 0, 0, 1, 0, 0, 0)
        dbg = load_debug(header + lines + symbol, 4)
        self.assertIsNone(dbg.warning)
        self.assertEqual(len(dbg.lines), 65536)
        self.assertEqual(dbg.functions[0].name, 'Example')

    def test_debug_function_uses_specific_scope_in_either_table_order(self):
        def symbol(name, start, end):
            return struct.pack('<iHIIBBH', start, 0, start, end, 9, 0, 0) + name + b'\0'

        records = [symbol(b'@timer', 8, 128), symbol(b'RunClientCheck', 8, 64),
                   symbol(b'@RealPublic', 64, 128), symbol(b'OutsideImage', 132, 160)]
        for ordered in (records, records[::-1]):
            with self.subTest(reversed=ordered != records):
                symbols = b''.join(ordered)
                header = struct.pack('<IHBB7H', 22 + len(symbols), 0xF1EF, 8, 8, 0,
                                     0, 0, len(records), 0, 0, 0)
                dbg = load_debug(header + symbols, 128)
                self.assertIsNone(dbg.warning)
                self.assertEqual({a: s.name for a, s in dbg.functions.items()},
                                 {8: 'RunClientCheck', 64: '@RealPublic'})


if __name__ == '__main__':
    unittest.main()
