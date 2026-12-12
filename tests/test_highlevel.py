import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import load_debug
from amx_decompiler.includes import scan_includes, parse_declarations
from amx_decompiler.recovery import RecoveryEmitter
from amx_decompiler.dependencies import include_plan
from amx_decompiler.libraries import match_libraries
from amx_vm import VM, VMFault
from test_roundtrip import ROOT, COMPILER, compile_pawn, Mocks
from test_inputs import image


class NamingMocks:
    def __init__(self):
        self.calls = []

    def __call__(self, vm, name, args):
        if name == 'Mutate':
            before = vm.read(args[0])
            self.calls.append((name, before))
            vm.write(args[0], before + 7)
            return before + 7
        self.calls.append((name, tuple(args)))
        if name == 'Pair': return args[0] * 1000 + args[1]
        if name == 'SendClientCheck': return sum(args)
        return args[0] + 3


@unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler')
class ReadableRoundTripTests(unittest.TestCase):
    def test_library_bodies_are_replaced_by_include(self):
        roots = [ROOT / 'tests' / 'fixtures' / 'includes']
        source_text = '#include <recovery_math>\nforward Calculate(value);\npublic Calculate(value) { new x = value; return Blend(value) + Update(x) + x; }\n'
        for debug in (0, 2):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                source, binary = directory / 'original.pwn', directory / 'original.amx'
                source.write_text(source_text)
                compile_pawn(source, binary, f'-d{debug}', '-O2', '-i' + str(roots[0]))
                amx = load_amx(binary)
                index = scan_includes(roots)
                program = analyze(amx, load_debug(amx.debug_bytes, len(amx.code)), index)
                plan = include_plan(amx, index, ['recovery_math'])
                matches = match_libraries(program, plan, COMPILER, directory / 'cache')
                self.assertEqual(len(matches.replacements), 2, matches.report())
                if debug == 0:
                    # Failed/interrupted compiler probes may leave a binary
                    # behind. A stale cache must not abort source recovery.
                    next((directory / 'cache').glob('*.amx')).write_bytes(b'partial compiler output')
                    matches = match_libraries(program, plan, COMPILER, directory / 'cache')
                    self.assertEqual(len(matches.replacements), 2, matches.report())
                    self.assertTrue(any('invalid cached probe' in s for s in matches.diagnostics))
                    # A valid header with an unknown code instruction is also
                    # unusable evidence and must trigger a fresh compiler run.
                    cache_file = next((directory / 'cache').glob('*.amx'))
                    cache_file.write_bytes(image(code=(0,), publics=()))
                    matches = match_libraries(program, plan, COMPILER, directory / 'cache')
                    self.assertEqual(len(matches.replacements), 2, matches.report())
                    cache_file.write_bytes(b'invalid probe')
                    with patch('amx_decompiler.libraries.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout='', stderr='')):
                        matches = match_libraries(program, plan, COMPILER, directory / 'cache')
                    self.assertFalse(any('unusable compiler probe' in s for s in matches.diagnostics))
                    self.assertTrue(any('did not compile' in s for s in matches.diagnostics))
                emitter = RecoveryEmitter(program, plan, matches)
                main, support = emitter.emit_project('recovered.runtime.inc')
                self.assertIn('#include <recovery_math>', main)
                self.assertNotIn('stock Blend(', main + support)
                self.assertNotIn('stock Update(', main + support)
                source, binary = directory / 'recovered.pwn', directory / 'recovered.amx'
                source.write_text(main)
                source.with_suffix('.runtime.inc').write_text(support)
                compile_pawn(source, binary, '-C-', '-i' + str(roots[0]))
                rebuilt = load_amx(binary)
                for value in (-10, -1, 0, 1, 15):
                    self.assertEqual(VM(amx).invoke('Calculate', [value]), VM(rebuilt).invoke('Calculate', [value]))

    def recover(self, amx, includes, directory):
        program = analyze(amx, load_debug(amx.debug_bytes, len(amx.code)), includes)
        emitter = RecoveryEmitter(program, include_plan(amx, includes))
        source = Path(directory) / 'readable.pwn'
        binary = source.with_suffix('.amx')
        main, runtime = emitter.emit_project('readable.runtime.inc')
        source.write_text(main, encoding='utf-8')
        source.with_suffix('.runtime.inc').write_text(runtime, encoding='utf-8')
        compile_pawn(source, binary, '-C-', *['-i' + str(root) for root in includes.roots])
        compiled = load_amx(binary)
        self.assertEqual(compiled.data[:len(amx.data)], amx.data)
        self.assertEqual(compiled.pubvars, amx.pubvars)
        self.assertEqual(set(compiled.publics.values()), set(amx.publics.values()))
        return compiled, emitter

    def test_names_follow_api_values_without_changing_captured_arguments(self):
        fixture = ROOT / 'tests' / 'fixtures' / 'naming.pwn'
        # Only one callback is provided by a header. All other stripped
        # function parameter names must come from the AMX's actual value flow.
        includes = parse_declarations(fixture.read_text().split('stock CheckWrapper')[0] +
                                      '\nforward Known(playerid, retndata);', 'naming.inc')
        native_names = [p.name for p in includes.natives['SendClientCheck'].parameters]
        for debug, optimization in [(0, 2), (2, 1), (3, 0)]:
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / 'original.amx'
                compile_pawn(fixture, binary, f'-d{debug}', f'-O{optimization}')
                amx = load_amx(binary)
                compiled, emitter = self.recover(amx, includes, directory)
                self.assertEqual(emitter.coverage['explicit_fallback_functions'], 0)
                main = (Path(directory) / 'readable.pwn').read_text()
                functions = emitter.p.functions
                if debug:
                    wrapper = next(f for f in functions if f.name == 'CheckWrapper')
                    self.assertEqual([p.name for p in wrapper.parameters], ['subject', 'mode', 'location', 'skip', 'count'])
                    self.assertIn('SendClientCheck(subject, mode, location, skip, count)', main)
                    self.assertIn('firstResult = PlayerProbe(first)', main)
                    self.assertIn('AdjustedWrapper(subject, location, offset)', main)
                else:
                    self.assertIn('SendClientCheck(playerid, type, memoryAddress, memoryOffset, byteCount)', main)
                    entry = next(f for f in functions if f.name == 'Entry')
                    self.assertEqual(entry.parameters[0].name, 'playerid')
                    self.assertIn('(playerid, playerid_2)', main)
                    self.assertTrue(any(set(c['candidates']) == {'playerid', 'vehicleid'}
                                        for c in emitter.name_recovery['conflicts']))
                    self.assertIn('function_00000034(playerid, memoryAddress, arg2)', main)
                known = next(f for f in functions if f.name == 'Known')
                self.assertEqual([p.name for p in known.parameters], ['playerid', 'retndata'])
                # Emitting one program must not mutate the shared include index.
                self.assertEqual([p.name for p in includes.natives['SendClientCheck'].parameters], native_names)
                self.assertEqual([p.name for p in includes.callbacks['Known'].parameters], ['playerid', 'retndata'])
                for value in (-3, 0, 1, 2, 17, 999):
                    scenarios = [('Entry', [value]), ('AdjustedEntry', [value, value + 40]),
                                 ('Collision', [value, value + 10]),
                                 ('Ambiguous', [value]), ('Known', [value, value + 20]),
                                 ('Mutation', [value]), ('LocalMutation', [value])]
                    for callback, args in scenarios:
                        with self.subTest(debug=debug, callback=callback, args=args):
                            left, right = NamingMocks(), NamingMocks()
                            original, rebuilt = VM(amx, left), VM(compiled, right)
                            self.assertEqual(original.invoke(callback, args), rebuilt.invoke(callback, args))
                            self.assertEqual(left.calls, right.calls)
                            self.assertEqual(original.memory[:len(amx.data)], rebuilt.memory[:len(amx.data)])

    def test_address_and_colour_literals_follow_api_roles(self):
        fixture = ROOT / 'tests' / 'fixtures' / 'literals.pwn'
        includes = parse_declarations(fixture.read_text(), 'literals.pwn')
        for debug, optimization in ((0, 2), (2, 1), (3, 0)):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / 'original.amx'
                compile_pawn(fixture, binary, f'-d{debug}', f'-O{optimization}')
                amx = load_amx(binary)
                compiled, emitter = self.recover(amx, includes, directory)
                self.assertEqual(emitter.coverage['explicit_fallback_functions'], 0)
                main = (Path(directory) / 'readable.pwn').read_text()
                for literal in ('0x400000', '0x500000', '0xF0400000', '0xF0000000', '0x33AAFFFF', '0xFF000000'):
                    self.assertIn(literal, main)
                self.assertIn('0x400000 + CounterProbe(100)', main)
                self.assertIn('0x500000 - CounterProbe(100)', main)
                self.assertIn('CounterProbe(4194304)', main)
                for value in (-3, 0, 1, 17, 999):
                    scenarios = [(name, [value]) for name in ('DirectLiteral', 'SnapshotBarrier', 'AliasSnapshot')]
                    scenarios += [(name, [value, side]) for name in ('AddressLiteral', 'PhiLiteral', 'BranchSnapshot') for side in (0, 1)]
                    scenarios += [('ColourLiteral', [side]) for side in (0, 1)]
                    for callback, args in scenarios:
                        with self.subTest(debug=debug, callback=callback, args=args):
                            left, right = NamingMocks(), NamingMocks()
                            original, rebuilt = VM(amx, left), VM(compiled, right)
                            self.assertEqual(original.invoke(callback, args), rebuilt.invoke(callback, args))
                            self.assertEqual(left.calls, right.calls)
                            self.assertEqual(original.memory[:len(amx.data)], rebuilt.memory[:len(amx.data)])

    def test_readable_debug_and_stripped_expressions(self):
        fixture = ROOT / 'tests' / 'fixtures' / 'readable.pwn'
        includes = parse_declarations(fixture.read_text(), 'readable.pwn')
        for debug, optimization in [(0, 2), (2, 1), (3, 0)]:
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / 'fixture.amx'
                compile_pawn(fixture, binary, f'-d{debug}', f'-O{optimization}')
                amx = load_amx(binary)
                compiled, emitter = self.recover(amx, includes, directory)
                self.assertGreaterEqual(emitter.coverage['readable_functions'], 13)
                scenarios = [('Arithmetic', args) for args in ([15, 4], [-15, 4], [7, -3])]
                for count in (0, 1, 2, 3, 9, 20):
                    scenarios += [(name, [count]) for name in ('Branch', 'Nested', 'DoWhile', 'SwitchLoop')]
                scenarios += [('Diamond', [a, b]) for a in (0, 1, 2) for b in (0, 1, 2)]
                scenarios += [('Shift', [v, n]) for v in (0, -1, 0x80000000, 123456) for n in (0, 1, 4, 31)]
                scenarios += [('NativeAndRefs', [42]), ('Defaults', []), ('Floats', []), ('Packed', [])]
                scenarios += [('EvaluationOrder', [v]) for v in (1, 4, -3)]
                left, right = Mocks(), Mocks()
                original, rebuilt = VM(amx, left), VM(compiled, right)
                for callback, args in scenarios:
                    with self.subTest(debug=debug, callback=callback, arguments=args):
                        self.assertEqual(original.invoke(callback, args), rebuilt.invoke(callback, args))
                        self.assertEqual(left.calls, right.calls)
                        self.assertEqual(original.memory[:len(amx.data)], rebuilt.memory[:len(amx.data)])
                for candidate in (amx, compiled):
                    with self.assertRaises(VMFault) as error:
                        VM(candidate).invoke('WasteDeAMXersTime')
                    self.assertEqual(error.exception.code, 5)


if __name__ == '__main__':
    unittest.main()
