"""Compile the user-facing test.pwn, recover it, and compare its execution."""
import tempfile
import unittest
from pathlib import Path

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import load_debug
from amx_decompiler.dependencies import include_plan
from amx_decompiler.includes import scan_includes
from amx_decompiler.recovery import RecoveryEmitter
from amx_vm import VM, VMFault
from test_roundtrip import ROOT, COMPILER, compile_pawn, Mocks


class SampleMocks(Mocks):
    def __init__(self, seed):
        super().__init__()
        self.random = seed

    def __call__(self, vm, name, args):
        if name == 'SetTimerEx':
            self.calls.append((name, vm.string(args[0]), args[1], args[2], vm.string(args[3]),
                               tuple(vm.read(pointer) for pointer in args[4:])))
            return 123
        return super().__call__(vm, name, args)


@unittest.skipUnless(COMPILER.is_file() and (ROOT / 'include' / 'open.mp.inc').is_file(),
                     'sample needs a Pawn compiler and matching open.mp includes')
class SampleRoundTripTests(unittest.TestCase):
    def test_sample_source_debug_and_stripped(self):
        index = scan_includes([ROOT / 'include'])
        for debug, optimization in ((0, 2), (2, 1), (3, 0)):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                binary = directory / 'sample.amx'
                compile_pawn(ROOT / 'test.pwn', binary, f'-d{debug}', f'-O{optimization}', '-i' + str(ROOT / 'include'))
                amx = load_amx(binary)
                program = analyze(amx, load_debug(amx.debug_bytes, len(amx.code)), index)
                self.assertFalse(program.unsupported, program.unsupported)
                emitter = RecoveryEmitter(program, include_plan(amx, index))
                main, support = emitter.emit_project('recovered.runtime.inc')
                source = directory / 'recovered.pwn'
                source.write_text(main)
                source.with_suffix('.runtime.inc').write_text(support)
                compile_pawn(source, source.with_suffix('.amx'), '-C-', '-i' + str(ROOT / 'include'))
                rebuilt = load_amx(source.with_suffix('.amx'))
                self.assertEqual(rebuilt.data[:len(amx.data)], amx.data)
                self.assertEqual(rebuilt.pubvars, amx.pubvars)
                self.assertEqual(set(rebuilt.publics.values()), set(amx.publics.values()))
                self.assertEqual(emitter.coverage['explicit_fallback_functions'], 0)
                self.assertIn('#include <open.mp>', main)
                self.assertIn('0x400000 + random(100)', main)
                self.assertIn('0x500000 - random(100)', main)
                self.assertIn('0x33AAFFFF', main)
                if debug:
                    self.assertEqual(program.debug.functions[program.functions[0].start].name, 'RunClientCheck')
                    self.assertIn('SendClientCheck(subject, action, address, offset, size)', main)
                    self.assertIn('public DelayedCheck(subject)', main)
                    self.assertIn('gPlayerScores', support)
                    random_check = main.split('stock RandomClientCheck(subject)\n', 1)[1].split('\n}\n', 1)[0]
                    self.assertIn('new address;', random_check)
                    self.assertIn('if (random(2))', random_check)
                    self.assertIn('RunClientCheck(subject, 5, address, 0, 2)', random_check)
                    self.assertNotIn('address_2', random_check)
                else:
                    self.assertIn('SendClientCheck(playerid, type, memoryAddress, memoryOffset, byteCount)', main)
                    self.assertIn('public DelayedCheck(playerid)', main)
                scenarios = [('OnGameModeInit', [])]
                for player in (0, 2, 17, 999):
                    scenarios.extend([('OnPlayerConnect', [player]),
                                      ('OnClientCheckResponse', [player, 5, 0x400000, 3]),
                                      ('OnClientCheckResponse', [player, 2, 0, 10]),
                                      ('DelayedCheck', [player]), ('OnPlayerDisconnect', [player, 1])])
                scenarios += [('SampleControl', [limit, mode]) for limit in (0, 1, 2, 3, 7, 15) for mode in (0, 1, 2, 3)]
                scenarios += [('SampleArrays', [row, column]) for row in range(3) for column in range(4)]
                scenarios += [(callback, [value]) for callback in ('SampleMutation', 'SampleSnapshot') for value in (-3, 0, 1, 17)]
                scenarios += [('SamplePacked', [i]) for i in range(4)]
                for seed in (0, 1):
                    left, right = SampleMocks(seed), SampleMocks(seed)
                    original, recovered = VM(amx, left), VM(rebuilt, right)
                    for callback, args in scenarios:
                        with self.subTest(debug=debug, seed=seed, callback=callback, args=args):
                            self.assertEqual(original.invoke(callback, args), recovered.invoke(callback, args))
                            self.assertEqual(left.calls, right.calls)
                            self.assertEqual(original.memory[:len(amx.data)], recovered.memory[:len(amx.data)])
                    for mode in (0, 1, 2, 0):
                        with self.subTest(debug=debug, seed=seed, fault_mode=mode):
                            calls_before = len(left.calls)
                            if mode == 0:
                                self.assertEqual(original.invoke('SampleFault', [mode]),
                                                 recovered.invoke('SampleFault', [mode]))
                            else:
                                for vm in (original, recovered):
                                    with self.assertRaises(VMFault) as error:
                                        vm.invoke('SampleFault', [mode])
                                    self.assertEqual(error.exception.code, 5)
                                self.assertEqual(len(left.calls), calls_before + 1)
                                self.assertEqual(left.calls[-1], ('print', ['before memory fault']))
                            self.assertEqual(left.calls, right.calls)
                            self.assertEqual(original.memory[:len(amx.data)], recovered.memory[:len(amx.data)])
                for image in (amx, rebuilt):
                    with self.assertRaises(VMFault) as error:
                        VM(image).invoke('WasteDeAMXersTime')
                    self.assertEqual(error.exception.code, 5)


if __name__ == '__main__':
    unittest.main()
