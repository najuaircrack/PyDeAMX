import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import struct
import shutil
import sys

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import load_debug
from amx_decompiler.includes import parse_declarations
from amx_decompiler.pawn import PawnEmitter
from amx_decompiler.readable import expression_notes
from amx_vm import VM, VMFault

ROOT = Path(__file__).resolve().parents[1]
COMPILER = Path(os.environ.get('PAWNCC') or shutil.which('pawncc') or str(ROOT / 'qawno' / ('pawncc.exe' if sys.platform == 'win32' else 'pawncc')))


def compile_pawn(source, binary, *options):
    result = subprocess.run([str(COMPILER), str(source), '-o' + str(binary), *options], capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)


class Mocks:
    def __init__(self):
        self.calls = []
        self.random = 0

    def __call__(self, vm, name, args):
        if name == 'random':
            self.random += 1
            return self.random % args[0]
        if name == 'Probe':
            self.calls.append((name, vm.string(args[0]), tuple(vm.read(x) for x in args[2:])))
            vm.write(args[1], 17)
            return 23
        if name == 'DefaultProbe':
            self.calls.append((name, args[0], vm.string(args[1])))
            return args[0]
        if name == 'AddFloat':
            values = [struct.unpack('<f', struct.pack('<I', n))[0] for n in args]
            self.calls.append((name, values))
            return struct.unpack('<I', struct.pack('<f', sum(values)))[0]
        if name in ('print', 'printf'):
            normalized = [vm.string(args[0])]
            if name == 'printf': normalized += [vm.string(x) for x in args[1:]]
            self.calls.append((name, normalized))
            return 1
        if name in ('SetSVarInt', 'GetSVarInt', 'DeleteSVar'):
            self.calls.append((name, vm.string(args[0]), *args[1:]))
            return 1 if name != 'GetSVarInt' else 0
        if name == 'SendClientMessage':
            self.calls.append((name, *args[:2], vm.string(args[2])))
            return 1
        if name == 'CallRemoteFunction':
            self.calls.append((name, vm.string(args[0]), vm.string(args[1]), *[vm.read(x) for x in args[2:]]))
            return 1
        if name == 'GetPlayerVersion':
            for i, c in enumerate(b'0.3.7-R2\0'): vm.write(args[1] + 4 * i, c)
            return 1
        if name == 'strcmp':
            a, b = vm.string(args[0]), vm.string(args[1])
            if len(args) >= 3 and args[2]: a, b = a.lower(), b.lower()
            return (a > b) - (a < b)
        if name == 'IsPlayerNPC': return 0
        if name in ('IsPlayerConnected', 'IsPlayerUsingOmp'): return 1
        if name == 'GetPlayerState': return 2
        if name == 'GetPlayerVehicleID': return 10
        if name == 'GetVehicleModel': return 411
        self.calls.append((name, tuple(args)))
        return 1


@unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler for round-trip tests')
class RoundTripTests(unittest.TestCase):
    def test_compiler_fixtures_debug_and_stripped(self):
        fixture = '''
#pragma rational Float
native Probe(const text[], &result, ...);
native DefaultProbe(value = 5, const text[] = "");
native Float:AddFloat(Float:a, Float:b);
new values[4] = {4, 8, 12, 16};
forward Arithmetic(a, b);
public Arithmetic(a, b) { return (a - b) * 3 + (a / b); }
forward Branch(value);
public Branch(value) {
    new sum;
    for (new i = 0; i < value; ++i) sum += values[i % 4];
    switch (value) { case 0, 2: return sum + 10; case 3: return sum + 20; }
    return sum;
}
forward NativeAndRefs(value);
public NativeAndRefs(value) {
    new result;
    new status = Probe("https://test/a,b", result, value);
    return status + result;
}
forward Defaults();
public Defaults() { DefaultProbe(); return DefaultProbe(9, "again"); }
forward Floats();
public Floats() { return _:AddFloat(1.25, -2.5); }
forward Packed();
public Packed() { new text[4] = !"ABCD"; text{1} = 'Z'; return text{1} + text{2}; }
forward WasteDeAMXersTime();
public WasteDeAMXersTime() {
    new b;
    #emit load.pri b
    #emit stor.pri b
}
'''
        for debug, optimization in [(0, 2), (2, 1), (3, 0)]:
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                temp = Path(directory)
                source = temp / 'fixture.pwn'
                binary = temp / 'fixture.amx'
                source.write_text(fixture)
                compile_pawn(source, binary, f'-d{debug}', f'-O{optimization}')
                amx = load_amx(binary)
                dbg = load_debug(amx.debug_bytes, len(amx.code))
                self.assertEqual(bool(dbg.functions), bool(debug))
                index = parse_declarations(fixture, 'fixture.pwn')
                program = analyze(amx, dbg, index)
                self.assertFalse(program.unsupported)
                notes = expression_notes(program, next(f for f in program.functions if f.name == 'NativeAndRefs'))
                self.assertTrue(any('Probe("https://test/a,b"' in value for value in notes.values()))
                recovered = temp / 'recovered.pwn'
                rebuilt = temp / 'rebuilt.amx'
                recovered.write_text(PawnEmitter(program).emit())
                compile_pawn(recovered, rebuilt, '-C-')
                compiled = load_amx(rebuilt)
                self.assertEqual(compiled.data[:len(amx.data)], amx.data)
                self.assertEqual(set(compiled.publics.values()), set(amx.publics.values()))
                for name, arguments in [('Arithmetic', [15, 4]), ('Arithmetic', [0xFFFFFFF1, 4]),
                                        ('Arithmetic', [7, 0xFFFFFFFD]), ('Branch', [0]), ('Branch', [2]),
                                        ('Branch', [3]), ('Branch', [9]), ('NativeAndRefs', [42]),
                                        ('Defaults', []), ('Floats', []), ('Packed', [])]:
                    original_mocks, recovered_mocks = Mocks(), Mocks()
                    original = VM(amx, original_mocks)
                    recovered_vm = VM(compiled, recovered_mocks)
                    self.assertEqual(original.invoke(name, arguments), recovered_vm.invoke(name, arguments), (name, arguments))
                    self.assertEqual(original_mocks.calls, recovered_mocks.calls, (name, arguments))
                for candidate in (amx, compiled):
                    with self.assertRaises(VMFault) as error:
                        VM(candidate).invoke('WasteDeAMXersTime')
                    self.assertEqual(error.exception.code, 5)


if __name__ == '__main__':
    unittest.main()
