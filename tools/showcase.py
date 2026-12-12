"""Reproduce the public AMX -> Pawn -> AMX example with a real compiler."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

from amx_decompiler.amx import load_amx
from amx_decompiler.cli import main as recover
from amx_vm import VM
from test_roundtrip import Mocks
from showcase_svg import render_comparison


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--write-docs', action='store_true', help='refresh the checked-in recovery example')
    args = parser.parse_args(argv)
    compiler = args.compiler.resolve()
    destination = ROOT / '.work' / 'showcase'
    destination.mkdir(parents=True, exist_ok=True)
    fixture = ROOT / 'tests' / 'fixtures' / 'showcase.pwn'
    includes = fixture.parent / 'includes'
    original = destination / 'showcase.amx'
    output = destination / 'showcase.pwn'
    command = [str(compiler), str(fixture), '-o' + str(original), '-i' + str(includes), '-d0', '-O2', '-C-']
    compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if compiled.returncode:
        print(compiled.stdout + compiled.stderr, file=sys.stderr)
        return 1
    transcript = io.StringIO()
    with redirect_stdout(transcript):
        code = recover([str(original), '-o', str(output), '-I', str(includes),
                        '--library', 'showcase', '--compiler', str(compiler)])
    (destination / 'recovery.log').write_text(transcript.getvalue(), encoding='utf-8')
    if code:
        print(transcript.getvalue(), file=sys.stderr)
        return code
    report = json.loads(output.with_suffix('.pwn.json').read_text(encoding='utf-8'))
    before = load_amx(original)
    after = load_amx(output.with_suffix('.rebuilt.amx'))
    left, right = Mocks(), Mocks()
    first, second = VM(before, left), VM(after, right)
    scenarios = [('OnPlayerConnect', [player]) for player in (0, 1, 17, 999)]
    scenarios += [('CalculateScore', [points]) for points in (-10, -1, 0, 1, 9, 10, 11, 100, 1000)]
    results = []
    for callback, values in scenarios:
        expected, actual = first.invoke(callback, values), second.invoke(callback, values)
        if expected != actual or left.calls != right.calls or first.memory[:len(before.data)] != second.memory[:len(before.data)]:
            raise RuntimeError(f'Differential mismatch: {callback}{values}')
        results.append({'callback': callback, 'arguments': values, 'return_value': actual})
    version = re.search(r'Pawn compiler ([0-9.]+)', compiled.stdout + compiled.stderr)
    summary = {
        'fixture': 'tests/fixtures/showcase.pwn',
        'includes': 'tests/fixtures/includes/showcase.inc',
        'compiler': 'Pawn ' + (version.group(1) if version else 'unknown'),
        'input_flags': ['-d0', '-O2', '-C-'],
        'compilation_success': report['compilation']['success'],
        'readable_functions': report['readable_recovery']['readable_functions'],
        'reachable_functions': report['readable_recovery']['reachable_functions'],
        'explicit_fallback_functions': report['readable_recovery']['explicit_fallback_functions'],
        'validation': report['validation'],
        'binary_comparison': report['binary_comparison'],
        'differential_scenarios': len(scenarios),
        'return_values_native_calls_and_initialized_memory_match': True,
        'semantic_equivalence_verified': False,
        'results': results,
    }
    rendered = json.dumps(summary, indent=2) + chr(10)
    (destination / 'showcase.json').write_text(rendered, encoding='utf-8')
    if args.write_docs:
        docs = ROOT / 'docs' / 'examples'
        docs.mkdir(parents=True, exist_ok=True)
        for name in ('showcase.pwn', 'showcase.runtime.inc'):
            (docs / name).write_text((destination / name).read_text(encoding='utf-8'), encoding='utf-8', newline=chr(10))
        (docs / 'showcase.json').write_text(rendered, encoding='utf-8')
        render_comparison(original, output, output.with_suffix('.pwn.asm'),
                          ROOT / 'docs/assets/comparison.svg')
    print(rendered)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
