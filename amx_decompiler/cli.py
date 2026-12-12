#!/usr/bin/env python3
"""Pure Python entry point for AMX analysis and Pawn recovery."""
import argparse
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys
import time

from amx_decompiler.amx import load_amx
from amx_decompiler.debug import load_debug, DebugInfo
from amx_decompiler.includes import scan_includes
from amx_decompiler.analysis import analyze
from amx_decompiler.pawn import PawnEmitter
from amx_decompiler.recovery import RecoveryEmitter
from amx_decompiler.dependencies import include_plan
from amx_decompiler.libraries import match_libraries
from amx_decompiler.opcodes import AMXError


DEFAULT_INCLUDES = Path(__file__).resolve().parents[1] / 'include'


def compare_binary_files(original: Path, rebuilt: Path) -> dict[str, object]:
    """Compare complete files, including headers, compact encoding and debug data."""
    original_hash, rebuilt_hash = hashlib.sha256(), hashlib.sha256()
    original_size = rebuilt_size = offset = 0
    first_difference = None
    with original.open('rb') as left, rebuilt.open('rb') as right:
        while True:
            before, after = left.read(65536), right.read(65536)
            if not before and not after:
                break
            original_hash.update(before)
            rebuilt_hash.update(after)
            original_size += len(before)
            rebuilt_size += len(after)
            if first_difference is None and before != after:
                first_difference = offset + next(
                    (i for i, (a, b) in enumerate(zip(before, after)) if a != b),
                    min(len(before), len(after)),
                )
            offset += max(len(before), len(after))
    return {
        'byte_identical': first_difference is None,
        'original_sha256': original_hash.hexdigest(),
        'rebuilt_sha256': rebuilt_hash.hexdigest(),
        'original_bytes': original_size,
        'rebuilt_bytes': rebuilt_size,
        'first_difference_offset': first_difference,
    }


def paths_alias(first: Path, second: Path) -> bool:
    if first.resolve() == second.resolve():
        return True
    return first.exists() and second.exists() and first.samefile(second)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Recover 32-bit open.mp / SA-MP AMX into readable, compilable Pawn using Python only.')
    parser.add_argument('input', type=Path)
    parser.add_argument('-o', '--out', type=Path, help='output Pawn file (default: <input>.recovered.pwn)')
    parser.add_argument('-I', '--includes', action='append', type=Path, help='include directory; repeat for additional trees')
    parser.add_argument('--no-debug', action='store_true')
    parser.add_argument('--inspect', action='store_true', help='write analysis report and disassembly only')
    parser.add_argument('--backend', choices=('readable', 'explicit'), default='readable', help='readable expressions/control flow with explicit fallbacks (default), or instruction-by-instruction Pawn')
    parser.add_argument('--library', action='append', help='emit a library #include; repeat in the original include order (open.mp is detected automatically)')
    parser.add_argument('--single-file', action='store_true', help='keep generated recovery helpers in the Pawn file instead of a companion .runtime.inc')
    parser.add_argument('--compiler', type=Path, help='run this Pawn compiler and record the result')
    parser.add_argument('--require-byte-identical', action='store_true', help='require the rebuilt AMX to match every input byte; needs --compiler, exits 4 on mismatch')
    parser.add_argument('--timeout', type=float, default=120, help='compiler timeout in seconds')
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be a finite positive number')
    if args.require_byte_identical and (not args.compiler or args.inspect):
        parser.error('--require-byte-identical needs --compiler and cannot be used with --inspect')
    started = time.perf_counter()
    out = args.out or args.input.with_suffix('.recovered.pwn')
    generated = [out, out.with_suffix(out.suffix + '.json'), out.with_suffix(out.suffix + '.asm')]
    if not args.inspect:
        if args.backend == 'readable' and not args.single_file: generated.append(out.with_suffix('.runtime.inc'))
        if args.compiler: generated.extend((out.with_suffix('.rebuilt.amx'), out.with_suffix(out.suffix + '.build.log')))
    report_path = out.with_suffix(out.suffix + '.json')
    report = {'input': str(args.input), 'output': str(out), 'backend': 'python-' + args.backend + '-pawn',
              'source_text_exact': False, 'semantic_equivalence_verified': False,
              'rebuild_byte_identical': None, 'byte_identity_required': args.require_byte_identical}
    try:
        if any(paths_alias(path, args.input) for path in generated):
            parser.error('an output file would overwrite the original input; choose another -o path')
        if any(paths_alias(path, other) for i, path in enumerate(generated) for other in generated[:i]):
            parser.error('generated output files alias each other; choose separate output paths')
        out.parent.mkdir(parents=True, exist_ok=True)
        include_roots = args.includes if args.includes is not None else ([DEFAULT_INCLUDES] if DEFAULT_INCLUDES.is_dir() else [])
        print(f'Loading AMX: {args.input}', flush=True)
        amx = load_amx(args.input)
        print('Scanning include trees...', flush=True)
        includes = scan_includes(include_roots)
        print('Loading debug metadata...', flush=True)
        dbg = DebugInfo(warning='Debug symbols disabled') if args.no_debug else load_debug(amx.debug_bytes, len(amx.code))
        print('Analyzing instructions and functions...', flush=True)
        program = analyze(amx, dbg, includes)
        report.update({'sha256': amx.sha256, 'header': amx.header, 'code_bytes': len(amx.code), 'data_bytes': len(amx.data),
                       'include_files': len(includes.files), 'native_prototypes': len(includes.natives),
                       'callback_prototypes': len(includes.callbacks), 'debug_functions': len(dbg.functions),
                       'debug_globals': len(dbg.globals), 'debug_lines': len(dbg.lines),
                       'instructions': len(program.instructions), 'function_count': len(program.functions),
                       'warnings': program.warnings, 'unsupported': program.unsupported,
                       'native_abi_conflicts': [c for c in includes.conflicts if c['name'] in amx.natives],
                       'natives': [{'name': name, 'signature': asdict(includes.natives[name]) if name in includes.natives else None} for name in amx.natives],
                       'functions': [{'name': f.name, 'start': f.start, 'end': f.end, 'blocks': len(f.blocks),
                                      'parameters': [asdict(p) for p in f.parameters], 'warnings': f.warnings,
                                      'recovery': 'analysis only' if args.inspect else 'explicit memory and control flow'} for f in program.functions]})
        assembly = out.with_suffix(out.suffix + '.asm')
        print(f'Writing disassembly: {assembly}', flush=True)
        with assembly.open('w', encoding='utf-8', newline='\n') as stream:
            for ins in program.instructions.values():
                stream.write(ins.text() + '\n')
        if not args.inspect:
            print('Preparing include and library recovery...', flush=True)
            plan = include_plan(amx, includes, args.library) if args.backend == 'readable' else None
            libraries = match_libraries(program, plan, args.compiler, out.parent / '.deamx-library-cache', min(args.timeout, 30)) if plan else None
            print(f'Emitting {args.backend} Pawn source...', flush=True)
            emitter = RecoveryEmitter(program, plan, libraries) if args.backend == 'readable' else PawnEmitter(program)
            if args.backend == 'readable' and not args.single_file:
                runtime = out.with_suffix('.runtime.inc')
                main_source, support_source = emitter.emit_project(runtime.name)
                runtime.write_text(support_source, encoding='utf-8', newline='\n')
                out.write_text(main_source, encoding='utf-8', newline='\n')
                report['support_file'] = str(runtime)
            else:
                out.write_text(emitter.emit(), encoding='utf-8', newline='\n')
            if args.backend == 'readable':
                report['includes'] = plan.report()
                report['libraries'] = libraries.report()
                report['readable_recovery'] = emitter.coverage
                classifications = {f['start']: f for f in emitter.coverage['functions']}
                for function in report['functions']:
                    function['recovery'] = classifications[function['start']]['recovery']
                    function['fallback_reason'] = classifications[function['start']]['reason']
                    recovered_fn = emitter.functions[function['start']]
                    function['parameters'] = [asdict(p) for p in recovered_fn.parameters]
                print(f'Readable recovery: {emitter.coverage["readable_functions"]}/{emitter.coverage["reachable_functions"]} reachable functions; {emitter.coverage["explicit_fallback_functions"]} explicit fallbacks')
        print(f'{args.input.name}: {len(program.functions)} functions, {len(program.instructions)} instructions, {len(dbg.functions)} debug function names')
        print(f'Includes: {len(includes.files)} files, {len(includes.natives)} natives, {len(includes.callbacks)} callbacks')
        if args.compiler and not args.inspect and not program.unsupported:
            print('Compiling recovered Pawn for validation...', flush=True)
            binary = out.with_suffix('.rebuilt.amx')
            if paths_alias(binary, args.input):
                raise ValueError('rebuild output would overwrite the original input AMX; choose another -o path')
            binary.unlink(missing_ok=True)
            command = [str(args.compiler.resolve()), str(out.resolve()), '-o' + str(binary.resolve()), '-C-']
            command += ['-i' + str(root.resolve()) for root in include_roots]
            result = subprocess.run(command, capture_output=True, text=True, errors='replace', timeout=args.timeout)
            log = out.with_suffix(out.suffix + '.build.log')
            log.write_text(result.stdout + result.stderr, encoding='utf-8')
            report['compilation'] = {'exit_code': result.returncode, 'log': str(log), 'binary': str(binary),
                                     'success': result.returncode == 0 and binary.is_file()}
            if report['compilation']['success']:
                rebuilt = load_amx(binary)
                comparison = compare_binary_files(args.input, binary)
                if comparison['original_sha256'] != amx.sha256:
                    raise ValueError('input changed during recovery; preserve it and rerun')
                report['binary_comparison'] = comparison
                report['rebuild_byte_identical'] = comparison['byte_identical']
                report['validation'] = {
                    'original_data_prefix_identical': rebuilt.data[:len(amx.data)] == amx.data,
                    'public_names_identical': set(rebuilt.publics.values()) == set(amx.publics.values()),
                    'public_variable_offsets_identical': rebuilt.pubvars == amx.pubvars,
                    'runtime_behavior': 'Requires differential tests or testing on a server with the matching plugins.'}
                report['compilation']['success'] = all(value for key, value in report['validation'].items() if key != 'runtime_behavior')
            print('Compilation: ' + ('passed' if report['compilation']['success'] else f'FAILED (see {log})'))
            if 'binary_comparison' in report:
                print('Byte identity: ' + ('identical' if report['rebuild_byte_identical'] else
                      'different (see binary_comparison in the report)'))
        if program.unsupported:
            print(f'{len(program.unsupported)} unresolved constructs; ' +
                  ('see report.' if args.inspect else 'source contains #error to prevent an unverified build.'))
        identity_failed = args.require_byte_identical and report['rebuild_byte_identical'] is False
        report['status'] = ('unresolved' if program.unsupported else
                            'compile_failed' if report.get('compilation', {}).get('success') is False else
                            'byte_mismatch' if identity_failed else 'emitted')
        report['seconds'] = round(time.perf_counter() - started, 3)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + '\n', encoding='utf-8')
        print(f'Report: {report_path}')
        if program.unsupported:
            return 2
        if report.get('compilation', {}).get('success') is False:
            return 3
        return 4 if identity_failed else 0
    except (AMXError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        report.update(status='failed', error=str(error), seconds=round(time.perf_counter() - started, 3))
        print(f'DeAMX: {error}', file=sys.stderr)
        try:
            report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        except OSError as report_error:
            print(f'DeAMX: could not write report {report_path}: {report_error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
