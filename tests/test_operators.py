from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from amx_decompiler.amx import load_amx
from amx_decompiler.analysis import analyze
from amx_decompiler.debug import load_debug
from amx_decompiler.includes import parse_declarations
from amx_decompiler.ir import Expr, Statement, binary, const, name
from amx_decompiler.recovery import ExpressionRenderer, RecoveryEmitter
from amx_vm import VM
from test_roundtrip import COMPILER, ROOT, compile_pawn


class OperatorRenderingTests(unittest.TestCase):
    def renderer(self, escaped=()):
        emitter = SimpleNamespace(
            literal_formats=SimpleNamespace(symbol=lambda *args: None),
            memory_segments=[(0, 4, 'counter', True)], segment_starts=[0], memory_objects={},
        )
        recovered = SimpleNamespace(function=SimpleNamespace(start=0),
                                    aliases={-4: 'value', 12: 'other'}, names={}, escaped=set(escaped))
        return ExpressionRenderer(emitter, recovered)

    def test_compound_operators_and_unit_updates(self):
        renderer = self.renderer()
        value = Expr('local', (-4,))
        for operator in ('+', '-', '*', '/', '%', '&', '|', '^', '<<', '>>', '>>>'):
            with self.subTest(operator=operator):
                statement = Statement('assign', value, binary(operator, value, const(7)))
                self.assertEqual(renderer.statement(statement), f'value {operator}= 7;')
        for operator, amount, expected in (('+', 1, '++value;'), ('-', 1, '--value;'),
                                           ('+', -1, '--value;'), ('-', -1, '++value;')):
            with self.subTest(operator=operator, amount=amount):
                self.assertEqual(renderer.statement(Statement('assign', value, binary(operator, value, const(amount)))), expected)

    def test_snapshots_and_effectful_memory_updates_stay_explicit(self):
        renderer = self.renderer(escaped=(-4,))
        target = Expr('global', (0,))
        effect = Expr('call', (('helper', 'MutateGlobal', 0), ()))
        for destination in (target, Expr('local', (-4,))):
            statement = Statement('assign', destination, binary('+', destination, effect))
            self.assertIn(' = ', renderer.statement(statement))
            self.assertNotIn('+=', renderer.statement(statement))
        saved = name('saved')
        self.assertEqual(renderer.statement(Statement('assign', target, binary('+', saved, const(7)))),
                         'counter = saved + 7;')
        reverse = binary('-', const(7), Expr('local', (-4,)))
        self.assertEqual(renderer.statement(Statement('assign', Expr('local', (-4,)), reverse)), 'value = 7 - value;')

    def test_commutative_update_and_nested_grouping(self):
        renderer = self.renderer()
        target, other = Expr('local', (-4,)), Expr('local', (12,))
        self.assertEqual(renderer.statement(Statement('assign', target, binary('+', const(7), target))), 'value += 7;')
        nested = binary('*', binary('+', target, const(7)), binary('-', other, const(2)))
        self.assertEqual(renderer.unparenthesized(nested), '(value + 7) * (other - 2)')
        effect = Expr('call', (('helper', 'MutateGlobal', 0), ()))
        self.assertIsNone(renderer.compound_statement(target, binary('+', effect, target), None))
        indexed = Expr('load', (other,))
        self.assertIsNone(renderer.compound_statement(indexed, binary('+', indexed, const(7)), None))


@unittest.skipUnless(COMPILER.is_file(), 'set PAWNCC to a Pawn 3.10+ compiler')
class OperatorRoundTripTests(unittest.TestCase):
    def test_operator_recovery_preserves_evaluation_order_and_grouping(self):
        fixture = ROOT / 'tests/fixtures/operators.pwn'
        includes = parse_declarations(fixture.read_text(), 'operators.pwn')
        scenarios = [('Compound', [a, b]) for a in (-2147483648, -100, -1, 0, 1, 17, 2147483647)
                     for b in (-7, 0, 3, 31)]
        callbacks = ('Add', 'Subtract', 'Multiply', 'Divide', 'Remainder', 'Mask', 'Combine',
                     'Toggle', 'ShiftLeft', 'ShiftSigned', 'ShiftUnsigned')
        scenarios += [(callback, [value, amount]) for callback in callbacks
                      for value in (-2147483648, -17, -1, 0, 1, 17, 2147483647)
                      for amount in (-7, 0, 1, 2, 31)]
        scenarios += [(callback, [value]) for callback in ('Increment', 'Decrement', 'Postfix', 'AliasedSnapshot')
                      for value in (-10, -1, 0, 1, 20, 2147483647)]
        scenarios += [('GlobalSnapshot', [])] * 3
        scenarios += [('IndexedUpdate', [index]) for index in range(4)]
        scenarios += [('Grouping', list(values)) for values in ((5, 3, 2), (1, 4, 7), (-3, -2, 9), (0, 0, 0))]
        for debug, optimization in ((0, 2), (2, 1), (3, 0)):
            with self.subTest(debug=debug), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                original_path = root / 'original.amx'
                compile_pawn(fixture, original_path, f'-d{debug}', f'-O{optimization}')
                original = load_amx(original_path)
                program = analyze(original, load_debug(original.debug_bytes, len(original.code)), includes)
                emitter = RecoveryEmitter(program)
                source, support = emitter.emit_project('recovered.runtime.inc')
                (root / 'recovered.pwn').write_text(source)
                (root / 'recovered.runtime.inc').write_text(support)
                compile_pawn(root / 'recovered.pwn', root / 'recovered.amx', '-C-')
                rebuilt = load_amx(root / 'recovered.amx')
                self.assertEqual(emitter.coverage['explicit_fallback_functions'], 0)
                self.assertEqual(rebuilt.data[:len(original.data)], original.data)
                self.assertEqual(set(rebuilt.publics.values()), set(original.publics.values()))
                expected_operators = ('+=', '^=', '++', '--')
                if optimization:
                    expected_operators += ('-=', '*=', '&=', '|=', '<<=', '>>=', '>>>=')
                for operator in expected_operators:
                    self.assertIn(operator, source)
                self.assertNotIn('if ((', source)

                def native(amx):
                    data_offset = next(i for i in range(0, len(amx.data), 4) if amx.cell(i) == 11)
                    calls = []

                    def invoke(vm, callback, values):
                        if callback == 'MutateGlobal':
                            previous = vm.read(data_offset)
                            vm.write(data_offset, previous + 7)
                        elif callback == 'Mutate':
                            previous = vm.read(values[0])
                            vm.write(values[0], previous + 3)
                        else:
                            raise AssertionError(callback)
                        calls.append((callback, previous))
                        return 5

                    return invoke, calls

                left_native, left_calls = native(original)
                right_native, right_calls = native(rebuilt)
                left, right = VM(original, left_native), VM(rebuilt, right_native)
                for callback, values in scenarios:
                    with self.subTest(debug=debug, callback=callback, values=values):
                        self.assertEqual(left.invoke(callback, values), right.invoke(callback, values))
                        self.assertEqual(left_calls, right_calls)
                        self.assertEqual(left.memory[:len(original.data)], right.memory[:len(original.data)])
