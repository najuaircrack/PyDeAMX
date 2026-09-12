"""Infer numeric display formats from API roles without changing cell values.

AMX does not retain literal spelling. Follow address/colour arguments backwards
through script parameters, copies, arithmetic and phi inputs, so their constants
can use hexadecimal. Call arguments have their own roles: random(100) remains
decimal even when its return value contributes to an address.
"""
from collections import defaultdict, deque
import re

from .highlevel import relevant_expressions
from .ir import Expr


def parameter_format(parameter):
    if parameter.pointer or parameter.tag in ('Float', 'bool'):
        return None
    name = parameter.name.lower().replace('_', '')
    if name in ('address', 'addr', 'memoryaddress', 'memaddr'):
        return 'address'
    if re.fullmatch(r'(?:colou?r|(?:text|background|bg)colou?r)\d*', name):
        return 'colour'
    return None


def format_sources(expression):
    if expression.op in ('local', 'name', 'phi'):
        yield expression
    elif expression.op in ('+', '-', '&', '|', '^', '~'):
        for argument in expression.args:
            yield from format_sources(argument)


class LiteralFormats:
    def __init__(self, program, recovered):
        self.styles = defaultdict(set)
        self.native_parameters = {}
        edges = defaultdict(set)
        pending = deque()

        def seed(key, style):
            if style and style not in self.styles[key]:
                self.styles[key].add(style)
                pending.append((key, style))

        def connect(key, address, expression):
            edges[key].update((address, source) for source in format_sources(expression))

        for index, native in enumerate(program.amx.natives):
            prototype = program.includes.natives.get(native)
            if prototype:
                for index_, parameter in enumerate(prototype.parameters):
                    self.native_parameters[index, index_] = parameter_format(parameter)

        for address, function in recovered.items():
            prototype = program.includes.callbacks.get(function.function.name)
            if prototype:
                for index, parameter in enumerate(prototype.parameters):
                    seed((address, Expr('local', (12 + index * 4,))), parameter_format(parameter))
            for block in function.blocks.values():
                for statement in block.statements:
                    if statement.kind == 'assign' and statement.target.op in ('local', 'name'):
                        connect((address, statement.target), address, statement.value)
                for successor in block.successors:
                    for register in ('pri', 'alt'):
                        phi = Expr('phi', (successor, register))
                        if phi in function.live_phis:
                            connect((address, phi), address, block.outputs[register])
            calls = {e for expression in relevant_expressions(function)
                     for e in expression.walk() if e.op == 'call'}
            for expression in calls:
                (kind, target, _), arguments = expression.args
                for index, argument in enumerate(arguments):
                    if kind == 'native':
                        for source in format_sources(argument):
                            seed((address, source), self.native_parameters.get((target, index)))
                    elif kind == 'function' and target in recovered:
                        connect((target, Expr('local', (12 + 4 * index,))), address, argument)

        while pending:
            key, style = pending.popleft()
            for source in edges[key]:
                seed(source, style)

    def symbol(self, address, expression):
        styles = self.styles.get((address, expression), ())
        return next(iter(styles)) if len(styles) == 1 else None

    def argument(self, key, index):
        kind, target, _ = key
        if kind == 'native':
            return self.native_parameters.get((target, index))
        if kind == 'function':
            return self.symbol(target, Expr('local', (12 + 4 * index,)))
        return None
