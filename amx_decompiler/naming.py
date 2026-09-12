"""Recover descriptive identifiers from debug symbols and API value flow.

Only identity copies, phi inputs and direct call arguments connect symbols.
Arithmetic operands are deliberately not equated with their result. Conflicting
roles keep generated names; inferred names never claim original source spelling
and never change tags, pointer shapes, instructions or the calling convention.
"""
from collections import Counter, defaultdict
from dataclasses import replace
import re

from .analysis import identifier
from .highlevel import relevant_expressions
from .ir import Expr, name


def symbol(expression):
    if expression.op == 'frameaddr': return Expr('local', expression.args)
    return expression if expression.op in ('local', 'name', 'phi') else None


def generated(expression):
    if expression.op == 'local':
        offset = expression.args[0]
        return f'arg{(offset - 12) // 4}' if offset >= 12 else f'local_{-offset // 4}'
    if expression.op == 'phi': return f'value_{expression.args[0]:X}_{expression.args[1]}'
    return expression.args[0]


def parameter_sources(expression):
    """Return parameter leaves preserved by simple cell arithmetic.

    A wrapper often adjusts an address before forwarding it, for example
    ``memoryAddress - snapshot``.  Joining every operand would mislabel the
    snapshot as an address, so only recurse through arithmetic when there is
    exactly one parameter-slot leaf.  Calls, loads and ternaries deliberately
    stop this inference.
    """
    if expression.op == 'local':
        return [expression] if expression.args[0] >= 12 else []
    if expression.op in ('+', '-', '&', '|', '^', '~'):
        leaves = []
        for argument in expression.args:
            leaves.extend(parameter_sources(argument))
        return leaves
    return []


def role_sources(expression):
    """Choose parameter leaves for a proven callee role.

    Subtraction is the common address-adjustment idiom: the left operand is
    the address and the right operand is an offset/snapshot. Other arithmetic
    is propagated only when it has one unambiguous parameter leaf.
    """
    if expression.op == 'local':
        return [expression] if expression.args[0] >= 12 else []
    if expression.op == '-' and parameter_sources(expression.args[0]):
        return role_sources(expression.args[0])
    sources = parameter_sources(expression)
    return sources if len(sources) == 1 else []


class NameFlow:
    def __init__(self):
        self.parents = {}
        self.sizes = {}
        self.evidence = defaultdict(set)
        self.fixed = {}

    def root(self, node):
        self.parents.setdefault(node, node)
        self.sizes.setdefault(node, 1)
        current = node
        while self.parents[current] != current:
            self.parents[current] = self.parents[self.parents[current]]
            current = self.parents[current]
        return current

    def connect(self, first, second):
        a, b = self.root(first), self.root(second)
        if a == b: return
        if self.sizes[a] < self.sizes[b]: a, b = b, a
        self.parents[b] = a
        self.sizes[a] += self.sizes[b]

    def seed(self, node, candidate, source, priority, fixed=False):
        if not identifier(candidate, ''): return
        self.root(node)
        self.evidence[node].add((priority, candidate, source))
        if fixed: self.fixed[node] = candidate

    def choices(self):
        groups = defaultdict(set)
        for node, evidence in self.evidence.items():
            groups[self.root(node)].update(evidence)
        result = {}
        for node in self.parents:
            evidence = groups[self.root(node)]
            priority = min((p for p, _, _ in evidence), default=None)
            best = {(candidate, source) for p, candidate, source in evidence if p == priority}
            candidates = {candidate for candidate, _ in best}
            chosen = self.fixed.get(node) or (next(iter(candidates)) if len(candidates) == 1 else None)
            result[node] = (chosen, sorted(best), sorted(candidates))
        return result


def infer_names(program, recovered, reserved=()):
    flow = NameFlow()
    nodes = defaultdict(set)
    definitions = {}
    hints = []
    function_edges = []
    role_hints = defaultdict(set)
    writes = {address: Counter(s.target.args[0] for b in function.blocks.values() for s in b.statements
                              if s.kind == 'assign' and s.target.op == 'local')
              for address, function in recovered.items()}

    def stable(address, expr):
        if expr.op != 'local': return True
        offset = expr.args[0]
        return offset not in recovered[address].escaped and writes[address][offset] <= (0 if offset >= 12 else 1)

    def node(address, expression):
        expr = symbol(expression)
        if expr is None: return None
        key = (address, expr)
        nodes[address].add(expr)
        flow.root(key)
        return key

    def connect(address, target, value, other=None, reason=None):
        first, second = node(address, target), node(address if other is None else other, value)
        # A reused stack slot is storage for different values, not an equality
        # between those values. Let its direct uses suggest a name without
        # joining unrelated callback parameters through that slot.
        if (first is not None and second is not None and
                stable(first[0], first[1]) and stable(second[0], second[1])):
            flow.connect(first, second)
        elif first is None and second is not None and other is not None:
            # Preserve a named callee role through a wrapper's simple address
            # arithmetic without assigning that role to scratch operands.
            sources = parameter_sources(target)
            if len(sources) == 1:
                source = node(address, sources[0])
                if source is not None and stable(source[0], source[1]) and stable(second[0], second[1]):
                    flow.connect(source, second)
        elif first is not None and second is not None:
            hints.append((first, second, reason))

    for address, function in recovered.items():
        fn = function.function
        debug = program.debug.locals.get(address, [])
        for i, parameter in enumerate(fn.parameters):
            key = node(address, Expr('local', (12 + 4 * i,)))
            is_debug = any(s.address == 12 + 4 * i for s in debug)
            if is_debug or fn.name in program.includes.callbacks:
                flow.seed(key, parameter.name, 'debug parameter' if is_debug else 'callback ' + fn.name, 0, fixed=True)
        for offset in function.aliases:
            if offset >= 12: continue
            key = node(address, Expr('local', (offset,)))
            matches = {s.name for s in debug if s.address == offset}
            if len(matches) == 1:
                flow.seed(key, next(iter(matches)), 'debug local', 0, fixed=True)
        for block in function.blocks.values():
            for statement in block.statements:
                if statement.kind != 'assign': continue
                connect(address, statement.target, statement.value)
                if statement.target.op == 'name':
                    definitions[(address, statement.target)] = statement.value
                if statement.value.op == 'call':
                    key = node(address, statement.target)
                    kind, target, _ = statement.value.args[0]
                    if key is not None and kind == 'native':
                        callee = program.amx.natives[target]
                        candidate = callee[:1].lower() + callee[1:] + 'Result'
                        flow.seed(key, candidate, 'return from ' + callee, 3)
            for successor in block.successors:
                for register in ('pri', 'alt'):
                    phi = Expr('phi', (successor, register))
                    if phi in function.live_phis:
                        connect(address, phi, block.outputs[register])
        calls = {e for expression in relevant_expressions(function) for e in expression.walk() if e.op == 'call'}
        for expression in sorted(calls, key=repr):
            (kind, target, _), values = expression.args
            if kind == 'native':
                callee = program.amx.natives[target]
                proto = program.includes.natives[callee]
                for i, (parameter, value) in enumerate(zip(proto.parameters, values)):
                    key = node(address, value)
                    if key is not None:
                        generic = bool(re.fullmatch(r'(?:arg\d*|value\d*|id|n|max|min)', parameter.name))
                        flow.seed(key, parameter.name, f'{callee} argument {i + 1} ({proto.origin})', 2 if generic else 1)
                        for source in role_sources(value):
                            if source.args[0] >= 12:
                                role_hints[(address, (source.args[0] - 12) // 4)].add(parameter.name)
                # These APIs carry a named public and an explicit argument
                # format. Recover callback names through the registration too.
                layout = {'SetTimerEx': (0, 3, 4), 'CallLocalFunction': (0, 1, 2)}.get(callee)
                if layout:
                    callback_index, format_index, first = layout
                    if (len(values) >= first and values[callback_index].op == 'const' and
                            values[format_index].op == 'const'):
                        callback_name = program.amx.string(values[callback_index].args[0])
                        specifiers = program.amx.string(values[format_index].args[0])
                        if callback_name is not None and specifiers is not None:
                            callback_name = callback_name.decode('ascii', errors='replace')
                            callback = next((f for f in program.functions if f.public and f.name == callback_name), None)
                            if (callback and callback.start in recovered and len(specifiers) == len(values) - first == len(callback.parameters)
                                    and all(c in b'idfs' for c in specifiers)):
                                for i, value in enumerate(values[first:]):
                                    connect(address, value, Expr('local', (12 + i * 4,)), callback.start,
                                            f'{callee} callback {callback_name} argument {i + 1}')
            elif kind == 'function' and target in recovered:
                function_edges.extend((address, target, i, value) for i, value in enumerate(values))
                for i, value in enumerate(values):
                    connect(address, value, Expr('local', (12 + 4 * i,)), target)

    # First-class native roles are stronger than generated parameter names.
    # Carry those roles through simple wrapper calls after all direct native
    # calls have been scanned, so caller order cannot affect the result.
    for _ in range(4):
        changed = False
        for address, target, index, value in function_edges:
            for candidate in role_hints.get((target, index), ()):
                for source in role_sources(value):
                    key = node(address, source)
                    if key is None: continue
                    evidence = (2, candidate, f'function wrapper argument {index + 1}')
                    if evidence not in flow.evidence[key]:
                        flow.seed(key, candidate, evidence[2], evidence[0])
                        role_hints[(address, (source.args[0] - 12) // 4)].add(candidate)
                        changed = True
        if not changed: break

    # Reused/address-taken storage only supplies weak naming hints. It cannot
    # merge the identities (or stronger evidence) of its different values.
    for _ in range(4):
        choices = flow.choices()
        additions = 0
        for first, second, reason in hints:
            for source, destination in ((first, second), (second, first)):
                candidate = choices[source][0]
                # A scratch slot can contain unrelated integers, pointers and
                # argument counts over its lifetime. Do not label that storage
                # from just one value that happened to pass through it.
                expr = destination[1]
                if expr.op == 'local' and expr.args[0] < 0 and not stable(destination[0], expr): continue
                if candidate:
                    evidence = (4, candidate, reason or 'copy involving ' + generated(source[1]))
                    if evidence not in flow.evidence[destination]:
                        flow.seed(destination, candidate, evidence[2], 4)
                        additions += 1
        if not additions: break
    choices = flow.choices()
    report = {'inferred': [], 'conflicts': []}
    for address, function in sorted(recovered.items()):
        fn = function.function
        used = set(reserved)
        # Reserve real names first so a generated name cannot steal a debug name.
        fixed_names = {flow.fixed[(address, expr)] for expr in nodes[address] if (address, expr) in flow.fixed}
        parameters = [Expr('local', (12 + 4 * i,)) for i in range(len(fn.parameters))]
        locals_ = sorted((expr for expr in nodes[address] if expr.op == 'local' and expr.args[0] < 0), key=lambda e: -e.args[0])
        temps = sorted((name(n) for n in function.temporaries), key=repr)
        phis = sorted(function.live_phis, key=repr)
        for expr in parameters + locals_ + temps + phis:
            key = (address, expr)
            candidate, evidence, conflicts = choices.get(key, (None, [], []))
            original = fn.parameters[(expr.args[0] - 12) // 4].name if expr.op == 'local' and expr.args[0] >= 12 else function.aliases.get(expr.args[0], generated(expr)) if expr.op == 'local' else generated(expr)
            inferred = candidate is not None and key not in flow.fixed
            if inferred and expr.op == 'name':
                value = definitions.get(key)
                if value is not None and value.op == 'local': candidate = 'saved_' + candidate
            base = identifier(candidate, original) if candidate else original
            base = identifier(base, generated(expr))
            # Internal prefixes belong to runtime/SSA machinery, unless a real
            # surviving debug symbol has that spelling (collision checks apply).
            if inferred and base.startswith(('__d_', '__h_')): base = generated(expr)
            unavailable = used | (fixed_names - {base} if key in flow.fixed else fixed_names)
            chosen, suffix = base, 2
            while chosen in unavailable:
                chosen = base[:55] + f'_{suffix}'
                suffix += 1
            used.add(chosen)
            if expr.op == 'local':
                function.aliases[expr.args[0]] = chosen
                if expr.args[0] >= 12:
                    index = (expr.args[0] - 12) // 4
                    fn.parameters[index] = replace(fn.parameters[index], name=chosen)
            else:
                function.names[expr] = chosen
            if inferred and chosen != original:
                report['inferred'].append({'function': address, 'symbol': original, 'name': chosen,
                                           'evidence': [{'name': n, 'source': s} for n, s in evidence]})
            elif candidate is None and len(conflicts) > 1:
                report['conflicts'].append({'function': address, 'symbol': original, 'candidates': conflicts})
    report['inferred_count'] = len(report['inferred'])
    return report
