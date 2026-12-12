"""Structure reducible control flow; preserve residual edges with labels."""
from collections import defaultdict

from .ir import Expr, RecoveryError, dominators, negate


class StructuredWriter:
    def __init__(self, recovered, renderer):
        self.r = recovered
        self.blocks = recovered.blocks
        self.renderer = renderer
        self.lines = []
        self.visited = set()
        self.labels = set()
        self.post = dominators(self.blocks, recovered.function.start, reverse=True)
        dom = dominators(self.blocks, recovered.function.start)
        self.loops = {}
        for address, block in self.blocks.items():
            for target in block.successors:
                if target not in dom[address]: continue
                nodes = {target, address}
                pending = [address] if address != target else []
                while pending:
                    for parent in self.blocks[pending.pop()].predecessors - nodes:
                        nodes.add(parent)
                        pending.append(parent)
                self.loops.setdefault(target, set()).update(nodes)
        # An edge entering the middle of a putative loop makes it irreducible.
        self.loops = {h: nodes for h, nodes in self.loops.items()
                      if all(p in nodes or n == h for n in nodes for p in self.blocks[n].predecessors)}

    def add(self, depth, text):
        self.lines.append('    ' * depth + text)

    def copies(self, source, target, depth):
        pairs = []
        for register in ('pri', 'alt'):
            phi = Expr('phi', (target, register))
            value = self.blocks[source].outputs[register]
            if phi in self.r.live_phis and phi != value:
                pairs.append((phi, value))
        destinations = {p for p, _ in pairs}
        parallel = len(pairs) > 1 and any(destinations.intersection(value.walk()) for _, value in pairs)
        for index, (phi, value) in enumerate(pairs):
            style = self.renderer.e.literal_formats.symbol(self.r.function.start, phi)
            rendered = self.renderer.expression(value, style)
            if parallel:
                self.r.temporaries.add(f'__h_edge_{index}')
                self.add(depth, f'__h_edge_{index} = {rendered};')
            else:
                self.add(depth, f'{self.renderer.expression(phi)} = {rendered};')
        if parallel:
            for index, (phi, _) in enumerate(pairs):
                self.add(depth, f'{self.renderer.expression(phi)} = __h_edge_{index};')

    def jump(self, target, depth):
        self.labels.add(target)
        self.add(depth, f'goto L_{target:X};')

    def has_copies(self, source, target):
        return any(Expr('phi', (target, r)) in self.r.live_phis and self.blocks[source].outputs[r] != Expr('phi', (target, r)) for r in ('pri', 'alt'))

    def common_exit(self, address):
        candidates = self.post[address] - {address, -1}
        return max(candidates, key=lambda a: len(self.post[a])) if candidates else None

    def boundary(self, address, stop, depth, context, allowed):
        if address == stop: return True
        if context:
            header, exit_ = context
            if address == header:
                self.add(depth, 'continue;')
                return True
            if address == exit_:
                self.add(depth, 'break;')
                return True
        if (allowed is not None and address not in allowed) or address in self.visited:
            self.jump(address, depth)
            return True
        return False

    def region(self, address, stop=None, depth=1, context=None, allowed=None, initial=False):
        if depth > 128:
            raise RecoveryError('control-flow nesting exceeds the structured-rendering budget')
        first = True
        while address is not None:
            if not (first and initial) and self.boundary(address, stop, depth, context, allowed): return
            first = False
            if address in self.loops and (not context or address != context[0]):
                nodes = self.loops[address]
                exits = {s for n in nodes for s in self.blocks[n].successors if s not in nodes}
                exit_ = next(iter(exits)) if len(exits) == 1 else self.common_exit(address)
                if exit_ in nodes: exit_ = None
                self.lines.append(('label', address, depth))
                header = self.blocks[address]
                conditional = header.kind == 'branch' and not header.statements and exit_ in header.successors and not self.has_copies(address, exit_)
                if conditional:
                    inside = next(s for s in header.successors if s != exit_)
                    conditional = inside in nodes and inside != address
                if conditional:
                    condition = negate(header.condition) if header.successors[0] == exit_ else header.condition
                    self.add(depth, f'while ({self.renderer.unparenthesized(condition)})')
                else: self.add(depth, 'for (;;)')
                self.add(depth, '{')
                self.r.structured_loops += 1
                if conditional:
                    self.visited.add(address)
                    self.copies(address, inside, depth + 1)
                    self.region(inside, None, depth + 1, (address, exit_), nodes, initial=True)
                else: self.region(address, None, depth + 1, (address, exit_), nodes, initial=True)
                # Any residual, reachable loop node must stay inside the loop.
                for remainder in sorted(nodes - self.visited):
                    if remainder in self.visited: continue
                    self.region(remainder, None, depth + 1, (address, exit_), nodes, initial=True)
                self.add(depth, '}')
                if exit_ is None: return
                address = exit_
                continue
            block = self.blocks[address]
            self.visited.add(address)
            if not (context and address == context[0]): self.lines.append(('label', address, depth))
            for statement in block.statements:
                self.add(depth, self.renderer.statement(statement))
            if block.kind in ('return', 'fault', 'halt'):
                value = self.renderer.unparenthesized(block.value)
                if block.kind == 'fault': value = f'__d_fault({value})'
                if block.kind == 'halt': value = f'__h_halt({value})'
                self.add(depth, 'return ' + value + ';')
                return
            if block.kind == 'jump':
                target = block.successors[0]
                self.copies(address, target, depth)
                address = target
                continue
            join = self.common_exit(address)
            if join == address: join = None
            if allowed is not None and join not in allowed: join = None
            if block.kind == 'branch':
                yes, no = block.successors
                condition = block.condition
                if yes == join:
                    yes, no = no, yes
                    condition = negate(condition)
                elif condition.op == '!' and no != join:
                    yes, no = no, yes
                    condition = negate(condition)
                self.r.structured_branches += 1
                self.add(depth, f'if ({self.renderer.unparenthesized(condition)})')
                self.add(depth, '{')
                self.copies(address, yes, depth + 1)
                self.region(yes, join, depth + 1, context, allowed)
                self.add(depth, '}')
                no_copies = any(Expr('phi', (no, r)) in self.r.live_phis and self.blocks[address].outputs[r] != Expr('phi', (no, r)) for r in ('pri', 'alt'))
                if no != join or no_copies:
                    self.add(depth, 'else')
                    self.add(depth, '{')
                    self.copies(address, no, depth + 1)
                    self.region(no, join, depth + 1, context, allowed)
                    self.add(depth, '}')
            elif block.kind == 'switch':
                self.add(depth, f'switch ({self.renderer.expression(block.value)})')
                self.add(depth, '{')
                grouped = defaultdict(list)
                for value, target in block.cases: grouped[target].append(value)
                for target, values in grouped.items():
                    self.add(depth + 1, 'case ' + ', '.join(self.renderer.constant(v) for v in values) + ':')
                    self.add(depth + 1, '{')
                    self.copies(address, target, depth + 2)
                    self.region(target, join, depth + 2, context, allowed)
                    self.add(depth + 1, '}')
                target = block.successors[0]
                self.add(depth + 1, 'default:')
                self.add(depth + 1, '{')
                self.copies(address, target, depth + 2)
                self.region(target, join, depth + 2, context, allowed)
                self.add(depth + 1, '}')
                self.add(depth, '}')
            else:
                raise RecoveryError(f'cannot structure block kind {block.kind}')
            if join is None: return
            address = join

    def emit(self):
        self.region(self.r.function.start)
        for address in sorted(set(self.blocks) - self.visited):
            if address not in self.visited: self.region(address)
        return ['    ' * item[2] + f'L_{item[1]:X}:' if isinstance(item, tuple) else item
                for item in self.lines if not isinstance(item, tuple) or item[1] in self.labels]
