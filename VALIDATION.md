# Validation scope

Current local validation uses Python 3.12 and Pawn compiler 3.10.11. The suite
contains 23 tests with parameterized compilation and execution scenarios.

## Public fixtures

The checked-in Pawn fixtures compile at `-d0 -O2`, `-d2 -O1`, and `-d3 -O0`.
They cover scalar and multidimensional arrays, references, packed strings,
branches, switches, nested and natural loops, evaluation order, native calls,
literal formatting, library boundaries and intentional VM faults. Recovered
images are checked for initialized data, public names and differential behavior.

## Differential execution

`tests/amx_vm.py` independently executes original and rebuilt AMX with mocked
natives. It is bounded, test-only, does not load plugins, and is not embedded
in generated source.

Each differential scenario compares return values, native traces and initialized
memory. Intentional invalid-memory fixtures retain their original fault instead
of being converted into a successful return.

Separate include fixtures verify scalar and reference-taking stock functions
with and without debug symbols. Matched bodies are absent from recovered
source/support; the actual library is included and its functions are invoked
through ABI adapters. Sampled original/rebuilt results match.
The cache regression corrupts an existing probe and verifies a fresh compiler
check recovers the same library matches instead of aborting decompilation.

The array fixture adds 303 callback comparisons across the three compiler
configurations. It covers 1-D, 2-D and 3-D globals, sparse, zero and large
initializers, packed/unpacked string rows, scalar/reference writes, row arguments, raw header
reads and headers mutated by a native between pointer capture and use. Every
comparison checks returns, native traces and initialized memory. A packed string
with nonzero bytes after its NUL verifies that literal formatting cannot discard
those bytes. Malformed dimensions, oversized shapes and inconsistent headers
are also rejected.

Parser/dataflow tests cover malformed instructions, case-table lengths, 65,536
wrapped debug records, impossible stack growth, inconsistent joins,
uninitialized frame reads, nonterminating CFG components, and input/output
collision protection for generated companion/report files.

## Limits of the evidence

There is no exhaustive equivalence proof or live open.mp/plugin integration
test. Performance, host-frame-dependent plugins, modified returns/code
addresses, sleep continuation, complex library state and full preprocessing
remain limitations. `semantic_equivalence_verified` stays `false` in reports.
Compilation, layout checks, recovery coverage and sampled execution are
distinct evidence; none establishes exact original source text.
