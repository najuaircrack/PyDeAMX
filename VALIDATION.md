# Validation scope

The current local run uses Python 3.12.10, open.multiplayer Pawn 3.10.11 and
open.mp includes at commit `716125eaed368456dd8e243bf63e642b7002463c`. All 53 tests
pass with no skips, including parameterized compilation and execution scenarios.
This is local evidence; the updated GitHub workflow still needs to run after push.

The [December 13, 2026 audit](docs/AUDIT.md) records reproduced fixes for input
preservation, bounded reading, native ABI parsing, compiler/cache evidence,
opcode semantics and GUI output handling, along with the remaining limits.

The CI definition includes Windows/Linux compiler jobs with checksum-verified
Pawn archives and pinned includes, alongside the Python 3.10/3.12/3.13 matrix.
The [public showcase](docs/SHOWCASE.md) records an actual stripped AMX recovery,
successful rebuild and 13 matching sampled calls. Its whole-file byte comparison
is false: 360 original bytes versus 16,972 rebuilt bytes.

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

Operator regressions add 1,344 differential calls across debug/optimization
configurations `-d0 -O2`, `-d2 -O1` and `-d3 -O0`. Arithmetic, bitwise and shift
operators, standalone increments/decrements, consumed postfix/prefix values,
grouping, native mutation and captured array indexes compare returns, native
traces and initialized memory. Safe direct self-updates emit compound operators;
captured values and unresolved indirect addresses retain explicit assignments.

## Limits of the evidence

There is no exhaustive equivalence proof or live open.mp/plugin integration
test. Performance, host-frame-dependent plugins, modified returns/code
addresses, sleep continuation, complex library state and full preprocessing
remain limitations. `semantic_equivalence_verified` stays `false` in reports.
Compilation, layout checks, recovery coverage and sampled execution are
distinct evidence; none establishes exact original source text.

## Complete binary comparison

Every successful CLI compiler run records `binary_comparison`: complete input
and output SHA-256 hashes, lengths, first differing byte offset and `byte_identical`.
This includes trailing debug data and compact encoding, rather than only decoded
instructions or the initialized-data prefix. `rebuild_byte_identical` is `null`
without a compiled comparison. A changed input during recovery is rejected.

`--require-byte-identical` requires compilation and exits 4 with status
`byte_mismatch` when a compilable, layout-valid rebuild differs. It is an
acceptance gate, not an exact reconstruction algorithm. Regression tests exercise
differences past a read boundary, changed lengths, real compiler mismatch and the
CLI success branch using a controlled compiler double that copies the original.
That double validates the gate only and is not recovery evidence.

## Work needed for exact-byte reconstruction

The readable emitter introduces helpers, wrappers and different code layout.
It cannot currently promise a byte-identical rebuild for arbitrary inputs.
An exact reconstruction effort would need a separately designed backend that
preserves instruction selection/order, section tables, packing, alignment,
compiler-specific metadata and trailing debug records, with an acceptance corpus
that compares complete hashes across supported compiler versions and options.
Readable source recovery and exact binary reconstruction may require separate
outputs; neither should be presented as complete until independently verified.
