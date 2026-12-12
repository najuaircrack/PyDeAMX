# A reproducible AMX → Pawn → AMX recovery

The showcase uses [a public program](../tests/fixtures/showcase.pwn) and
[a small declaration file](../tests/fixtures/includes/showcase.inc). The fixture
counts connections, calls `SendClientMessage` and computes a score with a branch.
It needs no game server or plugins for compilation. The sampled execution harness
mocks the native; it does not contact or run a server.

## Reproduce

From the repository root with Python 3.10+ and Pawn 3.10.11:

```sh
python tools/showcase.py --compiler path/to/pawncc
```

The script compiles the fixture with `-d0 -O2 -C-`, runs the actual recovery CLI,
compiles generated Pawn, compares complete files, and runs 13 sampled calls
through the independent test VM. Any compilation, layout or sampled-behavior
mismatch fails the script. Binary differences are reported and expected for
this backend.

Outputs are kept in `.work/showcase/`: original/rebuilt AMX, recovered Pawn and
support, disassembly, compiler log, recovery log, full CLI report and a compact
`showcase.json` summary. To refresh the checked-in text example, add `--write-docs`.
The same option refreshes the README's [three-panel SVG](assets/comparison.svg)
directly from the original fixture, compiled AMX bytes/disassembly and recovered
function. It displays function excerpts; wrappers and runtime support remain in
the complete generated files. Generated binaries stay out of Git. CI uploads the local showcase directory as
an artifact for each compiler job.

## Measured Windows result

This recorded run used Python 3.12.10 and open.multiplayer Pawn 3.10.11.

| Check | Result |
| --- | --- |
| Reachable functions recovered as readable Pawn | 2 / 2 |
| Explicit fallback functions | 0 |
| Pawn compilation and initialized-data/public-layout checks | Passed |
| Differential calls | 13 passed |
| Original AMX size | 360 bytes |
| Rebuilt AMX size | 16,972 bytes |
| First different byte | Offset 0 |
| Byte identity | False |

```text
Original SHA-256
365d1840d0c652b37f8ee99bddd641319dbd67cb50cc979c8da48a680939b3f2

Rebuilt SHA-256
8dae457deb194e5832c4977ef39a57c0c18c703da38174596a2560124ad5c06e
```

View the [complete recovered main file](examples/showcase.pwn),
[support file](examples/showcase.runtime.inc) and [measurement JSON](examples/showcase.json).
These are real generated files. The stripped input retains public names; the
include contract supplies callback parameter names. The original local name
`score` becomes `local_1`, and `gConnections` becomes explicit memory storage.
Private ABI helpers and public wrappers are part of the actual output.
Safe updates use `+=` and `++`, and conditions omit redundant outer parentheses.
Original shorthand spelling is not uniquely recoverable from the bytecode;
the emitter selects an equivalent readable form.

The calls cover four player IDs and nine score inputs across the branch boundary.
Each call compares return values, the accumulated native trace and initialized
memory. These finite examples do not prove equivalence for arbitrary programs.

## Exact reconstruction status

The current backend regenerates compiled Pawn with recovery helpers, so the
rebuild is larger and its layout differs. Exact-byte reconstruction is a separate
engineering goal; it is not achieved by renaming functions or copying the original
AMX alongside the result.

Every successful compiler run records `binary_comparison`. Add
`--require-byte-identical` to the recovery CLI to require a full match. The
showcase returns exit 4 under that requirement. The check includes headers,
tables, code, data, compact encoding and trailing debug metadata.
