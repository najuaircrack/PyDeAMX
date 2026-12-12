# Architecture

The engine is Python-only. The optional Pawn compiler validates output and
library substitutions; generated source does not interpret the input AMX.

```mermaid
flowchart LR
    AMX[AMX image] --> Decode[Header, compact cells and instructions]
    Decode --> Analysis[Symbols, procedures and CFG]
    Includes[Include trees] --> Index[Signatures and dependency graph]
    Index --> Analysis
    Analysis --> Lift[Stack dataflow and expression IR]
    Lift --> Structure[Branches, switches and loops]
    Structure --> Pawn[Main Pawn and recovery support]
    Analysis --> Fallback[Explicit instruction lowering]
    Fallback --> Pawn
    Index --> Match[Compiler-verified library matching]
    Match --> Pawn
    Pawn --> Verify[Compile, check layout and compare execution]
```

| Module | Responsibility |
| --- | --- |
| `amx.py`, `opcodes.py` | Validate images, expand compact cells, decode boundaries |
| `debug.py` | Names, tags, scopes, dimensions and wrapped record counts |
| `includes.py` | Native/callback signatures, defaults and provenance |
| `dependencies.py` | Include graph and provided public variables |
| `libraries.py` | Conservative compiler-verified library substitution |
| `analysis.py` | Procedures, interfaces and unsupported-construct diagnostics |
| `data.py` | Byte-validated global array shapes and row-pointer provenance |
| `ir.py`, `stack.py` | CFG/dominators and bounded stack/constant dataflow |
| `highlevel.py` | Executable expression lifting, snapshots and alias preservation |
| `structured.py` | Natural loops, branches, switches and residual gotos |
| `recovery.py` | Modular readable output, ABI adapters and fallback selection |
| `pawn.py` | Explicit compiled Pawn preserving low-level operations |
| `readable.py` | Diagnostic expression comments for the explicit backend |
| `cli.py` | Commands, reports, compiler invocation and structural validation |

Operand cells equal to `PROC` are not procedure starts. Case tables are decoded
before function scanning. Impossible operands never become unbounded local
allocations. Joins must have consistent stack depth; call argument counts must
be known; uninitialized frame reads retain explicit semantics.

Loads and calls are snapshotted before optimization. Inlining cannot move them
across writes/calls. Merge variables and parallel edge copies preserve values
at CFG joins. Infinite components receive no invented exit postdominator.

Pointers use a DAT-relative byte-address domain. Recovered local addresses are
converted into that domain, then converted back at native/library boundaries.
Address-taken frames remain contiguous. Global array dimensions from debug
metadata are checked against data bytes. Without debug, referenced constants
may identify uniform relative-offset trees; each inferred header is validated.
The emitter regenerates those headers through Pawn declarations and keeps
unknown shapes as raw memory.

A row-header read captures its resulting row pointer at the original load.
Raw-offset users still receive pointer minus header address. Inlining can form
indexed expressions only when it preserves read order; SSA-captured pointers
are never re-expanded across mutations. Constant header indices use an explicit
helper because Pawn may otherwise fold indexing and omit the original read.
Packed string literals are emitted only when their complete encoded bytes,
including padding after NUL, match the input.

Libraries stay behind includes. Matching ignores debug-only records but retains
operation, branch and native identity. Non-leaf/control-dependent routines and
unmapped include state are excluded. Debug filename/name matches alone do not
authorize substitution. Explicit fallback is still a recovery tier, not a proof
of compatibility with every runtime or host-frame-sensitive plugin.
Invalid cached compiler probes are retried within the existing probe budget;
invalid fresh output is diagnosed and never authorizes a replacement.
Probe validation includes instruction analysis; cache identity includes compiler
contents and include identities. A fresh compile cannot reuse an old target AMX.

The AMX reader bounds actual file reads as well as declared segment sizes.
Ambiguous duplicate public entries are rejected before dictionary conversion.
CLI artifact checks compare resolved paths and existing filesystem identities
before writes. A missing optional default include tree is allowed; explicit
missing roots and unresolved native ABIs remain errors.

The readable renderer shortens direct self-updates to compound assignments or
standalone increments/decrements. It compares IR operands, not rendered strings.
Indirect destinations and reads captured before mutations stay explicit; mutable
storage is not folded across calls or faulting expressions. Commutative operands
can be reordered only when they have no effects. Outer binary parentheses are
removed at assignment, return and condition boundaries while nested grouping is
preserved. These are equivalent source forms, not proof of original operator
spelling; the compiler may erase that distinction.
