# DeAMX Python

Recover 32-bit open.mp / SA-MP Pawn `.amx` programs into readable, compilable
Pawn with **Python 3.10+ and its standard library**. No Lua runtime, Lua source,
plugin loader or running game server is required for decompilation.

The default output preserves library boundaries:

```pawn
#include <open.mp>
#include "source.runtime.inc"

// Recovered gamemode callbacks and private functions follow.
```

The engine does **not** paste open.mp or other include contents into your
gamemode. Includes supply API declarations and types. Library functions can be
replaced with their include-provided versions after compiler bytecode matching.
Generated memory helpers and explicit recovery remain in a companion file.

Recovery is not exact original-text restoration. Compilation removes comments,
macro spellings, some identifiers and unused code. Unknown array layouts, VM
tricks and some library routines still require explicit recovery. Reports identify
these cases rather than inventing source or silently dropping code.

## Quick start

From a checkout, using your matching include tree:

```powershell
python deamx.py path/to/gamemode.amx -I path/to/includes -o source.pawn
```

For library verification and a checked rebuild, supply a Pawn 3.10+ compiler:

```powershell
python -m amx_decompiler path/to/gamemode.amx -I path/to/includes -o source.pawn --compiler path/to/pawncc.exe
```

The optional compiler verifies library replacements, recompiles the project and
checks original data, public names and public-variable offsets. It does not
execute the gamemode. The local `include/` and `qawno/` trees are external inputs,
excluded from the package and intended source release. Obtain compatible
versions separately; do not combine arbitrary library versions.

Install the CLI if desired:

```powershell
python -m pip install --editable .
deamx path/to/gamemode.amx -I path/to/includes -o recovered/gamemode.pwn
```

Open the desktop interface when you want file pickers, live stage progress and
an output log:

```powershell
deamx-gui
```

The same interface can be started without installing the project with
`python -m amx_decompiler.gui`. Select the AMX input, optional include trees
and compiler, then choose **Start recovery**. The process can be cancelled
before it finishes, and **Open output folder** becomes available after a
successful run. Tkinter is included with the official Windows and macOS Python
installers; Linux distributions may package it separately as `python3-tk`.

`python deamx.py`, `python -m amx_decompiler` and the installed `deamx` command
share one implementation. Linux/macOS use the same Python commands; supply a
Pawn compiler built for that system. There are no Python runtime dependencies.

## Include recovery

`-I` supplies a search tree; repeat it for additional trees. It does not copy
library implementations into the output. The `__OPEN_MP_VERSION` public variable
identifies open.mp when its matching include is available. Specify other
dependencies in their original include order:

```powershell
python -m amx_decompiler gamemode.amx -I include -I vendor --library open.mp --library streamer -o recovered/gamemode.pwn --compiler qawno/pawncc.exe
```

Native declarations already supplied by these headers are omitted. Debug file
records identify library provenance when available. Without symbols, compiled
library bodies can be compared to stripped functions. Names alone never
authorize removing a routine.

Automatic substitution currently accepts matching leaf functions without
absolute global/control-register dependencies or unmapped include-created data.
Complex library routines remain in recovery support until replacement is
verified. Full preprocessing and arbitrary library/global relocation remain
unfinished. Supply the include versions and feature configuration actually used.

## Output

| File | Purpose |
| --- | --- |
| `source.pawn` | Include directives and recovered gamemode source |
| `source.runtime.inc` | Original data, generated helpers and explicit fallbacks |
| `source.pawn.json` | Signatures, provenance, coverage, limits and validation |
| `source.pawn.asm` | Complete original disassembly, including unreachable decoys |
| `source.rebuilt.amx` | Compiler output with `--compiler` |
| `source.pawn.build.log` | Compiler diagnostics |
| `.deamx-library-cache/` | Local include/compiler-content-keyed probes |

Keep the main file and companion include together. Manual compilation:

```powershell
qawno/pawncc.exe source.pawn -iinclude -osource.manual.amx
```

Use distinct input/output paths; the tool protects the original input AMX.

## Inspection and diagnostics

```powershell
# Report and disassemble without emitting source.
python -m amx_decompiler gamemode.amx -I include --inspect

# Ignore surviving debug symbols.
python -m amx_decompiler gamemode.amx -I include --no-debug -o stripped.pwn

# Instruction-by-instruction diagnostic backend.
python -m amx_decompiler gamemode.amx -I include --backend explicit -o explicit.pwn

# Keep generated support in the same file for investigation.
python -m amx_decompiler gamemode.amx -I include --single-file -o diagnostic.pwn
```

The default backend reconstructs expressions, locals, calls, branches, switches
and natural loops. Global multidimensional arrays become declarations such as
`new players[1001][6];` when every generated offset header matches the input.
Debug dimensions take priority; stripped layouts are inferred conservatively
from referenced data. Indexed expressions preserve header reads, and captured
pointers remain captured across calls/writes. The JSON field
`readable_recovery.data_layout` records each layout and its evidence. Inferred
shapes do not establish the original enum names or declaration spelling.

Residual edges retain labels. Functions outside that pass's
supported domain retain explicit VM operations in Pawn. Unresolved ABIs or
runtime constructs emit `#error`; deleting it is not a correctness fix.

Exit codes: `0` emitted/inspected, `1` input/tool failure, `2` unresolved semantics,
`3` compilation or structural validation failure. Emission is not equivalence.

## Tests and development

```powershell
$env:PAWNCC = (Resolve-Path qawno/pawncc.exe).Path
python -m unittest discover -s tests -v
```

Compiler discovery checks `PAWNCC`, `PATH`, then local `qawno/pawncc[.exe]`.
Compiler tests skip when unavailable. The suite has 23 tests with parameterized
parser, data-layout, compiler, recovery, naming, literal-formatting and
differential-execution scenarios. The public fixtures cover debug and stripped
AMX images, references, arrays, packed strings, control flow, explicit faults
and include-provided library replacement.

See [VALIDATION.md](VALIDATION.md), [workflows](docs/WORKFLOWS.md),
[architecture](docs/ARCHITECTURE.md), and [CONTRIBUTING.md](CONTRIBUTING.md).
CI runs Windows/Linux and Python 3.10/3.12/3.13. It does not download a compiler
or private gamemodes; release checks must also run with `PAWNCC` configured.

## License and attribution

Historical DeAMX was written by trc_ (2008), updated by iAmir (2018), and credited
IllidanS4 for anti-decompiler work. This checkout replaces the implementation
with Python; Lua sources and runtime binaries have been removed.

[LICENSE](LICENSE) preserves the historical attribution and no-sale condition.
That condition is **not OSI-compatible**. Do not claim an MIT or OSI-approved
release without resolving the necessary rights. [NOTICE](NOTICE) identifies
third-party materials and separates project code from private gamemode data.
