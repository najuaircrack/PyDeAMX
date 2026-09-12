# Usage and maintenance workflows

## Recover a gamemode

1. Preserve the original AMX and obtain matching include versions/configuration.
2. Inspect it with `python -m amx_decompiler input.amx -I include --inspect`.
3. Recover into a separate directory with `-o recovered/source.pwn`. Add
   `--library` entries in include order; open.mp can be auto-detected.
4. Supply `--compiler path/to/pawncc` to verify supported library substitutions,
   compile output and check original data/public layout.
5. Review JSON and compiler diagnostics. Fix unresolved constructs at their
   cause rather than deleting generated `#error` directives.
6. Test representative behavior with matching natives/plugins before relying
   on the result. A successful compile is insufficient.

Move the main Pawn file and `.runtime.inc` together. Original libraries remain
separate dependencies. Deleting the generated `.deamx-library-cache/` forces
fresh compiler probes; it contains no authoritative source edits.

For an interactive run, install the package and launch `deamx-gui`. Choose the
input AMX, add include directories with **Add...**, select the optional Pawn
compiler, and start recovery. The window streams CLI stages and diagnostics,
keeps the controls separate from the log, and enables **Open output folder**
when the command exits successfully. `Cancel` terminates the active recovery
process.

## Diagnose include problems

`-I` controls lookup/signature indexing. `--library` selects emitted directives.
Indexing a file does not import it. The compiler receives the same search roots.
Reports retain declaration provenance and conflicting native ABIs. Use a
narrower, correct include tree when conditional/versioned declarations conflict.
The index is not a complete preprocessor. Version-public mismatches are rejected.

Library matching compares compiler output, not names. Current substitution
accepts leaf functions with standard parameters and mapped include data.
Unverified debug-identified library bodies remain in recovery support instead
of the main gamemode. Unidentified stripped code retains stable names and is
not silently discarded.

## Review recovered arrays

Inspect `readable_recovery.data_layout` in the JSON report. Debug dimensions
and inferred relative-header layouts have separate evidence labels. The
generated data declarations live in `.runtime.inc`; do not remove their offset
headers or reorder data without updating remaining raw-address operations.
Use `--compiler` to check that every original initialized byte survives.
Matching layout alone does not establish behavior: test row arguments, writes
and packed characters as well. Original enum fields and names cannot be inferred
uniquely from numeric payloads.

## Develop a change

```powershell
python -m pip install --editable .
$env:PAWNCC = (Resolve-Path qawno/pawncc.exe).Path
python -m unittest discover -s tests -v
```

POSIX equivalent:

```sh
PAWNCC=/path/to/pawncc python -m unittest discover -s tests -v
```

Add a minimal Pawn fixture for semantic changes. Compile with/without debug
symbols and compare returns, native effects and state. Test behavior, not only
source spelling. Parser changes need malformed-record and bounded-failure
tests. Use the explicit backend and disassembly to diagnose lifting errors.

Private inputs, generated probes and third-party distributions stay out of
commits. Inspect skipped tests: CI deliberately skips unavailable compilers
and private inputs, which is not compiler validation.

## Prepare a public release

- Run the full compiler suite and record compiler/Python versions and skips.
- Build with `python -m pip wheel --no-deps . --wheel-dir dist`; inspect the
  wheel for Python code/license metadata only, without private gamemodes,
  binaries, Lua runtimes or local include trees.
- Verify README commands and report fields against the CLI.
- Retain LICENSE and NOTICE. Resolve the historical no-sale restriction before
  claiming an OSI-approved license; the port does not imply relicensing.
- Review package contents and distribution rights before publishing. This
  repository workflow does not publish or upload anything automatically.
