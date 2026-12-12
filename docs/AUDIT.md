# Code audit — December 13, 2026

This review covered the AMX/debug readers, instruction analysis, include index,
library matching, stack/IR recovery, both Pawn emitters, CLI, GUI subprocess
handling, tests and package configuration. Findings below were reproduced before
their fixes. This is a regression audit, not an exhaustive equivalence proof.

## Fixed findings

| Area | Reproduced problem | Result |
| --- | --- | --- |
| Instruction semantics | Opcodes 93/94 (`sign.pri`/`sign.alt`) truncated the full register to a signed byte, including when its low byte was positive. The test VM shared the error. | Both backends and the test VM preserve upper bits unless bit 7 requires sign extension. Fixed expected-value vectors cover both registers. |
| Input preservation | A generated file hard-linked to the input passed the path-only collision check and overwrote the input. Generated files could also alias each other. | Resolved paths and existing file identity are checked before writes. |
| Compiler validation | A successful compiler exit without output could validate an AMX left by an earlier run. | The old target is removed before compilation; output must be created by the current invocation. |
| Fresh installation | An absent optional `include/` directory stopped inspection and native-free recovery. | The default is used only when present. Explicit invalid `-I` roots still fail. Missing native signatures still prevent an unverified build. |
| Error reporting | Output-directory creation and report-write failures escaped as tracebacks. | Filesystem failures return status 1 with diagnostics, even when the report cannot be saved. |
| Time limits | NaN and infinity passed positive-timeout checks. | CLI and GUI require a finite positive timeout. |
| AMX resources | A file could grow between `stat` and an unbounded read. | Chunked reads enforce the byte limit on the actual content. |
| AMX interfaces | Duplicate public entries were silently discarded by dictionary conversion. Misaligned main entries were accepted by the reader. | Ambiguous public/public-variable aliases are rejected explicitly; `cip` at header offset `0x1C` must be aligned and within code. |
| Function analysis | An image with no recoverable function entries could raise `IndexError` during branch ownership analysis. | It produces an `AMXError` diagnostic. |
| Native ABI | `"..."` in a default string was parsed as variadic; declaration-like text inside strings was indexed as code. Unknown parameters were silently omitted. | Quoted text is masked for discovery, ellipses must be actual variadic declarations, and an unparsed parameter invalidates the declaration. |
| Include state | Quoted public declarations could be treated as real state; decimal values such as `012` raised an exception. | Only code declarations are considered; decimal and hex values are parsed with their correct radix. |
| Library evidence | Cached images with valid headers but invalid instructions escaped validation. Invalid stale probe output survived a compiler that emitted nothing. | Cached and fresh probes undergo instruction analysis. Fresh probes require new output; cache keys include compiler contents and include identities. |
| GUI output | A pipe-read failure could leave the interface waiting for completion; undecodable output could stop the reader. | Output decoding replaces invalid bytes; pipes close and completion is queued on read failures. |
| Maintenance | Unused imports and a dead native-count calculation added noise. | Removed without changing the runtime dependency set. |

The sign-opcode rule was checked against open.multiplayer compiler **v3.10.11**,
`source/amx/amx.c`, `case OP_SIGN_PRI` and `case OP_SIGN_ALT`. For example,
`0x1234007F` remains `0x1234007F`; `0x12340080` becomes `-128`.

## Verification

- 53 tests pass with Python 3.12.10 and Pawn 3.10.11, with no skips. Compiler
  coverage includes stripped/debug configurations, readable and explicit output,
  references, byte accesses, arithmetic, mutation and fault scenarios.
- Added reference-store and final-byte access comparisons as audit coverage;
  those suspected bugs were not reproduced and their implementations were kept.
- A deterministic exploratory mutation run checked 2,000 one-byte changes to a
  minimal AMX, with a 64 KiB parsing limit. It produced no unexpected exception.
  This narrow corpus does not establish comprehensive fuzzing coverage.
- Scopeway strict checks run all tests and CLI/module/GUI help commands and
  report zero hygiene errors or warnings.
- Python 3.10 syntax, Markdown links/fences, workflow YAML, wheel contents and
  the public compiler showcase are checked separately.

## Remaining limits

Byte-identical reconstruction is still unavailable for arbitrary AMX input.
Conditional includes are indexed without a full Pawn preprocessor. The test VM
does not prove behavior with live plugins, host-frame-sensitive code or sleep
continuation. GUI argument/stream handling is tested without automating a desktop
session. Windows/Python 3.12 is the local runtime evidence; other platform and
Python-version jobs still require CI execution. See [validation](../VALIDATION.md).
