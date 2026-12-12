# Contributing

Use Python 3.10+ and the standard library. Read [architecture](docs/ARCHITECTURE.md)
and [validation scope](VALIDATION.md) before changing recovery semantics.

Agent Scopeway is optional development tooling and requires Node.js 22+ and Git.
The repository setup uses the pinned GitHub revision below through npx:

```powershell
npx.cmd --yes github:najuaircrack/agent-scopeway#5043b87347f4214523d65f057095bb9e3aaae8ed check
npx.cmd --yes github:najuaircrack/agent-scopeway#5043b87347f4214523d65f057095bb9e3aaae8ed blueprint match --file amx_decompiler/amx.py
```

On Linux/macOS, replace `npx.cmd` with `npx`. The first run downloads and caches
the CLI. Configuration lives in `.scopeway/config.json`, reference blueprints in
`.scopeway/blueprints/`, and agent instructions in `AGENTS.md`. Checks run the
unittest suite, all three entry-point help commands, and changed-file hygiene.
Set `PAWNCC` as described below for compiler coverage. Scopeway logs and receipts
under `.work/` are ignored by Git.

Run `python -m unittest discover -s tests -v`, with `PAWNCC` configured for
compiler/differential tests. A green run with skips does not demonstrate that
new output compiles or preserves behavior.

Bug reports should include a minimal redistributable Pawn fixture, compiler
version/flags, include versions, command and report excerpt. Do not post private
gamemodes or code you cannot redistribute. If an input cannot be shared, retain
its hash and isolate the smallest relevant instruction sequence.

Preserve input files, bounded failure, evaluation order and native argument ABI.
Never guess opcode lengths, replace failed analysis with empty bodies, remove
functions based only on names, or turn unsupported instructions into successful
returns. Prefer a precise diagnostic and faithful explicit recovery.

Keep include-provided code behind its boundary. Add behavior regressions for
lifting and library replacement rules. Update help/docs for output or support
changes. PRs should describe the triggering input, resulting behavior, tests and
remaining limits. Generated/private artifacts, compilers, Lua files and local
include trees do not belong in releases. Retain attribution/license notices;
license changes require the rights to make them.
