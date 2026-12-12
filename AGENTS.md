# PyDeAMX agent instructions

Use Python 3.10+ and the standard library for project code. Read
`CONTRIBUTING.md`, `docs/ARCHITECTURE.md` and `VALIDATION.md` before changing
recovery semantics. Preserve input files, bounded failure, evaluation order,
native argument ABI and include boundaries.

Scopeway is development tooling run through npx. In every command below, replace
`npx scopeway` with the pinned invocation:

```powershell
npx.cmd --yes github:najuaircrack/agent-scopeway#5043b87347f4214523d65f057095bb9e3aaae8ed <command>
```

On Linux/macOS use `npx` in place of `npx.cmd`. Use the same revision when
initializing or updating the setup. `.scopeway/config.json` runs unittest and the
three entry-point help checks from the existing CI workflow. Compiler-dependent
tests require a compatible Pawn compiler via `PAWNCC` or the documented discovery
paths; skipped tests do not establish compilation or behavioral parity. No Python
linter is configured in this repository.

The Python and reverse engineering blueprints match this repository's package and
tests. Use the actual AMX parser and its companion files as the binary reference.
The desktop UI uses Tkinter; Scopeway's web UI scanner does not cover it.

<!-- scopeway:begin -->
## Agent Scopeway Workflow

Follow these four rules on every task:

### 1. Follow Reference Blueprints First
- Before editing or creating a file, run `npx scopeway blueprint match --file <path>`.
- When a blueprint matches, follow its structure, conventions, and reference file instead of inventing a new style.
- When you establish a new core pattern, save it with `npx scopeway blueprint add` so future sessions stay consistent.

### 2. Keep Code & UI Clean
- Write readable, self-explanatory code. Avoid obvious narrating comments; comment only non-obvious invariants or external constraints.
- Leave no `TODO`/`FIXME` comments, unused code, or debug logs.
- For UI work, read `.scopeway/ux.json` (or run `npx scopeway ux check`). Follow project tokens, avoid banned patterns, and handle empty, loading, error, and mobile states.

### 3. Communicate Clearly With Flowcharts
- **Routine work:** Execute quietly and report a concise 3–5 bullet summary when finished.
- **Critical decisions** (architecture, database schema, auth/security, public API, major UX tradeoffs): Stop first, show a small Mermaid flowchart, explain the options in plain English (max 5 lines), and ask before proceeding.
- **Task complete:** Run `npx scopeway explain` and include a short "How it works now" summary with a Mermaid flowchart of the changed flow.

### 4. Finish the Full Task & Verify Before Claiming Done
- Complete every requested file, route, and edge case. Never stop midway with excuses ("you can follow the same pattern for the rest") or leave truncation comments (`// ... existing code`) or stubs (`todo!()`, `NotImplementedError`). Stop early only for real external blockers or critical decisions requiring user input.
- For noisy commands or large logs, use `npx scopeway run -- <command>` and `npx scopeway search "<query>" --file .work/last-run.log` to keep raw output out of context.
- Run `npx scopeway check` to pass tests, lint, and code hygiene checks.
- If `scopeway.acceptance.json` exists, commit your changes and run `npx scopeway verify run` followed by `npx scopeway verify check --require`.
<!-- scopeway:end -->
