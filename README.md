<div align="center">
  <img src="docs/assets/logo.svg" alt="PyDeAMX logo" width="88" height="88">
  <h1>PyDeAMX</h1>
  <p><strong>Recover readable Pawn from compiled AMX.</strong></p>
  <p>Python 3.10+ · Standard library · open.mp / SA-MP</p>
  <p><a href="docs/WORKFLOWS.md">Usage guide</a> · <a href="docs/SHOWCASE.md">Full example</a> · <a href="VALIDATION.md">Validation</a></p>
</div>

## From source to recovery

Write a Pawn program, compile it to `.amx`, then use PyDeAMX to recover readable
`.pwn` source. The comparison below shows the same function at each step.

[![Original Pawn source, actual compiled AMX bytes and disassembly, then the function recovered by PyDeAMX](docs/assets/comparison.svg)](docs/SHOWCASE.md)

This is real output from our [public fixture](tests/fixtures/showcase.pwn), compiled
without debug symbols. Both functions were recovered and recompiled; 13 sampled
calls matched. [View the complete recovered source and evidence →](docs/SHOWCASE.md)

## Get started

Install from a checkout with **Python 3.10+**:

```sh
git clone https://github.com/najuaircrack/PyDeAMX.git
cd PyDeAMX
python -m pip install --editable .
```

Recover your program using its matching include files:

```sh
deamx gamemode.amx -I path/to/includes -o recovered/gamemode.pwn
```

To compile and validate the recovered source, add a compatible Pawn 3.10+ compiler
(`pawncc.exe` on Windows):

```sh
deamx gamemode.amx -I path/to/includes -o recovered/gamemode.pwn --compiler path/to/pawncc
```

Prefer a desktop window? Run `deamx-gui` to choose files and start recovery.
From a checkout, `python -m amx_decompiler` and `python -m amx_decompiler.gui`
also work. The desktop interface requires Tkinter.

## What you get

| Output | Purpose |
| --- | --- |
| `gamemode.pwn` | Readable functions and callbacks |
| `gamemode.runtime.inc` | Preserved data and recovery helpers |
| `gamemode.pwn.json` | Recovery coverage and validation results |
| `gamemode.pwn.asm` | Original disassembly |
| `gamemode.rebuilt.amx` | Recompiled output with `--compiler` |

Keep the `.pwn` and `.runtime.inc` together. Supply the correct include versions
and keep the original AMX separate from the output.

## Recovery limits

Supported expressions, control flow and arrays become readable Pawn. Debug symbols
and include declarations improve names; unsupported operations remain explicit
or produce diagnostics.

**Recovery does not guarantee the original source text or a byte-identical AMX.**
The example recompiles and matches sampled behavior, but its binary differs.
Add `--require-byte-identical` with `--compiler` to check every byte and return
exit code `4` on a mismatch. Read the [validation details](VALIDATION.md).

## Development

```sh
python -m unittest discover -s tests -v
python tools/showcase.py --compiler path/to/pawncc
```

Compiler tests need `PAWNCC` and matching includes. See
[CONTRIBUTING.md](CONTRIBUTING.md) for setup and
[GitHub Actions](https://github.com/najuaircrack/PyDeAMX/actions/workflows/tests.yml)
for CI runs.

## License and credits

Based on historical DeAMX by **trc_**, updated by **iAmir**, with credits to
**IllidanS4**. This implementation uses Python. The [historical license](LICENSE)
includes a no-sale restriction; see [NOTICE](NOTICE) for attribution.
