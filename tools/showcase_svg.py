"""Render the README comparison from the real source, AMX and recovery output."""
from __future__ import annotations

import hashlib
from html import escape
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
INK, MUTED, BLUE = '#14213D', '#69758A', '#2457E6'
TOKEN = re.compile(r'("[^"]*"|\b(?:public|stock|new|if|return)\b|\b(?:0x[0-9A-Fa-f]+|[0-9]+)\b)')


def render_comparison(original: Path, recovered: Path, assembly: Path, target: Path) -> None:
    """Write a static SVG with excerpts taken verbatim from a measured round trip."""
    source = (ROOT / 'tests/fixtures/showcase.pwn').read_text(encoding='utf-8')
    source = source[source.index('public CalculateScore(points)'):].strip()
    result = recovered.read_text(encoding='utf-8')
    result = result[result.index('stock __h_CalculateScore_40(points)'):].strip()
    raw = original.read_bytes()
    instructions = assembly.read_text(encoding='utf-8').splitlines()
    instructions = [line.rstrip() for line in instructions if int(line[:8], 16) >= 0x40]
    description = (
        'Three panels from one real recovery. Left: original CalculateScore Pawn function. '
        'Middle: the compiled AMX header bytes and function disassembly. Right: the actual '
        'generated Pawn function. Local name score becomes local_1. Both functions recover '
        'as readable Pawn, the rebuild compiles, and 13 sampled calls match. '
        'The rebuilt AMX is not byte-identical. Excerpts omit wrappers and companion support.'
    )
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1648 904" role="img" aria-labelledby="title desc">',
        '<title id="title">Original Pawn → compiled AMX → recovered Pawn</title>',
        f'<desc id="desc">{escape(description)}</desc>',
        '<rect width="1648" height="904" rx="16" fill="#F5F6F8"/>',
        '<style>text{font-family:Segoe UI,Arial,sans-serif}.code{font-family:Consolas,DejaVu Sans Mono,monospace;white-space:pre}</style>',
    ]

    def text(x: int, y: int, content: str, size: float = 20, color: str = INK,
             weight: int = 400, code: bool = False) -> None:
        class_name = ' class="code"' if code else ''
        svg.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}"{class_name}>{escape(content)}</text>')

    text(36, 55, 'Source. Bytecode. Source again.', 34, weight=650)
    text(36, 88, 'One public fixture. Actual compiler output. Actual recovered code.', 20, MUTED)
    columns = [(32, '01', 'ORIGINAL SOURCE', 'showcase.pwn'),
               (568, '02', 'COMPILED PROGRAM', 'showcase.amx'),
               (1104, '03', 'PYDEAMX RECOVERY', 'recovered.pwn')]
    for x, number, label, filename in columns:
        text(x + 4, 140, number, 19, BLUE, 700)
        text(x + 45, 140, label, 18, MUTED, 600)
        svg.append(f'<rect x="{x}" y="163" width="512" height="601" rx="10" fill="white" stroke="#DCE1E9"/>')
        svg.append(f'<path d="M{x} 219h512" stroke="#DCE1E9"/>')
        svg.append(f'<rect x="{x + 18}" y="180" width="5" height="21" rx="2" fill="{BLUE}"/>')
        text(x + 36, 199, filename, 21, INK, 600, True)
    for x, label in [(448, 'PAWN 3.10.11'), (982, 'PYDEAMX')]:
        text(x - 45, 140, label, 14, BLUE, 600)
        svg.append(f'<path d="M{x + 65} 134h24m-7-7 7 7-7 7" fill="none" stroke="{BLUE}" stroke-width="2"/>')

    def code_lines(x: int, content: str) -> None:
        for index, line in enumerate(content.splitlines()):
            y = 263 + index * 32
            text(x + 18, y, str(index + 1).rjust(2), 16, '#A1AABB', code=True)
            parts = []
            cursor = 0
            for token in TOKEN.finditer(line):
                parts.append(escape(line[cursor:token.start()]))
                value = token.group(0)
                color = '#14725F' if value.startswith('"') or value[0].isdigit() else BLUE
                parts.append(f'<tspan fill="{color}">{escape(value)}</tspan>')
                cursor = token.end()
            parts.append(escape(line[cursor:]))
            svg.append(f'<text x="{x + 58}" y="{y}" class="code" xml:space="preserve" font-size="20" fill="{INK}">{"".join(parts)}</text>')

    code_lines(32, source)
    code_lines(1104, result)
    text(592, 254, f'{len(raw)} bytes · no debug symbols · -d0 -O2 -C-', 18, MUTED)
    text(592, 293, 'HEADER / FIRST 16 FILE BYTES', 14, MUTED, 600)
    for row in range(2):
        text(592, 320 + row * 25, f'{row * 8:08X}  {raw[row * 8:row * 8 + 8].hex(" ").upper()}', 18, code=True)
    text(592, 387, 'CALCULATESCORE / CODE OFFSETS', 14, MUTED, 600)
    for index, line in enumerate(instructions):
        offset, opcode, *operands = line.split()
        operand = ' '.join(operands)
        text(592, 417 + index * 22, offset, 17, MUTED, code=True)
        text(697, 417 + index * 22, opcode, 17, BLUE, code=True)
        text(835, 417 + index * 22, operand, 17, code=True)
    text(56, 722, 'Clean Pawn function', 17, MUTED)
    text(592, 742, f'SHA-256 {hashlib.sha256(raw).hexdigest()[:16]}…', 15, MUTED, code=True)
    text(1128, 722, 'Generated function; wrappers + support separate', 17, MUTED)
    svg.append('<path d="M32 798h1584" stroke="#DCE1E9"/>')
    text(36, 836, '2 / 2 readable functions', 21, BLUE, 600)
    text(589, 836, 'Recovered Pawn compiles', 21, BLUE, 600)
    text(1128, 836, '13 sampled calls match', 21, BLUE, 600)
    text(36, 877, 'Function excerpts from the same fixture. Includes supply parameter names. Original source spelling and exact AMX bytes are not restored.', 18, MUTED)
    svg.append('</svg>')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(chr(10).join(svg) + chr(10), encoding='utf-8', newline=chr(10))
