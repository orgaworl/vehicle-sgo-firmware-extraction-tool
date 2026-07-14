from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

Row = dict[str, str]


def safe(value: str, limit: int = 96) -> str:
    value = re.sub(r"[^0-9A-Za-z._+-]+", "_", value.strip()).strip("._")
    return (value or "unknown")[:limit]


def write_summary(outdir: Path, source: Path, kind: str, rows: list[Row]) -> None:
    lines = [
        'Firmware extraction summary',
        '===========================',
        f'Source: {source}',
        f'Source size: {source.stat().st_size} bytes (0x{source.stat().st_size:X})',
        f'Kind: {kind}',
        f'Output directory: {outdir}',
        f'Output items: {len(rows)}',
        '',
        'Items',
        '-----',
    ]
    for row in rows:
        lines.append(f"- {row['name']} | {row['size']} bytes | {row['note']}")
    (outdir / 'summary.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')


def source_copy_name(suffix: str) -> str:
    return f'source{suffix.lower()}'


def local_name(tag: str) -> str:
    return tag.rsplit('}', 1)[-1]


def child_text(element: ET.Element, child_name: str) -> str:
    for child in element:
        if local_name(child.tag) == child_name and child.text:
            return child.text.strip()
    return ''


def find_child(element: ET.Element, child_name: str) -> ET.Element | None:
    for child in element:
        if local_name(child.tag) == child_name:
            return child
    return None


def clean_hex_text(value: str) -> str:
    return re.sub(r'\s+', '', value or '')


def parse_int_value(value: str) -> int:
    value = (value or '').strip()
    if not value:
        return 0
    return int(value, 16 if value.lower().startswith('0x') else 10)


def first_tag_text(text_value: str, tag: str) -> str:
    match = re.search(rf'<{tag}[^>]*>(.*?)</{tag}>', text_value, re.S | re.I)
    return match.group(1).strip() if match else ''
