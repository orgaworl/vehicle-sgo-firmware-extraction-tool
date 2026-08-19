from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from textwrap import wrap

Row = dict[str, str]


def format_table(headers: list[str], rows: list[list[str]], max_last_column_width: int | None = None) -> list[str]:
    if not rows:
        return ['(none)']
    if max_last_column_width:
        wrapped_rows: list[list[str]] = []
        for row in rows:
            last_cell_lines = wrap(row[-1], width=max_last_column_width, break_long_words=False, break_on_hyphens=False) or ['']
            wrapped_rows.append([*row[:-1], last_cell_lines[0]])
            for line in last_cell_lines[1:]:
                wrapped_rows.append([''] * (len(row) - 1) + [line])
        rows = wrapped_rows

    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(row: list[str]) -> str:
        return '  '.join(cell.ljust(widths[index]) for index, cell in enumerate(row)).rstrip()

    return [render(headers), render(['-' * width for width in widths]), *(render(row) for row in rows)]


def safe(value: str, limit: int = 96) -> str:
    value = re.sub(r"[^0-9A-Za-z._+-]+", "_", value.strip()).strip("._")
    return (value or "unknown")[:limit]


def write_summary(outdir: Path, source: Path, kind: str, rows: list[Row]) -> None:
    item_rows = [
        [str(index), row.get('name', '-') or '-', f"{row.get('size', '0')} bytes", row.get('note', '')]
        for index, row in enumerate(rows, 1)
    ]
    lines = [
        'Firmware extraction summary',
        '===========================',
        f'Source           : {source}',
        f'Source size      : {source.stat().st_size} bytes (0x{source.stat().st_size:X})',
        f'Kind             : {kind}',
        f'Output directory : {outdir}',
        f'Output items     : {len(rows)}',
        '',
        'Items',
        '-----',
        *format_table(['#', 'Name', 'Size', 'Note'], item_rows, max_last_column_width=100),
    ]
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

SUPPORTED_SUFFIXES = {'.sgo', '.sgm', '.odx', '.odx-f', '.frf', '.frf-f', '.zip', '.tar', '.tgz', '.tar.gz', '.tbz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz', '.7z', '.rar', '.mot', '.s19', '.srec', '.hex', '.ihex', '.matt', '.bin', '.sox', '.stt', '.iso', '.zzz', '.xsl', '.txt'}
RAW_SUFFIXES = {'.bin', '.sox', '.stt', '.iso', '.zzz', '.xsl', '.txt'}




def compound_suffix(path: Path) -> str:
    name = path.name.lower()
    for suffix in ('.tar.gz', '.tar.bz2', '.tar.xz', '.odx-f', '.frf-f'):
        if name.endswith(suffix):
            return suffix
    suffix = path.suffix.lower()
    if suffix == '.gz' and name.endswith('.tgz'):
        return '.tgz'
    if suffix == '.bz2' and name.endswith('.tbz2'):
        return '.tbz2'
    if suffix == '.xz' and name.endswith('.txz'):
        return '.txz'
    return suffix


def archive_type_from_suffix(path: Path) -> str:
    return compound_suffix(path)


def suffix_type_hint(path: Path) -> str:
    suffix = compound_suffix(path)
    if suffix == '.odx-f':
        return '.odx'
    if suffix == '.frf-f':
        return '.frf'
    return suffix


def looks_like_srecord(text: str) -> bool:
    records = 0
    for line in text.splitlines()[:20]:
        line = line.strip()
        if not line:
            continue
        if len(line) >= 10 and line[0].upper() == 'S' and line[1:2] in {'0', '1', '2', '3', '5', '7', '8', '9'}:
            try:
                bytes.fromhex(line[2:])
            except ValueError:
                return False
            records += 1
    return records > 0

def decrypt_frf_prefix(encrypted_data: bytes, key_material: bytes) -> bytes:
    output = bytearray()
    key_index = 0
    first_seed = 0
    second_seed = 1
    for data_byte in encrypted_data:
        key_byte = key_material[key_index]
        first_seed = ((first_seed + key_byte) * 3) & 0xFF
        decrypted_byte = data_byte ^ (first_seed ^ 0xFF ^ second_seed ^ key_byte)
        output.append(decrypted_byte)
        second_seed = ((second_seed + 1) * first_seed) & 0xFF
        key_index = (key_index + 1) % len(key_material)
    return bytes(output)




def looks_like_ihex(text: str) -> bool:
    records = 0
    for line in text.splitlines()[:20]:
        line = line.strip()
        if not line:
            continue
        if not line.startswith(':'):
            return False
        try:
            raw = bytes.fromhex(line[1:])
        except ValueError:
            return False
        if len(raw) < 5:
            return False
        count = raw[0]
        if len(raw) != count + 5:
            return False
        if (sum(raw) & 0xFF) != 0:
            return False
        records += 1
    return records > 0

def detect_firmware_type(path: Path, frf_key: Path | None = None) -> str:
    suffix = suffix_type_hint(path)
    with path.open('rb') as handle:
        head = handle.read(65536)
    stripped = head.lstrip()

    if head.startswith(b'SGML Object File'):
        return '.sgo'
    if head.startswith(b'MATT') and len(head) >= 0x404 and head[0x400:0x404] == b'MSTR':
        return '.matt'
    if head.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
        return '.zip'
    if head.startswith(b'7z\xBC\xAF\x27\x1C'):
        return '.7z'
    if head.startswith(b'Rar!\x1A\x07'):
        return '.rar'
    if len(head) > 265 and head[257:262] == b'ustar':
        return '.tar'

    text_head = stripped[:65536].decode('latin1', errors='ignore').lower()
    if '<datenblock' in text_head or '<datenblock-daten' in text_head:
        return '.sgm'
    if '<flashdata' in text_head or '<odx' in text_head or '<data-format' in text_head:
        return '.odx'
    ascii_head = stripped[:65536].decode('ascii', errors='ignore')
    if looks_like_ihex(ascii_head):
        return '.hex'
    if looks_like_srecord(ascii_head):
        return '.mot'

    if frf_key and frf_key.exists() and head:
        try:
            decrypted_head = decrypt_frf_prefix(head[:8], frf_key.read_bytes())
            if decrypted_head.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
                return '.frf'
        except Exception:
            pass

    if suffix in SUPPORTED_SUFFIXES:
        return suffix
    return suffix

