from __future__ import annotations

import shutil
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, memory_to_segments, write_image
from utils import Row, source_copy_name, write_summary


def parse_ihex_line(line: str, line_number: int) -> tuple[int, int, bytes]:
    line = line.strip()
    if not line:
        raise ValueError(f'line {line_number}: empty Intel HEX record')
    if not line.startswith(':'):
        raise ValueError(f'line {line_number}: missing Intel HEX colon')
    try:
        raw = bytes.fromhex(line[1:])
    except ValueError as exc:
        raise ValueError(f'line {line_number}: invalid hex: {exc}') from exc
    if len(raw) < 5:
        raise ValueError(f'line {line_number}: record too short')
    count = raw[0]
    if len(raw) != count + 5:
        raise ValueError(f'line {line_number}: byte count mismatch declared={count} actual={len(raw) - 5}')
    if (sum(raw) & 0xFF) != 0:
        raise ValueError(f'line {line_number}: checksum mismatch')
    address = int(raw[1:3].hex(), 16)
    record_type = raw[3]
    data = raw[4:-1]
    return address, record_type, data


def parse_ihex(path: Path) -> tuple[list[AddressedData], list[str]]:
    memory: dict[int, int] = {}
    warnings: list[str] = []
    upper_linear = 0
    upper_segment = 0
    text = path.read_text(encoding='latin1', errors='replace')
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        address, record_type, data = parse_ihex_line(line, line_number)
        if record_type == 0x00:
            base = (upper_linear << 16) + (upper_segment << 4)
            absolute = base + address
            for offset, value in enumerate(data):
                current = absolute + offset
                old_value = memory.get(current)
                if old_value is not None and old_value != value:
                    warnings.append(f'overlap at 0x{current:X}: 0x{old_value:02X}->0x{value:02X}')
                memory[current] = value
        elif record_type == 0x01:
            break
        elif record_type == 0x02:
            if len(data) != 2:
                raise ValueError(f'line {line_number}: invalid extended segment address length')
            upper_segment = int(data.hex(), 16)
            upper_linear = 0
        elif record_type == 0x04:
            if len(data) != 2:
                raise ValueError(f'line {line_number}: invalid extended linear address length')
            upper_linear = int(data.hex(), 16)
            upper_segment = 0
        elif record_type in {0x03, 0x05}:
            continue
        else:
            warnings.append(f'line {line_number}: unsupported Intel HEX record type 0x{record_type:02X}; skipped')
    return memory_to_segments(memory), warnings


def extract_hex(path: Path, outdir: Path, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows: list[Row] = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied Intel HEX source'}]
    raw_segments, warnings = parse_ihex(target)
    analysis = analyze_segments(raw_segments)
    for warning in warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'HEX warning: {warning}'})
    if len(warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'HEX warning: {len(warnings) - 20} additional warnings omitted'})
    for warning in analysis.warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'HEX analysis: {warning}'})
    if len(analysis.warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'HEX analysis: {len(analysis.warnings) - 20} additional warnings omitted'})
    write_image(outdir, 'hex', analysis.segments, rows, 'Intel HEX', output_format)
    append_segment_analysis(rows, 'Intel HEX', analysis)
    write_summary(outdir, path, 'hex', rows)
    return rows
