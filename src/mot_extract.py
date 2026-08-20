from __future__ import annotations

import shutil
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, memory_to_segments, write_image
from utils import Row, source_copy_name, write_summary

ADDRESS_LENGTHS = {'1': 2, '2': 3, '3': 4}


def parse_srecord_line(line: str, line_number: int) -> tuple[int, bytes] | None:
    line = line.strip()
    if not line:
        return None
    if len(line) < 4 or line[0].upper() != 'S':
        raise ValueError(f'line {line_number}: not an S-record line')
    record_type = line[1]
    if record_type not in ADDRESS_LENGTHS:
        return None
    try:
        raw = bytes.fromhex(line[2:])
    except ValueError as exc:
        raise ValueError(f'line {line_number}: invalid hex: {exc}') from exc
    count = raw[0]
    if count != len(raw) - 1:
        raise ValueError(f'line {line_number}: byte count mismatch declared={count} actual={len(raw) - 1}')
    if (sum(raw) & 0xFF) != 0xFF:
        raise ValueError(f'line {line_number}: checksum mismatch')
    address_len = ADDRESS_LENGTHS[record_type]
    if count < address_len + 1:
        raise ValueError(f'line {line_number}: record too short')
    address = int(raw[1 : 1 + address_len].hex(), 16)
    data = raw[1 + address_len : -1]
    return address, data


def parse_mot(path: Path) -> tuple[list[AddressedData], list[str]]:
    memory: dict[int, int] = {}
    warnings: list[str] = []
    text = path.read_text(encoding='latin1', errors='replace')
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        record = parse_srecord_line(line, line_number)
        if record is None:
            continue
        address, data = record
        for offset, value in enumerate(data):
            current = address + offset
            old_value = memory.get(current)
            if old_value is not None and old_value != value:
                warnings.append(f'overlap at 0x{current:X}: 0x{old_value:02X}->0x{value:02X}')
            memory[current] = value
    return memory_to_segments(memory), warnings


def extract_mot(path: Path, outdir: Path, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows: list[Row] = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied MOT/S-record source'}]
    raw_segments, warnings = parse_mot(target)
    analysis = analyze_segments(raw_segments)
    for warning in warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'MOT warning: {warning}'})
    if len(warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'MOT warning: {len(warnings) - 20} additional overlap warnings omitted'})
    for warning in analysis.warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'MOT analysis: {warning}'})
    if len(analysis.warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'MOT analysis: {len(analysis.warnings) - 20} additional warnings omitted'})
    write_image(outdir, 'mot', analysis.segments, rows, 'MOT/S-record', output_format)
    append_segment_analysis(rows, 'MOT/S-record', analysis)
    write_summary(outdir, path, 'mot', rows)
    return rows
