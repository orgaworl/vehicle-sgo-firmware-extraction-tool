from __future__ import annotations

import shutil
from pathlib import Path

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
    if not raw:
        return None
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


def parse_mot(path: Path) -> tuple[list[tuple[int, int, bytes]], list[str]]:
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

    if not memory:
        return [], warnings

    addrs = sorted(memory)
    segments: list[tuple[int, int, bytes]] = []
    start = prev = addrs[0]
    buf = bytearray([memory[start]])
    for address in addrs[1:]:
        if address == prev + 1:
            buf.append(memory[address])
        else:
            segments.append((start, prev, bytes(buf)))
            start = address
            buf = bytearray([memory[address]])
        prev = address
    segments.append((start, prev, bytes(buf)))
    return segments, warnings

def extract_mot(path: Path, outdir: Path) -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows: list[Row] = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied MOT/S-record source'}]
    segments, warnings = parse_mot(target)
    for index, (start, end, data) in enumerate(segments, 1):
        output_name = f'mot_0x{start:08X}-0x{end:08X}_0x{len(data):X}.bin'
        (outdir / output_name).write_bytes(data)
        rows.append({'name': output_name, 'size': str(len(data)), 'note': f'MOT/S-record segment #{index}; start=0x{start:X}; end=0x{end:X}'})

    if len(segments) > 1:
        base = min(start for start, _, _ in segments)
        top = max(end for _, end, _ in segments)
        combined = bytearray(b'\xFF' * (top - base + 1))
        for start, _, data in segments:
            offset = start - base
            combined[offset : offset + len(data)] = data
        combined_name = f'combined_0x{base:08X}-0x{top:08X}.bin'
        (outdir / combined_name).write_bytes(combined)
        rows.append({'name': combined_name, 'size': str(len(combined)), 'note': f'MOT/S-record combined image; segments={len(segments)}; gap fill=0xFF'})

    for warning in warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'MOT warning: {warning}'})
    if len(warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'MOT warning: {len(warnings) - 20} additional overlap warnings omitted'})
    write_summary(outdir, path, 'mot', rows)
    return rows
