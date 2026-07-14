from __future__ import annotations

import base64
import re
import shutil
from pathlib import Path

from utils import Row, first_tag_text, parse_int_value, source_copy_name, write_summary


def sgm_base64_payload(block_text: str) -> tuple[str, str]:
    data_text = first_tag_text(block_text, 'DATENBLOCK-DATEN')
    if not data_text:
        return '', 'missing DATENBLOCK-DATEN'
    body = re.split(r'\r?\n\s*\r?\n', data_text, maxsplit=1)
    body_text = body[1] if len(body) > 1 else data_text
    payload = ''.join(re.findall(r'[A-Za-z0-9+/=]+', body_text))
    mime_note = 'MIME headers removed' if len(body) > 1 else 'plain base64 text'
    return payload, mime_note


def extract_sgm_blocks(sgm_path: Path, outdir: Path) -> list[Row]:
    content = sgm_path.read_text(encoding='latin1', errors='replace')
    rows: list[Row] = []
    blocks: list[tuple[int, int, int, bytes, str, str]] = []

    for index, match in enumerate(re.finditer(r'<DATENBLOCK>.*?</DATENBLOCK>', content, re.S | re.I), 1):
        block_text = match.group(0)
        name = first_tag_text(block_text, 'DATENBLOCK-NAME') or f'DATENBLOCK_{index}'
        start_text = first_tag_text(block_text, 'START-ADR') or '0'
        end_text = first_tag_text(block_text, 'END-ADR')
        declared_size_text = first_tag_text(block_text, 'GROESSE-DEKOMPRIMIERT')
        payload_text, mime_note = sgm_base64_payload(block_text)
        if not payload_text:
            rows.append({'name': '', 'size': '0', 'note': f'SGM block {index} {name}: no DATENBLOCK-DATEN payload; skipped'})
            continue
        try:
            data = base64.b64decode(payload_text, validate=False)
        except Exception as exc:
            rows.append({'name': '', 'size': '0', 'note': f'SGM block {index} {name}: base64 decode failed: {exc}'})
            continue

        start = parse_int_value(start_text)
        declared_end = parse_int_value(end_text) if end_text else start + len(data) - 1
        declared_size = parse_int_value(declared_size_text) if declared_size_text else len(data)
        actual_end = start + len(data) - 1
        output_name = f'sgm_0x{start:08X}-0x{actual_end:08X}_0x{len(data):X}.bin'
        target = outdir / output_name
        target.write_bytes(data)
        status = []
        if declared_size != len(data):
            status.append(f'size_mismatch=declared_0x{declared_size:X}_actual_0x{len(data):X}')
        if declared_end != actual_end:
            status.append(f'end_mismatch=declared_0x{declared_end:X}_actual_0x{actual_end:X}')
        status_text = '; ' + '; '.join(status) if status else ''
        rows.append({
            'name': target.name,
            'size': str(len(data)),
            'note': (
                f'SGM DATENBLOCK base64 decoded; name={name}; start=0x{start:X}; end=0x{actual_end:X}; '
                f'declared_end=0x{declared_end:X}; declared_decompressed_size=0x{declared_size:X}; {mime_note}{status_text}'
            ),
        })
        blocks.append((start, actual_end, declared_end, data, name, target.name))

    if len(blocks) > 1:
        base = min(start for start, _, _, _, _, _ in blocks)
        top = max(actual_end for _, actual_end, _, _, _, _ in blocks)
        combined = bytearray(b'\xFF' * (top - base + 1))
        warnings: list[str] = []
        for start, _, _, data, name, _ in sorted(blocks, key=lambda item: item[0]):
            offset = start - base
            existing = combined[offset : offset + len(data)]
            if any(value != 0xFF for value in existing):
                warnings.append(f'overlap at block {name} start=0x{start:X}')
            combined[offset : offset + len(data)] = data
        combined_name = f'combined_0x{base:08X}-0x{top:08X}.bin'
        (outdir / combined_name).write_bytes(combined)
        covered = sum(len(data) for _, _, _, data, _, _ in blocks)
        gap_bytes = len(combined) - covered
        note = f'SGM combined image from decoded blocks; base=0x{base:X}; end=0x{top:X}; blocks={len(blocks)}; data_bytes=0x{covered:X}; gap_fill_0xFF_bytes=0x{gap_bytes:X}'
        if warnings:
            note += '; warnings=' + '; '.join(warnings)
        rows.append({'name': combined_name, 'size': str(len(combined)), 'note': note})
    return rows


def process_extracted_sgm_files(outdir: Path) -> list[Row]:
    rows: list[Row] = []
    for sgm_path in sorted(outdir.glob('*.sgm')):
        rows.extend(extract_sgm_blocks(sgm_path, outdir))
    return rows


def extract_sgm(path: Path, outdir: Path) -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied SGM XML/MIME flash container'}]
    rows.extend(extract_sgm_blocks(target, outdir))
    write_summary(outdir, path, 'sgm', rows)
    return rows
