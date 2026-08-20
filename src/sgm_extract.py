from __future__ import annotations

import base64
import re
import shutil
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, write_image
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


def extract_sgm_blocks(sgm_path: Path, outdir: Path | None = None, output_format: str = 'hex', write_output: bool = True) -> tuple[list[Row], list[AddressedData]]:
    content = sgm_path.read_text(encoding='latin1', errors='replace')
    rows: list[Row] = []
    segments: list[AddressedData] = []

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
        status = []
        if declared_size != len(data):
            status.append(f'size_mismatch=declared_0x{declared_size:X}_actual_0x{len(data):X}')
        if declared_end != actual_end:
            status.append(f'end_mismatch=declared_0x{declared_end:X}_actual_0x{actual_end:X}')
        status_text = '; ' + '; '.join(status) if status else ''
        rows.append({
            'name': '',
            'size': str(len(data)),
            'note': (
                f'SGM DATENBLOCK base64 decoded into memory; name={name}; start=0x{start:X}; end=0x{actual_end:X}; '
                f'declared_end=0x{declared_end:X}; declared_decompressed_size=0x{declared_size:X}; {mime_note}{status_text}'
            ),
        })
        segments.append(AddressedData(start, data))

    if not write_output:
        return rows, segments

    if outdir is None:
        raise ValueError('outdir is required when write_output is enabled')
    analysis = analyze_segments(segments)
    for warning in analysis.warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'SGM analysis: {warning}'})
    if len(analysis.warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'SGM analysis: {len(analysis.warnings) - 20} additional warnings omitted'})
    write_image(outdir, 'sgm', analysis.segments, rows, 'SGM DATENBLOCK', output_format)
    append_segment_analysis(rows, 'SGM DATENBLOCK', analysis)
    return rows, analysis.segments


def process_extracted_sgm_files(outdir: Path, output_format: str = 'hex') -> list[Row]:
    rows: list[Row] = []
    for sgm_path in sorted(outdir.glob('*.sgm')):
        block_rows, _segments = extract_sgm_blocks(sgm_path, outdir, output_format)
        rows.extend(block_rows)
    return rows


def extract_sgm(path: Path, outdir: Path, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied SGM XML/MIME flash container'}]
    block_rows, _segments = extract_sgm_blocks(target, outdir, output_format)
    rows.extend(block_rows)
    write_summary(outdir, path, 'sgm', rows)
    return rows
