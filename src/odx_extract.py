from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, write_image
from utils import Row, child_text, clean_hex_text, find_child, local_name, source_copy_name, write_summary


def extract_odx_segments(odx_path: Path, min_data_size: int = 0x100, base_address: int = 0) -> tuple[list[AddressedData], list[Row]]:
    rows: list[Row] = []
    try:
        root = ET.parse(odx_path).getroot()
    except ET.ParseError as exc:
        rows.append({'name': '', 'size': '0', 'note': f'ODX XML parse failed: {exc}'})
        return [], rows

    segments: list[AddressedData] = []
    cursor = base_address
    flashdata_elements = [element for element in root.iter() if local_name(element.tag) == 'FLASHDATA']
    for index, flashdata in enumerate(flashdata_elements, 1):
        data_element = find_child(flashdata, 'DATA')
        if data_element is None or not data_element.text:
            continue
        hex_text = clean_hex_text(data_element.text)
        if not hex_text:
            continue
        if len(hex_text) % 2:
            rows.append({'name': '', 'size': '0', 'note': f'{odx_path.name}: FLASHDATA #{index} has odd-length DATA hex; skipped'})
            continue
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError as exc:
            rows.append({'name': '', 'size': '0', 'note': f'{odx_path.name}: FLASHDATA #{index} DATA is not valid hex: {exc}; skipped'})
            continue

        flash_id = flashdata.attrib.get('ID', f'FLASHDATA_{index}')
        short_name = child_text(flashdata, 'SHORT-NAME') or f'FD_{index}'
        method = child_text(flashdata, 'ENCRYPT-COMPRESS-METHOD') or 'unknown'
        if len(payload) < min_data_size:
            rows.append({
                'name': '',
                'size': str(len(payload)),
                'note': f'{odx_path.name}: ODX FLASHDATA #{index} skipped: size 0x{len(payload):X} below min_data_size 0x{min_data_size:X}',
            })
            continue

        rows.append({
            'name': '',
            'size': str(len(payload)),
            'note': (
                f'{odx_path.name}: ODX FLASHDATA #{index}; id={flash_id}; short-name={short_name}; '
                f'encrypt-compress={method}; synthetic_address=0x{cursor:X}'
            ),
        })
        segments.append(AddressedData(cursor, payload))
        cursor += len(payload) + 0x1000
    return segments, rows


def process_extracted_odx_files(outdir: Path, min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    rows: list[Row] = []
    segments: list[AddressedData] = []
    cursor = 0
    odx_files = list(outdir.glob('*.odx')) + list(outdir.glob('*.odx-f'))
    for odx_path in sorted(odx_files):
        file_segments, file_rows = extract_odx_segments(odx_path, min_data_size, cursor)
        rows.extend(file_rows)
        segments.extend(file_segments)
        if file_segments:
            cursor = max(segment.end for segment in file_segments) + 0x1000 + 1

    analysis = analyze_segments(segments)
    for warning in analysis.warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'ODX analysis: {warning}'})
    if len(analysis.warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'ODX analysis: {len(analysis.warnings) - 20} additional warnings omitted'})
    write_image(outdir, 'odx', analysis.segments, rows, 'ODX FLASHDATA synthetic layout', output_format)
    append_segment_analysis(rows, 'ODX FLASHDATA', analysis)
    return rows


def extract_odx(path: Path, outdir: Path, min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied ODX XML flash container'}]
    rows.extend(process_extracted_odx_files(outdir, min_data_size, output_format))
    write_summary(outdir, path, 'odx', rows)
    return rows
