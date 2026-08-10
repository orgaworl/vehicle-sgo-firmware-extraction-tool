from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from segment_writer import AddressedData, write_image
from utils import Row, child_text, clean_hex_text, find_child, local_name, source_copy_name, write_summary


def extract_odx_hex_data(odx_path: Path, outdir: Path, min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    rows: list[Row] = []
    try:
        root = ET.parse(odx_path).getroot()
    except ET.ParseError as exc:
        rows.append({'name': '', 'size': '0', 'note': f'ODX XML parse failed: {exc}'})
        return rows

    flashdata_elements = [element for element in root.iter() if local_name(element.tag) == 'FLASHDATA']
    for index, flashdata in enumerate(flashdata_elements, 1):
        data_element = find_child(flashdata, 'DATA')
        if data_element is None or not data_element.text:
            continue
        hex_text = clean_hex_text(data_element.text)
        if not hex_text:
            continue
        if len(hex_text) % 2:
            rows.append({'name': '', 'size': '0', 'note': f'FLASHDATA #{index} has odd-length DATA hex; skipped'})
            continue
        try:
            payload = bytes.fromhex(hex_text)
        except ValueError as exc:
            rows.append({'name': '', 'size': '0', 'note': f'FLASHDATA #{index} DATA is not valid hex: {exc}; skipped'})
            continue

        flash_id = flashdata.attrib.get('ID', f'FLASHDATA_{index}')
        short_name = child_text(flashdata, 'SHORT-NAME') or f'FD_{index}'
        method = child_text(flashdata, 'ENCRYPT-COMPRESS-METHOD') or 'unknown'
        if len(payload) < min_data_size:
            rows.append({
                'name': '',
                'size': str(len(payload)),
                'note': f'ODX FLASHDATA #{index} skipped: size 0x{len(payload):X} below min_data_size 0x{min_data_size:X}',
            })
            continue

        prefix = f'odx_data_{index:02d}'
        write_image(
            outdir,
            prefix,
            [AddressedData(0, payload)],
            rows,
            f'ODX FLASHDATA DATA hex at base address 0x0; id={flash_id}; short-name={short_name}; encrypt-compress={method}',
            output_format,
        )
    return rows


def process_extracted_odx_files(outdir: Path, min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    rows: list[Row] = []
    odx_files = list(outdir.glob('*.odx')) + list(outdir.glob('*.odx-f'))
    for odx_path in sorted(odx_files):
        rows.extend(extract_odx_hex_data(odx_path, outdir, min_data_size, output_format))
    return rows


def extract_odx(path: Path, outdir: Path, min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied ODX XML flash container'}]
    rows.extend(extract_odx_hex_data(target, outdir, min_data_size, output_format))
    write_summary(outdir, path, 'odx', rows)
    return rows
