from __future__ import annotations

import io
import zipfile
from pathlib import Path

from odx_extract import process_extracted_odx_files
from sgm_extract import process_extracted_sgm_files
from utils import Row, write_summary


def extract_zip_bytes(data: bytes, outdir: Path, prefix: str = '') -> list[Row]:
    rows: list[Row] = []
    with zipfile.ZipFile(io.BytesIO(data), 'r') as archive:
        for index, member in enumerate(archive.infolist(), 1):
            if member.is_dir():
                continue
            suffix = Path(member.filename).suffix.lower() or '.bin'
            target = outdir / f'{prefix}zip_{index:02d}{suffix}'
            target.write_bytes(archive.read(member))
            rows.append({'name': target.name, 'size': str(target.stat().st_size), 'note': f'zip member {member.filename}'})
    return rows


def extract_zip(path: Path, outdir: Path, odx_min_data_size: int = 0x100) -> list[Row]:
    rows = extract_zip_bytes(path.read_bytes(), outdir)
    rows.extend(process_extracted_odx_files(outdir, odx_min_data_size))
    rows.extend(process_extracted_sgm_files(outdir))
    write_summary(outdir, path, 'zip', rows)
    return rows
