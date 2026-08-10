from __future__ import annotations

import shutil
from pathlib import Path

from segment_writer import AddressedData, write_image
from utils import Row, source_copy_name, write_summary

COPY_SUFFIXES = {'.bin', '.sox', '.stt', '.iso', '.zzz', '.xsl', '.txt'}


def extract_raw(path: Path, outdir: Path, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    note = 'copied raw firmware/source artifact'
    if path.suffix.lower() == '.bin':
        note = 'copied binary firmware/image artifact'
    rows = [{'name': target.name, 'size': str(target.stat().st_size), 'note': note}]
    data = target.read_bytes()
    write_image(outdir, 'raw', [AddressedData(0, data)] if data else [], rows, 'raw artifact at base address 0x0', output_format)
    write_summary(outdir, path, path.suffix.lower().lstrip('.'), rows)
    return rows
