from __future__ import annotations

import io
import zipfile
from pathlib import Path

from odx_extract import process_extracted_odx_files
from sgm_extract import process_extracted_sgm_files
from utils import Row, write_summary
from zip_extract import extract_zip_bytes


def decrypt_frf(encrypted_data: bytes, key_material: bytes) -> bytes:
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


def extract_frf(path: Path, outdir: Path, frf_key: Path, odx_min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    decrypted = decrypt_frf(path.read_bytes(), frf_key.read_bytes())
    if not zipfile.is_zipfile(io.BytesIO(decrypted)):
        raise ValueError('FRF decrypted data is not a ZIP container')
    rows = extract_zip_bytes(decrypted, outdir)
    rows.extend(process_extracted_odx_files(outdir, odx_min_data_size, output_format))
    rows.extend(process_extracted_sgm_files(outdir, output_format))
    decrypted_name = 'decrypted.zip'
    (outdir / decrypted_name).write_bytes(decrypted)
    rows.append({'name': decrypted_name, 'size': str(len(decrypted)), 'note': 'decrypted FRF ZIP container'})
    write_summary(outdir, path, 'frf', rows)
    return rows
