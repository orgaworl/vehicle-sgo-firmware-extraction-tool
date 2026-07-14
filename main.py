#!/usr/bin/env python3
"""Extract vehicle firmware containers for analysis.

Format-specific extraction code lives in sibling modules:
- frf_extract.py
- zip_extract.py
- odx_extract.py
- sgm_extract.py
- raw_extract.py

Shared helpers live in utils.py.
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'src'))

from frf_extract import extract_frf
from hex_extract import extract_hex
from mot_extract import extract_mot
from odx_extract import extract_odx
from raw_extract import COPY_SUFFIXES, extract_raw
from sgm_extract import extract_sgm
from sgo_extract import DEFAULT_BCB_TYPE1_KEYS, extract as extract_sgo
from utils import detect_firmware_type, safe
from zip_extract import ARCHIVE_SUFFIXES, extract_zip


def extract_one(path: Path, outdir: Path | None, frf_key: Path, payload_mode: str, bcb_keys: tuple[bytes, ...], odx_min_data_size: int) -> Path:
    detected_type = detect_firmware_type(path, frf_key)
    outdir = outdir or Path('extracted') / safe(path.stem)
    outdir.mkdir(parents=True, exist_ok=True)

    if detected_type == '.sgo':
        return extract_sgo(path, outdir, payload_mode, bcb_keys)
    if detected_type == '.frf':
        extract_frf(path, outdir, frf_key, odx_min_data_size)
        return outdir
    if detected_type in ARCHIVE_SUFFIXES:
        extract_zip(path, outdir, odx_min_data_size)
        return outdir
    if detected_type == '.mot':
        extract_mot(path, outdir)
        return outdir
    if detected_type == '.hex':
        extract_hex(path, outdir)
        return outdir
    if detected_type == '.odx':
        extract_odx(path, outdir, odx_min_data_size)
        return outdir
    if detected_type == '.sgm':
        extract_sgm(path, outdir)
        return outdir
    if detected_type in COPY_SUFFIXES:
        extract_raw(path, outdir)
        return outdir
    raise ValueError(f'unsupported file type {detected_type or path.suffix}')


def batch_extract(files: list[Path], out_root: Path, frf_key: Path, payload_mode: str, bcb_keys: tuple[bytes, ...], odx_min_data_size: int) -> Path:
    out_root.mkdir(parents=True, exist_ok=True)
    rows = []
    for path in files:
        item_out = out_root / safe(path.stem)
        try:
            result = extract_one(path, item_out, frf_key, payload_mode, bcb_keys, odx_min_data_size)
            status = 'ok'
            message = str(result)
            output_count = len([p for p in result.iterdir() if p.is_file()])
        except Exception as exc:
            status = 'fail'
            message = str(exc)
            output_count = 0
        rows.append({
            'file': str(path),
            'suffix': path.suffix.lower(),
            'detected_type': detect_firmware_type(path, frf_key),
            'size': path.stat().st_size,
            'status': status,
            'outputs': output_count,
            'message': message,
        })

    manifest = out_root / 'manifest.csv'
    with manifest.open('w', newline='', encoding='utf-8-sig') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    lines = [
        'Firmware extraction batch',
        '=========================',
        f'Tested files: {len(rows)}',
        f'OK: {sum(row["status"] == "ok" for row in rows)}',
        f'Fail: {sum(row["status"] != "ok" for row in rows)}',
        f'Manifest: {manifest.name}',
        '',
        'By suffix:',
    ]
    suffix_counts = Counter((row['detected_type'], row['status']) for row in rows)
    for (suffix, status), count in sorted(suffix_counts.items()):
        lines.append(f'- {suffix} {status}: {count}')
    (out_root / 'summary.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return out_root


def main() -> None:
    epilog = r"""Supported input types:
  .sgo                  Split SGO into flash blocks and build a combined image.
  .frf                  Decrypt VAG FRF, unpack ZIP contents, then process nested ODX/SGM.
  .zip/.tar/.7z/.rar    Unpack archive contents, then process nested ODX/SGM.
  .odx/.odx-f           Extract FLASHDATA <DATA> hex payloads to .bin; small DATA entries are skipped by default.
  .mot/.s19/.srec        Convert Motorola S-record text to segmented binary.
  .hex/.ihex             Convert Intel HEX text to segmented binary.
  .sgm                  Decode DATENBLOCK base64 segments and build combined image.
  .bin/.sox/.stt/...    Copy raw artifact to the output directory.

Examples:
  uv run python .\main.py firmware\VW\example.sgo
  uv run python .\main.py firmware\VW\example.sgm
  uv run python .\main.py firmware\AUDI\example.odx -o extracted\audi_odx
  uv run python .\main.py firmware\BENTLEY\a.frf firmware\VW\b.sgm --batch-out extracted\batch
"""
    parser = argparse.ArgumentParser(
        prog='firmware-extract',
        description=(
            'Extract vehicle ECU firmware containers/artifacts. Supports SGO, FRF, ZIP, ODX, SGM, '
            'and raw firmware-like files.'
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )
    required = parser.add_argument_group('required arguments')
    required.add_argument(
        'files',
        nargs='+',
        type=Path,
        metavar='FILE',
        help='Required. One or more input files: .sgo, .frf, .frf-f, .zip, .tar, .tgz, .tar.gz, .7z, .rar, .odx, .odx-f, .sgm, .mot, .s19, .srec, .hex, .ihex, .bin, .sox, .stt, .iso, .zzz, .xsl, .txt.',
    )
    optional = parser.add_argument_group('optional arguments')
    optional.add_argument(
        '-o',
        '--outdir',
        type=Path,
        metavar='DIR',
        help='Optional. Output directory for single-file extraction. Default: extracted/<input_stem>. Ignored in batch mode.',
    )
    optional.add_argument(
        '--batch-out',
        type=Path,
        metavar='DIR',
        help='Optional. Batch output root. Default when multiple files are provided: extracted. Each file writes to DIR/<input_stem>.',
    )
    optional.add_argument(
        '--frf-key',
        type=Path,
        default=Path('data/frf.key'),
        metavar='FILE',
        help='Optional. FRF decryption key file. Default: data/frf.key. Only required for .frf extraction.',
    )
    optional.add_argument(
        '--odx-min-data-size',
        type=lambda value: int(value, 0),
        default=0x100,
        metavar='N',
        help='Optional. ODX only. Skip FLASHDATA <DATA> payloads smaller than N bytes. Accepts decimal or hex. Default: 0x100.',
    )
    optional.add_argument(
        '--payload-mode',
        choices=('auto', 'decoded', 'encoded'),
        default='auto',
        metavar='MODE',
        help='Optional. SGO only. auto=decoded when possible else encoded; decoded=BCB-decoded bytes; encoded=stored payload after SGO inversion. Default: auto.',
    )
    optional.add_argument(
        '--bcb-key',
        default=','.join(key.decode('ascii') for key in DEFAULT_BCB_TYPE1_KEYS),
        metavar='KEYS',
        help='Optional. SGO only. Comma-separated BCB Type1 XOR keys to try in order. Default: built-in known VAG keys.',
    )
    args = parser.parse_args()
    bcb_keys = tuple(item.encode('latin1') for item in args.bcb_key.split(',') if item)
    if len(args.files) > 1 or args.batch_out:
        out = batch_extract(args.files, args.batch_out or Path('extracted'), args.frf_key, args.payload_mode, bcb_keys, args.odx_min_data_size)
    else:
        out = extract_one(args.files[0], args.outdir, args.frf_key, args.payload_mode, bcb_keys, args.odx_min_data_size)
    print(f'Extracted to: {out}')


if __name__ == '__main__':
    main()
