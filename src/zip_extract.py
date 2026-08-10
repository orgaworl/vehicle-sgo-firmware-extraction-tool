from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from odx_extract import process_extracted_odx_files
from sgm_extract import process_extracted_sgm_files
from utils import Row, archive_type_from_suffix, safe, write_summary

ARCHIVE_SUFFIXES = {'.zip', '.tar', '.tgz', '.tar.gz', '.tbz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz', '.7z', '.rar'}


def archive_member_name(index: int, member_name: str, prefix: str = 'archive') -> str:
    suffix = ''.join(Path(member_name).suffixes[-2:]).lower()
    if suffix.startswith('.tar.'):
        pass
    else:
        suffix = Path(member_name).suffix.lower()
    return f'{prefix}_{index:02d}{suffix or ".bin"}'


def extract_zip_bytes(data: bytes, outdir: Path, prefix: str = '') -> list[Row]:
    rows: list[Row] = []
    with zipfile.ZipFile(io.BytesIO(data), 'r') as archive:
        output_index = 1
        for member in archive.infolist():
            if member.is_dir():
                continue
            target = outdir / archive_member_name(output_index, member.filename, prefix + 'zip')
            target.write_bytes(archive.read(member))
            rows.append({'name': target.name, 'size': str(target.stat().st_size), 'note': f'zip member {member.filename}'})
            output_index += 1
    return rows


def extract_tar(path: Path, outdir: Path, prefix: str = 'tar') -> list[Row]:
    rows: list[Row] = []
    with tarfile.open(path, 'r:*') as archive:
        output_index = 1
        for member in archive.getmembers():
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            target = outdir / archive_member_name(output_index, member.name, prefix)
            target.write_bytes(handle.read())
            rows.append({'name': target.name, 'size': str(target.stat().st_size), 'note': f'tar member {member.name}'})
            output_index += 1
    return rows


def external_archive_tool() -> str | None:
    for name in ('7z', '7zz', '7za'):
        tool = shutil.which(name)
        if tool:
            return tool
    return None


def extract_external_archive(path: Path, outdir: Path, prefix: str) -> list[Row]:
    tool = external_archive_tool()
    if not tool:
        raise ValueError(f'{path.suffix} extraction requires 7z/7zz/7za command in PATH')
    rows: list[Row] = []
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        command = [tool, 'x', '-y', f'-o{tmp}', str(path)]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors='replace')
        if completed.returncode != 0:
            raise ValueError(f'archive extraction failed with {Path(tool).name}: {completed.stdout[-1000:]}')
        output_index = 1
        for extracted in sorted(tmp.rglob('*'), key=lambda item: str(item).lower()):
            if not extracted.is_file():
                continue
            target = outdir / archive_member_name(output_index, extracted.name, prefix)
            shutil.copy2(extracted, target)
            rows.append({'name': target.name, 'size': str(target.stat().st_size), 'note': f'{prefix} member {extracted.relative_to(tmp)}'})
            output_index += 1
    return rows


def process_nested_files(outdir: Path, odx_min_data_size: int, output_format: str = 'hex') -> list[Row]:
    rows: list[Row] = []
    rows.extend(process_extracted_odx_files(outdir, odx_min_data_size, output_format))
    rows.extend(process_extracted_sgm_files(outdir, output_format))
    return rows


def extract_archive(path: Path, outdir: Path, odx_min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    archive_type = archive_type_from_suffix(path)
    if archive_type == '.zip':
        rows = extract_zip_bytes(path.read_bytes(), outdir)
    elif archive_type in {'.tar', '.tgz', '.tar.gz', '.tbz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz'}:
        rows = extract_tar(path, outdir, 'tar')
    elif archive_type == '.7z':
        rows = extract_external_archive(path, outdir, '7z')
    elif archive_type == '.rar':
        rows = extract_external_archive(path, outdir, 'rar')
    else:
        raise ValueError(f'unsupported archive type {archive_type}')
    rows.extend(process_nested_files(outdir, odx_min_data_size, output_format))
    write_summary(outdir, path, archive_type.lstrip('.'), rows)
    return rows


def extract_zip(path: Path, outdir: Path, odx_min_data_size: int = 0x100, output_format: str = 'hex') -> list[Row]:
    return extract_archive(path, outdir, odx_min_data_size, output_format)
