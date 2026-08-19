from __future__ import annotations

import shutil
import struct
from dataclasses import dataclass
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, write_image
from utils import Row, source_copy_name, write_summary


MATT_MAGIC = b'MATT'
MSTR_MAGIC = b'MSTR'
MEND_MAGIC = b'MEND'
RPRC_MAGIC = b'RPRC'
MSTR_OFFSET = 0x400
MSTR_HEADER_SIZE = 0x10
MSTR_ENTRY_SIZE = 0x8
RPRC_HEADER_SIZE = 0x14
RPRC_SECTION_HEADER_SIZE = 0x14


@dataclass(frozen=True)
class RprcSection:
    core_id: int
    section_index: int
    file_offset: int
    address: int
    size: int
    data: bytes


@dataclass(frozen=True)
class RprcImage:
    core_id: int
    relative_offset: int
    file_offset: int
    entry: int
    section_count: int
    sections: list[RprcSection]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f'offset 0x{offset:X} is outside the file')
    return struct.unpack_from('<I', data, offset)[0]


def looks_like_matt(path: Path) -> bool:
    try:
        head = path.read_bytes()[:MSTR_OFFSET + 4]
    except OSError:
        return False
    return head.startswith(MATT_MAGIC) and len(head) >= MSTR_OFFSET + 4 and head[MSTR_OFFSET:MSTR_OFFSET + 4] == MSTR_MAGIC


def parse_mstr_entries(data: bytes) -> tuple[int, int, list[tuple[int, int]]]:
    if len(data) < MSTR_OFFSET + MSTR_HEADER_SIZE:
        raise ValueError('file is too small for MSTR table')
    if data[MSTR_OFFSET:MSTR_OFFSET + 4] != MSTR_MAGIC:
        raise ValueError('MSTR table not found at offset 0x400')
    image_count = _u32(data, MSTR_OFFSET + 4)
    device_id = _u32(data, MSTR_OFFSET + 8)
    entries: list[tuple[int, int]] = []
    cursor = MSTR_OFFSET + MSTR_HEADER_SIZE
    for index in range(image_count):
        if cursor + MSTR_ENTRY_SIZE > len(data):
            raise ValueError(f'MSTR entry #{index} is outside the file')
        core_id = _u32(data, cursor)
        relative_offset = _u32(data, cursor + 4)
        entries.append((core_id, relative_offset))
        cursor += MSTR_ENTRY_SIZE
    if cursor + 4 <= len(data) and data[cursor:cursor + 4] == MEND_MAGIC:
        cursor += 4
    return image_count, device_id, entries


def parse_rprc_image(data: bytes, core_id: int, relative_offset: int) -> RprcImage:
    file_offset = MSTR_OFFSET + relative_offset
    if file_offset + RPRC_HEADER_SIZE > len(data):
        raise ValueError(f'RPRC for core {core_id} at 0x{file_offset:X} is outside the file')
    if data[file_offset:file_offset + 4] != RPRC_MAGIC:
        raise ValueError(f'RPRC magic for core {core_id} not found at 0x{file_offset:X}')

    entry = _u32(data, file_offset + 4)
    section_count = _u32(data, file_offset + 12)
    cursor = file_offset + RPRC_HEADER_SIZE
    sections: list[RprcSection] = []

    for section_index in range(section_count):
        if cursor + RPRC_SECTION_HEADER_SIZE > len(data):
            raise ValueError(f'RPRC core {core_id} section #{section_index} header is outside the file')
        address = _u32(data, cursor)
        size = _u32(data, cursor + 8)
        payload_offset = cursor + RPRC_SECTION_HEADER_SIZE
        payload_end = payload_offset + size
        if payload_end > len(data):
            raise ValueError(f'RPRC core {core_id} section #{section_index} payload exceeds the file')
        payload = data[payload_offset:payload_end]
        sections.append(RprcSection(core_id, section_index, payload_offset, address, size, payload))
        cursor = payload_end

    return RprcImage(core_id, relative_offset, file_offset, entry, section_count, sections)


def parse_matt_images(data: bytes) -> tuple[int, int, list[RprcImage]]:
    if not data.startswith(MATT_MAGIC):
        raise ValueError('MATT magic not found at file start')
    image_count, device_id, entries = parse_mstr_entries(data)
    images = [parse_rprc_image(data, core_id, relative_offset) for core_id, relative_offset in entries]
    return image_count, device_id, images


def extract_matt(path: Path, outdir: Path, output_format: str = 'hex') -> list[Row]:
    target = outdir / source_copy_name(path.suffix)
    shutil.copy2(path, target)
    rows: list[Row] = [{'name': target.name, 'size': str(target.stat().st_size), 'note': 'copied TI MATT/RPRC source artifact'}]
    data = target.read_bytes()
    image_count, device_id, images = parse_matt_images(data)
    segments: list[AddressedData] = []

    rows.append({'name': '', 'size': '0', 'note': f'MATT MSTR table: images={image_count}; device_id=0x{device_id:X}; mstr_offset=0x{MSTR_OFFSET:X}'})
    for image in images:
        rows.append({
            'name': '',
            'size': '0',
            'note': (
                f'core={image.core_id}; rprc_offset=0x{image.file_offset:X}; '
                f'relative_offset=0x{image.relative_offset:X}; entry=0x{image.entry:X}; sections={image.section_count}'
            ),
        })
        for section in image.sections:
            rows.append({
                'name': '',
                'size': str(section.size),
                'note': (
                    f'core={section.core_id} section={section.section_index}; file_offset=0x{section.file_offset:X}; '
                    f'load=0x{section.address:X}; end=0x{section.address + section.size:X}'
                ),
            })
            if section.size:
                segments.append(AddressedData(section.address, section.data))

    analysis = analyze_segments(segments)
    for warning in analysis.warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'TI MATT/RPRC analysis: {warning}'})
    if len(analysis.warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'TI MATT/RPRC analysis: {len(analysis.warnings) - 20} additional warnings omitted'})
    write_image(outdir, 'matt', analysis.segments, rows, 'TI MATT/RPRC image', output_format)
    append_segment_analysis(rows, 'TI MATT/RPRC image', analysis)
    write_summary(outdir, path, 'matt', rows)
    return rows
