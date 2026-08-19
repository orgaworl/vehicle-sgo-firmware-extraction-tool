from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from utils import Row


@dataclass(frozen=True)
class AddressedData:
    address: int
    data: bytes

    @property
    def end(self) -> int:
        return self.address + len(self.data) - 1


@dataclass(frozen=True)
class SegmentAnalysis:
    segments: list[AddressedData]
    warnings: list[str]
    input_count: int
    input_bytes: int
    output_bytes: int
    gap_count: int
    largest_gap: int


OUTPUT_FORMATS = ('bin', 'hex', 's19')
MAX_COMBINED_BIN_SIZE = 256 * 1024 * 1024


def memory_to_segments(memory: dict[int, int]) -> list[AddressedData]:
    if not memory:
        return []
    addrs = sorted(memory)
    segments: list[AddressedData] = []
    start = prev = addrs[0]
    data = bytearray([memory[start]])
    for address in addrs[1:]:
        if address == prev + 1:
            data.append(memory[address])
        else:
            segments.append(AddressedData(start, bytes(data)))
            start = address
            data = bytearray([memory[address]])
        prev = address
    segments.append(AddressedData(start, bytes(data)))
    return segments


def normalize_segments(segments: list[AddressedData]) -> tuple[list[AddressedData], list[str]]:
    memory: dict[int, int] = {}
    warnings: list[str] = []
    for segment in segments:
        if segment.address < 0:
            raise ValueError(f'negative segment address 0x{segment.address:X}')
        for offset, value in enumerate(segment.data):
            address = segment.address + offset
            old_value = memory.get(address)
            if old_value is not None and old_value != value:
                warnings.append(f'overlap at 0x{address:X}: 0x{old_value:02X}->0x{value:02X}')
            memory[address] = value
    return memory_to_segments(memory), warnings


def analyze_segments(segments: list[AddressedData]) -> SegmentAnalysis:
    warnings: list[str] = []
    valid_segments: list[AddressedData] = []
    input_bytes = 0

    for index, segment in enumerate(segments, 1):
        if segment.address < 0:
            raise ValueError(f'segment #{index} has negative address 0x{segment.address:X}')
        if not segment.data:
            warnings.append(f'segment #{index} at 0x{segment.address:X} is empty; skipped')
            continue
        input_bytes += len(segment.data)
        valid_segments.append(segment)

    sorted_segments = sorted(valid_segments, key=lambda item: (item.address, item.end))
    gap_count = 0
    largest_gap = 0
    previous: AddressedData | None = None
    for segment in sorted_segments:
        if previous is not None:
            if segment.address <= previous.end:
                warnings.append(
                    f'segment overlap: 0x{segment.address:X}-0x{segment.end:X} overlaps previous 0x{previous.address:X}-0x{previous.end:X}'
                )
            else:
                gap = segment.address - previous.end - 1
                gap_count += 1
                largest_gap = max(largest_gap, gap)
        previous = segment if previous is None or segment.end > previous.end else previous

    normalized_segments, normalize_warnings = normalize_segments(sorted_segments)
    warnings.extend(normalize_warnings)
    if len(normalized_segments) != len(sorted_segments):
        warnings.append(f'segment normalization changed segment count from {len(sorted_segments)} to {len(normalized_segments)}')

    output_bytes = sum(len(segment.data) for segment in normalized_segments)
    if output_bytes != input_bytes:
        warnings.append(f'segment normalization changed byte count from 0x{input_bytes:X} to 0x{output_bytes:X}')

    return SegmentAnalysis(
        segments=normalized_segments,
        warnings=warnings,
        input_count=len(segments),
        input_bytes=input_bytes,
        output_bytes=output_bytes,
        gap_count=gap_count,
        largest_gap=largest_gap,
    )


def append_segment_analysis(rows: list[Row], note_prefix: str, analysis: SegmentAnalysis) -> None:
    if not analysis.segments:
        rows.append({'name': '', 'size': '0', 'note': f'{note_prefix} analysis: no address/data segments'})
        return
    base, top = _bounds(analysis.segments)
    rows.append({
        'name': '',
        'size': str(analysis.output_bytes),
        'note': (
            f'{note_prefix} analysis: input_segments={analysis.input_count}; output_segments={len(analysis.segments)}; '
            f'bytes=0x{analysis.output_bytes:X}; base=0x{base:X}; end=0x{top:X}; '
            f'gaps={analysis.gap_count}; largest_gap=0x{analysis.largest_gap:X}'
        ),
    })


def _bounds(segments: list[AddressedData]) -> tuple[int, int]:
    return min(segment.address for segment in segments), max(segment.end for segment in segments)


def _ihex_record(address: int, record_type: int, data: bytes) -> str:
    body = bytes([len(data), (address >> 8) & 0xFF, address & 0xFF, record_type]) + data
    checksum = (-sum(body)) & 0xFF
    return ':' + (body + bytes([checksum])).hex().upper()


def _srec_record(record_type: str, address: int, address_len: int, data: bytes) -> str:
    address_bytes = address.to_bytes(address_len, 'big')
    count = address_len + len(data) + 1
    body = bytes([count]) + address_bytes + data
    checksum = (~sum(body)) & 0xFF
    return 'S' + record_type + (body + bytes([checksum])).hex().upper()


def write_ihex(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str) -> None:
    if not segments:
        rows.append({'name': '', 'size': '0', 'note': f'{note_prefix} has no address/data segments; no HEX output generated'})
        return

    base, top = _bounds(segments)
    output_name = f'{prefix}.hex'
    current_upper: int | None = None
    target = outdir / output_name
    with target.open('w', encoding='ascii', newline='\n') as handle:
        for segment in sorted(segments, key=lambda item: item.address):
            offset = 0
            data_len = len(segment.data)
            while offset < data_len:
                cursor = segment.address + offset
                if cursor > 0xFFFFFFFF:
                    raise ValueError(f'Intel HEX output does not support address 0x{cursor:X} above 32-bit range')
                upper = cursor >> 16
                if upper != current_upper:
                    handle.write(_ihex_record(0, 0x04, upper.to_bytes(2, 'big')) + '\n')
                    current_upper = upper
                chunk_len = min(16, data_len - offset, 0x10000 - (cursor & 0xFFFF))
                chunk = segment.data[offset : offset + chunk_len]
                handle.write(_ihex_record(cursor & 0xFFFF, 0x00, chunk) + '\n')
                offset += chunk_len
        handle.write(_ihex_record(0, 0x01, b'') + '\n')
    rows.append({'name': output_name, 'size': str(target.stat().st_size), 'note': f'{note_prefix} unified Intel HEX image; segments={len(segments)}; base=0x{base:X}; end=0x{top:X}'})


def write_s19(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str) -> None:
    if not segments:
        rows.append({'name': '', 'size': '0', 'note': f'{note_prefix} has no address/data segments; no S19 output generated'})
        return

    base, top = _bounds(segments)
    if top <= 0xFFFF:
        data_type, end_type, address_len = '1', '9', 2
    elif top <= 0xFFFFFF:
        data_type, end_type, address_len = '2', '8', 3
    elif top <= 0xFFFFFFFF:
        data_type, end_type, address_len = '3', '7', 4
    else:
        raise ValueError(f'S19 output does not support address 0x{top:X} above 32-bit range')

    output_name = f'{prefix}.s19'
    target = outdir / output_name
    with target.open('w', encoding='ascii', newline='\n') as handle:
        handle.write(_srec_record('0', 0, 2, b'firmware-extract') + '\n')
        for segment in sorted(segments, key=lambda item: item.address):
            offset = 0
            data_len = len(segment.data)
            while offset < data_len:
                cursor = segment.address + offset
                chunk_len = min(16, data_len - offset)
                chunk = segment.data[offset : offset + chunk_len]
                handle.write(_srec_record(data_type, cursor, address_len, chunk) + '\n')
                offset += chunk_len
        handle.write(_srec_record(end_type, 0, address_len, b'') + '\n')
    rows.append({'name': output_name, 'size': str(target.stat().st_size), 'note': f'{note_prefix} unified Motorola S-record image; segments={len(segments)}; base=0x{base:X}; end=0x{top:X}'})


def write_segments(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str) -> None:
    for index, segment in enumerate(segments, 1):
        output_name = f'{prefix}_0x{segment.address:08X}.bin'
        (outdir / output_name).write_bytes(segment.data)
        rows.append({'name': output_name, 'size': str(len(segment.data)), 'note': f'{note_prefix} segment #{index}; start=0x{segment.address:X}; end=0x{segment.end:X}'})

    if len(segments) > 1:
        base, top = _bounds(segments)
        combined_size = top - base + 1
        if combined_size > MAX_COMBINED_BIN_SIZE:
            rows.append({
                'name': '',
                'size': '0',
                'note': f'{note_prefix} combined BIN skipped: sparse span=0x{combined_size:X} exceeds 0x{MAX_COMBINED_BIN_SIZE:X}',
            })
            return
        combined = bytearray(b'\xFF' * (top - base + 1))
        for segment in segments:
            offset = segment.address - base
            combined[offset : offset + len(segment.data)] = segment.data
        combined_name = f'combined_0x{base:08X}.bin'
        (outdir / combined_name).write_bytes(combined)
        rows.append({'name': combined_name, 'size': str(len(combined)), 'note': f'{note_prefix} combined image; segments={len(segments)}; gap fill=0xFF'})


def write_image(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str, output_format: str) -> None:
    if output_format == 'bin':
        write_segments(outdir, prefix, segments, rows, note_prefix)
    elif output_format == 'hex':
        write_ihex(outdir, prefix, segments, rows, note_prefix)
    elif output_format == 's19':
        write_s19(outdir, prefix, segments, rows, note_prefix)
    else:
        raise ValueError(f'unsupported output format {output_format}')
