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


OUTPUT_FORMATS = ('bin', 'hex', 's19')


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
    output_name = f'{prefix}_0x{base:08X}-0x{top:08X}.hex'
    lines: list[str] = []
    current_upper: int | None = None
    for segment in sorted(segments, key=lambda item: item.address):
        cursor = segment.address
        remaining = segment.data
        while remaining:
            if cursor > 0xFFFFFFFF:
                raise ValueError(f'Intel HEX output does not support address 0x{cursor:X} above 32-bit range')
            upper = cursor >> 16
            if upper != current_upper:
                lines.append(_ihex_record(0, 0x04, upper.to_bytes(2, 'big')))
                current_upper = upper
            chunk_len = min(16, len(remaining), 0x10000 - (cursor & 0xFFFF))
            chunk = remaining[:chunk_len]
            lines.append(_ihex_record(cursor & 0xFFFF, 0x00, chunk))
            cursor += chunk_len
            remaining = remaining[chunk_len:]
    lines.append(_ihex_record(0, 0x01, b''))
    target = outdir / output_name
    target.write_text('\n'.join(lines) + '\n', encoding='ascii')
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

    output_name = f'{prefix}_0x{base:08X}-0x{top:08X}.s19'
    lines = [_srec_record('0', 0, 2, b'firmware-extract')]
    for segment in sorted(segments, key=lambda item: item.address):
        cursor = segment.address
        remaining = segment.data
        while remaining:
            chunk = remaining[:16]
            lines.append(_srec_record(data_type, cursor, address_len, chunk))
            cursor += len(chunk)
            remaining = remaining[len(chunk):]
    lines.append(_srec_record(end_type, 0, address_len, b''))
    target = outdir / output_name
    target.write_text('\n'.join(lines) + '\n', encoding='ascii')
    rows.append({'name': output_name, 'size': str(target.stat().st_size), 'note': f'{note_prefix} unified Motorola S-record image; segments={len(segments)}; base=0x{base:X}; end=0x{top:X}'})


def write_segments(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str) -> None:
    for index, segment in enumerate(segments, 1):
        output_name = f'{prefix}_0x{segment.address:08X}-0x{segment.end:08X}_0x{len(segment.data):X}.bin'
        (outdir / output_name).write_bytes(segment.data)
        rows.append({'name': output_name, 'size': str(len(segment.data)), 'note': f'{note_prefix} segment #{index}; start=0x{segment.address:X}; end=0x{segment.end:X}'})

    if len(segments) > 1:
        base, top = _bounds(segments)
        combined = bytearray(b'\xFF' * (top - base + 1))
        for segment in segments:
            offset = segment.address - base
            combined[offset : offset + len(segment.data)] = segment.data
        combined_name = f'combined_0x{base:08X}-0x{top:08X}.bin'
        (outdir / combined_name).write_bytes(combined)
        rows.append({'name': combined_name, 'size': str(len(combined)), 'note': f'{note_prefix} combined image; segments={len(segments)}; gap fill=0xFF'})


def write_image(outdir: Path, prefix: str, segments: list[AddressedData], rows: list[Row], note_prefix: str, output_format: str) -> None:
    normalized_segments, warnings = normalize_segments(segments)
    for warning in warnings[:20]:
        rows.append({'name': '', 'size': '0', 'note': f'{note_prefix} warning: {warning}'})
    if len(warnings) > 20:
        rows.append({'name': '', 'size': '0', 'note': f'{note_prefix} warning: {len(warnings) - 20} additional overlap warnings omitted'})

    if output_format == 'bin':
        write_segments(outdir, prefix, normalized_segments, rows, note_prefix)
    elif output_format == 'hex':
        write_ihex(outdir, prefix, normalized_segments, rows, note_prefix)
    elif output_format == 's19':
        write_s19(outdir, prefix, normalized_segments, rows, note_prefix)
    else:
        raise ValueError(f'unsupported output format {output_format}')
