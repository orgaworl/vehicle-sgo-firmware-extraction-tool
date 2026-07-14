from __future__ import annotations

from pathlib import Path

from utils import Row


def memory_to_segments(memory: dict[int, int]) -> list[tuple[int, int, bytes]]:
    if not memory:
        return []
    addrs = sorted(memory)
    segments: list[tuple[int, int, bytes]] = []
    start = prev = addrs[0]
    data = bytearray([memory[start]])
    for address in addrs[1:]:
        if address == prev + 1:
            data.append(memory[address])
        else:
            segments.append((start, prev, bytes(data)))
            start = address
            data = bytearray([memory[address]])
        prev = address
    segments.append((start, prev, bytes(data)))
    return segments


def write_segments(outdir: Path, prefix: str, segments: list[tuple[int, int, bytes]], rows: list[Row], note_prefix: str) -> None:
    for index, (start, end, data) in enumerate(segments, 1):
        output_name = f'{prefix}_0x{start:08X}-0x{end:08X}_0x{len(data):X}.bin'
        (outdir / output_name).write_bytes(data)
        rows.append({'name': output_name, 'size': str(len(data)), 'note': f'{note_prefix} segment #{index}; start=0x{start:X}; end=0x{end:X}'})

    if len(segments) > 1:
        base = min(start for start, _, _ in segments)
        top = max(end for _, end, _ in segments)
        combined = bytearray(b'\xFF' * (top - base + 1))
        for start, _, data in segments:
            offset = start - base
            combined[offset : offset + len(data)] = data
        combined_name = f'combined_0x{base:08X}-0x{top:08X}.bin'
        (outdir / combined_name).write_bytes(combined)
        rows.append({'name': combined_name, 'size': str(len(combined)), 'note': f'{note_prefix} combined image; segments={len(segments)}; gap fill=0xFF'})
