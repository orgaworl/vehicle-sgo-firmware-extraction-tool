#!/usr/bin/env python3
"""Extract VAG/Audi SGO firmware blocks.

For every block found in an SGO file this tool writes:
- block file names include index, addresses, checksum, source
- combined image covers min address to max address;
  holes between blocks are filled with 0xFF
- a UTF-8 text summary with all parsed metadata and extraction notes

The stable SGO metadata is bytewise inverted (byte ^ 0xFF). Many VAG SGO files
then store each block as Bosch BCB Type1. The decoder below handles common
literal/RLE BCB records. Default keys are GEHEIM, BiWbBuD101, CodeRobert, MILKYWAY. If a block cannot be fully decoded, use --payload-mode
encoded to still split the container payloads exactly as stored after SGO invert.
"""
from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

from segment_writer import AddressedData, analyze_segments, append_segment_analysis, write_image

SGO_HEADER = b"SGML Object File"
DEFAULT_BCB_TYPE1_KEYS = (b"GEHEIM", b"BiWbBuD101", b"CodeRobert", b"MILKYWAY")
META_RE = re.compile(
    rb"\[SOURCE\]\r?\n(?P<src>[^\r\n]+)\r?\n"
    rb"\[CHECKSUM\]\r?\n(?P<chk>[^\r\n]+)\r?\n"
    rb"\[FORMAT\]\r?\n(?P<fmt>[^\r\n]+)\r?\n"
    rb"\[START_ADDRESS\]\r?\n(?P<addr0>[0-9A-Fa-f]+)\r?\n"
    rb"\[END_ADDRESS\]\r?\n(?P<addr1>[0-9A-Fa-f]+)\r?\n"
)


@dataclass
class Block:
    index: int
    source: str
    checksum: str
    fmt: str
    addr0: int
    addr1: int
    meta_pos: int
    data_pos: int
    data_end: int
    stored_size: int
    data: bytes
    mode: str
    note: str
    file_name: str = ""
    extra_info: list[str] | None = None

    @property
    def block_size(self) -> int:
        return self.addr1 - self.addr0 + 1


def xff(data: bytes) -> bytes:
    return bytes(v ^ 0xFF for v in data)


def text(data: bytes) -> str:
    return data.decode("latin1", errors="replace").strip()


def safe(value: str, limit: int = 64) -> str:
    value = re.sub(r"[^0-9A-Za-z._+-]+", "_", value.strip()).strip("._")
    return (value or "unknown")[:limit]


def read_sgo_pointer(original: bytes, header_offset: int) -> int:
    if header_offset + 4 > len(original):
        return 0
    return int.from_bytes(original[header_offset + 1 : header_offset + 4], "little")


def decoded_c_string(decoded: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(decoded):
        return ""
    end = offset
    while end < len(decoded) and decoded[end] not in (0x00, 0xFF):
        end += 1
    return text(decoded[offset:end])


def printable_runs(decoded: bytes, start: int, end: int, limit: int = 40) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", decoded[start:end]):
        results.append((start + match.start(), text(match.group()[:96])))
        if len(results) >= limit:
            break
    return results


def sgo_header_pointers(original: bytes) -> list[tuple[int, int, int]]:
    pointers: list[tuple[int, int, int]] = []
    for header_offset in range(0x18, 0x30, 4):
        if header_offset + 4 <= len(original):
            entry_type = original[header_offset]
            pointer = read_sgo_pointer(original, header_offset)
            pointers.append((header_offset, entry_type, pointer))
    return pointers


def ascii_preview(data: bytes, limit: int = 48) -> str:
    chunk = data[:limit]
    return "".join(chr(value) if 32 <= value < 127 else "." for value in chunk)


def header_pointer_sections(original: bytes, decoded: bytes) -> list[str]:
    entries = sgo_header_pointers(original)
    valid_pointers = sorted({pointer for _, _, pointer in entries if 0 <= pointer < len(decoded)})
    lines: list[str] = []
    for header_offset, entry_type, pointer in entries:
        if 0 <= pointer < len(decoded):
            following = [candidate for candidate in valid_pointers if candidate > pointer]
            end = following[0] if following else len(decoded)
            c_string = decoded_c_string(decoded, pointer)
            preview = c_string or ascii_preview(decoded[pointer : min(pointer + 48, len(decoded))])
            lines.append(
                f"@0x{header_offset:X}: type=0x{entry_type:02X}, ptr=0x{pointer:X}, "
                f"section_size=0x{end - pointer:X}, preview={preview!r}"
            )
        else:
            lines.append(f"@0x{header_offset:X}: type=0x{entry_type:02X}, ptr=0x{pointer:X}, invalid")
    return lines


def embedded_signature_lines(decoded: bytes, start: int, end: int) -> list[str]:
    window = decoded[start:end]
    signatures = [
        b"SGML Object File",
        b"SGO\0",
        b"\0OGS",
        b"DSGO",
        b"OGSD",
        b"BCB Type1",
        b"Bosch",
        b"BOSCH",
        b"ST10",
        b"C167",
        b"EDC",
        b"BLB",
        b"S0",
        b"S3",
        b":10",
    ]
    lines: list[str] = []
    for signature in signatures:
        offset = window.find(signature)
        if offset >= 0:
            absolute = start + offset
            lines.append(f"{signature.decode('latin1', errors='replace')!r} at 0x{absolute:X}")
    return lines


def bcb_marker_lines(decoded: bytes, start: int, end: int, limit: int = 12) -> list[str]:
    window = decoded[start:end]
    marker_offsets = [match.start() for match in re.finditer(rb"\x1A\x01", window)]
    if not marker_offsets:
        return ["BCB marker 1A01 count: 0"]
    first_offsets = ", ".join(f"0x{start + offset:X}" for offset in marker_offsets[:limit])
    suffix = "..." if len(marker_offsets) > limit else ""
    return [f"BCB marker 1A01 count: {len(marker_offsets)}, first: {first_offsets}{suffix}"]


def parse_raw_object_fallback(original: bytes, decoded: bytes) -> list[Block]:
    object_start = read_sgo_pointer(original, 0x28) or 0x1B7
    object_start = max(0, min(object_start, len(decoded)))
    internal_name = decoded_c_string(decoded, read_sgo_pointer(original, 0x18)) or "unknown.sgm"
    data = decoded[object_start:]

    extra_info = [
        "Detected layout: unlabelled SGML Object File (no standard BCB metadata tags)",
        "Header pointer sections:",
    ]
    extra_info.extend(f"  {line}" for line in header_pointer_sections(original, decoded))
    extra_info.append("Embedded signatures:")
    signature_lines = embedded_signature_lines(decoded, object_start, len(decoded))
    extra_info.extend(f"  {line}" for line in (signature_lines or ["none found"]))
    extra_info.append("BCB marker scan:")
    extra_info.extend(f"  {line}" for line in bcb_marker_lines(decoded, object_start, len(decoded)))
    extra_info.append("Printable runs near object start:")
    for offset, value in printable_runs(decoded, object_start, min(object_start + 0x1000, len(decoded)), 20):
        extra_info.append(f"  0x{offset:X}: {value}")

    return [
        Block(
            index=1,
            source=internal_name,
            checksum="unknown",
            fmt="SGO raw decoded object fallback",
            addr0=0,
            addr1=max(0, len(data) - 1),
            meta_pos=0,
            data_pos=object_start,
            data_end=len(decoded),
            stored_size=len(data),
            data=data,
            mode="rawobj",
            note="No standard BCB metadata found. Exported bytewise-inverted SGO main object. Addresses are unresolved.",
            extra_info=extra_info,
        )
    ]

def decode_bcb_type1_with_key(stored: bytes, wanted: int, key: bytes) -> tuple[bytes, str]:
    marker = stored.find(b"\x1A\x01")
    if marker < 0:
        raise ValueError("missing BCB marker 1A01")

    encrypted = stored[marker + 2 :]
    stream = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(encrypted))

    out = bytearray()
    pos = 0
    trailer = ""
    while pos + 2 <= len(stream) and len(out) < wanted:
        word = int.from_bytes(stream[pos : pos + 2], "big")
        pos += 2
        flag = word >> 14
        count = word & 0x3FFF

        if count == 0:
            continue
        if flag == 0:
            chunk = stream[pos : pos + count]
            if len(chunk) < count:
                raise ValueError("literal record truncated")
            out.extend(chunk)
            pos += count
        elif flag == 1:
            if pos >= len(stream):
                raise ValueError("RLE record truncated")
            out.extend(bytes([stream[pos]]) * count)
            pos += 1
        else:
            trailer = f"stopped at BCB trailer/control flag {flag}, count {count}, stream offset 0x{pos - 2:X}"
            break

    if len(out) < wanted:
        raise ValueError(f"decoded only 0x{len(out):X} of expected 0x{wanted:X} bytes")
    if len(out) > wanted:
        trailer = (trailer + "; " if trailer else "") + f"trimmed decoded output from 0x{len(out):X} to 0x{wanted:X}"
    return bytes(out[:wanted]), trailer or f"decoded BCB Type1 with key {key.decode('latin1', errors='replace')}"


def decode_bcb_type1(stored: bytes, wanted: int, keys: tuple[bytes, ...]) -> tuple[bytes, str]:
    failures: list[str] = []
    for key in keys:
        try:
            return decode_bcb_type1_with_key(stored, wanted, key)
        except Exception as exc:
            key_name = key.decode("latin1", errors="replace")
            failures.append(f"{key_name}: {exc}")
    raise ValueError("; ".join(failures))


def parse(path: Path, payload_mode: str, bcb_keys: tuple[bytes, ...]) -> tuple[int, list[Block]]:
    original = path.read_bytes()
    if not original.startswith(SGO_HEADER):
        raise ValueError(f"unsupported SGO header: {original[:16]!r}")

    decoded = xff(original)
    matches = list(META_RE.finditer(decoded))
    if not matches:
        return len(original), parse_raw_object_fallback(original, decoded)

    blocks: list[Block] = []
    for zero_based, match in enumerate(matches):
        index = zero_based + 1
        data_pos = match.end()
        data_end = matches[zero_based + 1].start() if zero_based + 1 < len(matches) else len(decoded)
        stored = decoded[data_pos:data_end]

        addr0 = int(match.group("addr0"), 16)
        addr1 = int(match.group("addr1"), 16)
        if addr1 < addr0:
            raise ValueError(f"block {index} has invalid address start/end")

        source = text(match.group("src"))
        checksum = text(match.group("chk"))
        fmt = text(match.group("fmt"))

        mode = payload_mode
        note = ""
        if payload_mode == "decoded":
            try:
                data, note = decode_bcb_type1(stored, addr1 - addr0 + 1, bcb_keys)
            except Exception as exc:
                raise ValueError(f"block {index} decode failed: {exc}") from exc
        elif payload_mode == "auto":
            try:
                data, note = decode_bcb_type1(stored, addr1 - addr0 + 1, bcb_keys)
                mode = "decoded"
            except Exception as exc:
                data = stored
                mode = "encoded"
                note = f"BCB decode failed, exported stored payload: {exc}"
        else:
            data = stored
            note = "exported stored payload after SGO byte inversion"

        blocks.append(
            Block(
                index=index,
                source=source,
                checksum=checksum,
                fmt=fmt,
                addr0=addr0,
                addr1=addr1,
                meta_pos=match.start(),
                data_pos=data_pos,
                data_end=data_end,
                stored_size=len(stored),
                data=data,
                mode=mode,
                note=note,
            )
        )

    return len(original), blocks


def block_name(stem: str, block: Block) -> str:
    if block.mode == "rawobj":
        return f"rawobj_0x{block.data_pos:X}-0x{block.data_end:X}_0x{len(block.data):X}.bin"
    return f"sgo_0x{block.addr0:08X}-0x{block.addr1:08X}_0x{block.block_size:X}.bin"


def combine(blocks: list[Block]) -> tuple[int, int, bytes, list[str]]:
    base = min(b.addr0 for b in blocks)
    top = max(b.addr1 for b in blocks)
    image = bytearray(b"\xFF" * (top - base + 1))
    warnings: list[str] = []

    for block in blocks:
        offset = block.addr0 - base
        write_len = min(len(block.data), block.block_size)
        existing = image[offset : offset + write_len]
        if any(v != 0xFF for v in existing):
            warnings.append(f"block {block.index} overlaps existing data at 0x{block.addr0:X}-0x{block.addr1:X}")
        image[offset : offset + write_len] = block.data[:write_len]
        if len(block.data) != block.block_size:
            warnings.append(
                f"block {block.index} data size 0x{len(block.data):X} differs from declared block size 0x{block.block_size:X}; "
                f"combined image wrote 0x{write_len:X} bytes and left remaining bytes as 0xFF"
            )
    return base, top, bytes(image), warnings


def write_summary(path: Path, src: Path, src_size: int, outdir: Path, blocks: list[Block], combined: str | None, base: int, top: int, warnings: list[str]) -> None:
    block_bytes = sum(min(len(b.data), b.block_size) for b in blocks)
    image_size = top - base + 1
    lines = [
        "SGO extraction summary",
        "======================",
        f"Input file: {src}",
        f"Input size: {src_size} bytes (0x{src_size:X})",
        f"Output directory: {outdir}",
        f"Block count: {len(blocks)}",
        f"Combined firmware: {combined or 'not generated for single-block input'}",
        f"Combined min/max address: 0x{base:X}-0x{top:X}",
        f"Combined size: {image_size} bytes (0x{image_size:X})",
        f"Written block bytes in combined image: {block_bytes} bytes (0x{block_bytes:X})",
        f"Gap/fill byte: 0xFF" if combined else "Gap/fill byte: not used",
        "",
    ]
    if warnings:
        lines.append("Warnings")
        lines.append("--------")
        lines.extend(f"- {warning}" for warning in warnings)
        lines.append("")

    lines.append("Blocks")
    lines.append("------")
    for block in blocks:
        lines.extend(
            [
                f"[{block.index:02d}] {block.file_name}",
                f"  Source: {block.source}",
                f"  Checksum: {block.checksum}",
                f"  Format: {block.fmt}",
                f"  Block min/max address: 0x{block.addr0:X}-0x{block.addr1:X}",
                f"  Declared block size: {block.block_size} bytes (0x{block.block_size:X})",
                f"  Output mode: {block.mode}",
                f"  Output size: {len(block.data)} bytes (0x{len(block.data):X})",
                f"  Stored payload size: {block.stored_size} bytes (0x{block.stored_size:X})",
                f"  Metadata offset: 0x{block.meta_pos:X}",
                f"  Stored payload offset: 0x{block.data_pos:X}-0x{block.data_end:X}",
                f"  Note: {block.note}",
            ]
        )
        if block.extra_info:
            lines.extend(f"  {line}" for line in block.extra_info)
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def extract(path: Path, outdir: Path | None, payload_mode: str, bcb_keys: tuple[bytes, ...], output_format: str = "bin") -> Path:
    src_size, blocks = parse(path, payload_mode, bcb_keys)
    outdir = outdir or Path("extracted") / safe(path.stem)
    outdir.mkdir(parents=True, exist_ok=True)

    for block in blocks:
        block.file_name = block_name(path.stem, block)
        if output_format == "bin":
            (outdir / block.file_name).write_bytes(block.data)

    base, top, image, warnings = combine(blocks)
    combined_name: str | None = None
    if output_format == "bin":
        if len(blocks) > 1:
            combined_name = f"combined_0x{base:08X}-0x{top:08X}.bin"
            (outdir / combined_name).write_bytes(image)
        elif blocks[0].mode == "rawobj":
            warnings.append("rawobj output has unresolved flash addresses; combined file is not generated for single-block input")
    else:
        rows: list[dict[str, str]] = []
        segments = [AddressedData(block.addr0, block.data[: block.block_size]) for block in blocks]
        analysis = analyze_segments(segments)
        warnings.extend(analysis.warnings)
        write_image(outdir, "sgo", analysis.segments, rows, "SGO flash blocks", output_format)
        append_segment_analysis(rows, "SGO flash blocks", analysis)
        combined_name = ", ".join(row["name"] for row in rows if row["name"]) or None
        if blocks[0].mode == "rawobj":
            warnings.append("rawobj output has unresolved flash addresses; exported at base address 0x0")

    summary_name = "summary.txt"
    write_summary(outdir / summary_name, path, src_size, outdir, blocks, combined_name, base, top, warnings)
    return outdir


def main() -> None:
    epilog = r"""Output files:
  block .bin files     One binary file per SGO flash block.
  combined .bin        Merged binary image.
  summary .txt         Parsed metadata, offsets, checksums, warnings, and block details.

Examples:
  uv run python .\src\sgo_extract.py firmware\VW\example.sgo
  uv run python .\src\sgo_extract.py firmware\VW\example.sgo -o extracted\vw_sgo
  uv run python .\src\sgo_extract.py firmware\VW\example.sgo --payload-mode decoded
"""
    parser = argparse.ArgumentParser(
        prog='sgo-extract',
        description='Split an automotive SGO file into flash blocks and build a gap-filled combined image.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )
    required = parser.add_argument_group('required arguments')
    required.add_argument('sgo', type=Path, metavar='SGO_FILE', help='Required. Input .sgo firmware file to parse and extract.')
    optional = parser.add_argument_group('optional arguments')
    optional.add_argument('-o', '--outdir', type=Path, metavar='DIR', help='Optional. Output directory. Default: extracted/<sgo_stem>.')
    optional.add_argument(
        '--payload-mode',
        choices=('auto', 'decoded', 'encoded'),
        default='auto',
        metavar='MODE',
        help='Optional. auto=decoded when possible else encoded; decoded=BCB-decoded bytes; encoded=stored payload after SGO inversion. Default: auto.',
    )
    optional.add_argument(
        '--bcb-key',
        default=','.join(key.decode('ascii') for key in DEFAULT_BCB_TYPE1_KEYS),
        metavar='KEYS',
        help='Optional. Comma-separated BCB Type1 XOR keys to try in order. Default: built-in known VAG keys.',
    )
    args = parser.parse_args()
    bcb_keys = tuple(item.encode("latin1") for item in args.bcb_key.split(",") if item)
    outdir = extract(args.sgo, args.outdir, args.payload_mode, bcb_keys)
    print(f"Extracted to: {outdir}")


if __name__ == "__main__":
    main()
