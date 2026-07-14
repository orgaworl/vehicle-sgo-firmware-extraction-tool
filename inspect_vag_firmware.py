#!/usr/bin/env python3
"""Inspect VAG/Audi FRF and SGO firmware containers.

This is a non-flashing helper: it decrypts FRF containers enough to list their ZIP
members and extracts human-readable SGO metadata by applying the common bytewise
NOT transform used by SGO headers.
"""
from __future__ import annotations

import argparse
import io
import re
import zipfile
from pathlib import Path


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


def inspect_frf(path: Path, key_path: Path) -> None:
    decrypted = decrypt_frf(path.read_bytes(), key_path.read_bytes())
    print(f"{path}: decrypted header={decrypted[:4]!r}")
    with zipfile.ZipFile(io.BytesIO(decrypted)) as archive:
        for member in archive.infolist():
            print(f"  {member.filename}\t{member.file_size} bytes")


def printable_metadata(decoded: bytes) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", decoded):
        text = match.group().decode("ascii", errors="replace")
        if any(token in text for token in ("[SOURCE]", "[CHECKSUM]", "[FORMAT]", "[START_ADDRESS]", "[END_ADDRESS]")):
            results.append((match.start(), text))
    return results


def inspect_sgo(path: Path) -> None:
    data = path.read_bytes()
    decoded = bytes(byte ^ 0xFF for byte in data)
    print(f"{path}: header={data[:16]!r}, size={len(data)}")
    for tag in (b"[SOURCE]", b"[CHECKSUM]", b"[FORMAT]", b"[START_ADDRESS]", b"[END_ADDRESS]"):
        offsets = [match.start() for match in re.finditer(re.escape(tag), decoded)]
        print(f"  {tag.decode()}: {len(offsets)} at " + ", ".join(hex(offset) for offset in offsets[:10]))
    for offset, text in printable_metadata(decoded)[:20]:
        print(f"  @{offset:#x}: {text[:120]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect VAG FRF/SGO firmware containers")
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--frf-key", type=Path, default=Path("VW_Flash_ref/data/frf.key"))
    args = parser.parse_args()
    for path in args.files:
        suffix = path.suffix.lower()
        if suffix == ".frf":
            inspect_frf(path, args.frf_key)
        elif suffix == ".sgo":
            inspect_sgo(path)
        else:
            print(f"{path}: unsupported suffix {path.suffix}")


if __name__ == "__main__":
    main()
