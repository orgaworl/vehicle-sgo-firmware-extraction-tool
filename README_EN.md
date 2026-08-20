# vehicle-sgo-firmware-extraction-tool

A Python/uv toolkit for extracting and analyzing automotive ECU firmware containers.

The processing pipeline is split into four stages:
1. Input format detection: determine the type from the file name and data header.
2. Input parsing: convert the raw container into structured data.
3. Firmware processing: merge segments, check overlaps, normalize addresses, and validate consistency.
4. Firmware conversion and write-out: export the result as `bin`, `hex`, or `s19`.

File type detection uses file header content first, then falls back to the file suffix.

## Supported Formats and Processing

| Firmware/container type | Processing method |
| --- | --- |
| `.sgo` | Parses VAG/Bosch SGO metadata and flash blocks; extracts blocks by address; automatically tries BCB Type1 decoding. |
| `MATT` / `RPRC` | Detects TI MATT multicore containers; reads the `MSTR` table and each `RPRC` child image, then converts section load addresses/sizes into unified addressed segments. |
| `.sgm` | Parses XML/MIME structure; reads `DATENBLOCK` address, size, and base64 data; removes MIME headers and decodes the payload; multi-block files get a combined image, while single-block files keep only the segmented binary. |
| `.odx` / `.odx-f` | Parses ODX XML; finds hexadecimal strings in `<FLASHDATA><DATA>`; skips DATA entries smaller than `0x100` bytes by default and converts the remaining payloads to binary. |
| `.frf` / `.frf-f` | Decrypts FRF with `data/frf.key`; verifies the decrypted result as ZIP; extracts ZIP members; if nested ODX/SGM files exist, continues with the corresponding parsing flow. |
| `.zip`, `.tar`, `.tgz`, `.tar.gz`, `.7z`, `.rar` | Extracts archive members; if nested `.odx`, `.odx-f`, or `.sgm` files exist, continues converting them into segmented binary output. `.7z` / `.rar` require a system `7z`, `7zz`, or `7za` command. |
| `.mot`, `.s19`, `.srec` | Parses Motorola S-record text records, validates count/checksum fields, and converts address-based data to segmented binary; multi-segment inputs get a combined image. |
| `.hex`, `.ihex` | Parses Intel HEX text records, checks checksums, and converts data records into segmented binary files. |
| `.bin`, `.sox`, `.stt`, `.iso`, `.zzz`, `.xsl`, `.txt` | Treated as raw by default; `.bin` files starting with `MATT` and containing `MSTR` at `0x400` are parsed as TI MATT/RPRC containers. |

## Requirements

- Python `>=3.10`
- [`uv`](https://github.com/astral-sh/uv)

## Setup

```powershell
uv sync
```

The repository includes `data/frf.key`, which is used for `.frf` container decryption.

## Usage

### General Firmware Container Extraction

`main.py` handles SGO, FRF, ZIP, ODX, SGM, and raw firmware-like files:

```powershell
uv run .\main.py firmware\VW\example.sgo
uv run .\main.py firmware\VW\example.sgm
uv run .\main.py firmware\AUDI\example.odx -o extracted\audi_odx
uv run .\main.py firmware\AUDI\example.odx --odx-min-data-size 0x10
uv run .\main.py firmware\TI\LRR2_TI_ARM_0x00000000.bin --output-format hex
uv run .\main.py firmware\BENTLEY\a.frf firmware\VW\b.sgm --batch-out extracted\batch
```

Show command-line help:

```powershell
uv run .\main.py --help
```

### FRF Quick Inspection

For quickly listing ZIP members after FRF decryption:

```powershell
uv run python .\src\inspect_vag_firmware.py firmware\BENTLEY\example.frf
```

## Output Layout

Single-file extraction defaults to:

```text
extracted/<input_stem>/
```

Batch extraction writes:

```text
<batch_output>/
├── manifest.csv
├── summary.txt
├── <input_stem_1>/
│   ├── source.<ext>
│   ├── summary.txt
│   └── extracted payload files
└── <input_stem_2>/
    ├── source.<ext>
    ├── summary.txt
    └── extracted payload files
```

Common output names:

- `summary.txt`: per-file extraction report
- `manifest.csv`: batch extraction status list
- `source.sgm`, `source.odx`, etc.: copied source container
- `<prefix>.hex`: unified Intel HEX output; addresses are stored in HEX records
- `<prefix>.s19`: unified Motorola S-record output; addresses are stored in S-record records
- `<prefix>_0xBASE.bin`: per-segment binary output; the filename includes only the segment base address
- `combined_0xBASE.bin`: combined binary image for multi-block firmware with gaps filled by `0xFF`; skipped for very sparse address spans to avoid huge files.
- `decrypted.zip`: decrypted FRF ZIP container

## Source Layout

- `main.py`: top-level unified CLI entry point
- `src/sgm_extract.py`: SGM XML/MIME base64 segment extraction
- `src/matt_extract.py`: TI MATT/RPRC multicore image parser
- `src/odx_extract.py`: ODX `<DATA>` hexadecimal extraction
- `src/frf_extract.py`: FRF decryption and ZIP member extraction
- `src/zip_extract.py`: ZIP extraction and nested ODX/SGM processing
- `src/raw_extract.py`: raw firmware-like file copy handler
- `src/utils.py`: shared helper functions
- `src/sgo_extract.py`: SGO extraction module called by `main.py`
- `src/inspect_vag_firmware.py`: firmware inspection helper
- `data/frf.key`: FRF decryption key
- `test_firm/`: typical firmware samples for regression testing across formats and header-based detection
- `test_firmware/`: externally provided HEX/S19 test samples

## External Reference Data

This project uses `data/frf.key` from the [`VW_Flash_ref`](https://github.com/bri3d/VW_Flash) project for FRF container decryption.

## Notes and Limitations

- ODX `<DATA>` extraction skips entries smaller than `0x100` bytes by default to avoid exporting tiny flow-control markers such as `0x1`; use `--odx-min-data-size` to adjust the threshold. If the payload still contains ECU-family-specific encryption or compression, additional decryption/decompression is required.
- SGM extraction decodes base64 `DATENBLOCK` payloads and combines segments according to declared start addresses.
- SGO extraction supports known VAG/Bosch metadata structures and BCB Type1 decoding keys. Unsupported SGO variants may only produce diagnostic/raw extraction output.
- Combined images are analysis artifacts and are not guaranteed to be directly flashable.
