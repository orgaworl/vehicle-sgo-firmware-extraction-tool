# vehicle-sgo-firmware-extraction-tool

A Python/uv toolkit for extracting and inspecting vehicle ECU firmware update containers.

## Features

- Extract VAG-style `.sgo` firmware into individual flash blocks.
- Decode SGM XML/MIME containers with base64 `DATENBLOCK` firmware payloads.
- Convert ODX `<FLASHDATA><DATA>` hexadecimal payloads into `.bin` files.
- Decrypt VAG `.frf` containers with the bundled FRF key and unpack nested ZIP contents.
- Process ZIP containers and automatically continue extracting nested ODX/SGM files.
- Copy raw firmware-like artifacts such as `.bin`, `.sox`, `.stt`, `.frf-f`, `.iso`, `.zzz`, `.xsl`, and `.txt`.
- Generate `summary.txt` and `manifest.csv` reports for repeatable batch analysis.

## Supported Formats

| Format | Handler | Output |
| --- | --- | --- |
| `.sgo` | `src/sgo_extract.py` | Flash block `.bin` files, combined image, metadata summary |
| `.sgm` | `src/sgm_extract.py` | Decoded segment `.bin` files and `combined_0xSTART-0xEND.bin` |
| `.odx` | `src/odx_extract.py` | `odx_data_NN_0xSIZE.bin` files from hex `<DATA>` payloads |
| `.frf` | `src/frf_extract.py` | Decrypted ZIP plus extracted nested files |
| `.zip` | `src/zip_extract.py` | ZIP members plus nested ODX/SGM extraction |
| Raw files | `src/raw_extract.py` | Copied as `source.<ext>` with a summary |

## Requirements

- Python `>=3.10`
- [`uv`](https://github.com/astral-sh/uv)


## Setup

```powershell
uv sync
```

The repository includes `data/frf.key`, which is required for `.frf` decryption.

## Usage

### General Firmware Containers

Use `main.py` for SGO, FRF, ZIP, ODX, SGM, and raw artifact extraction:

```powershell
uv run .\main.py firmware\VW\example.sgm
uv run .\main.py firmware\AUDI\example.odx -o extracted\audi_odx
uv run .\main.py firmware\BENTLEY\a.frf firmware\VW\b.sgm --batch-out extracted\batch
```

Show all options:

```powershell
uv run .\main.py --help
```

### SGO Files

SGO files are handled by the unified `main.py` entry point:

```powershell
uv run .\main.py firmware\VW\example.sgo
uv run .\main.py firmware\VW\example.sgo -o extracted\vw_sgo
uv run .\main.py firmware\VW\example.sgo --payload-mode decoded
```

SGO-specific options include `--payload-mode` and `--bcb-key`; see the unified help:

```powershell
uv run .\main.py --help
```

### FRF Inspection Helper

For a quick FRF ZIP member listing:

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
- `manifest.csv`: batch status report
- `source.sgm`, `source.odx`, etc.: copied source container
- `sgm_0xSTART-0xEND_0xSIZE.bin`: decoded SGM segment
- `combined_0xSTART-0xEND.bin`: combined binary covering START-END; empty ranges use `0xFF`
- `odx_data_NN_0xSIZE.bin`: ODX hex payload converted to binary
- `decrypted.zip`: decrypted FRF ZIP container

## Source Layout

- `main.py`: top-level unified CLI dispatcher
- `src/sgm_extract.py`: SGM XML/MIME base64 block extraction
- `src/odx_extract.py`: ODX `<DATA>` hex extraction
- `src/frf_extract.py`: FRF decrypt and ZIP member extraction
- `src/zip_extract.py`: ZIP extraction and nested ODX/SGM processing
- `src/raw_extract.py`: raw artifact copy handlers
- `src/utils.py`: shared helpers
- `src/sgo_extract.py`: SGO extraction module used by `main.py`
- `src/inspect_vag_firmware.py`: firmware inspection helper
- `data/frf.key`: FRF decryption key material

## External Reference Data

This project only needs `data/frf.key` from the [`VW_Flash_ref`](https://github.com/bri3d/VW_Flash) project for FRF container decryption. The rest of `VW_Flash_ref` is reference material and is not required at runtime.

## Notes and Limitations

- ODX `<DATA>` extraction converts hex payloads to raw bytes. If the ODX payload uses ECU-family-specific encryption or compression, additional decoding may still be required.
- SGM extraction decodes base64 `DATENBLOCK` payloads and combines blocks using declared start addresses.
- SGO extraction supports known VAG/Bosch metadata patterns and BCB Type1 decoding keys; unsupported SGO variants may fall back to diagnostic/raw extraction.
- Combined images are analysis artifacts. They are not guaranteed to be directly flashable.
- Use this tool only on firmware files you are authorized to analyze.

## Development

Run syntax checks:

```powershell
$files = @('.\main.py') + (Get-ChildItem .\src -Filter *.py | ForEach-Object FullName)
uv run python -m py_compile @files
```

Run a quick SGM/ODX batch test:

```powershell
uv run .\main.py firmware\VW\example.sgm firmware\AUDI\example.odx --batch-out extracted\test
```
