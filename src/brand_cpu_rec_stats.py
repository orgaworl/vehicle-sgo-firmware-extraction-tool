#!/usr/bin/env python3
"""Recursively discover firmware, sample each brand by ratio, and summarize cpu_rec results.

The script follows three steps:
1. Pick supported firmware samples under each top-level brand directory.
2. Extract each sample with ``main.py`` until a binary payload is available.
3. Run ``cpu_rec`` on the extracted binary and summarize the architecture mix.

The default brand filter keeps ASCII all-caps top-level directories such as ``AUDI`` and
``VW`` while skipping dataset buckets such as ``13-新能源汽车解电数据``.
"""
from __future__ import annotations

import argparse
import csv
import math
import random
import re
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'src'
CPU_REC_DIR = ROOT / 'cpu_rec'

for path in (ROOT, SRC, CPU_REC_DIR):
    path_str = str(path)
    if path_str not in sys.path:
        sys.path.insert(0, path_str)

from main import extract_one
from sgo_extract import DEFAULT_BCB_TYPE1_KEYS
from utils import compound_suffix, detect_firmware_type, safe
from cpu_rec import which_arch


ANALYSIS_SUFFIXES = {
    '.sgo', '.sgm', '.odx', '.odx-f', '.frf', '.frf-f',
    '.zip', '.tar', '.tgz', '.tar.gz', '.tbz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz',
    '.7z', '.rar', '.mot', '.s19', '.srec', '.hex', '.ihex', '.bin',
}

NOISE_SUFFIXES = {
    '.txt', '.csv', '.json', '.xml', '.html', '.htm', '.md', '.ini', '.log', '.yml', '.yaml',
}

OUTPUT_PRIORITY = {
    '.bin': 0,
    '.sgm': 1,
    '.odx': 1,
    '.mot': 2,
    '.s19': 2,
    '.srec': 2,
    '.hex': 2,
    '.ihex': 2,
    '.sgo': 2,
    '.frf': 3,
    '.zip': 3,
    '.tar': 3,
    '.tgz': 3,
    '.tar.gz': 3,
    '.tbz': 3,
    '.tbz2': 3,
    '.tar.bz2': 3,
    '.txz': 3,
    '.tar.xz': 3,
    '.7z': 3,
    '.rar': 3,
}


@dataclass(slots=True)
class SampleResult:
    brand: str
    source: Path
    source_type: str
    extracted_binary: Path | None
    extracted_root: Path | None
    architecture: str
    status: str
    message: str = ''


def collect_brand_dirs(firmware_root: Path, brand_pattern: str, include_all_top_level: bool) -> list[Path]:
    brand_dirs = [path for path in firmware_root.iterdir() if path.is_dir() and not path.name.startswith('.')]
    brand_dirs.sort(key=lambda path: path.name.lower())
    if include_all_top_level:
        return brand_dirs
    pattern = re.compile(brand_pattern)
    return [path for path in brand_dirs if pattern.fullmatch(path.name)]


def collect_supported_sources(brand_dir: Path, frf_key: Path) -> list[tuple[Path, str]]:
    candidates: list[tuple[Path, str]] = []
    for path in sorted(brand_dir.rglob('*')):
        if not path.is_file():
            continue
        try:
            detected_type = detect_firmware_type(path, frf_key)
        except Exception:
            continue
        if detected_type in ANALYSIS_SUFFIXES:
            candidates.append((path, detected_type))
    return candidates


def choose_best_output_file(outdir: Path) -> Path | None:
    candidates: list[Path] = []
    for path in outdir.rglob('*'):
        if not path.is_file():
            continue
        suffix = compound_suffix(path)
        if suffix in NOISE_SUFFIXES:
            continue
        if path.name.lower() in {'summary.txt', 'manifest.csv'}:
            continue
        if suffix in ANALYSIS_SUFFIXES or suffix == '.bin' or path.suffix.lower() == '.bin':
            candidates.append(path)
    if not candidates:
        return None

    def sort_key(path: Path) -> tuple[int, int, str]:
        suffix = compound_suffix(path)
        return (
            OUTPUT_PRIORITY.get(suffix, 99),
            -path.stat().st_size,
            path.name.lower(),
        )

    return sorted(candidates, key=sort_key)[0]


def extract_until_binary(
    source: Path,
    workspace_root: Path,
    frf_key: Path,
    payload_mode: str,
    bcb_keys: tuple[bytes, ...],
    odx_min_data_size: int,
    max_depth: int,
) -> tuple[Path | None, Path | None]:
    current = source
    seen: set[Path] = set()

    for depth in range(max_depth + 1):
        outdir = workspace_root / f'{depth:02d}_{safe(current.stem)}'
        extracted_root = extract_one(current, outdir, frf_key, payload_mode, bcb_keys, odx_min_data_size)
        chosen = choose_best_output_file(extracted_root)
        if chosen is None:
            return None, extracted_root
        if chosen.suffix.lower() == '.bin':
            return chosen, extracted_root
        resolved = chosen.resolve()
        if resolved in seen:
            return None, extracted_root
        seen.add(resolved)
        current = chosen

    return None, extracted_root


def load_cpu_architecture(binary_path: Path) -> str:
    detected = which_arch(binary_path.read_bytes())
    return detected or 'unknown'


def build_results(
    firmware_root: Path,
    brand_pattern: str,
    include_all_top_level: bool,
    sample_ratio: float,
    seed: int | None,
    frf_key: Path,
    payload_mode: str,
    bcb_keys: tuple[bytes, ...],
    odx_min_data_size: int,
    max_depth: int,
    workspace_root: Path,
) -> list[SampleResult]:
    rng = random.Random(seed)
    results: list[SampleResult] = []

    brand_dirs = collect_brand_dirs(firmware_root, brand_pattern, include_all_top_level)
    for brand_dir in brand_dirs:
        candidates = collect_supported_sources(brand_dir, frf_key)
        if not candidates:
            continue

        pick_count = min(len(candidates), max(1, math.ceil(len(candidates) * sample_ratio)))
        sampled = rng.sample(candidates, pick_count)
        for index, (source, source_type) in enumerate(sampled, start=1):
            sample_root = workspace_root / safe(brand_dir.name) / f'{index:02d}_{safe(source.stem)}'
            try:
                binary_path, extracted_root = extract_until_binary(
                    source=source,
                    workspace_root=sample_root,
                    frf_key=frf_key,
                    payload_mode=payload_mode,
                    bcb_keys=bcb_keys,
                    odx_min_data_size=odx_min_data_size,
                    max_depth=max_depth,
                )
                if binary_path is None:
                    results.append(
                        SampleResult(
                            brand=brand_dir.name,
                            source=source,
                            source_type=source_type,
                            extracted_binary=None,
                            extracted_root=extracted_root,
                            architecture='unknown',
                            status='fail',
                            message='no binary output found after extraction',
                        )
                    )
                    print(f'[{brand_dir.name}] {source.name} -> no binary output found')
                    continue

                architecture = load_cpu_architecture(binary_path)
                results.append(
                    SampleResult(
                        brand=brand_dir.name,
                        source=source,
                        source_type=source_type,
                        extracted_binary=binary_path,
                        extracted_root=extracted_root,
                        architecture=architecture,
                        status='ok',
                    )
                )
                print(
                    f'[{brand_dir.name}] {source.name} -> {binary_path.relative_to(extracted_root)} -> {architecture}'
                )
            except Exception as exc:
                results.append(
                    SampleResult(
                        brand=brand_dir.name,
                        source=source,
                        source_type=source_type,
                        extracted_binary=None,
                        extracted_root=None,
                        architecture='unknown',
                        status='fail',
                        message=str(exc),
                    )
                )
                print(f'[{brand_dir.name}] {source.name} -> failed: {exc}')

    return results


def write_samples_csv(path: Path, results: list[SampleResult]) -> None:
    fieldnames = [
        'brand',
        'source',
        'source_type',
        'status',
        'architecture',
        'extracted_binary',
        'extracted_root',
        'message',
    ]
    with path.open('w', newline='', encoding='utf-8-sig') as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            writer.writerow(
                {
                    'brand': result.brand,
                    'source': str(result.source),
                    'source_type': result.source_type,
                    'status': result.status,
                    'architecture': result.architecture,
                    'extracted_binary': str(result.extracted_binary) if result.extracted_binary else '',
                    'extracted_root': str(result.extracted_root) if result.extracted_root else '',
                    'message': result.message,
                }
            )


def write_arch_summary_csv(path: Path, results: list[SampleResult]) -> None:
    successful = [result for result in results if result.status == 'ok']
    total = len(successful)
    counts = Counter(result.architecture for result in successful)
    with path.open('w', newline='', encoding='utf-8-sig') as handle:
        writer = csv.DictWriter(handle, fieldnames=['architecture', 'count', 'ratio'])
        writer.writeheader()
        for architecture, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
            writer.writerow(
                {
                    'architecture': architecture,
                    'count': count,
                    'ratio': f'{count / total:.6f}' if total else '0',
                }
            )


def write_brand_arch_summary_csv(path: Path, results: list[SampleResult]) -> None:
    successful = [result for result in results if result.status == 'ok']
    brand_total = Counter(result.brand for result in successful)
    brand_arch = defaultdict(Counter)
    for result in successful:
        brand_arch[result.brand][result.architecture] += 1

    rows: list[dict[str, str]] = []
    for brand in sorted(brand_arch):
        total = brand_total[brand]
        for architecture, count in sorted(brand_arch[brand].items(), key=lambda item: (-item[1], item[0])):
            rows.append(
                {
                    'brand': brand,
                    'architecture': architecture,
                    'count': str(count),
                    'brand_ratio': f'{count / total:.6f}' if total else '0',
                    'sample_count': str(total),
                }
            )

    with path.open('w', newline='', encoding='utf-8-sig') as handle:
        writer = csv.DictWriter(handle, fieldnames=['brand', 'architecture', 'count', 'brand_ratio', 'sample_count'])
        writer.writeheader()
        writer.writerows(rows)


def write_report(path: Path, results: list[SampleResult], seed: int | None, sample_ratio: float) -> None:
    successful = [result for result in results if result.status == 'ok']
    failed = [result for result in results if result.status != 'ok']
    overall = Counter(result.architecture for result in successful)
    brand_total = Counter(result.brand for result in successful)
    brand_arch = defaultdict(Counter)
    for result in successful:
        brand_arch[result.brand][result.architecture] += 1

    lines: list[str] = []
    lines.append('Firmware cpu_rec analysis report')
    lines.append('================================')
    lines.append(f'Successful samples: {len(successful)}')
    lines.append(f'Failed samples: {len(failed)}')
    lines.append(f'Random seed: {seed}')
    lines.append(f'Sample ratio: {sample_ratio:.2%}')
    lines.append('')
    lines.append('Overall architecture counts')
    lines.append('---------------------------')
    for architecture, count in sorted(overall.items(), key=lambda item: (-item[1], item[0])):
        ratio = count / len(successful) if successful else 0.0
        lines.append(f'- {architecture}: {count} ({ratio:.2%})')
    if not overall:
        lines.append('- none')

    lines.append('')
    lines.append('Brand relationship')
    lines.append('------------------')
    if brand_arch:
        for brand in sorted(brand_arch):
            total = brand_total[brand]
            top_arch, top_count = sorted(brand_arch[brand].items(), key=lambda item: (-item[1], item[0]))[0]
            lines.append(f'- {brand}: {top_arch} {top_count}/{total}')
            for architecture, count in sorted(brand_arch[brand].items(), key=lambda item: (-item[1], item[0])):
                lines.append(f'  - {architecture}: {count} ({count / total:.2%})')
    else:
        lines.append('- none')

    if failed:
        lines.append('')
        lines.append('Failures')
        lines.append('--------')
        for result in failed:
            lines.append(f'- {result.brand}: {result.source.name} -> {result.message}')

    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Randomly sample firmware per brand, extract binaries with main.py, and run cpu_rec.',
    )
    parser.add_argument('--firmware-root', type=Path, default=Path('firmware'), help='Firmware root directory.')
    parser.add_argument('--output-dir', type=Path, default=Path('result'), help='Output directory for CSV and text reports.')
    parser.add_argument('--workspace', type=Path, help='Optional persistent extraction workspace. Defaults to a temporary directory.')
    parser.add_argument('--sample-ratio', type=float, default=0.1, help='Sampling ratio per brand after recursive discovery, such as 0.1 for 10%%.')
    parser.add_argument('--seed', type=int, default=None, help='Random seed for reproducible sampling.')
    parser.add_argument('--brand-pattern', default=r'^[A-Z0-9_-]+$', help='Regex used to keep top-level brand directories.')
    parser.add_argument('--include-all-top-level', action='store_true', help='Include every top-level directory under firmware-root.')
    parser.add_argument('--frf-key', type=Path, default=Path('data/frf.key'), help='FRF decryption key file.')
    parser.add_argument('--payload-mode', choices=('auto', 'decoded', 'encoded'), default='auto', help='SGO payload mode passed to main.py.')
    parser.add_argument('--bcb-key', default=','.join(key.decode('ascii') for key in DEFAULT_BCB_TYPE1_KEYS), help='Comma-separated BCB Type1 keys passed to main.py.')
    parser.add_argument('--odx-min-data-size', type=lambda value: int(value, 0), default=0x100, help='Minimum ODX DATA size passed to main.py.')
    parser.add_argument('--max-depth', type=int, default=4, help='Maximum recursive extraction depth.')
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if not args.firmware_root.exists():
        raise SystemExit(f'firmware root not found: {args.firmware_root}')
    if not args.frf_key.exists():
        raise SystemExit(f'FRF key not found: {args.frf_key}')
    if not (0 < args.sample_ratio <= 1):
        raise SystemExit('--sample-ratio must be in the range (0, 1].')

    args.output_dir.mkdir(parents=True, exist_ok=True)

    bcb_keys = tuple(key.encode('latin1') for key in args.bcb_key.split(',') if key)

    which_arch()

    if args.workspace:
        args.workspace.mkdir(parents=True, exist_ok=True)
        workspace_root = args.workspace
        cleanup = None
    else:
        cleanup = tempfile.TemporaryDirectory(prefix='brand-cpu-rec-')
        workspace_root = Path(cleanup.name)

    try:
        results = build_results(
            firmware_root=args.firmware_root,
            brand_pattern=args.brand_pattern,
            include_all_top_level=args.include_all_top_level,
            sample_ratio=args.sample_ratio,
            seed=args.seed,
            frf_key=args.frf_key,
            payload_mode=args.payload_mode,
            bcb_keys=bcb_keys,
            odx_min_data_size=args.odx_min_data_size,
            max_depth=max(0, args.max_depth),
            workspace_root=workspace_root,
        )

        write_samples_csv(args.output_dir / 'samples.csv', results)
        write_arch_summary_csv(args.output_dir / 'architecture_summary.csv', results)
        write_brand_arch_summary_csv(args.output_dir / 'brand_arch_summary.csv', results)
        write_report(args.output_dir / 'report.txt', results, args.seed, args.sample_ratio)

        successful = sum(result.status == 'ok' for result in results)
        failed = len(results) - successful
        print()
        print(f'Done: {successful} ok, {failed} failed')
        print(f'Reports written to: {args.output_dir}')
        return 0
    finally:
        if cleanup is not None:
            cleanup.cleanup()


if __name__ == '__main__':
    raise SystemExit(main())
