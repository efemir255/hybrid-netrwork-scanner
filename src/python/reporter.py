"""
reporter.py

Terminal table rendering and JSON/CSV export for scan results.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from scanner import ScanResult

_COLUMNS = ["PORT", "STATE", "SERVICE", "RTT(ms)", "FLAGS", "BANNER"]


def _row_for(result: ScanResult) -> List[str]:
    return [
        str(result.port),
        result.state,
        result.service,
        f"{result.rtt_ms:.2f}" if result.rtt_ms is not None else "-",
        result.flag_string,
        (result.banner or "-"),
    ]


def print_table(results: List[ScanResult], target: str, verbose: bool = False) -> None:
    """Prints an aligned, structured table of scan results to stdout.

    In non-verbose mode, only open ports are shown (the common case);
    --verbose shows every scanned port including closed/filtered.
    """
    visible = results if verbose else [r for r in results if r.state == "open"]

    print(f"\nScan results for {target}")
    print(f"{'=' * (len(target) + 17)}")

    if not visible:
        print("No open ports found." if not verbose else "No results.")
        return

    rows = [_row_for(r) for r in visible]
    widths = [len(col) for col in _COLUMNS]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells: List[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells))

    print(fmt_row(_COLUMNS))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print(fmt_row(row))

    open_count = sum(1 for r in results if r.state == "open")
    print(f"\n{open_count} open / {len(results)} scanned")


def _results_to_dicts(results: List[ScanResult], target: str, target_ip: str) -> dict:
    return {
        "target": target,
        "target_ip": target_ip,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "total_ports": len(results),
        "open_ports": sum(1 for r in results if r.state == "open"),
        "results": [
            {
                "port": r.port,
                "state": r.state,
                "service": r.service,
                "rtt_ms": r.rtt_ms,
                "tcp_flags": r.tcp_flags,
                "flag_string": r.flag_string,
                "banner": r.banner,
                "error": r.error,
            }
            for r in results
        ],
    }


def write_json(results: List[ScanResult], target: str, target_ip: str, path: str) -> None:
    payload = _results_to_dicts(results, target, target_ip)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def write_csv(results: List[ScanResult], target: str, target_ip: str, path: str) -> None:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["target", "target_ip", "port", "state", "service", "rtt_ms", "flags", "banner", "error"]
        )
        for r in results:
            writer.writerow(
                [target, target_ip, r.port, r.state, r.service, r.rtt_ms, r.flag_string,
                 r.banner or "", r.error or ""]
            )


def write_output(results: List[ScanResult], target: str, target_ip: str, path: str) -> None:
    """Dispatches to JSON or CSV export based on the file extension of
    `path`. Raises ValueError for unsupported extensions."""
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        write_json(results, target, target_ip, path)
    elif suffix == ".csv":
        write_csv(results, target, target_ip, path)
    else:
        raise ValueError(f"unsupported output format '{suffix}'; use .json or .csv")


def eprint(*args, **kwargs) -> None:
    print(*args, file=sys.stderr, **kwargs)
