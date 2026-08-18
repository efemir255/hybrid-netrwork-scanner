#!/usr/bin/env python3
"""
main.py

CLI entry point for the Hybrid Network Scanner. Orchestrates the C-backed
packet parser, the multi-threaded scan engine, banner grabbing, and
report generation.

Intended for authorized testing (your own systems, or systems you have
explicit written permission to scan) — scanning hosts you don't own or
control without permission is illegal in most jurisdictions.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import sys
import time

from c_bindings import PacketParserError, get_default_parser
from scanner import PortScanner, PortSpecError, ScanResult, has_raw_socket_capability, parse_port_spec
from banner import grab_banner
from reporter import eprint, print_table, write_output

DEFAULT_THREADS = 100
DEFAULT_TIMEOUT = 1.0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hybrid-scanner",
        description="Hybrid C/Python network scanner and packet analyzer.",
        epilog=(
            "Example: hybrid-scanner --target scanme.example.com "
            "--ports 22,80,443 --threads 200 --output results.json --verbose"
        ),
    )
    parser.add_argument(
        "--target", "-t", required=True,
        help="Target IP address or domain name to scan.",
    )
    parser.add_argument(
        "--ports", "-p", default="1-1024",
        help='Ports to scan: "80", "22-80", or "80,443,8080" (default: 1-1024).',
    )
    parser.add_argument(
        "--threads", type=int, default=DEFAULT_THREADS,
        help=f"Number of worker threads (default: {DEFAULT_THREADS}).",
    )
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"Per-connection timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--output", "-o", default=None,
        help="Write results to this path; format is inferred from the "
             "extension (.json or .csv).",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Show closed/filtered ports too, plus extra diagnostics.",
    )
    parser.add_argument(
        "--no-banner", action="store_true",
        help="Skip banner grabbing on open ports (faster).",
    )
    parser.add_argument(
        "--no-raw", action="store_true",
        help="Disable raw-socket flag capture even if CAP_NET_RAW/root is available.",
    )
    return parser


def grab_banners(target_ip: str, results: list, timeout: float, threads: int) -> None:
    """Fills in `banner` on open ScanResults, in parallel, bounded by the
    same timeout discipline as the port scan itself."""
    open_results = [r for r in results if r.state == "open"]
    if not open_results:
        return

    def _grab(result: ScanResult) -> None:
        result.banner = grab_banner(target_ip, result.port, timeout=timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, len(open_results))) as pool:
        list(pool.map(_grab, open_results))


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    try:
        ports = parse_port_spec(args.ports)
    except PortSpecError as exc:
        eprint(f"error: {exc}")
        return 2

    if args.threads < 1:
        eprint("error: --threads must be >= 1")
        return 2
    if args.timeout <= 0:
        eprint("error: --timeout must be > 0")
        return 2

    # Fail fast with a clear message if the C library isn't built yet.
    try:
        get_default_parser()
    except PacketParserError as exc:
        eprint(f"error: {exc}")
        return 1

    if args.verbose:
        print(f"[*] Target: {args.target}")
        print(f"[*] Ports: {len(ports)} port(s) requested")
        print(f"[*] Threads: {args.threads}  Timeout: {args.timeout}s")
        raw_available = has_raw_socket_capability() and not args.no_raw
        print(f"[*] Raw socket flag capture: {'enabled' if raw_available else 'disabled'}"
              f"{' (no CAP_NET_RAW/root)' if not has_raw_socket_capability() else ''}")

    try:
        scanner = PortScanner(
            target=args.target,
            ports=ports,
            threads=args.threads,
            timeout=args.timeout,
            use_raw=(False if args.no_raw else None),
        )
    except ValueError as exc:
        eprint(f"error: {exc}")
        return 1

    start = time.monotonic()
    results = scanner.scan()
    elapsed = time.monotonic() - start

    if not args.no_banner:
        grab_banners(scanner.target_ip, results, args.timeout, args.threads)

    print_table(results, args.target, verbose=args.verbose)
    if args.verbose:
        print(f"[*] Scan completed in {elapsed:.2f}s")

    if args.output:
        try:
            write_output(results, args.target, scanner.target_ip, args.output)
            print(f"[*] Results written to {args.output}")
        except ValueError as exc:
            eprint(f"error: {exc}")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
