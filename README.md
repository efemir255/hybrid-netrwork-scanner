# Hybrid Network Scanner & Packet Analyzer

A dual-engine CLI network scanner: performance-critical packet parsing
(TCP flag decoding, IPv4 header extraction) is implemented in **C** and
compiled into a shared library, while multi-threaded port scanning,
banner grabbing, the CLI, and reporting are orchestrated in **Python**
via `ctypes`.

> **Authorized use only.** Only scan hosts and networks you own or have
> explicit written permission to test. Unauthorized port scanning may
> violate computer-abuse laws in your jurisdiction.

---

## Architecture

```
                         ┌─────────────────────────────┐
                         │           main.py            │
                         │   argparse CLI orchestration │
                         └──────────────┬───────────────┘
                                        │
              ┌─────────────────────────┼─────────────────────────┐
              │                          │                          │
     ┌────────▼────────┐       ┌─────────▼─────────┐      ┌─────────▼─────────┐
     │   scanner.py     │       │     banner.py      │      │    reporter.py     │
     │ ThreadPoolExecutor│      │  timeout-bounded   │      │  table / JSON /    │
     │ TCP connect scan │       │  service banners    │      │  CSV output        │
     │ + raw sniffer    │       └────────────────────┘      └────────────────────┘
     └────────┬─────────┘
              │ ctypes
     ┌────────▼─────────┐
     │  c_bindings.py    │  ctypes.Structure + CDLL wrapper, exception-safe
     └────────┬─────────┘
              │ FFI (.so)
     ┌────────▼─────────────────────────┐
     │  build/libpacketparser.so         │
     │  (compiled from src/c/*.c)        │
     │  parse_tcp_flags()                │
     │  extract_ip_info()                │
     └───────────────────────────────────┘
```

```mermaid
flowchart TD
    CLI["main.py (argparse CLI)"] --> Scanner["scanner.py<br/>ThreadPoolExecutor port scan"]
    CLI --> Reporter["reporter.py<br/>table / JSON / CSV"]
    Scanner --> Banner["banner.py<br/>timeout-bounded banner grab"]
    Scanner --> Bindings["c_bindings.py<br/>ctypes.Structure + CDLL"]
    Scanner --> Reporter
    Banner --> Reporter
    Bindings -->|FFI call| SO["libpacketparser.so<br/>parse_tcp_flags / extract_ip_info"]
    SO -.compiled from.-> C["src/c/packet_parser.c"]
```

**Why split this way?** Header parsing runs once per captured packet and
benefits from C's predictable, allocation-free performance and precise
control over byte layout (`#pragma pack`). Everything else — scheduling
hundreds of concurrent connection attempts, string formatting, file I/O —
is exactly what Python's standard library already does well, so it stays
in Python rather than being reimplemented in C for no benefit.

---

## Project Layout

```
hybrid-network-scanner/
├── Makefile                 # build/build lib, test, clean targets
├── Dockerfile                # multi-stage build (compiler stage + slim runtime)
├── requirements.txt          # dev/test deps only (pytest) — runtime is stdlib-only
├── src/
│   ├── c/
│   │   ├── packet_parser.h   # ip_header/tcp_header structs, FFI declarations
│   │   └── packet_parser.c   # bounds-checked, allocation-free implementation
│   └── python/
│       ├── main.py           # CLI entry point (argparse)
│       ├── c_bindings.py     # ctypes bindings over libpacketparser.so
│       ├── scanner.py        # ThreadPoolExecutor connect scan + raw sniffer
│       ├── banner.py         # HTTP/SSH/FTP/... banner grabbing
│       └── reporter.py       # table / JSON / CSV output
└── tests/
    ├── test_c_parser.c       # standalone C harness (Valgrind-friendly)
    └── test_scanner.py       # pytest: bindings, port parsing, live-socket scans
```

---

## Building

Requires `gcc` and `make` (Debian/Ubuntu: `apt install build-essential`).

```bash
make build      # compiles src/c/packet_parser.c -> build/libpacketparser.so
```

Compiles with `-O3 -fPIC -Wall -Wextra -std=c11` and produces **zero
warnings**. The `.so` is looked up by `c_bindings.py` relative to the
repository root, so it works regardless of the caller's working
directory.

### Makefile targets

| Target       | Effect                                                        |
|--------------|----------------------------------------------------------------|
| `make all`   | Alias for `make build`.                                        |
| `make build` | Compile `build/libpacketparser.so`.                            |
| `make test`  | Build, then run both the C harness and the pytest suite.       |
| `make test-c`| Build and run `tests/test_c_parser.c` standalone.               |
| `make valgrind` | Run the C test harness under Valgrind (`--leak-check=full`). |
| `make clean` | Remove `build/`.                                                |

The C code performs **no heap allocation** anywhere in its FFI surface —
every function operates on caller-owned buffers — so there is nothing
for `make valgrind` to find a leak in by construction; the target exists
to make that verifiable rather than merely asserted.

---

## Installing (Python side)

The scanner's runtime dependencies are **stdlib-only** (`ctypes`,
`socket`, `argparse`, `concurrent.futures`, `csv`, `json`) — nothing to
`pip install` to run it. `requirements.txt` only pulls in `pytest` for
the test suite:

```bash
python3 -m pip install -r requirements.txt   # dev/test only
```

---

## Usage

```bash
cd src/python
python3 main.py --target <TARGET> [options]
```

| Flag | Default | Description |
|---|---|---|
| `--target`, `-t` | *(required)* | IP address or domain to scan. |
| `--ports`, `-p` | `1-1024` | `"80"`, `"22-80"`, or `"80,443,8080"` (combinable: `"22-25,80,8000-8010"`). |
| `--threads` | `100` | Worker thread count for the scan pool. |
| `--timeout` | `1.0` | Per-connection timeout, in seconds. |
| `--output`, `-o` | *(none)* | Write results to a file; `.json` or `.csv` inferred from the extension. |
| `--verbose`, `-v` | off | Show closed/filtered ports too, plus scan diagnostics. |
| `--no-banner` | off | Skip banner grabbing (faster scans). |
| `--no-raw` | off | Disable raw-socket flag capture even if available. |

### Examples

```bash
# Fast scan of common ports
python3 main.py --target scanme.example.com --ports 22,80,443

# Full range, more threads, JSON report
python3 main.py --target 10.0.0.5 --ports 1-65535 --threads 300 \
    --timeout 0.5 --output scan_report.json

# Verbose CSV export including closed/filtered ports
python3 main.py --target 192.168.1.1 --ports 1-1024 --verbose \
    --output results.csv
```

Sample table output:

```
Scan results for scanme.example.com
====================================
PORT  STATE  SERVICE  RTT(ms)  FLAGS      BANNER
----  -----  -------  -------  ---------  ------------------------
22    open   ssh      41.20    SYN,ACK    SSH-2.0-OpenSSH_8.9p1
80    open   http     38.77    SYN,ACK    HTTP/1.1 200 OK | Server: Apache

2 open / 3 scanned
```

---

## Raw-Socket Flag Analysis & `CAP_NET_RAW`

By default the scanner determines port state with a standard TCP
connect scan (`connect()` / `connect_ex()`), which requires **no special
privileges**.

When the process additionally holds `CAP_NET_RAW` (running as root, or
granted the capability explicitly), it opens a raw socket in the
background, captures the actual inbound SYN-ACK / RST response packets
the target sends, and decodes their control bits through the **C**
`parse_tcp_flags()` function — populating the `FLAGS` column with the
real wire-level flags rather than an inference from `connect()`'s return
value. Without that capability, scans still run correctly; `FLAGS` is
simply left as `-`.

Grant the capability without running fully as root:

```bash
# On the host, one-time, on the built venv/interpreter binary:
sudo setcap cap_net_raw+ep $(readlink -f $(which python3))

# Or per-run, without modifying the interpreter:
sudo python3 main.py --target ... --ports ...
```

In Docker, grant it per-container run instead of baking it into the
image:

```bash
docker run --rm --cap-add=NET_RAW hybrid-network-scanner \
    --target scanme.example.com --ports 1-1024
```

---

## Docker

```bash
docker build -t hybrid-network-scanner .

# Connect-scan only (no special privileges):
docker run --rm hybrid-network-scanner --target scanme.example.com --ports 22,80,443

# With raw-socket flag capture enabled:
docker run --rm --cap-add=NET_RAW hybrid-network-scanner \
    --target scanme.example.com --ports 22,80,443 --verbose
```

The image is a two-stage build: a `debian:bookworm-slim` stage with
`gcc`/`make` compiles `libpacketparser.so`, and only the compiled `.so`
plus the Python sources are copied into a `python:3.12-slim-bookworm`
runtime stage — no compiler toolchain ships in the final image. The
container runs as a non-root `scanner` user by default; `CAP_NET_RAW`
must be added explicitly via `--cap-add` for raw-socket flag capture, in
line with the principle of least privilege.

---

## Testing

```bash
make test          # builds the .so, then runs both test suites
make test-c         # C harness only (bounds checks, flag decoding, IP extraction)
make test-python     # pytest only (ctypes bindings, port parsing, live local-socket scans)
```

`tests/test_scanner.py` exercises the scanner against real sockets bound
to `127.0.0.1` on OS-assigned ports (no network access or root
required), so `open`/`closed` classification is verified against actual
kernel behavior rather than mocks.

---

## Design Notes

- **Bounds checking**: every C entry point validates the buffer length
  against the IP header's *declared* IHL before dereferencing the TCP
  header at that offset — a packet claiming a larger header than the
  buffer actually holds is rejected (`PP_ERR_TOO_SHORT`) rather than
  read out of bounds.
- **Thread-safety**: `socket.getservbyport()` wraps glibc's
  non-reentrant `getservbyport(3)`, which returns a pointer into static
  storage. Calling it concurrently from a 100-worker thread pool can
  return corrupted/interleaved strings; `scanner.py` serializes those
  calls behind a lock.
- **Graceful degradation**: raw-socket capture auto-detects
  `CAP_NET_RAW`/root at startup and silently falls back to connect-scan
  results (no raw flags) rather than failing the scan when the
  capability isn't present.
