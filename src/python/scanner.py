"""
scanner.py

Multi-threaded TCP port scanning engine.

Two complementary techniques are combined:

  1. TCP connect scan (`socket.connect_ex`) — always available, no
     special privileges required. This is what actually determines
     port state (open / closed / filtered).

  2. Raw-socket flag capture — when the process holds CAP_NET_RAW (or
     runs as root), a background `RawFlagSniffer` listens for the raw
     IPv4/TCP response packets the kernel already receives for each
     connect attempt and hands their bytes to the C `packet_parser`
     library to decode the real SYN/ACK/RST/... control bits. This is
     the "raw socket flag analysis" layer referenced in the CLI output;
     it augments the connect scan rather than replacing it, so scans
     degrade gracefully to connect-only results when unprivileged.
"""

from __future__ import annotations

import concurrent.futures
import errno
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from c_bindings import PacketParser, PacketParserError, TCPFlags, get_default_parser

# --- Port state -------------------------------------------------------------

STATE_OPEN = "open"
STATE_CLOSED = "closed"
STATE_FILTERED = "filtered"

# Small fallback table for common services; socket.getservbyport() covers
# the rest via /etc/services when available.
_COMMON_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
}


# socket.getservbyport() wraps glibc's getservbyport(3), which is NOT
# thread-safe: it returns a pointer into static storage shared across
# threads. Called concurrently from a large worker pool it can return
# corrupted/interleaved strings, so every call is serialized here.
_service_lookup_lock = threading.Lock()


def guess_service(port: int) -> str:
    """Best-effort service name for a port, used before any banner is
    grabbed. Never raises."""
    try:
        with _service_lookup_lock:
            return socket.getservbyport(port, "tcp")
    except OSError:
        return _COMMON_SERVICES.get(port, "unknown")


@dataclass
class ScanResult:
    port: int
    state: str
    service: str
    rtt_ms: Optional[float] = None
    tcp_flags: Optional[dict] = None
    flag_string: str = "-"
    banner: Optional[str] = None
    error: Optional[str] = None


# --- Port range parsing ------------------------------------------------------


class PortSpecError(ValueError):
    pass


def parse_port_spec(spec: str) -> List[int]:
    """Parses port specifications like:
        "80"
        "22-80"
        "80,443,8080"
        "22-25,80,443,8000-8010"

    Returns a sorted list of unique ports in [1, 65535].
    """
    if not spec or not spec.strip():
        raise PortSpecError("port spec must not be empty")

    ports: set = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            parts = chunk.split("-")
            if len(parts) != 2:
                raise PortSpecError(f"invalid port range: '{chunk}'")
            start_str, end_str = parts[0].strip(), parts[1].strip()
            if not start_str.isdigit() or not end_str.isdigit():
                raise PortSpecError(f"invalid port range: '{chunk}'")
            start, end = int(start_str), int(end_str)
            if start > end:
                raise PortSpecError(f"invalid port range (start > end): '{chunk}'")
            _validate_port(start, chunk)
            _validate_port(end, chunk)
            ports.update(range(start, end + 1))
        else:
            if not chunk.isdigit():
                raise PortSpecError(f"invalid port: '{chunk}'")
            port = int(chunk)
            _validate_port(port, chunk)
            ports.add(port)

    if not ports:
        raise PortSpecError(f"no valid ports parsed from spec: '{spec}'")

    return sorted(ports)


def _validate_port(port: int, context: str) -> None:
    if not (1 <= port <= 65535):
        raise PortSpecError(f"port out of range [1-65535]: '{context}'")


# --- Raw socket flag capture -------------------------------------------------


def has_raw_socket_capability() -> bool:
    """Best-effort check for whether this process can open raw sockets
    (root, or CAP_NET_RAW via setcap/Docker --cap-add=NET_RAW)."""
    if os.geteuid() == 0:
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        return True
    except PermissionError:
        return False
    except OSError:
        return False


class RawFlagSniffer:
    """Background listener that captures incoming TCP response packets
    for a single target host and decodes their control flags via the C
    packet_parser library.

    Entries are keyed by (remote_port, local_port) — i.e. the TCP
    src_port/dst_port pair as seen on an *inbound* packet from the scan
    target — and expire after `ttl_seconds` to bound memory use during
    long scans.
    """

    def __init__(self, target_ip: str, parser: Optional[PacketParser] = None,
                 ttl_seconds: float = 5.0):
        self._target_ip = target_ip
        self._parser = parser or get_default_parser()
        self._ttl_seconds = ttl_seconds
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._captures: Dict[Tuple[int, int], Tuple[TCPFlags, float]] = {}

    def start(self) -> bool:
        """Attempts to open the raw socket and start listening. Returns
        False (without raising) if the process lacks permission."""
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            self._sock.settimeout(0.5)
        except (PermissionError, OSError):
            self._sock = None
            return False

        self._thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._sock is not None:
            self._sock.close()

    def _listen_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            if addr[0] != self._target_ip:
                continue

            self._handle_packet(data)
            self._prune_expired()

    def _handle_packet(self, data: bytes) -> None:
        try:
            flags = self._parser.parse_tcp_flags(data)
        except PacketParserError:
            return

        # TCP src/dst ports live at byte offsets 0-1 / 2-3 of the TCP
        # header; recompute the IP header length to find that offset
        # rather than assuming a fixed 20 bytes (IP options are legal).
        if len(data) < 1:
            return
        ihl_bytes = (data[0] & 0x0F) * 4
        if len(data) < ihl_bytes + 4:
            return
        remote_port, local_port = struct.unpack_from("!HH", data, ihl_bytes)

        with self._lock:
            self._captures[(remote_port, local_port)] = (flags, time.monotonic())

    def _prune_expired(self) -> None:
        now = time.monotonic()
        with self._lock:
            expired = [k for k, (_, ts) in self._captures.items() if now - ts > self._ttl_seconds]
            for k in expired:
                del self._captures[k]

    def get_flags(self, remote_port: int, local_port: int,
                   wait_seconds: float = 0.3, poll_interval: float = 0.02) -> Optional[TCPFlags]:
        """Polls for a captured response matching (remote_port, local_port)
        for up to `wait_seconds`, to absorb the small race between the
        connect() call returning and the sniffer thread processing the
        packet that caused it to return."""
        deadline = time.monotonic() + wait_seconds
        key = (remote_port, local_port)
        while True:
            with self._lock:
                entry = self._captures.get(key)
            if entry is not None:
                return entry[0]
            if time.monotonic() >= deadline:
                return None
            time.sleep(poll_interval)


# --- Scanner ------------------------------------------------------------------


class PortScanner:
    """Multi-threaded TCP connect scanner with optional raw-socket flag
    capture layered on top.

    Example:
        scanner = PortScanner(target="scanme.example.com", ports=[22, 80, 443])
        results = scanner.scan()
    """

    def __init__(
        self,
        target: str,
        ports: List[int],
        threads: int = 100,
        timeout: float = 1.0,
        use_raw: Optional[bool] = None,
    ):
        if not ports:
            raise ValueError("ports must be a non-empty list")
        if threads < 1:
            raise ValueError("threads must be >= 1")
        if timeout <= 0:
            raise ValueError("timeout must be > 0")

        self.target = target
        self.ports = ports
        self.threads = threads
        self.timeout = timeout

        self.target_ip = self._resolve(target)

        # use_raw=None -> auto-detect capability; True/False -> forced
        if use_raw is None:
            self.use_raw = has_raw_socket_capability()
        else:
            self.use_raw = bool(use_raw)

        self._sniffer: Optional[RawFlagSniffer] = None

    @staticmethod
    def _resolve(target: str) -> str:
        try:
            return socket.gethostbyname(target)
        except socket.gaierror as exc:
            raise ValueError(f"could not resolve target '{target}': {exc}") from exc

    def scan(self) -> List[ScanResult]:
        if self.use_raw:
            self._sniffer = RawFlagSniffer(self.target_ip)
            started = self._sniffer.start()
            if not started:
                self.use_raw = False
                self._sniffer = None

        try:
            results: List[ScanResult] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as pool:
                futures = {pool.submit(self._scan_port, port): port for port in self.ports}
                for future in concurrent.futures.as_completed(futures):
                    results.append(future.result())
        finally:
            if self._sniffer is not None:
                self._sniffer.stop()

        results.sort(key=lambda r: r.port)
        return results

    def _scan_port(self, port: int) -> ScanResult:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        local_port: Optional[int] = None

        start = time.monotonic()
        try:
            # Bind first so the ephemeral local port is known before we
            # connect, minimizing the race window for the raw sniffer.
            sock.bind(("", 0))
            local_port = sock.getsockname()[1]

            err = sock.connect_ex((self.target_ip, port))
            rtt_ms = (time.monotonic() - start) * 1000.0

            if err == 0:
                state = STATE_OPEN
            elif err == errno.ECONNREFUSED:
                state = STATE_CLOSED
            else:
                state = STATE_FILTERED

            result = ScanResult(
                port=port,
                state=state,
                service=guess_service(port),
                rtt_ms=round(rtt_ms, 2),
            )

            if self.use_raw and self._sniffer is not None and local_port is not None:
                flags = self._sniffer.get_flags(port, local_port)
                if flags is not None:
                    result.tcp_flags = flags.as_dict()
                    result.flag_string = flags.as_flag_string()

            return result

        except socket.timeout:
            return ScanResult(port=port, state=STATE_FILTERED, service=guess_service(port))
        except OSError as exc:
            return ScanResult(
                port=port, state=STATE_FILTERED, service=guess_service(port), error=str(exc)
            )
        finally:
            sock.close()
