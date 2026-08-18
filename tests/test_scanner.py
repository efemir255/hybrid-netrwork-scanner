"""
test_scanner.py

pytest suite covering:
  - the ctypes bindings against the real compiled libpacketparser.so
  - port-spec parsing
  - the connect-scan engine against a local TCP server we spin up
    ourselves (no network access or root required)
  - reporter JSON/CSV export

Run with: make test-python   (or: pytest tests/test_scanner.py -v)
Requires `make build` to have produced build/libpacketparser.so first.
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src" / "python"))

from c_bindings import IP_STR_LEN, PacketParser, PacketParserError, get_default_parser  # noqa: E402
from scanner import (  # noqa: E402
    PortScanner,
    PortSpecError,
    ScanResult,
    guess_service,
    parse_port_spec,
)
from reporter import write_csv, write_json  # noqa: E402


# --- helpers -----------------------------------------------------------------


def build_ipv4_tcp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                           flags_byte: int) -> bytes:
    """Hand-builds a minimal, well-formed IPv4+TCP header pair (40 bytes,
    no options, no payload) for feeding into the C parser directly."""
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | 5,          # version=4, ihl=5
        0,                      # tos
        40,                      # total_length
        0x1234,                  # id
        0,                        # flags/frag offset
        64,                        # ttl
        6,                          # protocol = TCP
        0,                          # checksum
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_header = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,     # seq
        0,        # ack
        5 << 4,   # data offset=5, reserved=0
        flags_byte,
        65535,    # window
        0,        # checksum
        0,        # urgent pointer
    )
    return ip_header + tcp_header


@pytest.fixture(scope="module")
def parser() -> PacketParser:
    try:
        return get_default_parser()
    except PacketParserError as exc:
        pytest.skip(f"libpacketparser.so not built: {exc}")


@pytest.fixture
def local_tcp_server():
    """Spins up a real TCP listener on localhost bound to an OS-assigned
    ephemeral port, so scan tests exercise a genuine socket rather than
    mocks. Yields (host, port)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    host, port = server.getsockname()

    stop_event = threading.Event()

    def accept_loop():
        server.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    yield host, port

    stop_event.set()
    thread.join(timeout=2.0)
    server.close()


@pytest.fixture
def closed_port():
    """Binds and immediately closes a socket to reliably obtain a port
    number in the CLOSED state (nothing listening -> ECONNREFUSED)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return "127.0.0.1", port


# --- c_bindings ----------------------------------------------------------------


class TestPacketParserBindings:
    def test_extract_ip_info_happy_path(self, parser: PacketParser):
        pkt = build_ipv4_tcp_packet("192.168.1.10", "10.0.0.1", 12345, 80, 0x02)
        info = parser.extract_ip_info(pkt)
        assert info.src_ip == "192.168.1.10"
        assert info.dst_ip == "10.0.0.1"

    def test_parse_tcp_flags_syn(self, parser: PacketParser):
        pkt = build_ipv4_tcp_packet("1.2.3.4", "5.6.7.8", 1111, 80, 0x02)
        flags = parser.parse_tcp_flags(pkt)
        assert flags.syn == 1
        assert flags.ack == 0
        assert flags.as_flag_string() == "SYN"

    def test_parse_tcp_flags_syn_ack(self, parser: PacketParser):
        pkt = build_ipv4_tcp_packet("1.2.3.4", "5.6.7.8", 1111, 80, 0x02 | 0x10)
        flags = parser.parse_tcp_flags(pkt)
        assert flags.syn == 1 and flags.ack == 1
        assert set(flags.as_flag_string().split(",")) == {"SYN", "ACK"}

    def test_parse_tcp_flags_rst(self, parser: PacketParser):
        pkt = build_ipv4_tcp_packet("1.2.3.4", "5.6.7.8", 1111, 80, 0x04)
        flags = parser.parse_tcp_flags(pkt)
        assert flags.rst == 1
        assert flags.syn == 0

    def test_parse_tcp_flags_all_unset_gives_dash(self, parser: PacketParser):
        pkt = build_ipv4_tcp_packet("1.2.3.4", "5.6.7.8", 1111, 80, 0x00)
        flags = parser.parse_tcp_flags(pkt)
        assert flags.as_flag_string() == "-"

    def test_truncated_buffer_raises(self, parser: PacketParser):
        with pytest.raises(PacketParserError):
            parser.parse_tcp_flags(b"\x00" * 10)

    def test_truncated_buffer_ip_info_raises(self, parser: PacketParser):
        with pytest.raises(PacketParserError):
            parser.extract_ip_info(b"\x00" * 5)

    def test_non_ipv4_version_raises(self, parser: PacketParser):
        pkt = bytearray(build_ipv4_tcp_packet("1.2.3.4", "5.6.7.8", 1111, 80, 0x02))
        pkt[0] = (6 << 4) | 5  # version 6
        with pytest.raises(PacketParserError):
            parser.parse_tcp_flags(bytes(pkt))

    def test_wrong_type_raises_typeerror(self, parser: PacketParser):
        with pytest.raises(TypeError):
            parser.parse_tcp_flags("not bytes")  # type: ignore[arg-type]

    def test_missing_library_raises_clear_error(self):
        with pytest.raises(PacketParserError):
            PacketParser(library_path="/nonexistent/libpacketparser.so")

    def test_ip_str_len_constant_matches_c_header(self):
        # Sanity check that the Python-side constant hasn't drifted from
        # the C header's IP_STR_LEN (16 = len("255.255.255.255") + 1).
        assert IP_STR_LEN == 16


# --- port spec parsing ---------------------------------------------------------


class TestParsePortSpec:
    def test_single_port(self):
        assert parse_port_spec("80") == [80]

    def test_range(self):
        assert parse_port_spec("22-25") == [22, 23, 24, 25]

    def test_list(self):
        assert parse_port_spec("80,443,8080") == [80, 443, 8080]

    def test_mixed(self):
        assert parse_port_spec("22-24,80,443") == [22, 23, 24, 80, 443]

    def test_deduplicates_and_sorts(self):
        assert parse_port_spec("80,22,80,22-24") == [22, 23, 24, 80]

    def test_whitespace_tolerant(self):
        assert parse_port_spec(" 80 , 443 ") == [80, 443]

    def test_empty_string_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("")

    def test_non_numeric_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("abc")

    def test_out_of_range_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("70000")

    def test_zero_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("0")

    def test_inverted_range_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("100-50")

    def test_malformed_range_raises(self):
        with pytest.raises(PortSpecError):
            parse_port_spec("1-2-3")


# --- guess_service ---------------------------------------------------------


class TestGuessService:
    def test_known_port_returns_name(self):
        assert guess_service(80) in ("http", "www")

    def test_unknown_high_port_returns_unknown_or_name(self):
        # Port 54321 is unassigned on virtually every system; if the
        # host's /etc/services somehow defines it, that's still a valid,
        # non-crashing string.
        result = guess_service(54321)
        assert isinstance(result, str) and result

    def test_never_raises_for_boundary_ports(self):
        assert isinstance(guess_service(1), str)
        assert isinstance(guess_service(65535), str)


# --- scanner (real sockets, local only) ---------------------------------------


class TestPortScanner:
    def test_detects_open_port(self, local_tcp_server):
        host, port = local_tcp_server
        scanner = PortScanner(target=host, ports=[port], threads=4, timeout=1.0, use_raw=False)
        results = scanner.scan()
        assert len(results) == 1
        assert results[0].port == port
        assert results[0].state == "open"

    def test_detects_closed_port(self, closed_port):
        host, port = closed_port
        scanner = PortScanner(target=host, ports=[port], threads=4, timeout=1.0, use_raw=False)
        results = scanner.scan()
        assert results[0].state == "closed"

    def test_scans_multiple_ports_and_sorts_results(self, local_tcp_server, closed_port):
        open_host, open_port = local_tcp_server
        _, closed = closed_port
        ports = sorted([open_port, closed])
        scanner = PortScanner(target=open_host, ports=[open_port, closed],
                               threads=4, timeout=1.0, use_raw=False)
        results = scanner.scan()
        assert [r.port for r in results] == ports

    def test_invalid_target_raises(self):
        with pytest.raises(ValueError):
            PortScanner(target="this-domain-does-not-exist.invalid.", ports=[80])

    def test_empty_ports_raises(self):
        with pytest.raises(ValueError):
            PortScanner(target="127.0.0.1", ports=[])

    def test_zero_threads_raises(self):
        with pytest.raises(ValueError):
            PortScanner(target="127.0.0.1", ports=[80], threads=0)

    def test_negative_timeout_raises(self):
        with pytest.raises(ValueError):
            PortScanner(target="127.0.0.1", ports=[80], timeout=-1)

    def test_use_raw_false_never_populates_flags(self, local_tcp_server):
        host, port = local_tcp_server
        scanner = PortScanner(target=host, ports=[port], threads=4, timeout=1.0, use_raw=False)
        results = scanner.scan()
        assert results[0].tcp_flags is None
        assert results[0].flag_string == "-"


# --- reporter ----------------------------------------------------------------


class TestReporter:
    @pytest.fixture
    def sample_results(self):
        return [
            ScanResult(port=22, state="open", service="ssh", rtt_ms=1.23, banner="SSH-2.0-OpenSSH"),
            ScanResult(port=23, state="closed", service="telnet", rtt_ms=0.5),
        ]

    def test_write_json_round_trips(self, tmp_path, sample_results):
        out = tmp_path / "results.json"
        write_json(sample_results, "example.com", "93.184.216.34", str(out))

        payload = json.loads(out.read_text())
        assert payload["target"] == "example.com"
        assert payload["target_ip"] == "93.184.216.34"
        assert payload["open_ports"] == 1
        assert payload["total_ports"] == 2
        ports = {r["port"] for r in payload["results"]}
        assert ports == {22, 23}

    def test_write_csv_round_trips(self, tmp_path, sample_results):
        out = tmp_path / "results.csv"
        write_csv(sample_results, "example.com", "93.184.216.34", str(out))

        lines = out.read_text().strip().splitlines()
        assert lines[0].startswith("target,target_ip,port,state,service")
        assert len(lines) == 3  # header + 2 results

    def test_write_json_creates_parent_dirs(self, tmp_path, sample_results):
        out = tmp_path / "nested" / "dir" / "results.json"
        write_json(sample_results, "example.com", "93.184.216.34", str(out))
        assert out.exists()
