"""
c_bindings.py

ctypes FFI layer over build/libpacketparser.so. This module owns all
knowledge of the C ABI (struct layouts, return codes, function
signatures) so the rest of the Python codebase never touches ctypes
directly.
"""

from __future__ import annotations

import ctypes
import os
import platform
from dataclasses import dataclass
from pathlib import Path

# --- Return codes, mirroring packet_parser.h -------------------------------

PP_OK = 0
PP_ERR_NULL_BUFFER = -1
PP_ERR_TOO_SHORT = -2
PP_ERR_BAD_VERSION = -3
PP_ERR_BAD_IHL = -4

_ERROR_MESSAGES = {
    PP_ERR_NULL_BUFFER: "buffer pointer was NULL",
    PP_ERR_TOO_SHORT: "buffer too short for a complete header",
    PP_ERR_BAD_VERSION: "packet is not IPv4",
    PP_ERR_BAD_IHL: "IP header declares an invalid header length (IHL)",
}

IP_STR_LEN = 16
IP_HEADER_MIN_LEN = 20
TCP_HEADER_MIN_LEN = 20


class PacketParserError(Exception):
    """Raised when the C parser rejects a buffer or fails to load."""


# --- ctypes.Structure mirrors of the C structs ------------------------------


class TCPFlags(ctypes.Structure):
    """Mirrors `TCPFlags` in packet_parser.h. Field order and types must
    match the C struct exactly for correct memory layout."""

    _fields_ = [
        ("syn", ctypes.c_int),
        ("ack", ctypes.c_int),
        ("fin", ctypes.c_int),
        ("rst", ctypes.c_int),
        ("psh", ctypes.c_int),
        ("urg", ctypes.c_int),
    ]

    def as_dict(self) -> dict:
        return {
            "SYN": bool(self.syn),
            "ACK": bool(self.ack),
            "FIN": bool(self.fin),
            "RST": bool(self.rst),
            "PSH": bool(self.psh),
            "URG": bool(self.urg),
        }

    def as_flag_string(self) -> str:
        """Renders active flags as e.g. 'SYN,ACK', or '-' if none set."""
        active = [name for name, val in self.as_dict().items() if val]
        return ",".join(active) if active else "-"


@dataclass(frozen=True)
class IPInfo:
    src_ip: str
    dst_ip: str


def _default_library_path() -> Path:
    """Locates build/libpacketparser.so relative to the repository root,
    regardless of the caller's current working directory."""
    this_file = Path(__file__).resolve()
    repo_root = this_file.parents[2]  # src/python/c_bindings.py -> repo root
    lib_name = "libpacketparser.so"
    return repo_root / "build" / lib_name


class PacketParser:
    """Thin, exception-safe pythonic wrapper around libpacketparser.so.

    Usage:
        parser = PacketParser()
        flags = parser.parse_tcp_flags(raw_packet_bytes)
        ip_info = parser.extract_ip_info(raw_packet_bytes)
    """

    def __init__(self, library_path: "str | os.PathLike | None" = None):
        self._library_path = Path(library_path) if library_path else _default_library_path()
        self._lib = self._load_library(self._library_path)
        self._configure_signatures()

    @staticmethod
    def _load_library(path: Path) -> ctypes.CDLL:
        if not path.exists():
            raise PacketParserError(
                f"libpacketparser.so not found at {path}. "
                f"Build it first with `make build` from the project root."
            )
        try:
            return ctypes.CDLL(str(path))
        except OSError as exc:
            raise PacketParserError(f"failed to load {path}: {exc}") from exc

    def _configure_signatures(self) -> None:
        self._lib.parse_tcp_flags.argtypes = [
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int,
            ctypes.POINTER(TCPFlags),
        ]
        self._lib.parse_tcp_flags.restype = ctypes.c_int

        self._lib.extract_ip_info.argtypes = [
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.extract_ip_info.restype = ctypes.c_int

    @staticmethod
    def _raise_for_code(code: int, context: str) -> None:
        if code == PP_OK:
            return
        message = _ERROR_MESSAGES.get(code, f"unknown error code {code}")
        raise PacketParserError(f"{context}: {message}")

    def parse_tcp_flags(self, buffer: bytes) -> TCPFlags:
        """Parses TCP control flags out of a raw IPv4+TCP packet buffer.

        Raises PacketParserError if the buffer is malformed or too short.
        """
        if not isinstance(buffer, (bytes, bytearray)):
            raise TypeError("buffer must be bytes or bytearray")

        c_buf = (ctypes.c_ubyte * len(buffer)).from_buffer_copy(buffer)
        flags = TCPFlags()
        code = self._lib.parse_tcp_flags(c_buf, len(buffer), ctypes.byref(flags))
        self._raise_for_code(code, "parse_tcp_flags")
        return flags

    def extract_ip_info(self, buffer: bytes) -> IPInfo:
        """Extracts source/destination IPv4 addresses from a raw packet
        buffer.

        Raises PacketParserError if the buffer is malformed or too short.
        """
        if not isinstance(buffer, (bytes, bytearray)):
            raise TypeError("buffer must be bytes or bytearray")

        c_buf = (ctypes.c_ubyte * len(buffer)).from_buffer_copy(buffer)
        src_buf = ctypes.create_string_buffer(IP_STR_LEN)
        dst_buf = ctypes.create_string_buffer(IP_STR_LEN)

        code = self._lib.extract_ip_info(c_buf, len(buffer), src_buf, dst_buf)
        self._raise_for_code(code, "extract_ip_info")

        return IPInfo(
            src_ip=src_buf.value.decode("ascii"),
            dst_ip=dst_buf.value.decode("ascii"),
        )

    @property
    def library_path(self) -> Path:
        return self._library_path


def is_supported_platform() -> bool:
    """The compiled .so targets Linux; this is a soft check used to give
    a clearer error message on unsupported platforms."""
    return platform.system() == "Linux"


_default_parser: "PacketParser | None" = None


def get_default_parser() -> PacketParser:
    """Returns a lazily-initialized, process-wide PacketParser instance."""
    global _default_parser
    if _default_parser is None:
        _default_parser = PacketParser()
    return _default_parser
