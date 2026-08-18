"""
banner.py

Service banner grabbing for open ports. Every socket operation is
timeout-bounded so a single unresponsive host can never stall a scan.

Strategy per port:
  - Well-known ports that expect the client to speak first (HTTP/HTTPS-
    like) are sent a minimal probe request.
  - Ports whose services greet the client on connect (SSH, FTP, SMTP,
    POP3, IMAP) are read passively.
  - Anything else falls back to "connect and read whatever shows up
    first", which covers a wide range of plaintext services.
"""

from __future__ import annotations

import socket
from typing import Optional

DEFAULT_BANNER_TIMEOUT = 2.0
MAX_BANNER_BYTES = 1024

# Ports where the server sends a greeting immediately on connect.
_PASSIVE_GREETING_PORTS = {21, 22, 25, 110, 143}

# Ports where an HTTP request should be sent to elicit a response.
_HTTP_PROBE_PORTS = {80, 8080, 8000, 8888}


def _clean(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").strip()
    # Collapse to a single line for table-friendly output; keep full
    # detail available to callers that want it via grab_raw().
    return text.splitlines()[0] if text else ""


def grab_banner(
    host: str,
    port: int,
    timeout: float = DEFAULT_BANNER_TIMEOUT,
) -> Optional[str]:
    """Attempts to retrieve a service banner from an already-known-open
    TCP port. Returns None on any failure (timeout, refused, closed
    mid-read, etc.) rather than raising — banner grabbing is best-effort
    and must never abort a scan.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            if port in _HTTP_PROBE_PORTS:
                return _grab_http(sock, host)
            if port in _PASSIVE_GREETING_PORTS:
                return _grab_passive(sock)
            return _grab_best_effort(sock, host)

    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def _grab_passive(sock: socket.socket) -> Optional[str]:
    data = sock.recv(MAX_BANNER_BYTES)
    if not data:
        return None
    return _clean(data)


def _grab_http(sock: socket.socket, host: str) -> Optional[str]:
    request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    sock.sendall(request.encode("ascii"))
    data = sock.recv(MAX_BANNER_BYTES)
    if not data:
        return None
    # First line of an HTTP response is the status line, e.g.
    # "HTTP/1.1 200 OK" — combine it with the Server header if present.
    text = data.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    status_line = lines[0].strip() if lines else ""
    server_header = next((l for l in lines if l.lower().startswith("server:")), "")
    parts = [p for p in (status_line, server_header.strip()) if p]
    return " | ".join(parts) if parts else None


def _grab_best_effort(sock: socket.socket, host: str) -> Optional[str]:
    """Tries a passive read first (covers FTP/SSH-like greeters not in
    the explicit set, and generic TCP services); if nothing arrives,
    falls back to a minimal HTTP probe since many services on
    unexpected ports are still HTTP."""
    try:
        sock.settimeout(0.75)
        data = sock.recv(MAX_BANNER_BYTES)
        if data:
            return _clean(data)
    except socket.timeout:
        pass
    except OSError:
        return None

    try:
        sock.settimeout(DEFAULT_BANNER_TIMEOUT)
        return _grab_http(sock, host)
    except (socket.timeout, OSError):
        return None
