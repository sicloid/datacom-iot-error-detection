"""Packet framing, serialization, and TCP transport helpers.

Packet format (combined):
    SENSOR_ID|DATA|PARITY:<val>;2DPARITY:<val>;HAMMING:<val>\n
"""

from __future__ import annotations

import random
import socket
from typing import Dict, Optional, Tuple

DEFAULT_HOST: str = "127.0.0.1"
SERVER_PORT: int = 5000
CLIENT2_PORT: int = 5001

REQUIRED_CONTROL_KEYS: Tuple[str, ...] = ("PARITY", "2DPARITY", "HAMMING")


def generate_sensor_data(seed: Optional[int] = None) -> str:
    """Generate a realistic IoT sensor telemetry string.

    Example: ``TEMP=28.5;HUM=65;AIR=42;PRES=1013.2``
    """
    rng = random.Random(seed) if seed is not None else random
    temp = round(rng.uniform(15.0, 40.0), 1)
    hum = rng.randint(20, 90)
    air = rng.randint(10, 150)
    pres = round(rng.uniform(990.0, 1030.0), 1)
    return f"TEMP={temp:.1f};HUM={hum};AIR={air};PRES={pres:.1f}"


def build_packet(sensor_id: str, data: str, controls: Dict[str, str]) -> str:
    """Build a newline-terminated packet string.

    Format: ``SENSOR_ID|DATA|PARITY:<val>;2DPARITY:<val>;HAMMING:<val>\\n``
    """
    if not sensor_id or any(ch in sensor_id for ch in ("|", "\r", "\n")):
        raise ValueError(f"Invalid sensor_id: {sensor_id!r}")
    if any(ch in data for ch in ("\r", "\n")):
        raise ValueError("Packet data must not contain CR or LF characters.")
    if not isinstance(controls, dict) or not controls:
        raise ValueError("controls must be a non-empty dict.")

    ordered_keys = [k for k in REQUIRED_CONTROL_KEYS if k in controls]
    ordered_keys.extend(k for k in controls if k not in REQUIRED_CONTROL_KEYS)
    control_parts = [f"{key}:{controls[key]}" for key in ordered_keys]
    control_str = ";".join(control_parts)
    return f"{sensor_id}|{data}|{control_str}\n"


def parse_packet(raw_line: str) -> Tuple[str, str, Dict[str, str]]:
    """Parse a raw packet line into ``(sensor_id, data, controls)``.

    Strips trailing ``\\r\\n``, splits safely with ``split('|', 1)`` and
    ``rsplit('|', 1)``, and extracts ``PARITY``, ``2DPARITY``, and ``HAMMING``.
    Raises ``ValueError`` if the packet is malformed.
    """
    if not isinstance(raw_line, str):
        raise ValueError("raw_line must be a string.")

    line = raw_line.rstrip("\r\n")
    if "|" not in line:
        raise ValueError(f"Malformed packet (missing '|' delimiters): {raw_line!r}")

    sensor_id, rest = line.split("|", 1)
    if not sensor_id:
        raise ValueError("Malformed packet: empty SENSOR_ID.")
    if "|" not in rest:
        raise ValueError(f"Malformed packet (missing second '|' delimiter): {raw_line!r}")

    data, control_str = rest.rsplit("|", 1)
    if not data:
        raise ValueError("DATA field cannot be empty")
    if not control_str:
        raise ValueError("Malformed packet: empty control information.")

    controls: Dict[str, str] = {}
    for item in control_str.split(";"):
        if ":" not in item:
            raise ValueError(f"Malformed control entry (missing ':'): {item!r}")
        key, value = item.split(":", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Malformed control entry (empty key): {item!r}")
        controls[key] = value

    missing = [k for k in REQUIRED_CONTROL_KEYS if k not in controls]
    if missing:
        raise ValueError(f"Malformed packet: missing control keys {missing}.")

    return sensor_id, data, controls


def send_packet(sock: socket.socket, packet_str: str) -> None:
    """Send a newline-framed packet over a TCP socket using ``latin-1``."""
    if not packet_str.endswith("\n"):
        packet_str = packet_str + "\n"
    payload = packet_str.encode("latin-1")
    sock.sendall(payload)


def recv_packet(sock: socket.socket, max_bytes: int = 65536) -> str:
    """Receive one ``\\n``-terminated packet from a TCP socket.

    Reads byte-by-byte until ``\\n`` so consecutive packets on the same
    connection never over-read into the next frame. Returns the decoded
    ``latin-1`` string without trailing ``\\r\\n``.

    Raises:
        ConnectionError: If the peer closes the connection before ``\\n``.
        ValueError: If the incoming frame exceeds ``max_bytes``.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")

    buf = bytearray()
    while True:
        chunk = sock.recv(1)
        if not chunk:
            if not buf:
                raise ConnectionError("Connection closed before receiving packet.")
            raise ConnectionError("Connection closed before packet delimiter '\\n'.")

        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError(f"Incoming packet exceeds maximum size ({max_bytes} bytes).")

        if chunk == b"\n":
            return buf.decode("latin-1").rstrip("\r\n")
