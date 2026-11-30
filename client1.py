#!/usr/bin/env python3
"""Client 1: IoT Sensor Node.

Generates or accepts IoT sensor readings, computes Parity Bit (Even),
2D Parity (Nx8), and Hamming(7,4) control information, displays the
sender-side calculation breakdown, and transmits the combined packet
to the IoT Gateway Server over TCP (using a fresh TCP connection per packet).
"""

from __future__ import annotations

import argparse
import socket
import sys
import time

from common.error_detection import compute_all
from common.protocol import (
    DEFAULT_HOST,
    SERVER_PORT,
    build_packet,
    generate_sensor_data,
    send_packet,
)

SAMPLE_SENSOR_DATA = "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2"
DEFAULT_SENSOR_ID = "IOT-NODE-01"


def _format_preview(value: str, max_len: int = 44) -> str:
    if len(value) <= max_len:
        return value
    return f"{value[:max_len - 3]}..."


def print_sender_breakdown(
    sensor_id: str,
    data: str,
    controls: dict[str, str],
    meta: dict[str, dict],
    packet: str,
) -> None:
    """Display sender-side calculation details for all three methods."""
    sep = "=" * 72
    sub = "-" * 72
    print(f"\n{sep}", flush=True)
    print(f"[CLIENT 1 - IoT SENSOR NODE] Packet Preparation", flush=True)
    print(sep, flush=True)
    print(f"  Sensor ID   : {sensor_id}", flush=True)
    print(f"  Sensor Data : {data}  ({len(data)} bytes / {len(data) * 8} bits)", flush=True)
    print(sub, flush=True)
    print("  Sender-Side Control Information Breakdown:", flush=True)

    # 1. Parity Bit (Even)
    p_val = controls.get("PARITY", "")
    p_meta = meta.get("PARITY", {}) if isinstance(meta, dict) else {}
    ones_count = p_meta.get("total_ones")
    if ones_count is None:
        ones_count = sum(bin(ord(ch)).count("1") for ch in data)
    print(f"  [1] Parity Bit (Even)", flush=True)
    print(f"      Total 1-bits : {ones_count}  ->  Even Parity Bit: {p_val}", flush=True)

    # 2. 2D Parity (Nx8)
    p2d_val = controls.get("2DPARITY", "")
    row_p, _, col_p = p2d_val.partition("_")
    print(f"  [2] 2D Parity ({len(data)}x8 Bit Matrix)", flush=True)
    print(f"      Row Parities ({len(row_p)} rows): {_format_preview(row_p, 48)}", flush=True)
    print(f"      Col Parities (8 cols)  : {col_p}", flush=True)
    print(f"      Encoded Value          : {_format_preview(p2d_val, 52)}", flush=True)

    # 3. Hamming(7,4)
    ham_val = controls.get("HAMMING", "")
    nibbles_str, _, hex_str = ham_val.partition(":")
    print(f"  [3] Hamming Code (7,4)", flush=True)
    print(f"      Nibbles Encoded        : {nibbles_str} ({len(data)} bytes x 2 nibbles)", flush=True)
    print(f"      Parity Hex (3b/nibble) : {_format_preview(hex_str, 48)}", flush=True)
    print(f"      Encoded Value          : {_format_preview(ham_val, 52)}", flush=True)

    print(sub, flush=True)
    display_pkt = packet.rstrip("\r\n")
    print(f"  Assembled Packet ({len(packet.encode('latin-1'))} bytes):", flush=True)
    print(f"  {display_pkt}", flush=True)
    print(sep, flush=True)


def send_sensor_reading(
    host: str,
    port: int,
    sensor_id: str,
    data: str,
    verbose: bool = True,
    timeout: float = 10.0,
) -> tuple[str, dict[str, str]]:
    """Compute control codes and transmit a single packet over a fresh TCP connection."""
    controls, meta = compute_all(data)
    packet = build_packet(sensor_id, data, controls)

    if verbose:
        print_sender_breakdown(sensor_id, data, controls, meta, packet)
        print(f"[CLIENT 1] Opening fresh TCP connection to Server {host}:{port} ...", flush=True)

    with socket.create_connection((host, port), timeout=timeout) as sock:
        send_packet(sock, packet)
        if verbose:
            print(
                f"[CLIENT 1] Sent {len(packet.encode('latin-1'))} bytes to {host}:{port}. "
                "TCP connection closed.",
                flush=True,
            )

    return packet, controls


def _validate_field(value: str, field_name: str) -> str | None:
    if not value:
        return f"{field_name} cannot be empty."
    if "|" in value or "\n" in value or "\r" in value:
        return f"{field_name} must not contain '|', '\\n', or '\\r'."
    try:
        value.encode("latin-1")
    except UnicodeEncodeError:
        return f"{field_name} must be encodable in ASCII/latin-1."
    return None


def _validate_custom_data(data: str) -> str | None:
    return _validate_field(data, "Sensor data")


def _validate_sensor_id(sensor_id: str) -> str | None:
    return _validate_field(sensor_id, "Sensor ID")


def run_interactive(host: str, port: int, sensor_id: str) -> None:
    """Interactive menu loop for Client 1."""
    print(f"\n[CLIENT 1] IoT Sensor Node ({sensor_id}) -> Server {host}:{port}", flush=True)
    while True:
        print("\nSelect an option:", flush=True)
        print("  1. Auto-generate IoT sensor data", flush=True)
        print("  2. Enter custom sensor data", flush=True)
        print(f"  3. Send sample data ({SAMPLE_SENSOR_DATA})", flush=True)
        print("  4. Exit", flush=True)

        try:
            choice = input("Choice [1-4]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[CLIENT 1] Exiting.", flush=True)
            return

        if choice == "1":
            data = generate_sensor_data()
        elif choice == "2":
            try:
                data = input("Enter custom sensor data: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\n[CLIENT 1] Exiting.", flush=True)
                return
            err = _validate_custom_data(data)
            if err:
                print(f"[CLIENT 1] Invalid input: {err}", flush=True)
                continue
        elif choice == "3":
            data = SAMPLE_SENSOR_DATA
        elif choice == "4":
            print("[CLIENT 1] Goodbye.", flush=True)
            return
        else:
            print("[CLIENT 1] Invalid choice. Please enter 1, 2, 3, or 4.", flush=True)
            continue

        try:
            send_sensor_reading(host, port, sensor_id, data, verbose=True)
        except OSError as exc:
            print(f"[CLIENT 1] Connection/send error: {exc}", flush=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Client 1: IoT Sensor Node (sender over TCP to Gateway Server)"
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Server host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help=f"Server port (default: {SERVER_PORT})")
    parser.add_argument("--sensor-id", default=DEFAULT_SENSOR_ID, help=f"Sensor ID (default: {DEFAULT_SENSOR_ID})")
    parser.add_argument("--data", default=None, help="Exact sensor data string to send (non-interactive)")
    parser.add_argument("--auto", action="store_true", help="Auto-generate IoT sensor data (non-interactive)")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for --auto")
    parser.add_argument("--count", type=int, default=1, help="Number of packets to send in CLI mode (default: 1)")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay in seconds between packets (default: 0.3)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.data is not None and args.auto:
        parser.error("Use either --data or --auto, not both.")

    sid_err = _validate_sensor_id(args.sensor_id)
    if sid_err:
        print(f"[CLIENT 1] Error: {sid_err}", file=sys.stderr, flush=True)
        return 2

    if args.data is None and not args.auto:
        run_interactive(args.host, args.port, args.sensor_id)
        return 0

    if args.data is not None:
        err = _validate_custom_data(args.data)
        if err:
            print(f"[CLIENT 1] Error: {err}", file=sys.stderr, flush=True)
            return 2

    count = max(1, args.count)
    for i in range(count):
        if args.auto:
            pkt_seed = None if args.seed is None else args.seed + i
            payload = generate_sensor_data(seed=pkt_seed)
        else:
            payload = args.data

        print(f"\n[CLIENT 1] Sending packet {i + 1}/{count} ...", flush=True)
        try:
            send_sensor_reading(args.host, args.port, args.sensor_id, payload, verbose=True)
        except OSError as exc:
            print(f"[CLIENT 1] Failed to send packet {i + 1}/{count}: {exc}", file=sys.stderr, flush=True)
            return 1

        if i + 1 < count and args.delay > 0:
            time.sleep(args.delay)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
