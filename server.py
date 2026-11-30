#!/usr/bin/env python3
"""Server: IoT Gateway & Data Corruptor.

Listens for TCP packets from Client 1 (IoT Sensor Node), optionally injects
a selected channel error into the DATA field ONLY (leaving CONTROL_INFORMATION
unmodified), logs full transformation details, and forwards the packet over a
fresh TCP connection to Client 2 (IoT Monitoring Center).
"""

from __future__ import annotations

import argparse
import signal
import socket
import sys

from common.error_injection import ERROR_MODES, inject_error
from common.protocol import (
    CLIENT2_PORT,
    DEFAULT_HOST,
    SERVER_PORT,
    build_packet,
    parse_packet,
    recv_packet,
    send_packet,
)

INTERACTIVE_MODE_MAP = {
    "0": "NONE",
    "1": "BIT_FLIP",
    "2": "CHAR_SUB",
    "3": "CHAR_INS",
}


def prompt_error_mode() -> str:
    """Prompt the operator to choose an error injection method."""
    print("\n  Select Error Injection Mode:", flush=True)
    print("    0: No Error (NONE)", flush=True)
    print("    1: Bit Flip (BIT_FLIP)", flush=True)
    print("    2: Character Substitution (CHAR_SUB)", flush=True)
    print("    3: Character Insertion (CHAR_INS)", flush=True)
    while True:
        choice = input("  Choice [0-3]: ").strip()
        if choice in INTERACTIVE_MODE_MAP:
            return INTERACTIVE_MODE_MAP[choice]
        if choice.upper() in ERROR_MODES:
            return choice.upper()
        print("  Invalid choice. Enter 0, 1, 2, or 3.", flush=True)


def _select_mode(configured_mode: str, packet_num: int) -> str:
    if configured_mode == "cycle":
        return ERROR_MODES[(packet_num - 1) % len(ERROR_MODES)]
    if configured_mode == "interactive":
        return prompt_error_mode()
    return configured_mode


def _format_preview(value: str, max_len: int = 40) -> str:
    if len(value) <= max_len:
        return value
    return f"{value[:max_len - 3]}..."


def log_gateway_event(
    packet_num: int,
    peer: tuple[str, int],
    sensor_id: str,
    original_data: str,
    corrupted_data: str,
    controls: dict[str, str],
    chosen_mode: str,
    info: dict,
) -> None:
    sep = "=" * 72
    sub = "-" * 72
    print(f"\n{sep}", flush=True)
    print(f"[SERVER - IoT GATEWAY] Packet #{packet_num} from {peer[0]}:{peer[1]}", flush=True)
    print(sep, flush=True)
    print(f"  Sensor ID      : {sensor_id}", flush=True)
    print(f"  Original DATA  : {original_data}  (len={len(original_data)})", flush=True)
    print(f"  Error Mode     : {chosen_mode}", flush=True)
    print(f"  Injection Info : {info.get('summary', 'N/A')}", flush=True)
    if chosen_mode == "BIT_FLIP" and "byte_index" in info and "bit_position" in info:
        print(
            f"  Bit Detail     : byte[{info['byte_index']}] bit[{info['bit_position']}] "
            f"{info['orig_bin']} -> {info['new_bin']}",
            flush=True,
        )
    elif chosen_mode == "CHAR_SUB" and "index" in info:
        print(
            f"  Char Detail    : char[{info['index']}] {info.get('orig_char')!r} -> "
            f"{info.get('new_char')!r} ({info.get('orig_bin')} -> {info.get('new_bin')}, "
            f"bits_changed={info.get('bits_changed')})",
            flush=True,
        )
    print(f"  Corrupted DATA : {corrupted_data}  (len={len(corrupted_data)})", flush=True)
    print(sub, flush=True)
    print("  Control Info   : UNMODIFIED", flush=True)
    print(f"    PARITY   = {controls.get('PARITY', '')}", flush=True)
    print(f"    2DPARITY = {_format_preview(controls.get('2DPARITY', ''), 50)}", flush=True)
    print(f"    HAMMING  = {_format_preview(controls.get('HAMMING', ''), 50)}", flush=True)
    print(sep, flush=True)


def run_server(
    listen_host: str,
    listen_port: int,
    client2_host: str,
    client2_port: int,
    mode: str = "interactive",
    seed: int | None = None,
    max_packets: int = 0,
) -> int:
    """Run the IoT Gateway Server accept/corrupt/forward loop."""
    stop_requested = False

    def _handle_sigterm(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sigterm)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind((listen_host, listen_port))
        srv_sock.listen(16)
        srv_sock.settimeout(0.5)

        print(
            f"[SERVER] Listening on {listen_host}:{listen_port} | "
            f"Forwarding to Client 2 at {client2_host}:{client2_port} | Mode: {mode}",
            flush=True,
        )

        packet_num = 0
        try:
            while not stop_requested:
                if max_packets > 0 and packet_num >= max_packets:
                    break

                try:
                    conn, peer = srv_sock.accept()
                except socket.timeout:
                    continue

                with conn:
                    conn.settimeout(10.0)
                    try:
                        raw_line = recv_packet(conn)
                        sensor_id, original_data, controls = parse_packet(raw_line)
                    except (ConnectionError, ValueError, OSError) as exc:
                        print(f"[SERVER] Failed to receive/parse packet from {peer}: {exc}", flush=True)
                        continue

                next_pkt_num = packet_num + 1
                try:
                    chosen_mode = _select_mode(mode, next_pkt_num)
                except (EOFError, KeyboardInterrupt):
                    print("\n[SERVER] Shutting down.", flush=True)
                    break

                pkt_seed = None if seed is None else seed + next_pkt_num - 1
                try:
                    corrupted_data, info = inject_error(original_data, chosen_mode, seed=pkt_seed)
                    forwarded_packet = build_packet(sensor_id, corrupted_data, controls)
                except ValueError as exc:
                    print(
                        f"[SERVER] Failed to inject/build packet #{next_pkt_num} "
                        f"(mode={chosen_mode}): {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                    continue

                packet_num = next_pkt_num

                log_gateway_event(
                    packet_num=packet_num,
                    peer=peer,
                    sensor_id=sensor_id,
                    original_data=original_data,
                    corrupted_data=corrupted_data,
                    controls=controls,
                    chosen_mode=chosen_mode,
                    info=info,
                )

                try:
                    with socket.create_connection((client2_host, client2_port), timeout=10.0) as c2_sock:
                        send_packet(c2_sock, forwarded_packet)
                    print(
                        f"[SERVER] Forwarded Packet #{packet_num} to Client 2 "
                        f"({client2_host}:{client2_port}).",
                        flush=True,
                    )
                except OSError as exc:
                    print(
                        f"[SERVER] ERROR forwarding Packet #{packet_num} to "
                        f"{client2_host}:{client2_port}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
        except KeyboardInterrupt:
            print("\n[SERVER] Interrupted by user. Shutting down.", flush=True)

    print(f"[SERVER] Stopped after processing {packet_num} packet(s).", flush=True)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Server: IoT Gateway & Data Corruptor (Client 1 -> Server -> Client 2)"
    )
    parser.add_argument(
        "--listen-host", default=DEFAULT_HOST, help=f"Listen host (default: {DEFAULT_HOST})"
    )
    parser.add_argument(
        "--listen-port", type=int, default=SERVER_PORT, help=f"Listen port (default: {SERVER_PORT})"
    )
    parser.add_argument(
        "--client2-host", default=DEFAULT_HOST, help=f"Client 2 host (default: {DEFAULT_HOST})"
    )
    parser.add_argument(
        "--client2-port", type=int, default=CLIENT2_PORT, help=f"Client 2 port (default: {CLIENT2_PORT})"
    )
    parser.add_argument(
        "--mode",
        choices=["interactive", *ERROR_MODES, "cycle"],
        default="interactive",
        help="Error injection mode (default: interactive)",
    )
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducible errors")
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Stop cleanly after N packets (0 = run indefinitely)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return run_server(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        client2_host=args.client2_host,
        client2_port=args.client2_port,
        mode=args.mode,
        seed=args.seed,
        max_packets=args.max_packets,
    )


if __name__ == "__main__":
    raise SystemExit(main())
