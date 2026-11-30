#!/usr/bin/env python3
"""Client 2: IoT Monitoring Center.

Listens for forwarded TCP packets from the IoT Gateway Server, verifies
integrity using Parity Bit (Even), 2D Parity (Nx8), and Hamming(7,4)
(with separate detection and single-bit correction reporting), displays
a clean comparison table, and prints a session summary on exit.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys

from common.error_detection import verify_all
from common.protocol import (
    CLIENT2_PORT,
    DEFAULT_HOST,
    parse_packet,
    recv_packet,
)


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _find_result(results: list[dict], keyword: str) -> dict:
    kw = keyword.lower()
    for item in results:
        if kw in item.get("method", "").lower():
            return item
    return {}


def print_verification_report(
    packet_num: int,
    peer: tuple[str, int],
    sensor_id: str,
    data: str,
    results: list[dict],
) -> None:
    """Display receiver-side calculations, comparison table, and Hamming box."""
    sep = "=" * 78
    sub = "-" * 78
    print(f"\n{sep}", flush=True)
    print(f"[CLIENT 2 - IoT MONITORING CENTER] Packet #{packet_num} from {peer[0]}:{peer[1]}", flush=True)
    print(sep, flush=True)
    print(f"  Sensor ID     : {sensor_id}", flush=True)
    print(f"  Received Data : {data}  ({len(data)} bytes)", flush=True)
    print(sub, flush=True)
    print("  Receiver-Side Verification Details:", flush=True)
    for idx, res in enumerate(results, start=1):
        print(f"  [{idx}] {res.get('method', 'Unknown')}", flush=True)
        print(f"      Transmitted : {_truncate(str(res.get('transmitted', '')), 58)}", flush=True)
        print(f"      Computed    : {_truncate(str(res.get('computed', '')), 58)}", flush=True)
        print(f"      Details     : {res.get('details', '')}", flush=True)

    # Formatted Comparison Table
    print(sub, flush=True)
    col_m, col_t, col_c, col_s = 21, 17, 17, 15
    header = (
        f"  {'Method':<{col_m}} | {'Transmitted':<{col_t}} | "
        f"{'Computed':<{col_c}} | {'Status':<{col_s}}"
    )
    divider = f"  {'-' * col_m}-+-{'-' * col_t}-+-{'-' * col_c}-+-{'-' * col_s}"
    print(header, flush=True)
    print(divider, flush=True)
    for res in results:
        method = _truncate(str(res.get("method", "")), col_m)
        trans = _truncate(str(res.get("transmitted", "")), col_t)
        comp = _truncate(str(res.get("computed", "")), col_c)
        status = _truncate(str(res.get("status", "")), col_s)
        print(
            f"  {method:<{col_m}} | {trans:<{col_t}} | {comp:<{col_c}} | {status:<{col_s}}",
            flush=True,
        )

    # Separate Hamming Code Detection & Correction Box
    ham = _find_result(results, "hamming")
    if ham:
        box_w = 74
        print(f"\n  +{'-' * box_w}+", flush=True)
        title = "HAMMING CODE (7,4) - DETECTION & CORRECTION REPORT"
        print(f"  | {title:<{box_w - 2}} |", flush=True)
        print(f"  +{'-' * box_w}+", flush=True)
        det_line = f"Detection Status  : {ham.get('status', 'N/A')}"
        cor_line = f"Correction Status : {ham.get('correction_status', 'N/A')}"
        corrected_data = ham.get("corrected_data")
        data_line = f"Corrected Data    : {corrected_data if corrected_data is not None else 'N/A'}"
        print(f"  | {_truncate(det_line, box_w - 2):<{box_w - 2}} |", flush=True)
        print(f"  | {_truncate(cor_line, box_w - 2):<{box_w - 2}} |", flush=True)
        print(f"  | {_truncate(data_line, box_w - 2):<{box_w - 2}} |", flush=True)
        error_nibbles = ham.get("error_nibbles") or []
        if error_nibbles:
            nib_summary = f"Affected Nibbles  : {len(error_nibbles)} nibble(s)"
            print(f"  | {_truncate(nib_summary, box_w - 2):<{box_w - 2}} |", flush=True)
        parity_res = _find_result(results, "parity bit")
        corr_status_upper = str(ham.get("correction_status", "")).upper()
        if (
            ham.get("detected")
            and corrected_data is not None
            and ("CORRECTED" in corr_status_upper or "PARTIAL" in corr_status_upper)
            and parity_res
            and not parity_res.get("detected", True)
        ):
            note_line = (
                "Note: Parity Bit is DATA OK (even bit flips) -> multi-bit error; "
                "Hamming(7,4) single-bit fix may not match original data."
            )
            print(f"  | {_truncate(note_line, box_w - 2):<{box_w - 2}} |", flush=True)
            if len(note_line) > box_w - 2:
                # Print full diagnostic note cleanly below the box as well
                full_note = note_line
            else:
                full_note = None
        else:
            full_note = None
        print(f"  +{'-' * box_w}+", flush=True)
        if full_note:
            print(f"  [DIAGNOSTIC] {full_note}", flush=True)

    print(sep, flush=True)


def print_session_summary(history: list[dict]) -> None:
    """Print a compact summary table of all packets processed in this session."""
    sep = "=" * 96
    print(f"\n{sep}", flush=True)
    print(f"[CLIENT 2] SESSION HISTORY SUMMARY ({len(history)} packet(s))", flush=True)
    print(sep, flush=True)
    if not history:
        print("  No packets received.", flush=True)
        print(sep, flush=True)
        return

    print(
        f"  {'#':<3} | {'Received Data':<28} | {'Parity':<14} | "
        f"{'2D Parity':<14} | {'Hamming Det.':<14} | {'Hamming Corr.':<12}",
        flush=True,
    )
    print(
        f"  {'-' * 3}-+-{'-' * 28}-+-{'-' * 14}-+-{'-' * 14}-+-{'-' * 14}-+-{'-' * 12}",
        flush=True,
    )
    for rec in history:
        p_res = _find_result(rec["results"], "parity bit")
        p2d_res = _find_result(rec["results"], "2d parity")
        ham_res = _find_result(rec["results"], "hamming")
        corr_short = _truncate(str(ham_res.get("correction_status", "N/A")), 12)
        print(
            f"  {rec['packet_num']:<3} | {_truncate(rec['received_data'], 28):<28} | "
            f"{_truncate(str(p_res.get('status', 'N/A')), 14):<14} | "
            f"{_truncate(str(p2d_res.get('status', 'N/A')), 14):<14} | "
            f"{_truncate(str(ham_res.get('status', 'N/A')), 14):<14} | "
            f"{corr_short:<12}",
            flush=True,
        )
    print(sep, flush=True)


def run_client2(
    host: str,
    port: int,
    max_packets: int = 0,
    json_out: str | None = None,
) -> int:
    """Run Client 2 monitoring center TCP listener."""
    stop_requested = False

    def _handle_sigterm(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_sigterm)

    history: list[dict] = []

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind((host, port))
        srv_sock.listen(16)
        srv_sock.settimeout(0.5)

        print(f"[CLIENT 2] Listening on {host}:{port} ...", flush=True)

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
                        sensor_id, data, controls = parse_packet(raw_line)
                    except (ConnectionError, ValueError, OSError) as exc:
                        print(f"[CLIENT 2] Failed to receive/parse packet from {peer}: {exc}", flush=True)
                        continue

                packet_num += 1
                results = verify_all(data, controls)
                print_verification_report(packet_num, peer, sensor_id, data, results)

                p_res = _find_result(results, "parity bit")
                p2d_res = _find_result(results, "2d parity")
                ham_res = _find_result(results, "hamming")
                history.append(
                    {
                        "packet_num": packet_num,
                        "sensor_id": sensor_id,
                        "received_data": data,
                        "controls": controls,
                        "results": results,
                        "parity_detected": bool(p_res.get("detected", False)),
                        "parity2d_detected": bool(p2d_res.get("detected", False)),
                        "hamming_detected": bool(ham_res.get("detected", False)),
                        "hamming_correction_status": ham_res.get("correction_status"),
                        "hamming_corrected_data": ham_res.get("corrected_data"),
                    }
                )
        except KeyboardInterrupt:
            print("\n[CLIENT 2] Interrupted by user. Shutting down.", flush=True)

    print_session_summary(history)

    if json_out:
        out_dir = os.path.dirname(os.path.abspath(json_out))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(json_out, "w", encoding="utf-8") as fh:
            json.dump(history, fh, indent=2)
        print(f"[CLIENT 2] Saved structured results to {json_out}", flush=True)

    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Client 2: IoT Monitoring Center (TCP receiver & error detector)"
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Listen host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=CLIENT2_PORT, help=f"Listen port (default: {CLIENT2_PORT})")
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Stop cleanly after N packets (0 = run indefinitely)",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional file path to write structured verification results as JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return run_client2(
        host=args.host,
        port=args.port,
        max_packets=args.max_packets,
        json_out=args.json_out,
    )


if __name__ == "__main__":
    raise SystemExit(main())
