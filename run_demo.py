#!/usr/bin/env python3
"""Automated End-to-End Demo & Comparison Runner.

Launches three real, separate OS subprocesses communicating over localhost TCP:
  1. client2.py (IoT Monitoring Center) listening on client2_port (default 5001)
  2. server.py  (IoT Gateway & Corruptor, --mode cycle) listening on server_port (default 5000)
  3. client1.py (IoT Sensor Node) sending the same sensor reading 4 times

Scenarios cycled automatically:
  Packet 1 -> NONE     (No Error)
  Packet 2 -> BIT_FLIP (Single-bit Flip)
  Packet 3 -> CHAR_SUB (Character Substitution)
  Packet 4 -> CHAR_INS (Character Insertion)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

from common.error_injection import ERROR_MODES
from common.protocol import CLIENT2_PORT, DEFAULT_HOST, SERVER_PORT

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DATA = "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2"


def _stream_reader(
    proc: subprocess.Popen,
    buffer: list[str],
    ready_marker: str | None = None,
    ready_event: threading.Event | None = None,
) -> None:
    assert proc.stdout is not None
    for line in proc.stdout:
        buffer.append(line)
        if ready_marker and ready_event and ready_marker in line:
            ready_event.set()


def _wait_ready(
    proc: subprocess.Popen,
    ready_event: threading.Event,
    name: str,
    timeout: float = 10.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready_event.is_set():
            return
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited prematurely with code {proc.returncode}")
        time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for {name} to start listening")


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: width - 3] + "..."


def _print_comparison_table(original_data: str, records: list[dict]) -> None:
    sep = "=" * 106
    print(f"\n{sep}", flush=True)
    print("FINAL END-TO-END COMPARISON TABLE (Client 1 -> Server -> Client 2 over Real TCP)", flush=True)
    print(sep, flush=True)
    print(f"Original Sensor Data: {original_data}", flush=True)
    print("-" * 106, flush=True)
    print(
        f"{'#':<3} | {'Scenario':<10} | {'Parity Bit':<14} | {'2D Parity':<14} | "
        f"{'Hamming Det.':<14} | {'Hamming Correction':<22} | {'Exact Match?':<12}",
        flush=True,
    )
    print(
        f"{'-' * 3}-+-{'-' * 10}-+-{'-' * 14}-+-{'-' * 14}-+-"
        f"{'-' * 14}-+-{'-' * 22}-+-{'-' * 12}",
        flush=True,
    )
    for idx, rec in enumerate(records):
        scenario = ERROR_MODES[idx % len(ERROR_MODES)]
        results = rec.get("results", [])
        by_key = {}
        for r in results:
            m = r.get("method", "").lower()
            if "parity bit" in m:
                by_key["parity"] = r
            elif "2d parity" in m:
                by_key["2d"] = r
            elif "hamming" in m:
                by_key["hamming"] = r

        p_status = by_key.get("parity", {}).get("status", "N/A")
        p2d_status = by_key.get("2d", {}).get("status", "N/A")
        ham = by_key.get("hamming", {})
        ham_status = ham.get("status", "N/A")
        ham_corr = _truncate(str(ham.get("correction_status", "N/A")), 22)
        corrected = ham.get("corrected_data")
        if scenario == "NONE":
            exact = "YES (Clean)" if rec.get("received_data") == original_data else "NO"
        elif corrected is not None:
            exact = "YES (Fixed)" if corrected == original_data else "NO (Wrong)"
        else:
            exact = "N/A"

        print(
            f"{rec.get('packet_num', idx + 1):<3} | {scenario:<10} | {p_status:<14} | "
            f"{p2d_status:<14} | {ham_status:<14} | {ham_corr:<22} | {exact:<12}",
            flush=True,
        )
    print(sep, flush=True)


def run_demo(
    host: str = DEFAULT_HOST,
    server_port: int = SERVER_PORT,
    client2_port: int = CLIENT2_PORT,
    data: str = SAMPLE_DATA,
    seed: int = 42,
    delay: float = 0.35,
) -> int:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = BASE_DIR + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    with tempfile.NamedTemporaryFile(prefix="iot_demo_", suffix=".json", delete=False) as tf:
        json_out_path = tf.name

    c2_proc = None
    srv_proc = None
    c1_proc = None
    c2_out: list[str] = []
    srv_out: list[str] = []
    c1_out: list[str] = []

    try:
        print("=" * 78, flush=True)
        print("AUTOMATED END-TO-END DEMO: IoT Error Detection over Real TCP Sockets", flush=True)
        print(f"  Topology : Client 1 -> Server ({host}:{server_port}) -> Client 2 ({host}:{client2_port})", flush=True)
        print(f"  Payload  : {data}", flush=True)
        print(f"  Scenarios: {', '.join(ERROR_MODES)} (seed={seed})", flush=True)
        print("=" * 78, flush=True)

        # 1. Start Client 2
        c2_ready = threading.Event()
        c2_proc = subprocess.Popen(
            [
                sys.executable,
                os.path.join(BASE_DIR, "client2.py"),
                "--host",
                host,
                "--port",
                str(client2_port),
                "--max-packets",
                "4",
                "--json-out",
                json_out_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        c2_thread = threading.Thread(
            target=_stream_reader,
            args=(c2_proc, c2_out, "[CLIENT 2] Listening on", c2_ready),
            daemon=True,
        )
        c2_thread.start()
        _wait_ready(c2_proc, c2_ready, "client2.py")

        # 2. Start Server in cycle mode
        srv_ready = threading.Event()
        srv_proc = subprocess.Popen(
            [
                sys.executable,
                os.path.join(BASE_DIR, "server.py"),
                "--listen-host",
                host,
                "--listen-port",
                str(server_port),
                "--client2-host",
                host,
                "--client2-port",
                str(client2_port),
                "--mode",
                "cycle",
                "--seed",
                str(seed),
                "--max-packets",
                "4",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        srv_thread = threading.Thread(
            target=_stream_reader,
            args=(srv_proc, srv_out, "[SERVER] Listening on", srv_ready),
            daemon=True,
        )
        srv_thread.start()
        _wait_ready(srv_proc, srv_ready, "server.py")

        # 3. Run Client 1 to send 4 packets
        c1_proc = subprocess.Popen(
            [
                sys.executable,
                os.path.join(BASE_DIR, "client1.py"),
                "--host",
                host,
                "--port",
                str(server_port),
                "--data",
                data,
                "--count",
                "4",
                "--delay",
                str(delay),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        c1_thread = threading.Thread(target=_stream_reader, args=(c1_proc, c1_out), daemon=True)
        c1_thread.start()

        c1_rc = c1_proc.wait(timeout=30)
        srv_rc = srv_proc.wait(timeout=30)
        c2_rc = c2_proc.wait(timeout=30)
        c1_thread.join(timeout=5)
        srv_thread.join(timeout=5)
        c2_thread.join(timeout=5)

        print("\n>>> CLIENT 1 OUTPUT <<<", flush=True)
        print("".join(c1_out), flush=True)
        print("\n>>> SERVER OUTPUT <<<", flush=True)
        print("".join(srv_out), flush=True)
        print("\n>>> CLIENT 2 OUTPUT <<<", flush=True)
        print("".join(c2_out), flush=True)

        if c1_rc != 0 or srv_rc != 0 or c2_rc != 0:
            print(
                f"[DEMO] Process exited with non-zero status: "
                f"client1={c1_rc}, server={srv_rc}, client2={c2_rc}",
                file=sys.stderr,
                flush=True,
            )
            return 1

        with open(json_out_path, "r", encoding="utf-8") as fh:
            records = json.load(fh)

        _print_comparison_table(data, records)
        return 0
    finally:
        for proc in (c1_proc, srv_proc, c2_proc):
            if proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                if proc.stdout is not None:
                    proc.stdout.close()
        if os.path.exists(json_out_path):
            try:
                os.remove(json_out_path)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Automated 3-process TCP end-to-end demo runner")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Host address (default: {DEFAULT_HOST})")
    parser.add_argument("--server-port", type=int, default=SERVER_PORT, help=f"Server port (default: {SERVER_PORT})")
    parser.add_argument("--client2-port", type=int, default=CLIENT2_PORT, help=f"Client 2 port (default: {CLIENT2_PORT})")
    parser.add_argument("--data", default=SAMPLE_DATA, help="Sensor payload to send 4 times")
    parser.add_argument("--seed", type=int, default=42, help="RNG seed for reproducible error injection")
    parser.add_argument("--delay", type=float, default=0.35, help="Delay between packets in seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return run_demo(
        host=args.host,
        server_port=args.server_port,
        client2_port=args.client2_port,
        data=args.data,
        seed=args.seed,
        delay=args.delay,
    )


if __name__ == "__main__":
    raise SystemExit(main())
