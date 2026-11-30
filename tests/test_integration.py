#!/usr/bin/env python3
"""End-to-end TCP integration tests and 200-trial statistical benchmark."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from common.error_detection import compute_all, verify_all
from common.error_injection import ERROR_MODES, inject_error
from common.protocol import generate_sensor_data

SAMPLE_DATA = "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2"


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_process_and_wait(
    cmd: list[str],
    ready_marker: str,
    env: dict[str, str],
    timeout: float = 10.0,
) -> tuple[subprocess.Popen, list[str], threading.Thread]:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )
    lines: list[str] = []
    ready = threading.Event()

    def _reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            if ready_marker in line:
                ready.set()

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready.is_set():
            return proc, lines, thread
        if proc.poll() is not None:
            thread.join(timeout=2)
            raise RuntimeError(
                f"Process exited early ({proc.returncode}): {''.join(lines)}"
            )
        time.sleep(0.05)

    proc.terminate()
    raise TimeoutError(f"Timed out waiting for marker '{ready_marker}': {''.join(lines)}")


def _result_by_method(results: list[dict], keyword: str) -> dict:
    kw = keyword.lower()
    for r in results:
        if kw in r.get("method", "").lower():
            return r
    raise KeyError(f"Method matching '{keyword}' not found in {results}")


class TestEndToEndTCP(unittest.TestCase):
    """Real multi-process TCP integration tests for Client 1 -> Server -> Client 2."""

    def setUp(self) -> None:
        self.env = os.environ.copy()
        self.env["PYTHONUNBUFFERED"] = "1"
        self.env["PYTHONPATH"] = BASE_DIR + (
            os.pathsep + self.env["PYTHONPATH"] if self.env.get("PYTHONPATH") else ""
        )

    def _run_pipeline(
        self,
        server_mode: str,
        client1_args: list[str],
        max_packets: int,
        seed: int = 42,
    ) -> list[dict]:
        server_port = _get_free_port()
        client2_port = _get_free_port()
        while client2_port == server_port:
            client2_port = _get_free_port()

        with tempfile.NamedTemporaryFile(prefix="iot_test_", suffix=".json", delete=False) as tf:
            json_out = tf.name

        c2_proc = None
        srv_proc = None
        try:
            c2_proc, c2_lines, c2_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client2.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(client2_port),
                    "--max-packets",
                    str(max_packets),
                    "--json-out",
                    json_out,
                ],
                ready_marker="[CLIENT 2] Listening on",
                env=self.env,
            )

            srv_proc, srv_lines, srv_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "server.py"),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(server_port),
                    "--client2-host",
                    "127.0.0.1",
                    "--client2-port",
                    str(client2_port),
                    "--mode",
                    server_mode,
                    "--seed",
                    str(seed),
                    "--max-packets",
                    str(max_packets),
                ],
                ready_marker="[SERVER] Listening on",
                env=self.env,
            )

            c1_proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client1.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(server_port),
                    *client1_args,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=self.env,
                timeout=30,
                check=False,
            )

            srv_rc = srv_proc.wait(timeout=15)
            c2_rc = c2_proc.wait(timeout=15)
            srv_t.join(timeout=5)
            c2_t.join(timeout=5)

            self.assertEqual(c1_proc.returncode, 0, f"client1 failed:\n{c1_proc.stdout}")
            self.assertEqual(srv_rc, 0, f"server failed:\n{''.join(srv_lines)}")
            self.assertEqual(c2_rc, 0, f"client2 failed:\n{''.join(c2_lines)}")

            with open(json_out, "r", encoding="utf-8") as fh:
                return json.load(fh)
        finally:
            for proc in (srv_proc, c2_proc):
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()
            if os.path.exists(json_out):
                try:
                    os.remove(json_out)
                except OSError:
                    pass

    def test_cycle_all_four_scenarios_over_tcp(self) -> None:
        """Verify NONE, BIT_FLIP, CHAR_SUB, and CHAR_INS end-to-end over real TCP."""
        records = self._run_pipeline(
            server_mode="cycle",
            client1_args=["--data", SAMPLE_DATA, "--count", "4", "--delay", "0.1"],
            max_packets=4,
            seed=42,
        )
        self.assertEqual(len(records), 4)

        # 1. NONE -> DATA OK on all 3 methods
        rec_none = records[0]
        self.assertEqual(rec_none["received_data"], SAMPLE_DATA)
        for res in rec_none["results"]:
            self.assertFalse(res["detected"], f"Unexpected detection on NONE: {res}")
            self.assertEqual(res["status"], "DATA OK")
        ham_none = _result_by_method(rec_none["results"], "hamming")
        self.assertEqual(ham_none["correction_status"], "NO CORRECTION NEEDED")

        # 2. BIT_FLIP -> detected by ALL 3 methods AND corrected back to exact original by Hamming(7,4)
        rec_flip = records[1]
        self.assertNotEqual(rec_flip["received_data"], SAMPLE_DATA)
        self.assertEqual(len(rec_flip["received_data"]), len(SAMPLE_DATA))
        for res in rec_flip["results"]:
            self.assertTrue(res["detected"], f"Expected detection on BIT_FLIP: {res}")
        ham_flip = _result_by_method(rec_flip["results"], "hamming")
        self.assertEqual(ham_flip["corrected_data"], SAMPLE_DATA)
        self.assertIn("CORRECTED", ham_flip["correction_status"].upper())

        # 3. CHAR_SUB -> data differs, detected by 2D Parity and Hamming
        rec_sub = records[2]
        self.assertNotEqual(rec_sub["received_data"], SAMPLE_DATA)
        self.assertEqual(len(rec_sub["received_data"]), len(SAMPLE_DATA))
        p2d_sub = _result_by_method(rec_sub["results"], "2d parity")
        ham_sub = _result_by_method(rec_sub["results"], "hamming")
        self.assertTrue(p2d_sub["detected"], f"2D Parity should detect CHAR_SUB: {p2d_sub}")
        self.assertTrue(ham_sub["detected"], f"Hamming should detect CHAR_SUB: {ham_sub}")

        # 4. CHAR_INS -> length increased by 1, detected by 2D Parity and Hamming (length mismatch)
        rec_ins = records[3]
        self.assertEqual(len(rec_ins["received_data"]), len(SAMPLE_DATA) + 1)
        p2d_ins = _result_by_method(rec_ins["results"], "2d parity")
        ham_ins = _result_by_method(rec_ins["results"], "hamming")
        self.assertTrue(p2d_ins["detected"], f"2D Parity should detect CHAR_INS: {p2d_ins}")
        self.assertTrue(ham_ins["detected"], f"Hamming should detect CHAR_INS: {ham_ins}")
        self.assertIsNone(ham_ins["corrected_data"])
        self.assertIn("LENGTH", ham_ins["correction_status"].upper())

    def test_auto_generated_bit_flip_correction_over_tcp(self) -> None:
        """Verify --auto sensor generation with BIT_FLIP mode over real TCP."""
        records = self._run_pipeline(
            server_mode="BIT_FLIP",
            client1_args=["--sensor-id", "IOT-TEST-99", "--auto", "--seed", "123", "--count", "1"],
            max_packets=1,
            seed=99,
        )
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["sensor_id"], "IOT-TEST-99")
        expected_orig = generate_sensor_data(seed=123)
        self.assertNotEqual(rec["received_data"], expected_orig)
        self.assertTrue(rec["parity_detected"])
        self.assertTrue(rec["parity2d_detected"])
        self.assertTrue(rec["hamming_detected"])
        self.assertEqual(rec["hamming_corrected_data"], expected_orig)

    def test_server_char_sub_log_has_no_none(self) -> None:
        """Regression test [HIGH #1]: server CHAR_SUB log must never print byte[None]/bit[None]."""
        server_port = _get_free_port()
        client2_port = _get_free_port()
        while client2_port == server_port:
            client2_port = _get_free_port()

        c2_proc = None
        srv_proc = None
        try:
            c2_proc, _c2_lines, c2_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client2.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(client2_port),
                    "--max-packets",
                    "1",
                ],
                ready_marker="[CLIENT 2] Listening on",
                env=self.env,
            )
            srv_proc, srv_lines, srv_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "server.py"),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(server_port),
                    "--client2-host",
                    "127.0.0.1",
                    "--client2-port",
                    str(client2_port),
                    "--mode",
                    "CHAR_SUB",
                    "--seed",
                    "42",
                    "--max-packets",
                    "1",
                ],
                ready_marker="[SERVER] Listening on",
                env=self.env,
            )
            c1_res = subprocess.run(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client1.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(server_port),
                    "--data",
                    SAMPLE_DATA,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=self.env,
                timeout=15,
                check=False,
            )
            self.assertEqual(c1_res.returncode, 0, c1_res.stdout)
            self.assertEqual(srv_proc.wait(timeout=15), 0)
            self.assertEqual(c2_proc.wait(timeout=15), 0)
            srv_t.join(timeout=5)
            c2_t.join(timeout=5)

            srv_output = "".join(srv_lines)
            self.assertNotIn("None", srv_output, f"Unexpected 'None' in server CHAR_SUB log:\n{srv_output}")
            self.assertIn("Char Detail", srv_output)
        finally:
            for proc in (srv_proc, c2_proc):
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()

    def test_client1_invalid_sensor_id_exits_2(self) -> None:
        """Regression test [MEDIUM #5]: invalid --sensor-id exits cleanly with code 2."""
        res = subprocess.run(
            [
                sys.executable,
                os.path.join(BASE_DIR, "client1.py"),
                "--sensor-id",
                "BAD|ID",
                "--data",
                "TEMP=1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=self.env,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 2, res.stdout)
        self.assertNotIn("Traceback", res.stdout)
        self.assertIn("Sensor ID", res.stdout)

    def test_server_survives_empty_data_packet(self) -> None:
        """Regression test [HIGH #2]: server must survive malformed/empty-DATA packets and keep serving."""
        server_port = _get_free_port()
        client2_port = _get_free_port()
        while client2_port == server_port:
            client2_port = _get_free_port()

        with tempfile.NamedTemporaryFile(prefix="iot_survive_", suffix=".json", delete=False) as tf:
            json_out = tf.name

        c2_proc = None
        srv_proc = None
        try:
            c2_proc, _c2_lines, c2_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client2.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(client2_port),
                    "--max-packets",
                    "1",
                    "--json-out",
                    json_out,
                ],
                ready_marker="[CLIENT 2] Listening on",
                env=self.env,
            )
            srv_proc, srv_lines, srv_t = _start_process_and_wait(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "server.py"),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(server_port),
                    "--client2-host",
                    "127.0.0.1",
                    "--client2-port",
                    str(client2_port),
                    "--mode",
                    "BIT_FLIP",
                    "--seed",
                    "7",
                    "--max-packets",
                    "1",
                ],
                ready_marker="[SERVER] Listening on",
                env=self.env,
            )

            # 1. Send a malformed empty-DATA packet directly over TCP
            with socket.create_connection(("127.0.0.1", server_port), timeout=5.0) as bad_sock:
                bad_sock.sendall(b"IOT-BAD||PARITY:0;2DPARITY:_00000000;HAMMING:0:\n")

            time.sleep(0.15)
            # Server must still be alive
            self.assertIsNone(srv_proc.poll(), f"Server crashed on empty DATA:\n{''.join(srv_lines)}")

            # 2. Send a valid packet via client1.py and confirm it is processed & forwarded
            c1_res = subprocess.run(
                [
                    sys.executable,
                    os.path.join(BASE_DIR, "client1.py"),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(server_port),
                    "--data",
                    SAMPLE_DATA,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=self.env,
                timeout=15,
                check=False,
            )
            self.assertEqual(c1_res.returncode, 0, c1_res.stdout)
            self.assertEqual(srv_proc.wait(timeout=15), 0)
            self.assertEqual(c2_proc.wait(timeout=15), 0)
            srv_t.join(timeout=5)
            c2_t.join(timeout=5)

            with open(json_out, "r", encoding="utf-8") as fh:
                records = json.load(fh)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["hamming_corrected_data"], SAMPLE_DATA)
        finally:
            for proc in (srv_proc, c2_proc):
                if proc is not None:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()
            if os.path.exists(json_out):
                try:
                    os.remove(json_out)
                except OSError:
                    pass

    def test_statistical_benchmark_200_trials(self) -> None:
        """Run 200-trial statistical benchmark per error mode and verify detection/correction rates."""
        trials = 200
        stats: dict[str, dict[str, int]] = {}

        for mode in ERROR_MODES:
            parity_det = 0
            p2d_det = 0
            ham_det = 0
            ham_exact_fix = 0

            for i in range(trials):
                data = generate_sensor_data(seed=1000 + i)
                controls, _ = compute_all(data)
                corrupted, _ = inject_error(data, mode, seed=5000 + i)
                results = verify_all(corrupted, controls)

                p_res = _result_by_method(results, "parity bit")
                p2d_res = _result_by_method(results, "2d parity")
                ham_res = _result_by_method(results, "hamming")

                if p_res["detected"]:
                    parity_det += 1
                if p2d_res["detected"]:
                    p2d_det += 1
                if ham_res["detected"]:
                    ham_det += 1
                if ham_res.get("corrected_data") == data:
                    ham_exact_fix += 1

            stats[mode] = {
                "parity_det": parity_det,
                "p2d_det": p2d_det,
                "ham_det": ham_det,
                "ham_exact_fix": ham_exact_fix,
            }

        # Print clean benchmark report
        print("\n" + "=" * 86)
        print(f"STATISTICAL BENCHMARK ({trials} trials per error mode)")
        print("=" * 86)
        print(
            f"{'Error Mode':<12} | {'Parity Det.':<15} | {'2D Parity Det.':<15} | "
            f"{'Hamming Det.':<15} | {'Hamming Fix':<15}"
        )
        print("-" * 86)
        for mode in ERROR_MODES:
            s = stats[mode]
            print(
                f"{mode:<12} | "
                f"{s['parity_det']:>3}/{trials} ({s['parity_det'] / trials * 100:5.1f}%) | "
                f"{s['p2d_det']:>3}/{trials} ({s['p2d_det'] / trials * 100:5.1f}%) | "
                f"{s['ham_det']:>3}/{trials} ({s['ham_det'] / trials * 100:5.1f}%) | "
                f"{s['ham_exact_fix']:>3}/{trials} ({s['ham_exact_fix'] / trials * 100:5.1f}%)"
            )
        print("=" * 86)

        # Mathematical invariants
        self.assertEqual(stats["NONE"]["parity_det"], 0)
        self.assertEqual(stats["NONE"]["p2d_det"], 0)
        self.assertEqual(stats["NONE"]["ham_det"], 0)

        self.assertEqual(stats["BIT_FLIP"]["parity_det"], trials)
        self.assertEqual(stats["BIT_FLIP"]["p2d_det"], trials)
        self.assertEqual(stats["BIT_FLIP"]["ham_det"], trials)
        self.assertEqual(stats["BIT_FLIP"]["ham_exact_fix"], trials)

        self.assertEqual(stats["CHAR_INS"]["p2d_det"], trials)
        self.assertEqual(stats["CHAR_INS"]["ham_det"], trials)
        self.assertEqual(stats["CHAR_INS"]["ham_exact_fix"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
