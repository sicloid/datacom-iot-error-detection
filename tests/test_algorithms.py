"""Unit test suite for common.protocol, common.error_detection, and common.error_injection."""

from __future__ import annotations

import socket
import unittest

from common.error_detection import (
    compute_2d_parity,
    compute_all,
    compute_hamming,
    compute_parity,
    verify_2d_parity,
    verify_all,
    verify_hamming,
    verify_parity,
)
from common.error_injection import (
    ERROR_MODES,
    inject_bit_flip,
    inject_char_insertion,
    inject_char_substitution,
    inject_error,
    inject_none,
)
from common.protocol import (
    CLIENT2_PORT,
    DEFAULT_HOST,
    SERVER_PORT,
    build_packet,
    generate_sensor_data,
    parse_packet,
    recv_packet,
    send_packet,
)

SAMPLE_DATA = "TEMP=28.5;HUM=65;AIR=42;PRES=1013.2"


def _flip_bit(text: str, byte_index: int, bit_position: int) -> str:
    raw = bytearray(text.encode("latin-1"))
    raw[byte_index] ^= 1 << bit_position
    return raw.decode("latin-1")


class TestParityBit(unittest.TestCase):
    def test_known_even_parity(self) -> None:
        # 'A' = 0x41 = 01000001 (2 ones -> even -> parity 0)
        p, info = compute_parity("A")
        self.assertEqual(p, "0")
        self.assertEqual(info["total_ones"], 2)

        # 'C' = 0x43 = 01000011 (3 ones -> odd -> parity 1)
        p, info = compute_parity("C")
        self.assertEqual(p, "1")
        self.assertEqual(info["total_ones"], 3)

    def test_verify_clean_and_single_bit_flip(self) -> None:
        ctrl, _ = compute_parity(SAMPLE_DATA)
        ok = verify_parity(SAMPLE_DATA, ctrl)
        self.assertEqual(ok["method"], "Parity Bit (Even)")
        self.assertEqual(ok["status"], "DATA OK")
        self.assertFalse(ok["detected"])

        corrupted = _flip_bit(SAMPLE_DATA, 0, 0)
        bad = verify_parity(corrupted, ctrl)
        self.assertEqual(bad["status"], "DATA CORRUPTED")
        self.assertTrue(bad["detected"])

    def test_two_bit_flip_even_cancellation_miss(self) -> None:
        """Single parity bit cannot detect an even number of flipped bits."""
        ctrl, _ = compute_parity(SAMPLE_DATA)
        corrupted = _flip_bit(_flip_bit(SAMPLE_DATA, 0, 0), 1, 2)
        res = verify_parity(corrupted, ctrl)
        self.assertEqual(res["status"], "DATA OK")
        self.assertFalse(res["detected"])


class Test2DParity(unittest.TestCase):
    def test_known_matrix(self) -> None:
        # 'A' = 01000001 (2 ones -> row parity 0)
        # 'C' = 01000011 (3 ones -> row parity 1)
        # Col XOR: 01000001 ^ 01000011 = 00000010
        ctrl, info = compute_2d_parity("AC")
        self.assertEqual(ctrl, "01_00000010")
        self.assertEqual(info["rows"], 2)
        self.assertEqual(info["cols"], 8)

    def test_single_bit_flip_pinpoints_row_and_col(self) -> None:
        ctrl, _ = compute_2d_parity(SAMPLE_DATA)
        # Flip byte 4, bit 3 (column index 7 - 3 = 4 in b7..b0)
        corrupted = _flip_bit(SAMPLE_DATA, 4, 3)
        res = verify_2d_parity(corrupted, ctrl)
        self.assertEqual(res["method"], "2D Parity (Nx8)")
        self.assertEqual(res["status"], "DATA CORRUPTED")
        self.assertTrue(res["detected"])
        self.assertIn("[4]", res["details"])

    def test_two_bit_flip_same_row_still_detected_by_columns(self) -> None:
        ctrl, _ = compute_2d_parity(SAMPLE_DATA)
        # Two flips in byte 2 cancel row 2 parity, but break 2 column parities
        corrupted = _flip_bit(_flip_bit(SAMPLE_DATA, 2, 0), 2, 5)
        res = verify_2d_parity(corrupted, ctrl)
        self.assertTrue(res["detected"])
        self.assertEqual(res["status"], "DATA CORRUPTED")

    def test_four_bit_rectangle_cancellation_edge_case(self) -> None:
        """2D parity fails on a 2x2 rectangular 4-bit error pattern."""
        ctrl, _ = compute_2d_parity(SAMPLE_DATA)
        c = _flip_bit(SAMPLE_DATA, 0, 1)
        c = _flip_bit(c, 0, 4)
        c = _flip_bit(c, 3, 1)
        c = _flip_bit(c, 3, 4)
        res = verify_2d_parity(c, ctrl)
        self.assertFalse(res["detected"])
        self.assertEqual(res["status"], "DATA OK")

    def test_char_insertion_length_mismatch_detected(self) -> None:
        ctrl, _ = compute_2d_parity(SAMPLE_DATA)
        corrupted = SAMPLE_DATA[:5] + "X" + SAMPLE_DATA[5:]
        res = verify_2d_parity(corrupted, ctrl)
        self.assertTrue(res["detected"])
        self.assertEqual(res["status"], "DATA CORRUPTED")
        self.assertIn("mismatch", res["details"].lower())


class TestHamming74(unittest.TestCase):
    def test_control_format_stores_only_parity_bits(self) -> None:
        ctrl, info = compute_hamming(SAMPLE_DATA)
        expected_nibbles = len(SAMPLE_DATA) * 2
        expected_hex_len = (expected_nibbles * 3 + 3) // 4
        count_str, hex_part = ctrl.split(":", 1)
        self.assertEqual(int(count_str), expected_nibbles)
        self.assertEqual(len(hex_part), expected_hex_len)
        self.assertEqual(hex_part, hex_part.upper())
        self.assertEqual(info["num_nibbles"], expected_nibbles)

    def test_clean_data(self) -> None:
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        res = verify_hamming(SAMPLE_DATA, ctrl)
        self.assertEqual(res["method"], "Hamming Code (7,4)")
        self.assertEqual(res["status"], "DATA OK")
        self.assertFalse(res["detected"])
        self.assertEqual(res["correction_status"], "NO CORRECTION NEEDED")
        self.assertIsNone(res["corrected_data"])
        self.assertEqual(res["error_nibbles"], [])

    def test_single_bit_correction_every_bit_position_0_to_7(self) -> None:
        """Hamming(7,4) must detect and exactly fix a 1-bit flip at EVERY bit 0..7."""
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        for byte_idx in (0, 5, len(SAMPLE_DATA) - 1):
            for bit_pos in range(8):
                with self.subTest(byte_idx=byte_idx, bit_pos=bit_pos):
                    corrupted = _flip_bit(SAMPLE_DATA, byte_idx, bit_pos)
                    res = verify_hamming(corrupted, ctrl)
                    self.assertEqual(res["status"], "ERROR DETECTED")
                    self.assertTrue(res["detected"])
                    self.assertEqual(
                        res["correction_status"],
                        "CORRECTED (Single-bit correction applied; exact if <=1 bit error in nibble)",
                    )
                    self.assertEqual(res["corrected_data"], SAMPLE_DATA)
                    self.assertEqual(len(res["error_nibbles"]), 1)
                    self.assertEqual(res["error_nibbles"][0]["byte_index"], byte_idx)

    def test_two_bit_error_same_nibble_uncorrectable_parity_syndrome(self) -> None:
        """Flipping d1 (bit 3) and d4 (bit 0) in low nibble yields syndrome 4 (p3)."""
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        # Low nibble: d1=bit 3, d4=bit 0 -> syndrome = 3 ^ 7 = 4
        corrupted = _flip_bit(_flip_bit(SAMPLE_DATA, 0, 3), 0, 0)
        res = verify_hamming(corrupted, ctrl)
        self.assertEqual(res["status"], "ERROR DETECTED")
        self.assertTrue(res["detected"])
        self.assertEqual(
            res["correction_status"],
            "UNCORRECTABLE (Multi-bit error in nibble)",
        )
        self.assertIsNone(res["corrected_data"])

    def test_two_bit_error_same_nibble_data_syndrome_still_detected(self) -> None:
        """Flipping d1 (bit 3) and d2 (bit 2) in low nibble yields syndrome 6 (detected)."""
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        corrupted = _flip_bit(_flip_bit(SAMPLE_DATA, 0, 3), 0, 2)
        res = verify_hamming(corrupted, ctrl)
        self.assertEqual(res["status"], "ERROR DETECTED")
        self.assertTrue(res["detected"])
        # Single-bit correction on a 2-bit error in the same nibble mis-corrects d3
        self.assertNotEqual(res["corrected_data"], SAMPLE_DATA)

    def test_multiple_nibbles_affected_status(self) -> None:
        """Flipping 1 bit in high nibble and 1 bit in low nibble affects 2 nibbles."""
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        corrupted = _flip_bit(_flip_bit(SAMPLE_DATA, 1, 6), 1, 1)
        res = verify_hamming(corrupted, ctrl)
        self.assertEqual(res["status"], "ERROR DETECTED")
        self.assertTrue(res["detected"])
        self.assertEqual(
            res["correction_status"],
            "PARTIAL/UNVERIFIED (Multiple nibbles affected)",
        )
        self.assertEqual(len(res["error_nibbles"]), 2)
        self.assertEqual(res["corrected_data"], SAMPLE_DATA)

    def test_length_mismatch_on_char_insertion(self) -> None:
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        corrupted = SAMPLE_DATA[:3] + "Z" + SAMPLE_DATA[3:]
        res = verify_hamming(corrupted, ctrl)
        self.assertEqual(res["status"], "ERROR DETECTED")
        self.assertTrue(res["detected"])
        self.assertEqual(
            res["correction_status"],
            "NOT POSSIBLE (Length/Frame Mismatch)",
        )
        self.assertIsNone(res["corrected_data"])

    def test_nonzero_trailing_padding_bits_rejected(self) -> None:
        """Non-zero unused trailing padding bits in Hamming hex must be rejected."""
        # len(SAMPLE_DATA) == 35 -> 70 nibbles -> 210 parity bits -> 53 hex chars (212 bits, 2 padding bits)
        ctrl, _ = compute_hamming(SAMPLE_DATA)
        count_str, hex_part = ctrl.split(":", 1)
        last_nibble = int(hex_part[-1], 16)
        tampered_hex = hex_part[:-1] + f"{(last_nibble | 0x03):X}"
        self.assertNotEqual(tampered_hex, hex_part)
        res = verify_hamming(SAMPLE_DATA, f"{count_str}:{tampered_hex}")
        self.assertEqual(res["status"], "ERROR DETECTED")
        self.assertTrue(res["detected"])
        self.assertIsNone(res["corrected_data"])
        self.assertIn("padding", res["details"].lower())


class TestCombinedHelpers(unittest.TestCase):
    def test_compute_all_and_verify_all(self) -> None:
        controls, details = compute_all(SAMPLE_DATA)
        self.assertEqual(set(controls.keys()), {"PARITY", "2DPARITY", "HAMMING"})
        self.assertEqual(set(details.keys()), {"PARITY", "2DPARITY", "HAMMING"})

        results = verify_all(SAMPLE_DATA, controls)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(not r["detected"] for r in results))


class TestErrorInjection(unittest.TestCase):
    def test_modes_constant(self) -> None:
        self.assertEqual(ERROR_MODES, ("NONE", "BIT_FLIP", "CHAR_SUB", "CHAR_INS"))

    def test_inject_none(self) -> None:
        out, info = inject_none(SAMPLE_DATA)
        self.assertEqual(out, SAMPLE_DATA)
        self.assertEqual(info["mode"], "NONE")
        self.assertEqual(info["bits_changed"], 0)
        self.assertIn("summary", info)

    def test_inject_bit_flip_constraints_and_determinism(self) -> None:
        out1, info1 = inject_bit_flip(SAMPLE_DATA, seed=42)
        out2, info2 = inject_bit_flip(SAMPLE_DATA, seed=42)
        self.assertEqual(out1, out2)
        self.assertEqual(info1, info2)

        for seed in range(50):
            corrupted, info = inject_bit_flip(SAMPLE_DATA, seed=seed)
            self.assertEqual(len(corrupted), len(SAMPLE_DATA))
            self.assertEqual(info["mode"], "BIT_FLIP")
            self.assertEqual(info["bits_changed"], 1)
            self.assertIn(info["bit_position"], range(7))
            self.assertNotIn("\n", corrupted)
            self.assertNotIn("\r", corrupted)
            self.assertNotIn("|", corrupted)
            self.assertNotIn("\x00", corrupted)

            # Verify exactly 1 bit differs across the entire string
            total_bit_diff = sum(
                bin(a ^ b).count("1")
                for a, b in zip(SAMPLE_DATA.encode("latin-1"), corrupted.encode("latin-1"))
            )
            self.assertEqual(total_bit_diff, 1)

    def test_inject_bit_flip_latin1_high_bit_fallback(self) -> None:
        """High-bit latin-1 data like '°' (0xB0) must not crash inject_bit_flip."""
        for seed in range(20):
            corrupted, info = inject_bit_flip("°", seed=seed)
            self.assertEqual(len(corrupted), 1)
            self.assertEqual(info["bits_changed"], 1)
            self.assertNotIn(corrupted, ("\n", "\r", "|", "\x00"))
            diff = bin(ord("°") ^ ord(corrupted)).count("1")
            self.assertEqual(diff, 1)

    def test_inject_char_substitution(self) -> None:
        for seed in range(30):
            corrupted, info = inject_char_substitution(SAMPLE_DATA, seed=seed)
            self.assertEqual(len(corrupted), len(SAMPLE_DATA))
            self.assertEqual(info["mode"], "CHAR_SUB")
            self.assertNotEqual(info["orig_char"], info["new_char"])
            self.assertNotEqual(info["new_char"], "|")
            self.assertTrue(33 <= ord(info["new_char"]) <= 126)
            self.assertGreaterEqual(info["bits_changed"], 1)

    def test_inject_char_insertion(self) -> None:
        for seed in range(30):
            corrupted, info = inject_char_insertion(SAMPLE_DATA, seed=seed)
            self.assertEqual(len(corrupted), len(SAMPLE_DATA) + 1)
            self.assertEqual(info["mode"], "CHAR_INS")
            self.assertEqual(info["orig_len"], len(SAMPLE_DATA))
            self.assertEqual(info["new_len"], len(SAMPLE_DATA) + 1)
            self.assertNotEqual(info["inserted_char"], "|")
            self.assertTrue(33 <= ord(info["inserted_char"]) <= 126)

    def test_inject_error_dispatch(self) -> None:
        for mode in ERROR_MODES:
            out, info = inject_error(SAMPLE_DATA, mode.lower(), seed=7)
            self.assertEqual(info["mode"], mode)
            if mode == "NONE":
                self.assertEqual(out, SAMPLE_DATA)
            else:
                self.assertNotEqual(out, SAMPLE_DATA)

        with self.assertRaises(ValueError):
            inject_error(SAMPLE_DATA, "INVALID_MODE")


class TestProtocol(unittest.TestCase):
    def test_constants_and_generator(self) -> None:
        self.assertEqual(DEFAULT_HOST, "127.0.0.1")
        self.assertEqual(SERVER_PORT, 5000)
        self.assertEqual(CLIENT2_PORT, 5001)

        d1 = generate_sensor_data(seed=123)
        d2 = generate_sensor_data(seed=123)
        self.assertEqual(d1, d2)
        self.assertIn("TEMP=", d1)
        self.assertIn(";HUM=", d1)
        self.assertIn(";AIR=", d1)
        self.assertIn(";PRES=", d1)

    def test_build_and_parse_roundtrip(self) -> None:
        controls, _ = compute_all(SAMPLE_DATA)
        pkt = build_packet("SENSOR-01", SAMPLE_DATA, controls)
        self.assertTrue(pkt.endswith("\n"))

        sensor_id, data, parsed_controls = parse_packet(pkt)
        self.assertEqual(sensor_id, "SENSOR-01")
        self.assertEqual(data, SAMPLE_DATA)
        self.assertEqual(parsed_controls, controls)

    def test_parse_handles_pipe_inside_data_and_colon_in_hamming(self) -> None:
        controls, _ = compute_all("A|B|C")
        pkt = build_packet("IOT-9", "A|B|C", controls)
        sensor_id, data, parsed = parse_packet(pkt)
        self.assertEqual(sensor_id, "IOT-9")
        self.assertEqual(data, "A|B|C")
        self.assertEqual(parsed["HAMMING"], controls["HAMMING"])

    def test_parse_invalid_packets(self) -> None:
        invalid_cases = [
            "NO_DELIMITERS",
            "ONLY_ONE|PIPE",
            "|EMPTY_SENSOR|PARITY:0;2DPARITY:0_00000000;HAMMING:0:",
            "S1|DATA|",
            "S1||PARITY:0;2DPARITY:0_00000000;HAMMING:0:",  # empty DATA
            "S1|DATA|PARITY:0;2DPARITY:0_00000000",  # missing HAMMING
            "S1|DATA|PARITY0;2DPARITY:0;HAMMING:0:",  # missing ':'
        ]
        for raw in invalid_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    parse_packet(raw)

        with self.assertRaisesRegex(ValueError, "DATA field cannot be empty"):
            parse_packet("S1||PARITY:0;2DPARITY:0_00000000;HAMMING:0:")

    def test_socket_send_recv_multiple_packets_and_edge_cases(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            controls, _ = compute_all(SAMPLE_DATA)
            pkt1 = build_packet("S1", SAMPLE_DATA, controls)
            pkt2 = build_packet("S2", "TEMP=20.0", controls)

            send_packet(s1, pkt1)
            send_packet(s1, pkt2)

            r1 = recv_packet(s2)
            r2 = recv_packet(s2)
            self.assertEqual(r1, pkt1.rstrip("\n"))
            self.assertEqual(r2, pkt2.rstrip("\n"))

            # Overflow check
            send_packet(s1, "S1|TOOLONGDATA|PARITY:0;2DPARITY:0;HAMMING:0:")
            with self.assertRaises(ValueError):
                recv_packet(s2, max_bytes=10)
        finally:
            s1.close()
            s2.close()

    def test_recv_packet_eof_raises_connection_error(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            s1.sendall(b"PARTIAL_NO_NEWLINE")
            s1.close()
            with self.assertRaises(ConnectionError):
                recv_packet(s2)
        finally:
            s2.close()


if __name__ == "__main__":
    unittest.main()
