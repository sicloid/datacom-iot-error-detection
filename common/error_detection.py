"""Error detection and correction algorithms for IoT telemetry packets.

Implemented methods:
1. Parity Bit (Even) — single overall even-parity bit over all 8-bit bytes.
2. 2D Parity (Nx8) — row and column even parity over the Nx8 bit matrix.
3. Hamming Code (7,4) — per-nibble Hamming(7,4) parity with separate
   error detection and single-bit error correction reporting.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. Parity Bit (Even)
# ---------------------------------------------------------------------------


def compute_parity(data: str) -> Tuple[str, Dict[str, Any]]:
    """Compute a single even-parity bit over all 8-bit bytes of ``data``."""
    raw = data.encode("latin-1")
    total_ones = sum(bin(byte).count("1") for byte in raw)
    parity_bit = "1" if (total_ones % 2) == 1 else "0"
    info = {
        "total_bytes": len(raw),
        "total_bits": len(raw) * 8,
        "total_ones": total_ones,
        "parity_bit": parity_bit,
    }
    return parity_bit, info


def verify_parity(data: str, transmitted: str) -> Dict[str, Any]:
    """Verify even-parity bit against the transmitted control value."""
    computed, info = compute_parity(data)
    detected = computed != transmitted
    status = "DATA CORRUPTED" if detected else "DATA OK"
    if detected:
        details = (
            f"Even parity mismatch: transmitted={transmitted}, computed={computed} "
            f"(received 1-bits={info['total_ones']})."
        )
    else:
        details = (
            f"Even parity matches ({computed}); received 1-bits={info['total_ones']}."
        )
    return {
        "method": "Parity Bit (Even)",
        "transmitted": transmitted,
        "computed": computed,
        "status": status,
        "detected": detected,
        "details": details,
    }


# ---------------------------------------------------------------------------
# 2. 2D Parity (Nx8 bit matrix)
# ---------------------------------------------------------------------------


def compute_2d_parity(data: str) -> Tuple[str, Dict[str, Any]]:
    """Compute 2D even parity over an Nx8 bit matrix (1 row per byte, b7..b0).

    Control string format: ``<row_parities>_<col_parities>``
    """
    raw = data.encode("latin-1")
    matrix: List[str] = [f"{byte:08b}" for byte in raw]
    row_parities = "".join(str(row.count("1") % 2) for row in matrix)

    col_bits: List[str] = []
    for col in range(8):
        col_ones = sum(1 for row in matrix if row[col] == "1")
        col_bits.append(str(col_ones % 2))
    col_parities = "".join(col_bits)

    control = f"{row_parities}_{col_parities}"
    info = {
        "rows": len(raw),
        "cols": 8,
        "row_parities": row_parities,
        "col_parities": col_parities,
        "matrix": matrix,
    }
    return control, info


def verify_2d_parity(data: str, transmitted: str) -> Dict[str, Any]:
    """Verify 2D parity, checking matrix row count/length mismatch first."""
    computed, info = compute_2d_parity(data)

    if "_" not in transmitted:
        return {
            "method": "2D Parity (Nx8)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "DATA CORRUPTED",
            "detected": True,
            "details": "Malformed transmitted 2D parity control string (missing '_').",
        }

    tx_rows, tx_cols = transmitted.split("_", 1)
    comp_rows: str = info["row_parities"]
    comp_cols: str = info["col_parities"]

    if len(tx_cols) != 8:
        return {
            "method": "2D Parity (Nx8)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "DATA CORRUPTED",
            "detected": True,
            "details": f"Invalid column parity length: expected 8, got {len(tx_cols)}.",
        }

    if len(tx_rows) != len(comp_rows):
        return {
            "method": "2D Parity (Nx8)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "DATA CORRUPTED",
            "detected": True,
            "details": (
                f"Matrix row count / length mismatch: transmitted={len(tx_rows)} rows, "
                f"received={len(comp_rows)} rows (frame length changed)."
            ),
        }

    bad_rows = [i for i in range(len(comp_rows)) if tx_rows[i] != comp_rows[i]]
    bad_cols = [c for c in range(8) if tx_cols[c] != comp_cols[c]]

    detected = bool(bad_rows or bad_cols)
    status = "DATA CORRUPTED" if detected else "DATA OK"

    if detected:
        details = (
            f"Parity mismatch at row(s) {bad_rows} and column(s) {bad_cols} "
            "(columns indexed 0..7 for b7..b0)."
        )
    else:
        details = (
            f"All {len(comp_rows)} row parities and 8 column parities match."
        )

    return {
        "method": "2D Parity (Nx8)",
        "transmitted": transmitted,
        "computed": computed,
        "status": status,
        "detected": detected,
        "details": details,
    }


# ---------------------------------------------------------------------------
# 3. Hamming Code (7,4) — Detection & Single-Bit Correction
# ---------------------------------------------------------------------------


def _nibble_parity_bits(nibble: int) -> Tuple[int, int, int]:
    """Return ``(p1, p2, p3)`` for a 4-bit nibble ``(d1, d2, d3, d4)``.

    Codeword bit positions 1..7: ``[p1, p2, d1, p3, d2, d3, d4]``.
      - ``p1 = d1 ^ d2 ^ d4``
      - ``p2 = d1 ^ d3 ^ d4``
      - ``p3 = d2 ^ d3 ^ d4``
    """
    d1 = (nibble >> 3) & 1
    d2 = (nibble >> 2) & 1
    d3 = (nibble >> 1) & 1
    d4 = nibble & 1
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p3 = d2 ^ d3 ^ d4
    return p1, p2, p3


def _pack_parity_triplets(triplets: List[Tuple[int, int, int]]) -> str:
    """Pack a list of ``(p1, p2, p3)`` tuples into an uppercase hex string."""
    if not triplets:
        return ""
    bits = "".join(f"{p1}{p2}{p3}" for p1, p2, p3 in triplets)
    rem = len(bits) % 4
    if rem:
        bits += "0" * (4 - rem)
    return "".join(f"{int(bits[i : i + 4], 2):X}" for i in range(0, len(bits), 4))


def _unpack_parity_triplets(num_nibbles: int, parity_hex: str) -> List[Tuple[int, int, int]]:
    """Unpack an uppercase hex parity string back into ``num_nibbles`` triplets."""
    expected_hex_len = (num_nibbles * 3 + 3) // 4 if num_nibbles > 0 else 0
    if len(parity_hex) != expected_hex_len:
        raise ValueError(
            f"Parity hex length mismatch: expected {expected_hex_len}, got {len(parity_hex)}."
        )
    if num_nibbles == 0:
        return []
    try:
        bits = "".join(f"{int(ch, 16):04b}" for ch in parity_hex)
    except ValueError as exc:
        raise ValueError(f"Invalid hex in Hamming control string: {parity_hex!r}") from exc

    needed = num_nibbles * 3
    padding_bits = bits[needed:]
    if "1" in padding_bits:
        raise ValueError(
            f"Malformed Hamming control string: non-zero trailing padding bits in {parity_hex!r}."
        )
    bits = bits[:needed]
    return [
        (int(bits[i]), int(bits[i + 1]), int(bits[i + 2]))
        for i in range(0, needed, 3)
    ]


def compute_hamming(data: str) -> Tuple[str, Dict[str, Any]]:
    """Compute Hamming(7,4) parity bits for every 4-bit nibble (high then low).

    Control string format: ``f"{num_nibbles}:{parity_hex}"`` storing ONLY the
    3 parity bits per nibble packed into uppercase hex (never the data bits).
    """
    raw = data.encode("latin-1")
    triplets: List[Tuple[int, int, int]] = []
    for byte in raw:
        high_nibble = (byte >> 4) & 0x0F
        low_nibble = byte & 0x0F
        triplets.append(_nibble_parity_bits(high_nibble))
        triplets.append(_nibble_parity_bits(low_nibble))

    num_nibbles = len(triplets)
    parity_hex = _pack_parity_triplets(triplets)
    control = f"{num_nibbles}:{parity_hex}"
    info = {
        "num_bytes": len(raw),
        "num_nibbles": num_nibbles,
        "parity_bits_total": num_nibbles * 3,
        "parity_hex": parity_hex,
    }
    return control, info


# Mapping from Hamming(7,4) data-bit syndrome (1-based position) to nibble bit mask:
# pos 3 -> d1 (bit 3, mask 0b1000)
# pos 5 -> d2 (bit 2, mask 0b0100)
# pos 6 -> d3 (bit 1, mask 0b0010)
# pos 7 -> d4 (bit 0, mask 0b0001)
_SYNDROME_TO_NIBBLE_MASK: Dict[int, int] = {
    3: 0b1000,
    5: 0b0100,
    6: 0b0010,
    7: 0b0001,
}


def verify_hamming(data: str, transmitted: str) -> Dict[str, Any]:
    """Verify Hamming(7,4) control info and attempt single-bit correction.

    Reports detection (``status`` / ``detected``) and correction
    (``correction_status`` / ``corrected_data``) separately.
    """
    computed, comp_info = compute_hamming(data)
    raw = data.encode("latin-1")
    rx_num_nibbles = len(raw) * 2

    # Parse transmitted control string: "<num_nibbles>:<parity_hex>"
    if ":" not in transmitted:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "ERROR DETECTED",
            "detected": True,
            "correction_status": "NOT POSSIBLE (Length/Frame Mismatch)",
            "corrected_data": None,
            "error_nibbles": [],
            "details": "Malformed transmitted Hamming control string (missing ':').",
        }

    tx_count_str, tx_hex = transmitted.split(":", 1)
    try:
        tx_num_nibbles = int(tx_count_str)
    except ValueError:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "ERROR DETECTED",
            "detected": True,
            "correction_status": "NOT POSSIBLE (Length/Frame Mismatch)",
            "corrected_data": None,
            "error_nibbles": [],
            "details": f"Invalid nibble count in Hamming control string: {tx_count_str!r}.",
        }

    # Check length / nibble count mismatch FIRST (e.g. Character Insertion)
    if tx_num_nibbles != rx_num_nibbles:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "ERROR DETECTED",
            "detected": True,
            "correction_status": "NOT POSSIBLE (Length/Frame Mismatch)",
            "corrected_data": None,
            "error_nibbles": [],
            "details": (
                f"Nibble count mismatch: transmitted={tx_num_nibbles} nibbles "
                f"({tx_num_nibbles // 2} bytes), received={rx_num_nibbles} nibbles "
                f"({len(raw)} bytes)."
            ),
        }

    try:
        tx_triplets = _unpack_parity_triplets(tx_num_nibbles, tx_hex)
    except ValueError as exc:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "ERROR DETECTED",
            "detected": True,
            "correction_status": "NOT POSSIBLE (Length/Frame Mismatch)",
            "corrected_data": None,
            "error_nibbles": [],
            "details": str(exc),
        }

    # Compute 3-bit syndrome for every nibble
    error_nibbles: List[Dict[str, Any]] = []
    corrected_nibbles: List[int] = []
    has_uncorrectable_nibble = False

    for byte_idx, byte in enumerate(raw):
        for nibble_pos, nibble in enumerate(((byte >> 4) & 0x0F, byte & 0x0F)):
            nib_idx = byte_idx * 2 + nibble_pos
            p1, p2, p3 = tx_triplets[nib_idx]

            d1 = (nibble >> 3) & 1
            d2 = (nibble >> 2) & 1
            d3 = (nibble >> 1) & 1
            d4 = nibble & 1

            s1 = p1 ^ d1 ^ d2 ^ d4
            s2 = p2 ^ d1 ^ d3 ^ d4
            s3 = p3 ^ d2 ^ d3 ^ d4
            syndrome = (s3 << 2) | (s2 << 1) | s1

            if syndrome == 0:
                corrected_nibbles.append(nibble)
            elif syndrome in _SYNDROME_TO_NIBBLE_MASK:
                fixed_nibble = nibble ^ _SYNDROME_TO_NIBBLE_MASK[syndrome]
                corrected_nibbles.append(fixed_nibble)
                error_nibbles.append(
                    {
                        "byte_index": byte_idx,
                        "nibble": "high" if nibble_pos == 0 else "low",
                        "nibble_index": nib_idx,
                        "syndrome": syndrome,
                        "error_position": syndrome,
                        "bit_type": "data",
                    }
                )
            else:
                # Syndrome in {1, 2, 4} points to a parity bit position.
                # Because parity control info is transmitted separately and unmodified,
                # this proves a multi-bit error within the 4-bit data nibble.
                has_uncorrectable_nibble = True
                corrected_nibbles.append(nibble)
                error_nibbles.append(
                    {
                        "byte_index": byte_idx,
                        "nibble": "high" if nibble_pos == 0 else "low",
                        "nibble_index": nib_idx,
                        "syndrome": syndrome,
                        "error_position": syndrome,
                        "bit_type": "parity_or_multibit",
                    }
                )

    if not error_nibbles:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "DATA OK",
            "detected": False,
            "correction_status": "NO CORRECTION NEEDED",
            "corrected_data": None,
            "error_nibbles": [],
            "details": f"All {comp_info['num_nibbles']} nibbles have syndrome 0.",
        }

    if has_uncorrectable_nibble:
        return {
            "method": "Hamming Code (7,4)",
            "transmitted": transmitted,
            "computed": computed,
            "status": "ERROR DETECTED",
            "detected": True,
            "correction_status": "UNCORRECTABLE (Multi-bit error in nibble)",
            "corrected_data": None,
            "error_nibbles": error_nibbles,
            "details": (
                f"Detected error in {len(error_nibbles)} nibble(s); at least one nibble "
                f"produced a parity-position syndrome ({[e['syndrome'] for e in error_nibbles]}), "
                "indicating a multi-bit data error that cannot be corrected by Hamming(7,4)."
            ),
        }

    # Reconstruct corrected bytes from corrected nibbles
    corrected_bytes = bytearray()
    for i in range(0, len(corrected_nibbles), 2):
        hi = corrected_nibbles[i]
        lo = corrected_nibbles[i + 1]
        corrected_bytes.append((hi << 4) | lo)
    corrected_str: Optional[str] = corrected_bytes.decode("latin-1")

    if len(error_nibbles) == 1:
        err = error_nibbles[0]
        correction_status = (
            "CORRECTED (Single-bit correction applied; exact if <=1 bit error in nibble)"
        )
        details = (
            f"Single-bit correction applied at byte {err['byte_index']} "
            f"({err['nibble']} nibble, codeword position {err['error_position']}, "
            f"syndrome={err['syndrome']:03b}); exact recovery is guaranteed only if "
            "at most 1 bit was corrupted in that nibble."
        )
    else:
        correction_status = "PARTIAL/UNVERIFIED (Multiple nibbles affected)"
        details = (
            f"Errors detected in {len(error_nibbles)} nibbles "
            f"(bytes {sorted({e['byte_index'] for e in error_nibbles})}); "
            "per-nibble single-bit correction attempted, but multi-bit corruption "
            "cannot be guaranteed to be fully recovered."
        )

    return {
        "method": "Hamming Code (7,4)",
        "transmitted": transmitted,
        "computed": computed,
        "status": "ERROR DETECTED",
        "detected": True,
        "correction_status": correction_status,
        "corrected_data": corrected_str,
        "error_nibbles": error_nibbles,
        "details": details,
    }


# ---------------------------------------------------------------------------
# Combined Helpers
# ---------------------------------------------------------------------------


def compute_all(data: str) -> Tuple[Dict[str, str], Dict[str, Dict[str, Any]]]:
    """Compute all 3 error detection controls for ``data``."""
    parity_val, parity_info = compute_parity(data)
    parity2d_val, parity2d_info = compute_2d_parity(data)
    hamming_val, hamming_info = compute_hamming(data)

    controls = {
        "PARITY": parity_val,
        "2DPARITY": parity2d_val,
        "HAMMING": hamming_val,
    }
    details = {
        "PARITY": parity_info,
        "2DPARITY": parity2d_info,
        "HAMMING": hamming_info,
    }
    return controls, details


def verify_all(data: str, controls: Dict[str, str]) -> List[Dict[str, Any]]:
    """Verify all 3 error detection methods against received ``controls``."""
    return [
        verify_parity(data, controls["PARITY"]),
        verify_2d_parity(data, controls["2DPARITY"]),
        verify_hamming(data, controls["HAMMING"]),
    ]
