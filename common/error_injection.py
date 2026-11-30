"""Error injection methods for simulating noisy communication channels.

Supported modes:
- ``NONE``: No error injected.
- ``BIT_FLIP``: Flip exactly 1 bit in a single byte.
- ``CHAR_SUB``: Substitute 1 random character with a different printable ASCII char.
- ``CHAR_INS``: Insert 1 random printable ASCII character at a random index.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Tuple

ERROR_MODES: Tuple[str, ...] = ("NONE", "BIT_FLIP", "CHAR_SUB", "CHAR_INS")

# Forbidden bytes for packet framing safety: NUL, LF, CR, '|'
_FORBIDDEN_BYTES = frozenset({0x00, 0x0A, 0x0D, ord("|")})

# Printable ASCII 33..126 excluding '|'
_PRINTABLE_SAFE_CHARS: Tuple[str, ...] = tuple(
    chr(code) for code in range(33, 127) if code != ord("|")
)


def inject_none(data: str) -> Tuple[str, Dict[str, Any]]:
    """Return data unchanged (no-error baseline scenario)."""
    info = {
        "mode": "NONE",
        "bits_changed": 0,
        "summary": "No error injected (clean transmission).",
    }
    return data, info


def inject_bit_flip(data: str, seed: Optional[int] = None) -> Tuple[str, Dict[str, Any]]:
    """Flip exactly 1 bit (in bit positions 0..6) of a byte in ``data``.

    Avoids producing ``\\n``, ``\\r``, ``|``, or ``\\x00`` so packet framing
    remains intact. Prefers printable ASCII results when available.
    """
    if not data:
        raise ValueError("Cannot inject BIT_FLIP into empty data.")

    rng = random.Random(seed) if seed is not None else random
    raw = bytearray(data.encode("latin-1"))

    printable_candidates: List[Tuple[int, int]] = []
    ascii7_fallback: List[Tuple[int, int]] = []
    latin1_fallback: List[Tuple[int, int]] = []

    for byte_idx, orig_byte in enumerate(raw):
        for bit_pos in range(8):
            new_byte = orig_byte ^ (1 << bit_pos)
            if new_byte in _FORBIDDEN_BYTES:
                continue
            if bit_pos < 7 and new_byte <= 127:
                if 32 <= new_byte <= 126:
                    printable_candidates.append((byte_idx, bit_pos))
                else:
                    ascii7_fallback.append((byte_idx, bit_pos))
            else:
                latin1_fallback.append((byte_idx, bit_pos))

    candidates = printable_candidates or ascii7_fallback or latin1_fallback
    if not candidates:
        raise ValueError("No safe single-bit flip candidate found for input data.")

    byte_index, bit_position = rng.choice(candidates)
    orig_byte = raw[byte_index]
    new_byte = orig_byte ^ (1 << bit_position)
    raw[byte_index] = new_byte

    orig_char = chr(orig_byte)
    new_char = chr(new_byte)
    orig_bin = f"{orig_byte:08b}"
    new_bin = f"{new_byte:08b}"
    corrupted = raw.decode("latin-1")

    info = {
        "mode": "BIT_FLIP",
        "byte_index": byte_index,
        "bit_position": bit_position,
        "orig_char": orig_char,
        "new_char": new_char,
        "orig_bin": orig_bin,
        "new_bin": new_bin,
        "bits_changed": 1,
        "summary": (
            f"Flipped bit {bit_position} of byte {byte_index}: "
            f"{orig_char!r} ({orig_bin}) -> {new_char!r} ({new_bin})"
        ),
    }
    return corrupted, info


def inject_char_substitution(
    data: str, seed: Optional[int] = None
) -> Tuple[str, Dict[str, Any]]:
    """Replace 1 random character with a different printable ASCII char (33..126, not '|')."""
    if not data:
        raise ValueError("Cannot inject CHAR_SUB into empty data.")

    rng = random.Random(seed) if seed is not None else random
    index = rng.randrange(len(data))
    orig_char = data[index]

    choices = [ch for ch in _PRINTABLE_SAFE_CHARS if ch != orig_char]
    new_char = rng.choice(choices)

    orig_byte = ord(orig_char)
    new_byte = ord(new_char)
    orig_bin = f"{orig_byte:08b}"
    new_bin = f"{new_byte:08b}"
    bits_changed = bin(orig_byte ^ new_byte).count("1")

    corrupted = data[:index] + new_char + data[index + 1 :]
    info = {
        "mode": "CHAR_SUB",
        "index": index,
        "orig_char": orig_char,
        "new_char": new_char,
        "orig_bin": orig_bin,
        "new_bin": new_bin,
        "bits_changed": bits_changed,
        "summary": (
            f"Substituted index {index}: {orig_char!r} ({orig_bin}) -> "
            f"{new_char!r} ({new_bin}) [{bits_changed} bit(s) changed]"
        ),
    }
    return corrupted, info


def inject_char_insertion(
    data: str, seed: Optional[int] = None
) -> Tuple[str, Dict[str, Any]]:
    """Insert 1 random printable ASCII character (33..126, not '|') at a random index."""
    rng = random.Random(seed) if seed is not None else random
    index = rng.randint(0, len(data))
    inserted_char = rng.choice(_PRINTABLE_SAFE_CHARS)

    corrupted = data[:index] + inserted_char + data[index:]
    orig_len = len(data)
    new_len = len(corrupted)

    info = {
        "mode": "CHAR_INS",
        "index": index,
        "inserted_char": inserted_char,
        "orig_len": orig_len,
        "new_len": new_len,
        "summary": (
            f"Inserted {inserted_char!r} at index {index} "
            f"(length {orig_len} -> {new_len})"
        ),
    }
    return corrupted, info


def inject_error(
    data: str, mode: str, seed: Optional[int] = None
) -> Tuple[str, Dict[str, Any]]:
    """Dispatch error injection by ``mode``."""
    normalized = mode.strip().upper()
    if normalized == "NONE":
        return inject_none(data)
    if normalized == "BIT_FLIP":
        return inject_bit_flip(data, seed=seed)
    if normalized == "CHAR_SUB":
        return inject_char_substitution(data, seed=seed)
    if normalized == "CHAR_INS":
        return inject_char_insertion(data, seed=seed)
    raise ValueError(
        f"Unsupported error mode {mode!r}. Expected one of {ERROR_MODES}."
    )
