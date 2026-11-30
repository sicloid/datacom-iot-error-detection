"""Core shared library for the IoT Error Detection & Correction project."""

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

__all__ = [
    "DEFAULT_HOST",
    "SERVER_PORT",
    "CLIENT2_PORT",
    "generate_sensor_data",
    "build_packet",
    "parse_packet",
    "send_packet",
    "recv_packet",
    "compute_parity",
    "verify_parity",
    "compute_2d_parity",
    "verify_2d_parity",
    "compute_hamming",
    "verify_hamming",
    "compute_all",
    "verify_all",
    "ERROR_MODES",
    "inject_none",
    "inject_bit_flip",
    "inject_char_substitution",
    "inject_char_insertion",
    "inject_error",
]
