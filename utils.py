"""
utils.py
========
Shared utility functions used across the UDP Reliable Transfer Protocol.

Provides:
  - Configuration loader (singleton)
  - CRC-32 checksum computation and validation
  - IP address validation helpers
  - Timestamp utilities
  - Byte-level helpers (pack / unpack with type safety)
  - Pretty-print helpers for console output
"""

import json
import os
import struct
import time
import zlib
import ipaddress
import hashlib
from datetime import datetime
from typing import Any, Optional, Tuple

# ---------------------------------------------------------------------------
# Configuration singleton
# ---------------------------------------------------------------------------
_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")
_config_cache: Optional[dict] = None


def load_config(path: str = _CONFIG_PATH) -> dict:
    """
    Load and cache config.json.  Subsequent calls return the cached copy.

    Parameters
    ----------
    path : str
        Path to the JSON configuration file.

    Returns
    -------
    dict
        Full configuration dictionary.
    """
    global _config_cache
    if _config_cache is None:
        if not os.path.exists(path):
            raise FileNotFoundError(f"Configuration file not found: {path}")
        with open(path, "r", encoding="utf-8") as fh:
            _config_cache = json.load(fh)
    return _config_cache


def get_config_section(section: str) -> dict:
    """
    Return a specific top-level section from config.json.

    Parameters
    ----------
    section : str
        Top-level key, e.g. "server", "protocol", "dos_protection".

    Returns
    -------
    dict
        The section dict (empty dict if not found).
    """
    return load_config().get(section, {})


# ---------------------------------------------------------------------------
# Checksum utilities (CRC-32)
# ---------------------------------------------------------------------------

def compute_checksum(data: bytes) -> int:
    """
    Compute a CRC-32 checksum over *data*.

    Returns a non-negative 32-bit unsigned integer (masked with 0xFFFFFFFF so
    that it is always positive across platforms).

    Parameters
    ----------
    data : bytes
        Raw bytes to checksum.

    Returns
    -------
    int
        CRC-32 value in range [0, 2**32).
    """
    return zlib.crc32(data) & 0xFFFFFFFF


def verify_checksum(data: bytes, expected: int) -> bool:
    """
    Verify that the CRC-32 of *data* matches *expected*.

    Parameters
    ----------
    data : bytes
        Payload bytes (excluding checksum field).
    expected : int
        Checksum value that was embedded in the packet header.

    Returns
    -------
    bool
        True if checksums match, False otherwise.
    """
    return compute_checksum(data) == expected


def compute_md5(data: bytes) -> str:
    """Return the hex-encoded MD5 digest of *data* (for transfer integrity)."""
    return hashlib.md5(data).hexdigest()


# ---------------------------------------------------------------------------
# IP validation helpers
# ---------------------------------------------------------------------------

def is_valid_ip(ip: str) -> bool:
    """Return True if *ip* is a syntactically valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_private_ip(ip: str) -> bool:
    """Return True if *ip* belongs to a private / loopback address range."""
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Timestamp utilities
# ---------------------------------------------------------------------------

def now_ts() -> float:
    """Return the current Unix timestamp (float seconds)."""
    return time.monotonic()


def wall_clock() -> str:
    """Return a human-readable wall-clock string: YYYY-MM-DD HH:MM:SS.mmm"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def elapsed_ms(start: float) -> float:
    """Return milliseconds elapsed since *start* (obtained via now_ts())."""
    return (time.monotonic() - start) * 1000.0


# ---------------------------------------------------------------------------
# Byte-level pack / unpack helpers
# ---------------------------------------------------------------------------

def pack_uint32(value: int) -> bytes:
    """Pack a single unsigned 32-bit integer (big-endian)."""
    return struct.pack("!I", value & 0xFFFFFFFF)


def unpack_uint32(data: bytes, offset: int = 0) -> int:
    """Unpack a single unsigned 32-bit integer (big-endian) from *data*."""
    return struct.unpack_from("!I", data, offset)[0]


def pack_uint16(value: int) -> bytes:
    """Pack a single unsigned 16-bit integer (big-endian)."""
    return struct.pack("!H", value & 0xFFFF)


def unpack_uint16(data: bytes, offset: int = 0) -> int:
    """Unpack a single unsigned 16-bit integer (big-endian) from *data*."""
    return struct.unpack_from("!H", data, offset)[0]


# ---------------------------------------------------------------------------
# Data chunking
# ---------------------------------------------------------------------------

def chunk_data(data: bytes, chunk_size: int) -> list[bytes]:
    """
    Split *data* into a list of byte-chunks of at most *chunk_size* bytes.

    Parameters
    ----------
    data : bytes
        The full payload to split.
    chunk_size : int
        Maximum size of each chunk in bytes.

    Returns
    -------
    list[bytes]
        Ordered list of chunks; empty list if *data* is empty.
    """
    if not data:
        return []
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def merge_chunks(chunks: list[bytes]) -> bytes:
    """Concatenate an ordered list of byte-chunks into a single bytes object."""
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# Pretty-print helpers
# ---------------------------------------------------------------------------
_DIVIDER = "─" * 72


def print_header(title: str) -> None:
    """Print a formatted section header to stdout."""
    print(f"\n{_DIVIDER}")
    print(f"  {title}")
    print(f"{_DIVIDER}")


def print_kv(key: str, value: Any, width: int = 30) -> None:
    """Print a key-value pair with aligned columns."""
    print(f"  {key:<{width}}: {value}")


def format_bytes(num_bytes: int) -> str:
    """Return a human-readable string for a byte count (e.g. '4.2 KB')."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0  # type: ignore[assignment]
    return f"{num_bytes:.1f} PB"


def format_duration(seconds: float) -> str:
    """Return a human-readable duration string."""
    if seconds < 1.0:
        return f"{seconds * 1000:.1f} ms"
    if seconds < 60.0:
        return f"{seconds:.2f} s"
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}m {secs:02d}s"


# ---------------------------------------------------------------------------
# Unique ID generation (for message sessions)
# ---------------------------------------------------------------------------

def generate_message_id() -> str:
    """
    Generate a short unique identifier for a message transfer session.

    Uses the current timestamp + a small random component encoded in hex.
    """
    import random
    ts_part = format(int(time.time() * 1000) & 0xFFFFFFFF, "08x")
    rnd_part = format(random.randint(0, 0xFFFF), "04x")
    return f"{ts_part}-{rnd_part}"
