"""
logger.py
=========
Centralised logging module for the UDP Reliable Transfer Protocol.

Provides:
  - Colour-coded console output (INFO=cyan, WARNING=yellow, ERROR=red, DEBUG=grey)
  - Rotating file handlers for server, client, DoS-events, and metrics logs
  - Structured log records with component tags so grep-style filtering is easy
  - A singleton registry so every module can share the same handler instances

Usage
-----
    from logger import get_logger
    log = get_logger("server")
    log.info("Server started on port 9999")
"""

import logging
import os
import json
import sys
from logging.handlers import RotatingFileHandler
from typing import Optional

# ---------------------------------------------------------------------------
# Load configuration once at import time
# ---------------------------------------------------------------------------
_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")

def _load_cfg() -> dict:
    """Return the logging section from config.json, with safe defaults."""
    try:
        with open(_CONFIG_PATH, "r") as fh:
            return json.load(fh).get("logging", {})
    except (FileNotFoundError, json.JSONDecodeError):
        return {}

_CFG = _load_cfg()

LOG_DIR       = _CFG.get("log_dir", "logs")
SERVER_LOG    = _CFG.get("server_log", "server.log")
CLIENT_LOG    = _CFG.get("client_log", "client.log")
DOS_LOG       = _CFG.get("dos_log", "dos_events.log")
METRICS_LOG   = _CFG.get("metrics_log", "metrics.log")
MAX_BYTES     = _CFG.get("max_bytes", 10 * 1024 * 1024)   # 10 MB
BACKUP_COUNT  = _CFG.get("backup_count", 5)
CONSOLE_OUT   = _CFG.get("console_output", True)
LOG_LEVEL_STR = _CFG.get("level", "DEBUG").upper()
LOG_LEVEL     = getattr(logging, LOG_LEVEL_STR, logging.DEBUG)

# Ensure logs directory exists
os.makedirs(LOG_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# ANSI colour codes for console output
# ---------------------------------------------------------------------------
class _Colours:
    RESET   = "\033[0m"
    GREY    = "\033[90m"
    CYAN    = "\033[96m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    MAGENTA = "\033[95m"
    GREEN   = "\033[92m"
    BOLD    = "\033[1m"

_LEVEL_COLOURS = {
    "DEBUG":    _Colours.GREY,
    "INFO":     _Colours.CYAN,
    "WARNING":  _Colours.YELLOW,
    "ERROR":    _Colours.RED,
    "CRITICAL": _Colours.MAGENTA,
}


class _ColourFormatter(logging.Formatter):
    """Formatter that prepends ANSI colour codes based on log level."""

    BASE_FMT = "[%(asctime)s] [%(levelname)-8s] [%(name)-12s] %(message)s"
    DATE_FMT = "%Y-%m-%d %H:%M:%S"

    def format(self, record: logging.LogRecord) -> str:
        colour = _LEVEL_COLOURS.get(record.levelname, "")
        formatter = logging.Formatter(
            fmt=colour + self.BASE_FMT + _Colours.RESET,
            datefmt=self.DATE_FMT,
        )
        return formatter.format(record)


class _PlainFormatter(logging.Formatter):
    """Plain formatter used for file handlers (no ANSI codes)."""

    BASE_FMT = "[%(asctime)s] [%(levelname)-8s] [%(name)-12s] %(message)s"
    DATE_FMT = "%Y-%m-%d %H:%M:%S"

    def __init__(self):
        super().__init__(fmt=self.BASE_FMT, datefmt=self.DATE_FMT)


# ---------------------------------------------------------------------------
# Internal registry – maps logger-name → logging.Logger
# ---------------------------------------------------------------------------
_LOGGER_REGISTRY: dict[str, logging.Logger] = {}

# Map component name → dedicated log file
_COMPONENT_FILES = {
    "server":  SERVER_LOG,
    "client":  CLIENT_LOG,
    "dos":     DOS_LOG,
    "metrics": METRICS_LOG,
}


def _make_rotating_handler(filename: str) -> RotatingFileHandler:
    """Return a configured RotatingFileHandler for *filename* inside LOG_DIR."""
    path = os.path.join(LOG_DIR, filename)
    handler = RotatingFileHandler(
        path,
        maxBytes=MAX_BYTES,
        backupCount=BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setFormatter(_PlainFormatter())
    handler.setLevel(logging.DEBUG)
    return handler


def get_logger(name: str) -> logging.Logger:
    """
    Return (or create) a Logger named *name*.

    Parameters
    ----------
    name : str
        Logical component name, e.g. "server", "client", "dos", "protocol".
        Names matching *_COMPONENT_FILES* get their own rotating file handler.
        All loggers also write to a shared ``all_events.log`` and (optionally)
        to the console.

    Returns
    -------
    logging.Logger
    """
    if name in _LOGGER_REGISTRY:
        return _LOGGER_REGISTRY[name]

    logger = logging.getLogger(name)
    logger.setLevel(LOG_LEVEL)
    logger.propagate = False  # Prevent double-logging to root

    # --- Shared "all events" rotating file handler ---
    all_handler = _make_rotating_handler("all_events.log")
    logger.addHandler(all_handler)

    # --- Component-specific rotating file handler ---
    component_file = _COMPONENT_FILES.get(name)
    if component_file:
        comp_handler = _make_rotating_handler(component_file)
        logger.addHandler(comp_handler)

    # --- Console handler (conditional) ---
    if CONSOLE_OUT:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(_ColourFormatter())
        console_handler.setLevel(LOG_LEVEL)
        logger.addHandler(console_handler)

    _LOGGER_REGISTRY[name] = logger
    return logger


# ---------------------------------------------------------------------------
# Convenience helpers for structured event logging
# ---------------------------------------------------------------------------

def log_packet_sent(logger: logging.Logger, seq: int, pkt_type: str,
                    size: int, dest: str) -> None:
    logger.info(
        f"PKT_SENT     | seq={seq:06d} type={pkt_type:<8} size={size:5d}B  dest={dest}"
    )


def log_packet_received(logger: logging.Logger, seq: int, pkt_type: str,
                        size: int, src: str) -> None:
    logger.info(
        f"PKT_RECV     | seq={seq:06d} type={pkt_type:<8} size={size:5d}B  src={src}"
    )


def log_ack_sent(logger: logging.Logger, seq: int, dest: str) -> None:
    logger.info(f"ACK_SENT     | seq={seq:06d}                          dest={dest}")


def log_ack_received(logger: logging.Logger, seq: int, src: str) -> None:
    logger.info(f"ACK_RECV     | seq={seq:06d}                          src={src}")


def log_retransmission(logger: logging.Logger, seq: int, attempt: int,
                       dest: str) -> None:
    logger.warning(
        f"RETRANSMIT   | seq={seq:06d} attempt={attempt:02d}               dest={dest}"
    )


def log_packet_loss(logger: logging.Logger, seq: int, reason: str) -> None:
    logger.warning(f"PKT_LOSS     | seq={seq:06d} reason={reason}")


def log_suspicious(logger: logging.Logger, ip: str, count: int,
                   window: float) -> None:
    logger.warning(
        f"SUSPICIOUS   | ip={ip:<20} requests={count:5d}  window={window:.1f}s"
    )


def log_blocked(logger: logging.Logger, ip: str, duration: float) -> None:
    logger.error(
        f"BLOCKED      | ip={ip:<20} blocked for {duration:.1f}s"
    )


def log_unblocked(logger: logging.Logger, ip: str) -> None:
    logger.info(f"UNBLOCKED    | ip={ip:<20}")


def log_duplicate(logger: logging.Logger, seq: int, src: str) -> None:
    logger.debug(f"DUPLICATE    | seq={seq:06d}                          src={src}")


def log_out_of_order(logger: logging.Logger, seq: int, expected: int) -> None:
    logger.debug(
        f"OUT_OF_ORDER | seq={seq:06d} expected={expected:06d}"
    )


def log_reassembly(logger: logging.Logger, msg_id: str, total_pkts: int,
                   total_bytes: int) -> None:
    logger.info(
        f"REASSEMBLED  | msg_id={msg_id} pkts={total_pkts:04d} bytes={total_bytes:7d}"
    )
