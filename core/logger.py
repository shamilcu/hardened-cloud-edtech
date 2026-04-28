"""
logger.py — Security audit logging for every encrypt/decrypt operation.

All log entries include an ISO-8601 timestamp, the operation type, the
filename that was processed, and the outcome (SUCCESS / FAILURE + reason).
Passwords, plaintext keys, and salts are NEVER written to the log.

Log file location defaults to ``security_audit.log`` in the current working
directory but can be overridden via :func:`configure_logger`.

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

import logging
import os
from pathlib import Path


# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------

_LOGGER_NAME = "secure_storage.audit"
_DEFAULT_LOG_FILE = "security_audit.log"

_logger: logging.Logger = logging.getLogger(_LOGGER_NAME)
_configured: bool = False


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def configure_logger(log_path: str | None = None) -> None:
    """Set up the audit logger (call once at application startup).

    Attaches a :class:`~logging.FileHandler` that appends structured log
    lines to *log_path*.  Safe to call multiple times — re-configures only
    if a new *log_path* is provided.

    Parameters
    ----------
    log_path:
        Absolute or relative path for the log file.  Defaults to
        ``security_audit.log`` in the current working directory.
    """
    global _configured

    if log_path is None:
        log_path = _DEFAULT_LOG_FILE

    # Ensure the parent directory exists
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)

    _logger.setLevel(logging.DEBUG)

    # Avoid duplicate handlers when configure_logger is called multiple times
    if _logger.handlers:
        _logger.handlers.clear()

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(fmt)
    _logger.addHandler(file_handler)

    # Also mirror to console so the user can see results live
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(fmt)
    console_handler.setLevel(logging.INFO)
    _logger.addHandler(console_handler)

    _configured = True


def _ensure_configured() -> None:
    """Auto-configure with defaults if :func:`configure_logger` was not called."""
    if not _configured:
        configure_logger()


# ---------------------------------------------------------------------------
# Public logging helpers
# ---------------------------------------------------------------------------

def log_encrypt_success(filename: str) -> None:
    """Record a successful encryption event.

    Parameters
    ----------
    filename:
        Path or name of the file that was encrypted.  Only the filename
        portion is logged (no absolute paths that might leak directory
        structure).
    """
    _ensure_configured()
    name = os.path.basename(filename)
    _logger.info("ENCRYPT | SUCCESS | file=%s", name)


def log_encrypt_failure(filename: str, reason: str) -> None:
    """Record a failed encryption attempt.

    Parameters
    ----------
    filename:
        Path or name of the file that failed to encrypt.
    reason:
        Human-readable error description (must NOT include passwords or keys).
    """
    _ensure_configured()
    name = os.path.basename(filename)
    _logger.warning("ENCRYPT | FAILURE | file=%s | reason=%s", name, reason)


def log_decrypt_success(filename: str) -> None:
    """Record a successful decryption event.

    Parameters
    ----------
    filename:
        Path or name of the ``.enc`` file that was decrypted.
    """
    _ensure_configured()
    name = os.path.basename(filename)
    _logger.info("DECRYPT | SUCCESS | file=%s", name)


def log_decrypt_failure(filename: str, reason: str) -> None:
    """Record a failed decryption attempt.

    Parameters
    ----------
    filename:
        Path or name of the ``.enc`` file that failed to decrypt.
    reason:
        Human-readable error description (must NOT include passwords or keys).
    """
    _ensure_configured()
    name = os.path.basename(filename)
    _logger.warning("DECRYPT | FAILURE | file=%s | reason=%s", name, reason)


def log_batch_summary(
    operation: str,
    total: int,
    success: int,
    failure: int,
) -> None:
    """Record a batch-operation summary line.

    Parameters
    ----------
    operation:
        Either ``"ENCRYPT"`` or ``"DECRYPT"``.
    total:
        Total number of files processed.
    success:
        Number of files processed successfully.
    failure:
        Number of files that failed.
    """
    _ensure_configured()
    _logger.info(
        "BATCH   | %s | total=%d success=%d failure=%d",
        operation.upper(),
        total,
        success,
        failure,
    )
