"""
encryptor.py — AES-256-GCM file encryption.

File format (binary layout of the ``.enc`` output):
::

    [ 4 bytes  ] magic number  — b'HCED' (Hardened Cloud EdTech Data)
    [ 1 byte   ] format version — 0x01
    [ 16 bytes ] PBKDF2 salt
    [ 12 bytes ] AES-GCM nonce  (random, per-file)
    [ 16 bytes ] AES-GCM authentication tag
    [ N bytes  ] ciphertext

The GCM tag provides authenticated encryption — any tampering with the
ciphertext or a wrong password is detected on decryption (InvalidTag error).

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.key_manager import generate_salt, derive_key, SALT_SIZE
from core import logger as audit


# ---------------------------------------------------------------------------
# Format constants
# ---------------------------------------------------------------------------

MAGIC = b"HCED"          # 4-byte magic header
VERSION = b"\x01"        # 1-byte format version
NONCE_SIZE = 12          # 96-bit nonce (NIST recommended for GCM)
TAG_SIZE = 16            # 128-bit GCM authentication tag

HEADER_SIZE = len(MAGIC) + len(VERSION) + SALT_SIZE + NONCE_SIZE + TAG_SIZE
# = 4 + 1 + 16 + 12 + 16 = 49 bytes


# ---------------------------------------------------------------------------
# Single-file encryption
# ---------------------------------------------------------------------------

def encrypt_file(source_path: str, password: str, output_path: str | None = None) -> str:
    """Encrypt a single file using AES-256-GCM.

    Reads the entire plaintext into memory, derives a key from *password*
    and a freshly generated random salt, encrypts with AES-256-GCM, then
    writes the structured ``.enc`` file to disk.

    Parameters
    ----------
    source_path:
        Path to the plaintext file to encrypt.
    password:
        User-supplied password.  Minimum 1 character; longer is better.
    output_path:
        Destination path for the encrypted file.  If omitted, appends
        ``.enc`` to *source_path* (e.g. ``report.pdf`` → ``report.pdf.enc``).

    Returns
    -------
    str
        Absolute path of the created ``.enc`` file.

    Raises
    ------
    FileNotFoundError
        If *source_path* does not exist.
    PermissionError
        If the process lacks read permission on *source_path* or write
        permission on the output directory.
    ValueError
        If *password* is empty.
    """
    src = Path(source_path).resolve()

    if not src.exists():
        audit.log_encrypt_failure(source_path, "File not found")
        raise FileNotFoundError(f"Source file not found: {source_path}")

    if not src.is_file():
        audit.log_encrypt_failure(source_path, "Path is not a file")
        raise ValueError(f"Path is not a regular file: {source_path}")

    # Determine output path
    if output_path is None:
        dst = src.with_suffix(src.suffix + ".enc")
    else:
        dst = Path(output_path).resolve()

    # --- Key derivation -------------------------------------------------------
    salt = generate_salt()
    key = derive_key(password, salt)      # 32 raw bytes

    # --- Encryption -----------------------------------------------------------
    nonce = os.urandom(NONCE_SIZE)        # random 12-byte nonce per file
    aesgcm = AESGCM(key)

    try:
        plaintext = src.read_bytes()
    except PermissionError as exc:
        audit.log_encrypt_failure(source_path, "Permission denied reading source")
        raise PermissionError(f"Cannot read {source_path}: {exc}") from exc

    # AESGCM.encrypt returns ciphertext + 16-byte tag appended
    ciphertext_with_tag: bytes = aesgcm.encrypt(nonce, plaintext, None)

    # Split tag from ciphertext (tag is always the last TAG_SIZE bytes)
    ciphertext = ciphertext_with_tag[:-TAG_SIZE]
    tag = ciphertext_with_tag[-TAG_SIZE:]

    # --- Write output file ----------------------------------------------------
    try:
        with dst.open("wb") as fout:
            fout.write(MAGIC)        # 4 bytes
            fout.write(VERSION)      # 1 byte
            fout.write(salt)         # 16 bytes
            fout.write(nonce)        # 12 bytes
            fout.write(tag)          # 16 bytes
            fout.write(ciphertext)   # N bytes
    except PermissionError as exc:
        audit.log_encrypt_failure(source_path, "Permission denied writing output")
        raise PermissionError(f"Cannot write {dst}: {exc}") from exc

    audit.log_encrypt_success(source_path)
    return str(dst)


# ---------------------------------------------------------------------------
# Batch encryption
# ---------------------------------------------------------------------------

def encrypt_folder(
    folder_path: str,
    password: str,
    recursive: bool = False,
) -> dict[str, list[str]]:
    """Encrypt all files inside *folder_path*.

    Skips files that already have the ``.enc`` extension to avoid
    double-encrypting previously encrypted files.

    Parameters
    ----------
    folder_path:
        Path to the directory whose contents should be encrypted.
    password:
        User-supplied password applied to every file.
    recursive:
        If ``True``, recurse into sub-directories.

    Returns
    -------
    dict[str, list[str]]
        A dictionary with two keys:

        * ``"success"`` — list of source file paths successfully encrypted.
        * ``"failure"`` — list of ``"<path>: <reason>"`` strings for files
          that could not be encrypted.

    Raises
    ------
    NotADirectoryError
        If *folder_path* is not a directory.
    """
    folder = Path(folder_path).resolve()
    if not folder.is_dir():
        raise NotADirectoryError(f"Not a directory: {folder_path}")

    pattern = "**/*" if recursive else "*"
    files = [f for f in folder.glob(pattern) if f.is_file() and f.suffix != ".enc"]

    results: dict[str, list[str]] = {"success": [], "failure": []}

    for idx, file_path in enumerate(files, start=1):
        print(f"  [{idx}/{len(files)}] Encrypting {file_path.name} ...", end=" ")
        try:
            encrypt_file(str(file_path), password)
            results["success"].append(str(file_path))
            print("OK")
        except Exception as exc:  # noqa: BLE001
            reason = str(exc)
            results["failure"].append(f"{file_path}: {reason}")
            print(f"FAILED — {reason}")

    audit.log_batch_summary(
        "ENCRYPT",
        total=len(files),
        success=len(results["success"]),
        failure=len(results["failure"]),
    )
    return results
