"""
decryptor.py — AES-256-GCM file decryption.

Reads the structured ``.enc`` file written by :mod:`core.encryptor`, re-derives
the AES key from the stored salt and the user-supplied password, then decrypts
and authenticates the ciphertext.

The GCM authentication tag is verified automatically by
:class:`~cryptography.hazmat.primitives.ciphers.aead.AESGCM`; any tampered
ciphertext or wrong password raises
:class:`~cryptography.exceptions.InvalidTag`, which is caught and re-raised
as a :class:`ValueError` with a user-friendly message.

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.key_manager import derive_key, SALT_SIZE
from core.encryptor import MAGIC, VERSION, NONCE_SIZE, TAG_SIZE, HEADER_SIZE
from core import logger as audit


# ---------------------------------------------------------------------------
# Single-file decryption
# ---------------------------------------------------------------------------

def decrypt_file(source_path: str, password: str, output_path: str | None = None) -> str:
    """Decrypt a single ``.enc`` file produced by :func:`~core.encryptor.encrypt_file`.

    Parameters
    ----------
    source_path:
        Path to the ``.enc`` file.
    password:
        The password used during encryption.
    output_path:
        Destination for the recovered plaintext.  If omitted the ``.enc``
        suffix is stripped (``report.pdf.enc`` → ``report.pdf``).  If the
        source has no ``.enc`` suffix, ``_decrypted`` is appended before the
        original extension.

    Returns
    -------
    str
        Absolute path of the decrypted output file.

    Raises
    ------
    FileNotFoundError
        If *source_path* does not exist.
    ValueError
        If the file header is invalid, the password is wrong, or the
        ciphertext has been tampered with.
    PermissionError
        If read/write permissions are missing.
    """
    src = Path(source_path).resolve()

    if not src.exists():
        audit.log_decrypt_failure(source_path, "File not found")
        raise FileNotFoundError(f"Encrypted file not found: {source_path}")

    if not src.is_file():
        audit.log_decrypt_failure(source_path, "Path is not a file")
        raise ValueError(f"Path is not a regular file: {source_path}")

    # --- Determine output path ------------------------------------------------
    if output_path is None:
        if src.suffix == ".enc":
            dst = src.with_suffix("")    # strip .enc
        else:
            # e.g. file.bak → file_decrypted.bak
            dst = src.with_stem(src.stem + "_decrypted")
    else:
        dst = Path(output_path).resolve()

    # --- Read and validate header ---------------------------------------------
    try:
        raw = src.read_bytes()
    except PermissionError as exc:
        audit.log_decrypt_failure(source_path, "Permission denied reading source")
        raise PermissionError(f"Cannot read {source_path}: {exc}") from exc

    if len(raw) < HEADER_SIZE:
        reason = "File too small to be a valid .enc file"
        audit.log_decrypt_failure(source_path, reason)
        raise ValueError(reason)

    # Parse header
    offset = 0
    magic = raw[offset : offset + 4];  offset += 4
    version = raw[offset : offset + 1]; offset += 1
    salt = raw[offset : offset + SALT_SIZE]; offset += SALT_SIZE
    nonce = raw[offset : offset + NONCE_SIZE]; offset += NONCE_SIZE
    tag = raw[offset : offset + TAG_SIZE]; offset += TAG_SIZE
    ciphertext = raw[offset:]

    if magic != MAGIC:
        reason = f"Invalid magic header (got {magic!r}, expected {MAGIC!r})"
        audit.log_decrypt_failure(source_path, reason)
        raise ValueError(reason)

    if version != VERSION:
        reason = f"Unsupported file version {version!r}"
        audit.log_decrypt_failure(source_path, reason)
        raise ValueError(reason)

    # --- Key derivation -------------------------------------------------------
    key = derive_key(password, salt)

    # --- Decryption + authentication ------------------------------------------
    aesgcm = AESGCM(key)
    try:
        # Re-assemble ciphertext+tag as AESGCM.decrypt expects
        plaintext = aesgcm.decrypt(nonce, ciphertext + tag, None)
    except InvalidTag:
        reason = "Wrong password or corrupted/tampered ciphertext (GCM tag mismatch)"
        audit.log_decrypt_failure(source_path, reason)
        raise ValueError(reason)

    # --- Write output ---------------------------------------------------------
    try:
        dst.write_bytes(plaintext)
    except PermissionError as exc:
        audit.log_decrypt_failure(source_path, "Permission denied writing output")
        raise PermissionError(f"Cannot write {dst}: {exc}") from exc

    audit.log_decrypt_success(source_path)
    return str(dst)


# ---------------------------------------------------------------------------
# Batch decryption
# ---------------------------------------------------------------------------

def decrypt_folder(
    folder_path: str,
    password: str,
    recursive: bool = False,
) -> dict[str, list[str]]:
    """Decrypt all ``.enc`` files inside *folder_path*.

    Parameters
    ----------
    folder_path:
        Path to the directory containing ``.enc`` files.
    password:
        The password used during encryption.
    recursive:
        If ``True``, recurse into sub-directories.

    Returns
    -------
    dict[str, list[str]]
        * ``"success"`` — list of ``.enc`` paths successfully decrypted.
        * ``"failure"`` — list of ``"<path>: <reason>"`` strings.

    Raises
    ------
    NotADirectoryError
        If *folder_path* is not a directory.
    """
    folder = Path(folder_path).resolve()
    if not folder.is_dir():
        raise NotADirectoryError(f"Not a directory: {folder_path}")

    pattern = "**/*.enc" if recursive else "*.enc"
    files = list(folder.glob(pattern))

    results: dict[str, list[str]] = {"success": [], "failure": []}

    for idx, file_path in enumerate(files, start=1):
        print(f"  [{idx}/{len(files)}] Decrypting {file_path.name} ...", end=" ")
        try:
            decrypt_file(str(file_path), password)
            results["success"].append(str(file_path))
            print("OK")
        except Exception as exc:  # noqa: BLE001
            reason = str(exc)
            results["failure"].append(f"{file_path}: {reason}")
            print(f"FAILED — {reason}")

    audit.log_batch_summary(
        "DECRYPT",
        total=len(files),
        success=len(results["success"]),
        failure=len(results["failure"]),
    )
    return results
