"""
key_manager.py — Key derivation and salt management.

Uses PBKDF2HMAC with SHA-256 to derive a 256-bit (32-byte) AES key from a
user-supplied password and a random 16-byte salt.  The salt is never secret
(it is stored alongside the ciphertext) but ensures that the same password
produces a different key for every file, defeating precomputed dictionary
attacks.

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

import os
import base64

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SALT_SIZE: int = 16          # 128-bit salt (NIST SP 800-132 minimum)
KEY_SIZE: int = 32           # 256-bit AES key
KDF_ITERATIONS: int = 100_000  # OWASP recommended minimum (2023)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_salt() -> bytes:
    """Return a cryptographically random 16-byte salt.

    Uses :func:`os.urandom` which reads from the OS CSPRNG (``/dev/urandom``
    on Linux/macOS, ``BCryptGenRandom`` on Windows).

    Returns
    -------
    bytes
        16 random bytes suitable for use as a KDF salt.
    """
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from *password* and *salt* using PBKDF2-HMAC-SHA256.

    Parameters
    ----------
    password:
        The user-supplied plaintext password.  It is encoded to UTF-8 before
        being passed to the KDF.
    salt:
        A random byte string (typically 16 bytes) produced by
        :func:`generate_salt`.  Must match the salt used during encryption
        when deriving the decryption key.
    iterations:
        Number of PBKDF2 iterations.  Higher values increase brute-force
        resistance.  Defaults to :data:`KDF_ITERATIONS` (100 000).

    Returns
    -------
    bytes
        32 raw bytes that can be used directly as an AES-256 key.

    Raises
    ------
    ValueError
        If *password* is empty or *salt* is not exactly :data:`SALT_SIZE` bytes.
    """
    if not password:
        raise ValueError("Password must not be empty.")
    if len(salt) != SALT_SIZE:
        raise ValueError(
            f"Salt must be exactly {SALT_SIZE} bytes, got {len(salt)}."
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encode_salt(salt: bytes) -> str:
    """Base64-encode *salt* to a URL-safe ASCII string for embedding in headers.

    Parameters
    ----------
    salt:
        Raw salt bytes.

    Returns
    -------
    str
        URL-safe base64 string (no padding issues).
    """
    return base64.urlsafe_b64encode(salt).decode("ascii")


def decode_salt(encoded: str) -> bytes:
    """Decode a base64-encoded salt string back to raw bytes.

    Parameters
    ----------
    encoded:
        URL-safe base64 string produced by :func:`encode_salt`.

    Returns
    -------
    bytes
        Raw salt bytes.

    Raises
    ------
    ValueError
        If decoding fails or the result is not :data:`SALT_SIZE` bytes.
    """
    try:
        salt = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception as exc:
        raise ValueError(f"Failed to decode salt: {exc}") from exc

    if len(salt) != SALT_SIZE:
        raise ValueError(
            f"Decoded salt must be {SALT_SIZE} bytes, got {len(salt)}."
        )
    return salt
