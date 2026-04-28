"""
test_wrong_password.py — Integrity and error-handling tests.

Verifies that:
  1. Decryption with the wrong password raises ValueError.
  2. A truncated / corrupted .enc file raises ValueError.
  3. Decrypting a non-.enc file with wrong magic raises ValueError.
  4. Missing files raise FileNotFoundError.
  5. Partial bit-flip in ciphertext is detected (GCM authentication).

Run with:  pytest tests/test_wrong_password.py -v

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

import sys
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.encryptor import encrypt_file
from core.decryptor import decrypt_file


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def encrypted_file(tmp_path: Path):
    """Create an encrypted file and return its path."""
    src = tmp_path / "secret.txt"
    src.write_text("Top secret EdTech data — student grades and PII.", encoding="utf-8")
    enc_path = encrypt_file(str(src), "correct_password")
    return enc_path


# ---------------------------------------------------------------------------
# Test 1 — Wrong password
# ---------------------------------------------------------------------------

class TestWrongPassword:
    """Wrong password must raise ValueError (GCM tag mismatch)."""

    def test_wrong_password_raises_value_error(self, encrypted_file: str) -> None:
        with pytest.raises(ValueError, match="Wrong password|tampered|GCM"):
            decrypt_file(encrypted_file, "WRONG_password_123")

    def test_empty_password_raises(self, encrypted_file: str) -> None:
        """Empty string password should be rejected before even attempting decryption."""
        with pytest.raises(ValueError):
            decrypt_file(encrypted_file, "")

    def test_similar_password_still_fails(self, encrypted_file: str) -> None:
        """A password that is almost correct (one char off) must fail."""
        with pytest.raises(ValueError):
            decrypt_file(encrypted_file, "correct_passwor")   # missing trailing d


# ---------------------------------------------------------------------------
# Test 2 — Corrupted file
# ---------------------------------------------------------------------------

class TestCorruptedFile:
    """Tampered or truncated files must be rejected gracefully."""

    def test_truncated_header_raises(self, tmp_path: Path) -> None:
        """File shorter than the minimum header size → ValueError."""
        bad_file = tmp_path / "bad.enc"
        bad_file.write_bytes(b"HCED\x01" + b"\x00" * 10)  # too short
        with pytest.raises(ValueError):
            decrypt_file(str(bad_file), "anypassword")

    def test_wrong_magic_raises(self, tmp_path: Path) -> None:
        """File with wrong magic bytes → ValueError."""
        bad_file = tmp_path / "fake.enc"
        # 49-byte header with wrong magic, then some ciphertext
        bad_file.write_bytes(b"XXXX\x01" + b"\x00" * 44 + b"fake_ciphertext")
        with pytest.raises(ValueError, match="magic"):
            decrypt_file(str(bad_file), "anypassword")

    def test_bit_flip_in_ciphertext_detected(self, encrypted_file: str, tmp_path: Path) -> None:
        """Flipping a bit in the ciphertext body must be caught by GCM authentication."""
        raw = Path(encrypted_file).read_bytes()
        # Flip the last byte of the ciphertext (well past the 49-byte header)
        flipped = bytearray(raw)
        flipped[-1] ^= 0xFF
        tampered = tmp_path / "tampered.enc"
        tampered.write_bytes(bytes(flipped))
        with pytest.raises(ValueError):
            decrypt_file(str(tampered), "correct_password")

    def test_bit_flip_in_tag_detected(self, encrypted_file: str, tmp_path: Path) -> None:
        """Flipping a bit in the GCM tag must also be rejected."""
        raw = bytearray(Path(encrypted_file).read_bytes())
        # GCM tag occupies bytes 33..48 of the header (after MAGIC+VERSION+SALT+NONCE)
        raw[33] ^= 0x01
        tampered = tmp_path / "tampered_tag.enc"
        tampered.write_bytes(bytes(raw))
        with pytest.raises(ValueError):
            decrypt_file(str(tampered), "correct_password")


# ---------------------------------------------------------------------------
# Test 3 — Missing files
# ---------------------------------------------------------------------------

class TestMissingFiles:
    """Missing source files must raise FileNotFoundError, not crash."""

    def test_encrypt_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            encrypt_file(str(tmp_path / "nonexistent.pdf"), "pass")

    def test_decrypt_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            decrypt_file(str(tmp_path / "nonexistent.enc"), "pass")


# ---------------------------------------------------------------------------
# Test 4 — Correct password always succeeds
# ---------------------------------------------------------------------------

class TestCorrectPassword:
    """Sanity check: correct password must always succeed."""

    @pytest.mark.parametrize("password", [
        "simple",
        "P@ssw0rd!#$%^&*()",
        "a" * 256,
        "Unicode: 你好世界",
        "spaces in password",
    ])
    def test_various_passwords_round_trip(self, tmp_path: Path, password: str) -> None:
        src = tmp_path / f"test_{hash(password) % 10000}.txt"
        src.write_text("Test content for EdTech file.", encoding="utf-8")
        original = src.read_bytes()

        enc = encrypt_file(str(src), password)
        dec = decrypt_file(enc, password)

        assert Path(dec).read_bytes() == original
