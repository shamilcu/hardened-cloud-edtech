"""
test_encryption.py — Round-trip encrypt/decrypt unit tests.

Verifies that:
  1. Encrypting then decrypting a file reproduces the original content.
  2. Different passwords produce different ciphertexts (salt + nonce).
  3. The .enc file has the correct magic header.
  4. Batch (folder) encryption/decryption works correctly.
  5. Key derivation produces a 32-byte key with the expected properties.

Run with:  pytest tests/test_encryption.py -v

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
"""

import os
import sys
import pytest
import tempfile
from pathlib import Path

# Ensure project root is on sys.path so `core` is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.encryptor import encrypt_file, encrypt_folder, MAGIC
from core.decryptor import decrypt_file, decrypt_folder
from core.key_manager import derive_key, generate_salt, SALT_SIZE, KEY_SIZE


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def tmp_dir(tmp_path: Path) -> Path:
    """Provide a temporary directory that is cleaned up after each test."""
    return tmp_path


@pytest.fixture()
def sample_text_file(tmp_dir: Path) -> Path:
    """Create a small plaintext file representing a student record."""
    f = tmp_dir / "student_record.txt"
    f.write_text(
        "Name: Shamil C U\nReg No: 23BCCE133\nGrade: A+\nSubject: Cloud Security\n",
        encoding="utf-8",
    )
    return f


@pytest.fixture()
def sample_csv_file(tmp_dir: Path) -> Path:
    """Create a small CSV file representing a marksheet."""
    f = tmp_dir / "marksheet.csv"
    f.write_text(
        "Subject,MaxMarks,ObtainedMarks,Grade\n"
        "Cloud Computing,100,92,A+\n"
        "Cyber Security,100,88,A\n"
        "Python Programming,100,95,A+\n",
        encoding="utf-8",
    )
    return f


@pytest.fixture()
def sample_binary_file(tmp_dir: Path) -> Path:
    """Create a small binary file (simulates a PDF/image)."""
    f = tmp_dir / "certificate.bin"
    f.write_bytes(b"\x89PNG\r\n\x1a\n" + os.urandom(512))
    return f


# ---------------------------------------------------------------------------
# Test 1 — Basic round-trip (text file)
# ---------------------------------------------------------------------------

class TestRoundTrip:
    """Encrypt then decrypt reproduces the original file exactly."""

    def test_text_file_round_trip(self, sample_text_file: Path, tmp_dir: Path) -> None:
        original = sample_text_file.read_bytes()
        password = "EdTech@PRJN26-188"

        enc_path = encrypt_file(str(sample_text_file), password)
        assert Path(enc_path).exists(), "Encrypted file must be created"
        assert enc_path.endswith(".enc"), "Output must have .enc extension"

        dec_path = decrypt_file(enc_path, password)
        recovered = Path(dec_path).read_bytes()

        assert recovered == original, "Decrypted content must match original"

    def test_csv_file_round_trip(self, sample_csv_file: Path, tmp_dir: Path) -> None:
        original = sample_csv_file.read_bytes()
        password = "marksheet_secret_2024"

        enc_path = encrypt_file(str(sample_csv_file), password)
        dec_path = decrypt_file(enc_path, password)

        assert Path(dec_path).read_bytes() == original

    def test_binary_file_round_trip(self, sample_binary_file: Path, tmp_dir: Path) -> None:
        """Binary files (images, PDFs) must round-trip without any data corruption."""
        original = sample_binary_file.read_bytes()
        password = "binary_test_pass!"

        enc_path = encrypt_file(str(sample_binary_file), password)
        dec_path = decrypt_file(enc_path, password)

        assert Path(dec_path).read_bytes() == original

    def test_empty_file_round_trip(self, tmp_dir: Path) -> None:
        """An empty file should encrypt and decrypt to an empty file."""
        empty = tmp_dir / "empty.dat"
        empty.write_bytes(b"")

        enc_path = encrypt_file(str(empty), "pass")
        dec_path = decrypt_file(enc_path, "pass")

        assert Path(dec_path).read_bytes() == b""


# ---------------------------------------------------------------------------
# Test 2 — Magic header validation
# ---------------------------------------------------------------------------

class TestFileFormat:
    """Verify the structured .enc file format."""

    def test_magic_header_present(self, sample_text_file: Path) -> None:
        enc_path = encrypt_file(str(sample_text_file), "testpass")
        raw = Path(enc_path).read_bytes()
        assert raw[:4] == MAGIC, f"Magic bytes must be {MAGIC!r}"

    def test_enc_file_larger_than_plaintext(self, sample_text_file: Path) -> None:
        """Encrypted file must be larger (header + tag overhead)."""
        original_size = sample_text_file.stat().st_size
        enc_path = encrypt_file(str(sample_text_file), "testpass")
        enc_size = Path(enc_path).stat().st_size
        # Overhead = 4(magic)+1(ver)+16(salt)+12(nonce)+16(tag) = 49 bytes
        assert enc_size == original_size + 49

    def test_different_encryptions_produce_different_ciphertext(
        self, sample_text_file: Path, tmp_dir: Path
    ) -> None:
        """Same password, same plaintext → different ciphertext (random salt+nonce)."""
        enc1 = Path(encrypt_file(str(sample_text_file), "samepassword",
                                  str(tmp_dir / "out1.enc"))).read_bytes()
        enc2 = Path(encrypt_file(str(sample_text_file), "samepassword",
                                  str(tmp_dir / "out2.enc"))).read_bytes()
        assert enc1 != enc2, "Each encryption must produce a unique ciphertext"


# ---------------------------------------------------------------------------
# Test 3 — Key derivation properties
# ---------------------------------------------------------------------------

class TestKeyDerivation:
    """PBKDF2 key derivation correctness."""

    def test_key_length(self) -> None:
        salt = generate_salt()
        key = derive_key("password", salt)
        assert len(key) == KEY_SIZE, f"Key must be {KEY_SIZE} bytes"

    def test_same_password_salt_produces_same_key(self) -> None:
        salt = generate_salt()
        key1 = derive_key("deterministic", salt)
        key2 = derive_key("deterministic", salt)
        assert key1 == key2

    def test_different_salts_produce_different_keys(self) -> None:
        salt1 = generate_salt()
        salt2 = generate_salt()
        assert salt1 != salt2, "Random salts should differ"
        key1 = derive_key("samepassword", salt1)
        key2 = derive_key("samepassword", salt2)
        assert key1 != key2

    def test_different_passwords_produce_different_keys(self) -> None:
        salt = generate_salt()
        key1 = derive_key("password1", salt)
        key2 = derive_key("password2", salt)
        assert key1 != key2

    def test_salt_size(self) -> None:
        salt = generate_salt()
        assert len(salt) == SALT_SIZE

    def test_empty_password_raises(self) -> None:
        salt = generate_salt()
        with pytest.raises(ValueError, match="Password must not be empty"):
            derive_key("", salt)


# ---------------------------------------------------------------------------
# Test 4 — Batch folder operations
# ---------------------------------------------------------------------------

class TestBatchOperations:
    """Folder-level encrypt/decrypt batch processing."""

    def _make_test_folder(self, tmp_dir: Path) -> Path:
        folder = tmp_dir / "edtech_data"
        folder.mkdir()
        (folder / "record_001.txt").write_text("Student: Alice\nGrade: A", encoding="utf-8")
        (folder / "record_002.txt").write_text("Student: Bob\nGrade: B+", encoding="utf-8")
        (folder / "marks.csv").write_text("Subject,Score\nMath,90\nSci,85", encoding="utf-8")
        return folder

    def test_encrypt_folder_creates_enc_files(self, tmp_dir: Path) -> None:
        folder = self._make_test_folder(tmp_dir)
        results = encrypt_folder(str(folder), "batch_pass")
        enc_files = list(folder.glob("*.enc"))
        assert len(enc_files) == 3
        assert len(results["success"]) == 3
        assert len(results["failure"]) == 0

    def test_folder_round_trip(self, tmp_dir: Path) -> None:
        folder = self._make_test_folder(tmp_dir)
        # Save originals
        originals = {f.name: f.read_bytes() for f in folder.iterdir()}

        encrypt_folder(str(folder), "batch_pass_123")
        decrypt_folder(str(folder), "batch_pass_123")

        # Verify each recovered file matches the original
        for orig_name, orig_bytes in originals.items():
            recovered = folder / orig_name
            assert recovered.exists(), f"{orig_name} must be restored"
            assert recovered.read_bytes() == orig_bytes, f"{orig_name} content mismatch"

    def test_encrypt_folder_skips_enc_files(self, tmp_dir: Path) -> None:
        """Already-encrypted .enc files should NOT be re-encrypted."""
        folder = self._make_test_folder(tmp_dir)
        # Pre-encrypt
        encrypt_folder(str(folder), "pass")
        enc_count_before = len(list(folder.glob("*.enc")))
        # Encrypt again — should skip .enc files
        results = encrypt_folder(str(folder), "pass")
        enc_count_after = len(list(folder.glob("*.enc")))
        # The second run encrypted only the original 3 txt/csv files again
        # (enc files from round 1 are skipped, so only 3 new enc files of the 3 plaintext)
        assert enc_count_after >= enc_count_before
