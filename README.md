# Hardened Cloud Infrastructure for EdTech Data

> **Project ID:** PRJN26-188  
> **Student:** Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133  
> **Programme:** BCA — Cloud Computing, Cyber Security & Ethical Hacking  
> **Academic Year:** 2023–2026  

---

## Objective

Design and implement a **secure file storage CLI + GUI tool** for EdTech
platforms that encrypts sensitive student data (records, marksheets,
certificates) using **AES-256-GCM authenticated encryption** with
**PBKDF2-derived keys**, ensuring confidentiality, integrity, and tamper
detection before files are uploaded to any cloud storage service.

---

## Architecture (Text Diagram)

```
┌───────────────────────────────────────────────────────┐
│               User Interfaces                         │
│  ┌───────────────────┐    ┌────────────────────────┐  │
│  │  CLI (argparse)   │    │  GUI (Tkinter)          │  │
│  │  secure_storage.py│    │  gui_app.py             │  │
│  └────────┬──────────┘    └──────────┬─────────────┘  │
└───────────┼───────────────────────────┼────────────────┘
            │                           │
            ▼                           ▼
┌───────────────────────────────────────────────────────┐
│                  Core Package                         │
│  encryptor.py ◄─── key_manager.py ───► decryptor.py  │
│                        │                             │
│                    logger.py                         │
│               (security_audit.log)                   │
└───────────────────────────────────────────────────────┘

.enc File Format:
[HCED magic 4B][version 1B][salt 16B][nonce 12B][GCM tag 16B][ciphertext NB]
```

See [docs/architecture.md](docs/architecture.md) for the full architecture
document including data flow diagrams and security property tables.

---

## Security Features

| Feature                    | Detail                                           |
|----------------------------|--------------------------------------------------|
| Encryption algorithm        | **AES-256-GCM** (Authenticated Encryption)      |
| Key size                   | 256 bits (32 bytes)                              |
| Key derivation             | **PBKDF2-HMAC-SHA256**, 100,000 iterations       |
| Salt                       | 16-byte random per file (stored in header)       |
| Nonce / IV                 | 12-byte random per file (stored in header)       |
| Integrity                  | 128-bit GCM authentication tag                  |
| Wrong password detection   | `InvalidTag` → `ValueError` with clear message  |
| Tamper detection           | GCM tag mismatch on any bit flip                |
| Audit logging              | Timestamp + filename + status (never logs keys) |
| Library                    | `cryptography` (OpenSSL backend, no PyCrypto)   |

---

## Project Structure

```
hardened-cloud-edtech/
├── secure_storage.py           # CLI entry point (argparse)
├── gui_app.py                  # Tkinter GUI application
├── core/
│   ├── __init__.py
│   ├── encryptor.py            # AES-256-GCM encryption + batch
│   ├── decryptor.py            # AES-256-GCM decryption + batch
│   ├── key_manager.py          # PBKDF2 key derivation, salt utils
│   └── logger.py               # Security audit logging
├── tests/
│   ├── test_encryption.py      # Round-trip & format tests (pytest)
│   ├── test_wrong_password.py  # Integrity & error-handling tests
│   └── sample_files/
│       ├── student_record.txt  # Sample EdTech text record
│       ├── marksheet.csv       # Sample marks spreadsheet
│       └── certificate.pdf     # Sample certificate (placeholder)
├── docs/
│   └── architecture.md         # Full architecture + diagrams
├── requirements.txt
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites

- Python **3.10** or higher
- `pip` (included with Python)

### Steps

```bash
# 1. Clone or download the project
git clone <repo-url> hardened-cloud-edtech
cd hardened-cloud-edtech

# 2. (Recommended) Create a virtual environment
python -m venv venv
source venv/bin/activate          # Linux / macOS
venv\Scripts\activate             # Windows

# 3. Install dependencies
pip install -r requirements.txt
```

`requirements.txt` installs:
- `cryptography>=42.0.0` — all crypto operations
- `pytest>=8.0.0` — unit testing
- `pytest-cov>=5.0.0` — coverage reporting

Tkinter comes **built into Python** — no additional install needed.

---

## CLI Usage

### Encrypt a single file

```bash
python secure_storage.py encrypt --file tests/sample_files/student_record.txt --password MySecurePass!
```

Output:
```
2024-01-15T10:23:45 | INFO     | ENCRYPT | SUCCESS | file=student_record.txt
Encrypted  →  tests/sample_files/student_record.txt.enc
```

### Decrypt a single file

```bash
python secure_storage.py decrypt --file tests/sample_files/student_record.txt.enc --password MySecurePass!
```

Output:
```
2024-01-15T10:24:01 | INFO     | DECRYPT | SUCCESS | file=student_record.txt.enc
Decrypted  →  tests/sample_files/student_record.txt
```

### Encrypt an entire folder (batch)

```bash
python secure_storage.py encrypt --folder tests/sample_files --password MySecurePass!
```

Output:
```
Encrypting all files in 'tests/sample_files' ...
  [1/3] Encrypting student_record.txt ... OK
  [2/3] Encrypting marksheet.csv ... OK
  [3/3] Encrypting certificate.pdf ... OK

Encrypt complete: 3/3 succeeded, 0 failed.
```

### Decrypt an entire folder (batch)

```bash
python secure_storage.py decrypt --folder tests/sample_files --password MySecurePass!
```

### Interactive password prompt (more secure — hides input)

Omit `--password` to get a hidden prompt:

```bash
python secure_storage.py encrypt --file report.pdf
Enter password:
```

### Custom log file

```bash
python secure_storage.py encrypt --file record.csv --password pass --log /var/log/edtech_audit.log
```

### Full CLI help

```bash
python secure_storage.py --help
python secure_storage.py encrypt --help
python secure_storage.py decrypt --help
```

---

## GUI Usage

Launch the graphical interface:

```bash
python gui_app.py
```

### GUI Walkthrough

1. **Select mode** — choose *Single file* or *Entire folder* using the radio buttons.
2. **Browse** — click **Browse…** to open a file/folder picker dialog.
3. **Enter password** — type your password in the masked field. Check *Show* to reveal it.
4. **Action** — click **Encrypt** or **Decrypt**.
5. **Results** — watch the scrollable status console for real-time feedback:
   - Green `✔` = success
   - Red `✘` = failure (with reason)
6. **Clear log** — click *Clear log* to reset the console.

> *Screenshots section* — add screenshots of the GUI here after running it.

---

## Running Tests

```bash
# Run all tests with verbose output
pytest tests/ -v

# Run only encryption round-trip tests
pytest tests/test_encryption.py -v

# Run only wrong-password / integrity tests
pytest tests/test_wrong_password.py -v

# Run with coverage report
pytest tests/ --cov=core --cov-report=term-missing
```

### Expected output (all tests passing)

```
tests/test_encryption.py::TestRoundTrip::test_text_file_round_trip       PASSED
tests/test_encryption.py::TestRoundTrip::test_csv_file_round_trip        PASSED
tests/test_encryption.py::TestRoundTrip::test_binary_file_round_trip     PASSED
tests/test_encryption.py::TestRoundTrip::test_empty_file_round_trip      PASSED
tests/test_encryption.py::TestFileFormat::test_magic_header_present      PASSED
tests/test_encryption.py::TestFileFormat::test_enc_file_larger_than_plaintext PASSED
tests/test_encryption.py::TestFileFormat::test_different_encryptions_produce_different_ciphertext PASSED
tests/test_encryption.py::TestKeyDerivation::test_key_length             PASSED
tests/test_encryption.py::TestKeyDerivation::test_same_password_salt_produces_same_key PASSED
tests/test_encryption.py::TestKeyDerivation::test_different_salts_produce_different_keys PASSED
tests/test_encryption.py::TestKeyDerivation::test_different_passwords_produce_different_keys PASSED
tests/test_encryption.py::TestKeyDerivation::test_salt_size              PASSED
tests/test_encryption.py::TestKeyDerivation::test_empty_password_raises  PASSED
tests/test_encryption.py::TestBatchOperations::test_encrypt_folder_creates_enc_files PASSED
tests/test_encryption.py::TestBatchOperations::test_folder_round_trip    PASSED
tests/test_encryption.py::TestBatchOperations::test_encrypt_folder_skips_enc_files PASSED
tests/test_wrong_password.py::TestWrongPassword::test_wrong_password_raises_value_error PASSED
tests/test_wrong_password.py::TestWrongPassword::test_empty_password_raises PASSED
tests/test_wrong_password.py::TestWrongPassword::test_similar_password_still_fails PASSED
tests/test_wrong_password.py::TestCorruptedFile::test_truncated_header_raises PASSED
tests/test_wrong_password.py::TestCorruptedFile::test_wrong_magic_raises PASSED
tests/test_wrong_password.py::TestCorruptedFile::test_bit_flip_in_ciphertext_detected PASSED
tests/test_wrong_password.py::TestCorruptedFile::test_bit_flip_in_tag_detected PASSED
tests/test_wrong_password.py::TestMissingFiles::test_encrypt_missing_file PASSED
tests/test_wrong_password.py::TestMissingFiles::test_decrypt_missing_file PASSED
tests/test_wrong_password.py::TestCorrectPassword::test_various_passwords_round_trip[simple] PASSED
... (all parameterized password variants pass)
```

---

## Security Audit Log

Every operation is appended to `security_audit.log`:

```
2024-01-15T10:23:45 | INFO     | ENCRYPT | SUCCESS | file=student_record.txt
2024-01-15T10:24:01 | INFO     | DECRYPT | SUCCESS | file=student_record.txt.enc
2024-01-15T10:25:10 | WARNING  | DECRYPT | FAILURE | file=secret.enc | reason=Wrong password or corrupted/tampered ciphertext (GCM tag mismatch)
2024-01-15T10:26:00 | INFO     | BATCH   | ENCRYPT | total=3 success=3 failure=0
```

**Passwords and keys are never written to the log.**

---

## Screenshots

> *Add screenshots here after running the tool.*

**CLI — Encrypting a file:**
```
[ screenshot placeholder ]
```

**CLI — Decrypting a file:**
```
[ screenshot placeholder ]
```

**GUI — Main window:**
```
[ screenshot placeholder ]
```

**GUI — Batch folder encryption result:**
```
[ screenshot placeholder ]
```

---

## How It Works (Technical)

1. **Password → Key (PBKDF2)**  
   The user password is never used directly as a key. Instead, it is fed into
   PBKDF2-HMAC-SHA256 with a random 16-byte salt and 100,000 iterations to
   produce a 256-bit AES key. The salt is unique per file, meaning the same
   password produces a different key for every file (prevents rainbow tables).

2. **Encryption (AES-256-GCM)**  
   A random 12-byte nonce is generated for each file. AES-256-GCM encrypts
   the plaintext and simultaneously produces a 128-bit authentication tag over
   the ciphertext. The tag ensures that any modification to the ciphertext is
   detected on decryption.

3. **File format**  
   The output `.enc` file is self-contained: it stores the salt, nonce, and
   GCM tag in a structured 49-byte header, followed by the ciphertext. No
   separate key file is needed — the user's password is the only secret.

4. **Decryption + Integrity**  
   The stored salt is read from the header and used with the provided password
   to re-derive the exact same key. AES-256-GCM then decrypts and verifies
   the tag in one step. A wrong password or tampered ciphertext causes
   `InvalidTag`, surfaced to the user as a clear `ValueError`.

---

## Future Enhancements

- **Cloud upload integration** — Automatically push encrypted files to AWS S3,
  Google Cloud Storage, or Azure Blob after encryption.
- **Key rotation** — Re-encrypt files with a new password without exposing
  plaintext to disk (decrypt-in-memory → re-encrypt).
- **Multi-user access** — Use RSA/ECDH key wrapping so multiple users can
  decrypt the same file with different private keys.
- **Streaming encryption** — Chunk-based GCM for very large files (videos,
  DB dumps) to avoid loading the entire file into RAM.
- **Digital signatures** — Sign `.enc` files with Ed25519 to prove authenticity.
- **Admin key escrow** — Secure password recovery mechanism for institutional
  administrators.
- **Web API** — Flask/FastAPI endpoint wrapping the core functions for
  integration into an EdTech platform backend.

---

## References

1. NIST SP 800-38D — *Recommendation for Block Cipher Modes of Operation:
   Galois/Counter Mode (GCM)*, NIST, 2007.
2. NIST SP 800-132 — *Recommendation for Password-Based Key Derivation*,
   NIST, 2010.
3. OWASP Password Storage Cheat Sheet — PBKDF2 iteration count guidance.
   https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
4. Python `cryptography` library documentation — https://cryptography.io
5. Ferguson, N., Schneier, B., Kohno, T. — *Cryptography Engineering*,
   Wiley, 2010.
6. Boneh, D., Shoup, V. — *A Graduate Course in Applied Cryptography*,
   Stanford, 2023.

---

*Built for Project PRJN26-188 | Shamil C U | 23BCCE133 | BCA Cloud Computing, Cyber Security & Ethical Hacking*
