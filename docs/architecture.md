# Architecture — Hardened Cloud Infrastructure for EdTech Data

**Project ID:** PRJN26-188  
**Student:** Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133  
**Programme:** BCA — Cloud Computing, Cyber Security & Ethical Hacking  

---

## System Overview

The tool provides **at-rest encryption** for EdTech files (student records,
marksheets, certificates) using authenticated encryption (AES-256-GCM) with
password-derived keys (PBKDF2-HMAC-SHA256).  It operates entirely offline —
no network calls, no cloud APIs — making it suitable for securing data
*before* uploading to any cloud storage provider (AWS S3, Google Drive, etc.).

---

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                    User Interfaces                                  │
│                                                                     │
│   ┌──────────────────────┐    ┌──────────────────────────────────┐  │
│   │   CLI (argparse)     │    │   GUI (Tkinter)                  │  │
│   │  secure_storage.py   │    │   gui_app.py                     │  │
│   └──────────┬───────────┘    └──────────────┬───────────────────┘  │
└──────────────┼──────────────────────────────┼────────────────────── ┘
               │                              │
               ▼                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                       Core Package (core/)                          │
│                                                                     │
│  ┌───────────────────┐       ┌───────────────────────────────────┐  │
│  │  encryptor.py     │       │  decryptor.py                     │  │
│  │                   │       │                                   │  │
│  │ 1. Read plaintext │       │ 1. Read .enc file                 │  │
│  │ 2. Generate salt  │       │ 2. Parse header (magic/salt/nonce │  │
│  │ 3. Generate nonce │       │    /tag/ciphertext)               │  │
│  │ 4. Derive key     │       │ 3. Re-derive key (password+salt)  │  │
│  │ 5. AES-256-GCM    │       │ 4. AES-256-GCM decrypt+verify    │  │
│  │    encrypt        │       │ 5. Write plaintext                │  │
│  │ 6. Write .enc     │       │                                   │  │
│  └────────┬──────────┘       └────────────────┬──────────────────┘  │
│           │                                   │                     │
│           └─────────────┬─────────────────────┘                     │
│                         │                                           │
│           ┌─────────────▼──────────────────┐                        │
│           │   key_manager.py               │                        │
│           │                                │                        │
│           │  PBKDF2HMAC(SHA-256)           │                        │
│           │  • 16-byte random salt         │                        │
│           │  • 100,000 iterations          │                        │
│           │  • 32-byte AES-256 key output  │                        │
│           └────────────────────────────────┘                        │
│                                                                     │
│           ┌────────────────────────────────┐                        │
│           │   logger.py                    │                        │
│           │                                │                        │
│           │  Appends structured audit log  │                        │
│           │  to security_audit.log         │                        │
│           │  (never logs passwords/keys)   │                        │
│           └────────────────────────────────┘                        │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Encrypted File Format (.enc)

Every `.enc` file produced by this tool has the following binary layout:

```
Offset   Size    Field           Description
────────────────────────────────────────────────────────────────
0        4 B     Magic           b'HCED'  — identifies file type
4        1 B     Version         0x01     — format version
5        16 B    Salt            Random PBKDF2 salt (per-file)
21       12 B    Nonce           Random AES-GCM nonce (per-file)
33       16 B    GCM Tag         Authentication tag (integrity check)
49       N B     Ciphertext      AES-256-GCM encrypted payload
────────────────────────────────────────────────────────────────
Total header overhead: 49 bytes
```

The GCM tag covers the ciphertext.  Any modification to the ciphertext or
tag will cause decryption to fail with an `InvalidTag` error, providing
both **confidentiality** (AES-256) and **integrity** (GCM authentication).

---

## Security Properties

| Property             | Implementation                                        |
|----------------------|-------------------------------------------------------|
| Encryption algorithm | AES-256-GCM (AEAD)                                   |
| Key size             | 256 bits (32 bytes)                                   |
| Key derivation       | PBKDF2-HMAC-SHA256, 100,000 iterations                |
| Salt                 | 16-byte random (per-file, stored in header)           |
| Nonce / IV           | 12-byte random (per-file, stored in header)           |
| Integrity check      | GCM 128-bit authentication tag                        |
| Library              | `cryptography` (OpenSSL backend)                      |
| Password in logs     | Never logged                                          |
| Key in logs          | Never logged                                          |

---

## Data Flow — Encryption

```
Password (user)
    │
    ▼
PBKDF2-HMAC-SHA256
(salt=random 16B, iterations=100,000)
    │
    ▼
AES-256 Key (32 B)
    │
    ├── AES-256-GCM (nonce=random 12B)
    │       │
    │   Plaintext ──────────────────────► Ciphertext + GCM Tag
    │
    ▼
.enc File:
  [HCED][0x01][salt][nonce][tag][ciphertext]
```

## Data Flow — Decryption

```
.enc File
    │
    ├── Parse header → salt, nonce, tag, ciphertext
    │
    ▼
PBKDF2-HMAC-SHA256 (same password + stored salt)
    │
    ▼
AES-256 Key (32 B)
    │
    ▼
AES-256-GCM Decrypt + Verify Tag
    │
    ├─── Tag OK  ──► Plaintext written to disk
    └─── Tag FAIL ──► ValueError: "Wrong password or tampered file"
```

---

## Module Responsibilities

| Module                | Responsibility                                         |
|-----------------------|--------------------------------------------------------|
| `core/key_manager.py` | Salt generation, PBKDF2 key derivation, base64 utils  |
| `core/encryptor.py`   | AES-256-GCM encryption, .enc file writing, batch mode |
| `core/decryptor.py`   | .enc header parsing, AES-256-GCM decryption            |
| `core/logger.py`      | Structured audit log (timestamp, operation, status)   |
| `secure_storage.py`   | CLI entry point (argparse), user interaction           |
| `gui_app.py`          | Tkinter GUI with file browser and status console       |

---

## Why AES-256-GCM over Fernet?

Python's `cryptography.fernet` uses AES-128-CBC with HMAC-SHA256.  For an
EdTech project labelled **"hardened"**, AES-256-GCM was chosen because:

1. **256-bit keys** — doubles the key space vs AES-128, meets government
   (NIST, FIPS 140-3) recommendations for long-term data protection.
2. **Authenticated encryption** — GCM combines encryption + integrity in one
   pass, detecting tampering without a separate HMAC.
3. **Industry standard** — used in TLS 1.3, AWS S3 SSE-C, Google Cloud
   Storage, and most modern cloud security frameworks.
4. **Transparency** — using `hazmat` primitives directly makes the security
   construction fully visible, suitable for academic review.

---

## Future Enhancements

1. **Cloud integration** — Auto-upload encrypted files to AWS S3 / GCS.
2. **Key rotation** — Re-encrypt files with a new password without exposing
   plaintext to disk.
3. **Multi-user** — Asymmetric key wrapping (RSA/ECDH) so different users
   can decrypt with their own private key.
4. **Streaming encryption** — Chunk-based processing for very large files
   (videos, database dumps) to avoid loading entire file into memory.
5. **Digital signatures** — Sign encrypted files with Ed25519 to prove
   authenticity (who created the file, not just integrity).
6. **Key escrow** — Secure password recovery for institutional admin use.
