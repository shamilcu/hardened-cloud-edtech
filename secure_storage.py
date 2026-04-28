#!/usr/bin/env python3
"""
secure_storage.py — CLI entry point for the Hardened Cloud EdTech tool.

Usage examples
--------------
Encrypt a single file::

    python secure_storage.py encrypt --file student_record.pdf --password MyP@ss!

Decrypt a single file::

    python secure_storage.py decrypt --file student_record.pdf.enc --password MyP@ss!

Encrypt an entire folder::

    python secure_storage.py encrypt --folder ./student_data --password MyP@ss!

Decrypt an entire folder::

    python secure_storage.py decrypt --folder ./student_data --password MyP@ss!

Use a custom log file::

    python secure_storage.py encrypt --file report.csv --password s3cr3t --log my_audit.log

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
Programme: Cloud Computing, Cyber Security & Ethical Hacking (BCA)
"""

import argparse
import sys
import getpass
from pathlib import Path

from core import logger as audit
from core.encryptor import encrypt_file, encrypt_folder
from core.decryptor import decrypt_file, decrypt_folder


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="secure_storage",
        description=(
            "Hardened Cloud Infrastructure for EdTech Data\n"
            "AES-256-GCM encryption / decryption for EdTech files.\n\n"
            "Project PRJN26-188 | Shamil C U | BCA Cloud & Cyber Security"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python secure_storage.py encrypt --file report.pdf --password s3cr3t\n"
            "  python secure_storage.py decrypt --file report.pdf.enc --password s3cr3t\n"
            "  python secure_storage.py encrypt --folder ./records --password s3cr3t\n"
            "  python secure_storage.py decrypt --folder ./records --password s3cr3t\n"
        ),
    )

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    # --- Shared options factory -----------------------------------------------
    def add_shared(p: argparse.ArgumentParser) -> None:
        target = p.add_mutually_exclusive_group(required=True)
        target.add_argument(
            "--file", "-f",
            metavar="PATH",
            help="Single file to process.",
        )
        target.add_argument(
            "--folder", "-d",
            metavar="PATH",
            help="Folder of files to process (batch mode).",
        )
        p.add_argument(
            "--password", "-p",
            metavar="PASSWORD",
            help=(
                "Encryption/decryption password. "
                "If omitted you will be prompted interactively (recommended)."
            ),
        )
        p.add_argument(
            "--output", "-o",
            metavar="PATH",
            default=None,
            help="Custom output path (single-file mode only).",
        )
        p.add_argument(
            "--recursive", "-r",
            action="store_true",
            default=False,
            help="Recurse into sub-directories (folder mode only).",
        )
        p.add_argument(
            "--log",
            metavar="FILE",
            default="security_audit.log",
            help="Path to the security audit log file (default: security_audit.log).",
        )

    # --- encrypt sub-command --------------------------------------------------
    enc_parser = sub.add_parser(
        "encrypt",
        help="Encrypt a file or folder using AES-256-GCM.",
        description="Encrypt EdTech files with AES-256-GCM + PBKDF2 key derivation.",
    )
    add_shared(enc_parser)

    # --- decrypt sub-command --------------------------------------------------
    dec_parser = sub.add_parser(
        "decrypt",
        help="Decrypt a .enc file or folder.",
        description="Decrypt .enc files produced by this tool.",
    )
    add_shared(dec_parser)

    return parser


# ---------------------------------------------------------------------------
# Password prompt helper
# ---------------------------------------------------------------------------

def resolve_password(args: argparse.Namespace) -> str:
    """Return the password from CLI args or prompt the user securely.

    When the password is provided on the command line it is functional but
    visible in shell history — the interactive prompt is more secure.
    """
    if args.password:
        return args.password

    # Interactive prompt — input is hidden (no echo)
    pw = getpass.getpass("Enter password: ")
    if not pw:
        print("ERROR: Password must not be empty.", file=sys.stderr)
        sys.exit(1)
    return pw


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def handle_encrypt(args: argparse.Namespace) -> int:
    """Execute the encrypt command.  Returns an exit code (0 = success)."""
    password = resolve_password(args)

    if args.file:
        # Single-file mode
        file_path = args.file
        if not Path(file_path).exists():
            print(f"ERROR: File not found: {file_path}", file=sys.stderr)
            return 1
        try:
            out = encrypt_file(file_path, password, args.output)
            print(f"Encrypted -> {out}")
            return 0
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    # Folder / batch mode
    folder_path = args.folder
    if not Path(folder_path).is_dir():
        print(f"ERROR: Not a directory: {folder_path}", file=sys.stderr)
        return 1

    print(f"Encrypting all files in '{folder_path}' ...")
    try:
        results = encrypt_folder(folder_path, password, recursive=args.recursive)
    except NotADirectoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    _print_batch_summary("Encrypt", results)
    return 0 if not results["failure"] else 1


def handle_decrypt(args: argparse.Namespace) -> int:
    """Execute the decrypt command.  Returns an exit code (0 = success)."""
    password = resolve_password(args)

    if args.file:
        file_path = args.file
        if not Path(file_path).exists():
            print(f"ERROR: File not found: {file_path}", file=sys.stderr)
            return 1
        try:
            out = decrypt_file(file_path, password, args.output)
            print(f"Decrypted -> {out}")
            return 0
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

    folder_path = args.folder
    if not Path(folder_path).is_dir():
        print(f"ERROR: Not a directory: {folder_path}", file=sys.stderr)
        return 1

    print(f"Decrypting all .enc files in '{folder_path}' ...")
    try:
        results = decrypt_folder(folder_path, password, recursive=args.recursive)
    except NotADirectoryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    _print_batch_summary("Decrypt", results)
    return 0 if not results["failure"] else 1


def _print_batch_summary(operation: str, results: dict[str, list[str]]) -> None:
    """Pretty-print the batch operation summary to stdout."""
    total = len(results["success"]) + len(results["failure"])
    print(
        f"\n{operation} complete: "
        f"{len(results['success'])}/{total} succeeded, "
        f"{len(results['failure'])} failed."
    )
    if results["failure"]:
        print("Failed files:")
        for entry in results["failure"]:
            print(f"  - {entry}")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Parse arguments, configure logging, and dispatch to the correct handler."""
    parser = build_parser()
    args = parser.parse_args()

    # Configure audit logger before anything else
    audit.configure_logger(args.log)

    dispatch = {
        "encrypt": handle_encrypt,
        "decrypt": handle_decrypt,
    }

    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    exit_code = handler(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
