#!/usr/bin/env python3
"""
gui_app.py — Tkinter GUI for the Hardened Cloud EdTech Storage tool.

Provides a simple, user-friendly interface with:
  • File / Folder browse buttons
  • Password input (masked)
  • Encrypt / Decrypt action buttons
  • A scrollable status console showing real-time results
  • A progress bar for batch operations

Project  : PRJN26-188 — Hardened Cloud Infrastructure for EdTech Data
Student  : Shamil C U | Campus ID: 26875 | Reg No: 23BCCE133
Programme: Cloud Computing, Cyber Security & Ethical Hacking (BCA)
"""

import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from pathlib import Path
from typing import Callable

from core import logger as audit
from core.encryptor import encrypt_file, encrypt_folder
from core.decryptor import decrypt_file, decrypt_folder


# ---------------------------------------------------------------------------
# Colour scheme (dark + accent)
# ---------------------------------------------------------------------------

BG = "#1e1e2e"          # background
FG = "#cdd6f4"          # foreground text
ACCENT = "#89b4fa"      # blue accent
SUCCESS = "#a6e3a1"     # green
ERROR = "#f38ba8"       # red
WARN = "#fab387"        # orange
INPUT_BG = "#313244"    # input field background
BTN_BG = "#45475a"      # button background
BTN_ACTIVE = "#585b70"  # button hover


# ---------------------------------------------------------------------------
# Main application window
# ---------------------------------------------------------------------------

class SecureStorageApp(tk.Tk):
    """Top-level Tk window for the Secure File Storage GUI."""

    def __init__(self) -> None:
        super().__init__()

        self.title("Hardened Cloud Storage — EdTech File Encryptor  |  PRJN26-188")
        self.resizable(True, True)
        self.minsize(680, 560)
        self.configure(bg=BG)

        audit.configure_logger("security_audit.log")

        self._build_ui()
        self._center_window(780, 620)

    # ------------------------------------------------------------------
    # Window helpers
    # ------------------------------------------------------------------

    def _center_window(self, w: int, h: int) -> None:
        """Centre the window on the screen."""
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = (sw - w) // 2
        y = (sh - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        """Construct all widgets."""
        pad = {"padx": 12, "pady": 6}

        # ── Title bar ──────────────────────────────────────────────────
        title_frame = tk.Frame(self, bg=ACCENT)
        title_frame.pack(fill="x")

        tk.Label(
            title_frame,
            text="  Hardened Cloud Infrastructure — EdTech File Encryptor",
            bg=ACCENT, fg=BG,
            font=("Segoe UI", 11, "bold"),
            anchor="w",
            pady=8,
        ).pack(side="left", fill="x", expand=True)

        tk.Label(
            title_frame,
            text="PRJN26-188  ",
            bg=ACCENT, fg=BG,
            font=("Segoe UI", 9),
        ).pack(side="right")

        # ── Target selection ───────────────────────────────────────────
        sel_frame = tk.LabelFrame(
            self, text=" Target ", bg=BG, fg=ACCENT,
            font=("Segoe UI", 9, "bold"), bd=1, relief="solid",
        )
        sel_frame.pack(fill="x", **pad)

        # Mode radio buttons
        self._mode = tk.StringVar(value="file")
        mode_row = tk.Frame(sel_frame, bg=BG)
        mode_row.pack(anchor="w", padx=8, pady=(4, 0))

        for label, val in [("Single file", "file"), ("Entire folder", "folder")]:
            tk.Radiobutton(
                mode_row, text=label, variable=self._mode, value=val,
                bg=BG, fg=FG, selectcolor=INPUT_BG,
                activebackground=BG, activeforeground=ACCENT,
                font=("Segoe UI", 9),
                command=self._on_mode_change,
            ).pack(side="left", padx=(0, 16))

        # Path row
        path_row = tk.Frame(sel_frame, bg=BG)
        path_row.pack(fill="x", padx=8, pady=4)

        self._path_var = tk.StringVar()
        self._path_entry = tk.Entry(
            path_row, textvariable=self._path_var,
            bg=INPUT_BG, fg=FG, insertbackground=FG,
            relief="flat", font=("Consolas", 9),
        )
        self._path_entry.pack(side="left", fill="x", expand=True, ipady=4)

        self._browse_btn = tk.Button(
            path_row, text="Browse…",
            bg=BTN_BG, fg=FG, activebackground=BTN_ACTIVE,
            relief="flat", font=("Segoe UI", 9),
            command=self._browse,
            cursor="hand2",
        )
        self._browse_btn.pack(side="left", padx=(6, 0))

        # ── Password ───────────────────────────────────────────────────
        pw_frame = tk.LabelFrame(
            self, text=" Password ", bg=BG, fg=ACCENT,
            font=("Segoe UI", 9, "bold"), bd=1, relief="solid",
        )
        pw_frame.pack(fill="x", **pad)

        pw_row = tk.Frame(pw_frame, bg=BG)
        pw_row.pack(fill="x", padx=8, pady=4)

        self._pw_var = tk.StringVar()
        self._pw_entry = tk.Entry(
            pw_row, textvariable=self._pw_var,
            show="●",
            bg=INPUT_BG, fg=FG, insertbackground=FG,
            relief="flat", font=("Consolas", 9),
        )
        self._pw_entry.pack(side="left", fill="x", expand=True, ipady=4)

        # Show/hide password toggle
        self._show_pw = tk.BooleanVar(value=False)
        tk.Checkbutton(
            pw_row, text="Show",
            variable=self._show_pw,
            bg=BG, fg=FG, selectcolor=INPUT_BG,
            activebackground=BG, activeforeground=ACCENT,
            font=("Segoe UI", 9),
            command=self._toggle_pw_visibility,
        ).pack(side="left", padx=(8, 0))

        # ── Action buttons ─────────────────────────────────────────────
        btn_frame = tk.Frame(self, bg=BG)
        btn_frame.pack(fill="x", padx=12, pady=4)

        btn_style = dict(
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            width=18,
            pady=6,
        )

        self._enc_btn = tk.Button(
            btn_frame, text="🔒  Encrypt",
            bg="#313244", fg=ACCENT, activebackground=BTN_ACTIVE,
            command=self._run_encrypt,
            **btn_style,
        )
        self._enc_btn.pack(side="left", padx=(0, 8))

        self._dec_btn = tk.Button(
            btn_frame, text="🔓  Decrypt",
            bg="#313244", fg=ACCENT, activebackground=BTN_ACTIVE,
            command=self._run_decrypt,
            **btn_style,
        )
        self._dec_btn.pack(side="left")

        self._clear_btn = tk.Button(
            btn_frame, text="Clear log",
            bg=BTN_BG, fg=FG, activebackground=BTN_ACTIVE,
            command=self._clear_log,
            **{**btn_style, "width": 10, "font": ("Segoe UI", 9)},
        )
        self._clear_btn.pack(side="right")

        # ── Progress bar ───────────────────────────────────────────────
        self._progress = ttk.Progressbar(
            self, mode="indeterminate", length=200,
        )
        self._progress.pack(fill="x", padx=12, pady=(0, 4))

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "TProgressbar",
            troughcolor=INPUT_BG,
            background=ACCENT,
            thickness=6,
        )

        # ── Status console ─────────────────────────────────────────────
        log_frame = tk.LabelFrame(
            self, text=" Status / Log ", bg=BG, fg=ACCENT,
            font=("Segoe UI", 9, "bold"), bd=1, relief="solid",
        )
        log_frame.pack(fill="both", expand=True, **pad)

        self._log = scrolledtext.ScrolledText(
            log_frame,
            bg="#11111b", fg=FG,
            insertbackground=FG,
            font=("Consolas", 9),
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self._log.pack(fill="both", expand=True, padx=4, pady=4)

        # Configure text tags for coloured output
        self._log.tag_config("info",    foreground=FG)
        self._log.tag_config("success", foreground=SUCCESS)
        self._log.tag_config("error",   foreground=ERROR)
        self._log.tag_config("warn",    foreground=WARN)
        self._log.tag_config("accent",  foreground=ACCENT)

        # ── Status bar ─────────────────────────────────────────────────
        self._status_var = tk.StringVar(value="Ready.")
        tk.Label(
            self, textvariable=self._status_var,
            bg="#181825", fg=ACCENT,
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x", side="bottom")

        # Welcome message
        self._log_msg("Hardened Cloud Storage — EdTech Encryptor\n", "accent")
        self._log_msg("Project PRJN26-188  |  Shamil C U  |  BCA Cloud & Cyber Security\n", "info")
        self._log_msg("─" * 60 + "\n", "info")
        self._log_msg("Select a file or folder, enter your password, then click Encrypt or Decrypt.\n", "info")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _on_mode_change(self) -> None:
        """Update browse button label to match selected mode."""
        self._path_var.set("")

    def _browse(self) -> None:
        """Open file/folder browser dialog and populate the path entry."""
        if self._mode.get() == "file":
            path = filedialog.askopenfilename(title="Select file to process")
        else:
            path = filedialog.askdirectory(title="Select folder to process")

        if path:
            self._path_var.set(path)

    def _toggle_pw_visibility(self) -> None:
        """Show or hide the password in the entry widget."""
        self._pw_entry.config(show="" if self._show_pw.get() else "●")

    def _log_msg(self, message: str, tag: str = "info") -> None:
        """Append *message* to the scrollable log widget (thread-safe)."""
        self._log.config(state="normal")
        self._log.insert("end", message, tag)
        self._log.see("end")
        self._log.config(state="disabled")

    def _clear_log(self) -> None:
        """Clear the status console."""
        self._log.config(state="normal")
        self._log.delete("1.0", "end")
        self._log.config(state="disabled")

    def _set_busy(self, busy: bool) -> None:
        """Enable/disable buttons and progress bar during background operations."""
        state = "disabled" if busy else "normal"
        self._enc_btn.config(state=state)
        self._dec_btn.config(state=state)
        if busy:
            self._progress.start(10)
            self._status_var.set("Processing…")
        else:
            self._progress.stop()
            self._status_var.set("Ready.")

    def _validate_inputs(self) -> tuple[str, str] | None:
        """Validate path and password inputs.  Returns (path, password) or None."""
        path = self._path_var.get().strip()
        password = self._pw_var.get()

        if not path:
            messagebox.showwarning("No target", "Please select a file or folder.")
            return None

        if not password:
            messagebox.showwarning("No password", "Please enter a password.")
            return None

        return path, password

    # ------------------------------------------------------------------
    # Encrypt action
    # ------------------------------------------------------------------

    def _run_encrypt(self) -> None:
        """Validate inputs then launch encryption in a background thread."""
        inputs = self._validate_inputs()
        if inputs is None:
            return
        path, password = inputs
        self._set_busy(True)
        threading.Thread(
            target=self._do_encrypt, args=(path, password), daemon=True
        ).start()

    def _do_encrypt(self, path: str, password: str) -> None:
        """Background thread: perform encryption and update log."""
        mode = self._mode.get()
        self.after(0, self._log_msg, f"\n[ENCRYPT] Target: {path}\n", "accent")
        try:
            if mode == "file":
                out = encrypt_file(path, password)
                self.after(0, self._log_msg, f"  ✔ Encrypted → {out}\n", "success")
            else:
                results = encrypt_folder(path, password)
                for entry in results["success"]:
                    self.after(0, self._log_msg, f"  ✔ {Path(entry).name}\n", "success")
                for entry in results["failure"]:
                    self.after(0, self._log_msg, f"  ✘ {entry}\n", "error")
                self.after(
                    0, self._log_msg,
                    f"\n  Summary: {len(results['success'])} OK, "
                    f"{len(results['failure'])} failed.\n",
                    "warn" if results["failure"] else "success",
                )
        except Exception as exc:  # noqa: BLE001
            self.after(0, self._log_msg, f"  ERROR: {exc}\n", "error")
        finally:
            self.after(0, self._set_busy, False)

    # ------------------------------------------------------------------
    # Decrypt action
    # ------------------------------------------------------------------

    def _run_decrypt(self) -> None:
        """Validate inputs then launch decryption in a background thread."""
        inputs = self._validate_inputs()
        if inputs is None:
            return
        path, password = inputs
        self._set_busy(True)
        threading.Thread(
            target=self._do_decrypt, args=(path, password), daemon=True
        ).start()

    def _do_decrypt(self, path: str, password: str) -> None:
        """Background thread: perform decryption and update log."""
        mode = self._mode.get()
        self.after(0, self._log_msg, f"\n[DECRYPT] Target: {path}\n", "accent")
        try:
            if mode == "file":
                out = decrypt_file(path, password)
                self.after(0, self._log_msg, f"  ✔ Decrypted → {out}\n", "success")
            else:
                results = decrypt_folder(path, password)
                for entry in results["success"]:
                    self.after(0, self._log_msg, f"  ✔ {Path(entry).name}\n", "success")
                for entry in results["failure"]:
                    self.after(0, self._log_msg, f"  ✘ {entry}\n", "error")
                self.after(
                    0, self._log_msg,
                    f"\n  Summary: {len(results['success'])} OK, "
                    f"{len(results['failure'])} failed.\n",
                    "warn" if results["failure"] else "success",
                )
        except Exception as exc:  # noqa: BLE001
            self.after(0, self._log_msg, f"  ERROR: {exc}\n", "error")
        finally:
            self.after(0, self._set_busy, False)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Launch the GUI application."""
    app = SecureStorageApp()
    app.mainloop()


if __name__ == "__main__":
    main()
