"""
Main.py - Antarmuka GUI Tkinter untuk Sistem Penyisipan Data Pasien Terenkripsi
dan Terautentikasi pada Citra Medis (LSB RONI + AES-256-GCM + Ed25519).

Halaman pada Sidebar Kiri:
1. Hide    : Penyisipan data pasien DUMMY ke wilayah RONI citra PNG + preview batas ROI.
2. Verify  : Ekstraksi & verifikasi 3-status (ASLI / ROI DIMANIPULASI / TIDAK VALID) + ekspor laporan.
3. Keys    : Pembuatan pasangan kunci Ed25519 dokter (file PEM) & pemeriksaan fingerprint.
4. History : Log audit keamanan (TANPA data pasien dan TANPA password).
5. Help    : Ringkasan cara kerja, evaluasi grafik, dan keterbatasan sistem.
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, Optional
import numpy as np
from PIL import Image, ImageDraw, ImageTk

from evaluation import run_full_evaluation
from pipeline import (
    STATUS_ASLI,
    STATUS_INVALID,
    STATUS_ROI_TAMPERED,
    encode_medical_image,
    estimate_required_ciphertext_bytes,
    verify_medical_image,
)
from roi import RONI_MARGIN_RATIO, get_roi_bounds, normalize_image
from signing import (
    generate_doctor_keypair,
    get_public_key_fingerprint,
    save_private_key_pem,
    save_public_key_pem,
)
from stego import CapacityError, get_max_ciphertext_bytes
from utils import (
    ASSETS_DIR,
    KEYS_DIR,
    OUTPUTS_DIR,
    add_audit_log,
    clear_audit_log,
    create_dummy_medical_phantom,
    ensure_project_dirs,
    export_verification_report,
    load_audit_log,
    validate_cover_image_path,
)

# Palet Warna Bersih (Dark Navy Sidebar + Light Slate Content)
BG_SIDEBAR = "#0F172A"
BG_SIDEBAR_HOVER = "#1E293B"
COLOR_PRIMARY = "#2563EB"
BG_MAIN = "#F1F5F9"
BG_CARD = "#FFFFFF"
COLOR_TEXT = "#0F172A"
COLOR_MUTED = "#64748B"
COLOR_BORDER = "#CBD5E1"

# Warna banner hasil verifikasi sesuai 3 status resmi
STATUS_COLORS = {
    STATUS_ASLI: ("#DCFCE7", "#166534"),           # Hijau
    STATUS_ROI_TAMPERED: ("#FEF3C7", "#92400E"),   # Kuning
    STATUS_INVALID: ("#FEE2E2", "#991B1B"),        # Merah
}


def render_preview_with_roi(
    image_path: str,
    max_size: tuple = (260, 240),
    show_roi_overlay: bool = True,
) -> ImageTk.PhotoImage:
    """
    Membuat gambar pratinjau Tkinter sekaligus menggambar batas persegi panjang ROI.

    KENAPA batas ROI digambar di pratinjau?
    Agar pengguna/mahasiswa dapat melihat secara visual area tengah mana yang
    dilindungi (ROI - tidak disentuh) dan area tepi mana yang menampung data (RONI).
    Gambar asli di disk tidak pernah diubah oleh pratinjau ini.
    """
    with Image.open(image_path) as raw:
        norm = normalize_image(raw)
        rgb = norm.convert("RGB")
        orig_w, orig_h = rgb.size
        y0, y1, x0, x1 = get_roi_bounds(orig_h, orig_w, RONI_MARGIN_RATIO)

        if show_roi_overlay:
            draw = ImageDraw.Draw(rgb)
            # Garis batas ROI berwarna biru terang agar kontras di atas citra rontgen gelap
            line_w = max(2, min(orig_w, orig_h) // 160)
            draw.rectangle([x0, y0, x1 - 1, y1 - 1], outline=(34, 197, 94), width=line_w)

        rgb.thumbnail(max_size)
        return ImageTk.PhotoImage(rgb)


class MedicalStegoApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        ensure_project_dirs()

        self.title("SteganoCrypto Medis - LSB RONI, AES-256-GCM & Ed25519")
        self.geometry("1040x680")
        self.minsize(960, 620)
        self.configure(bg=BG_MAIN)

        self.nav_buttons: Dict[str, tk.Button] = {}
        self.hide_preview_photo: Optional[ImageTk.PhotoImage] = None
        self.verify_preview_photo: Optional[ImageTk.PhotoImage] = None
        self.hide_max_capacity_bytes: int = 0
        self.last_verify_result: Optional[Dict[str, Any]] = None

        self._setup_styles()
        self._build_sidebar()
        self._build_main_area()
        self.show_page("hide")

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TCheckbutton", background=BG_CARD, foreground=COLOR_TEXT, font=("Segoe UI", 9))
        style.configure("Treeview", font=("Segoe UI", 9), rowheight=26, background=BG_CARD, fieldbackground=BG_CARD)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), padding=5)

    # =========================================================================
    # SIDEBAR NAVIGASI KIRI
    # =========================================================================
    def _build_sidebar(self) -> None:
        self.sidebar = tk.Frame(self, bg=BG_SIDEBAR, width=220)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=BG_SIDEBAR, padx=20, pady=22)
        brand.pack(fill="x")
        tk.Label(brand, text="SteganoCrypto", bg=BG_SIDEBAR, fg="#FFFFFF", font=("Segoe UI", 15, "bold"), anchor="w").pack(fill="x")
        tk.Label(brand, text="Medical Image Security", bg=BG_SIDEBAR, fg="#38BDF8", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 0))

        tk.Frame(self.sidebar, bg="#1E293B", height=1).pack(fill="x", padx=16, pady=(0, 14))

        menus = [
            ("hide", "Hide (Encode)"),
            ("verify", "Verify (Decode)"),
            ("keys", "Doctor Keys"),
            ("history", "Audit History"),
            ("help", "Help & Eval"),
        ]
        for key, label in menus:
            btn = tk.Button(
                self.sidebar,
                text=label,
                font=("Segoe UI", 10, "bold"),
                bg=BG_SIDEBAR,
                fg="#94A3B8",
                activebackground=BG_SIDEBAR_HOVER,
                activeforeground="#FFFFFF",
                bd=0,
                anchor="w",
                padx=20,
                pady=11,
                cursor="hand2",
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = btn

        tk.Label(
            self.sidebar,
            text="ROI/RONI 15% | AES-256-GCM\nPBKDF2 600k | Ed25519",
            bg=BG_SIDEBAR,
            fg="#64748B",
            font=("Segoe UI", 8),
            justify="center",
            pady=14,
        ).pack(side="bottom")

    # =========================================================================
    # AREA KONTEN UTAMA
    # =========================================================================
    def _build_main_area(self) -> None:
        right = tk.Frame(self, bg=BG_MAIN)
        right.pack(side="left", fill="both", expand=True)

        self.status_var = tk.StringVar(value="Siap. Gunakan data pasien DUMMY untuk pengujian.")
        tk.Label(
            right,
            textvariable=self.status_var,
            bg="#E2E8F0",
            fg=COLOR_TEXT,
            font=("Segoe UI", 9),
            anchor="w",
            padx=16,
            pady=5,
        ).pack(side="bottom", fill="x")

        self.container = tk.Frame(right, bg=BG_MAIN)
        self.container.pack(fill="both", expand=True, padx=22, pady=18)

        self.pages = {
            "hide": self._build_hide_page(),
            "verify": self._build_verify_page(),
            "keys": self._build_keys_page(),
            "history": self._build_history_page(),
            "help": self._build_help_page(),
        }

    def show_page(self, name: str) -> None:
        for key, btn in self.nav_buttons.items():
            btn.config(
                bg=COLOR_PRIMARY if key == name else BG_SIDEBAR,
                fg="#FFFFFF" if key == name else "#94A3B8",
            )
        for frame in self.pages.values():
            frame.pack_forget()
        self.pages[name].pack(fill="both", expand=True)
        if name == "history":
            self._refresh_history()

    # =========================================================================
    # 1. HALAMAN HIDE (ENCODE)
    # =========================================================================
    def _build_hide_page(self) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG_MAIN)
        page.columnconfigure(0, weight=3)
        page.columnconfigure(1, weight=2)
        page.rowconfigure(1, weight=1)

        hdr = tk.Frame(page, bg=BG_MAIN)
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        tk.Label(hdr, text="Hide Data Pasien (Encode)", font=("Segoe UI", 14, "bold"), bg=BG_MAIN, fg=COLOR_TEXT).pack(anchor="w")
        tk.Label(
            hdr,
            text="Sisipkan data pasien DUMMY terenkripsi AES-256-GCM + tanda tangan Ed25519 dokter ke wilayah RONI saja.",
            font=("Segoe UI", 9),
            bg=BG_MAIN,
            fg=COLOR_MUTED,
        ).pack(anchor="w")

        # Panel Kiri: Form
        left = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=18, pady=14)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 12))

        tk.Label(left, text="Citra Medis Input (PNG):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        row_img = tk.Frame(left, bg=BG_CARD)
        row_img.pack(fill="x", pady=(3, 8))
        self.hide_img_entry = tk.Entry(row_img, font=("Segoe UI", 9), relief="solid", bd=1)
        self.hide_img_entry.pack(side="left", fill="x", expand=True, ipady=3, padx=(0, 6))
        tk.Button(row_img, text="Browse", width=8, bg="#E2E8F0", relief="flat", cursor="hand2", command=self._browse_hide_image).pack(side="left", ipady=2)
        tk.Button(row_img, text="Dummy PNG", width=10, bg="#DBEAFE", fg="#1E40AF", relief="flat", cursor="hand2", command=self._create_and_load_dummy_phantom).pack(side="left", padx=(6, 0), ipady=2)

        tk.Label(left, text="Kunci Privat Dokter (Ed25519 .pem) & Passphrase PEM:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        row_key = tk.Frame(left, bg=BG_CARD)
        row_key.pack(fill="x", pady=(3, 4))
        self.hide_privkey_entry = tk.Entry(row_key, font=("Segoe UI", 9), relief="solid", bd=1)
        self.hide_privkey_entry.pack(side="left", fill="x", expand=True, ipady=3, padx=(0, 6))
        tk.Button(row_key, text="Browse", width=8, bg="#E2E8F0", relief="flat", cursor="hand2", command=self._browse_privkey).pack(side="left", ipady=2)

        row_kpw = tk.Frame(left, bg=BG_CARD)
        row_kpw.pack(fill="x", pady=(0, 8))
        tk.Label(row_kpw, text="Passphrase PEM (opsional):", bg=BG_CARD, fg=COLOR_MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(0, 6))
        self.hide_key_pass_entry = tk.Entry(row_kpw, show="*", font=("Segoe UI", 9), relief="solid", bd=1)
        self.hide_key_pass_entry.pack(side="left", fill="x", expand=True, ipady=2)

        # Baris ID Pseudonim Pasien & ID Dokter
        row_ids = tk.Frame(left, bg=BG_CARD)
        row_ids.pack(fill="x", pady=(0, 8))
        row_ids.columnconfigure((0, 1), weight=1)

        f_pid = tk.Frame(row_ids, bg=BG_CARD)
        f_pid.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        tk.Label(f_pid, text="ID Pseudonim Pasien (Dummy):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.patient_id_entry = tk.Entry(f_pid, font=("Segoe UI", 9), relief="solid", bd=1)
        self.patient_id_entry.pack(fill="x", ipady=3, pady=(2, 0))
        self.patient_id_entry.bind("<KeyRelease>", self._update_capacity_indicator)

        f_did = tk.Frame(row_ids, bg=BG_CARD)
        f_did.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        tk.Label(f_did, text="ID Dokter:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.doctor_id_entry = tk.Entry(f_did, font=("Segoe UI", 9), relief="solid", bd=1)
        self.doctor_id_entry.pack(fill="x", ipady=3, pady=(2, 0))
        self.doctor_id_entry.bind("<KeyRelease>", self._update_capacity_indicator)

        tk.Label(left, text="Catatan Klinis Singkat (Dummy):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.notes_text = tk.Text(left, height=4, font=("Segoe UI", 9), relief="solid", bd=1)
        self.notes_text.pack(fill="x", pady=(3, 8))
        self.notes_text.bind("<KeyRelease>", self._update_capacity_indicator)

        tk.Label(left, text="Password Enkripsi (PBKDF2 600.000 iterasi):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.hide_pw_entry = tk.Entry(left, show="*", font=("Segoe UI", 9), relief="solid", bd=1)
        self.hide_pw_entry.pack(fill="x", ipady=3, pady=(3, 4))

        self.hide_show_pw = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            left,
            text="Tampilkan Password",
            variable=self.hide_show_pw,
            command=lambda: self.hide_pw_entry.config(show="" if self.hide_show_pw.get() else "*"),
        ).pack(anchor="w", pady=(0, 8))

        # Indikator Kapasitas (Byte Dibutuhkan vs Tersedia)
        self.cap_label = tk.Label(left, text="Kapasitas RONI: Pilih citra untuk melihat kapasitas", bg=BG_CARD, fg=COLOR_MUTED, font=("Segoe UI", 9, "bold"))
        self.cap_label.pack(anchor="w")
        self.cap_bar = ttk.Progressbar(left, mode="determinate", maximum=100)
        self.cap_bar.pack(fill="x", pady=(3, 12))

        btn_row = tk.Frame(left, bg=BG_CARD)
        btn_row.pack(fill="x", side="bottom")
        tk.Button(
            btn_row, text="Encode & Simpan PNG", width=19, bg=COLOR_PRIMARY, fg="#FFFFFF",
            font=("Segoe UI", 9, "bold"), relief="flat", cursor="hand2", command=self._run_encode
        ).pack(side="right", ipady=5)
        tk.Button(
            btn_row, text="Clear", width=9, bg="#E2E8F0", fg=COLOR_TEXT,
            font=("Segoe UI", 9), relief="flat", cursor="hand2", command=self._clear_hide
        ).pack(side="right", padx=8, ipady=5)

        # Panel Kanan: Pratinjau Citra & Batas ROI
        right = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=16, pady=14)
        right.grid(row=1, column=1, sticky="nsew")

        top_prev = tk.Frame(right, bg=BG_CARD)
        top_prev.pack(fill="x", pady=(0, 6))
        tk.Label(top_prev, text="Pratinjau Citra & Batas ROI", font=("Segoe UI", 10, "bold"), bg=BG_CARD, fg=COLOR_TEXT).pack(side="left")

        self.show_roi_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top_prev, text="Garis ROI", variable=self.show_roi_var, command=self._refresh_hide_preview).pack(side="right")

        self.hide_preview_lbl = tk.Label(
            right,
            text="Belum ada citra dipilih\n(Kotak hijau = area ROI terlindungi)",
            bg=BG_MAIN,
            fg=COLOR_MUTED,
            font=("Segoe UI", 9),
            relief="solid",
            bd=1,
        )
        self.hide_preview_lbl.pack(fill="both", expand=True, pady=(0, 10))

        self.hide_meta_lbl = tk.Label(
            right,
            text="File: -\nMode / Ukuran: -\nBatas ROI (15% margin): -",
            bg=BG_CARD,
            fg=COLOR_MUTED,
            font=("Segoe UI", 9),
            justify="left",
        )
        self.hide_meta_lbl.pack(anchor="w")

        return page

    # =========================================================================
    # 2. HALAMAN VERIFY (DECODE & AUTENTIKASI)
    # =========================================================================
    def _build_verify_page(self) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG_MAIN)
        page.columnconfigure(0, weight=3)
        page.columnconfigure(1, weight=2)
        page.rowconfigure(1, weight=1)

        hdr = tk.Frame(page, bg=BG_MAIN)
        hdr.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        tk.Label(hdr, text="Verify & Decode Citra Medis", font=("Segoe UI", 14, "bold"), bg=BG_MAIN, fg=COLOR_TEXT).pack(anchor="w")
        tk.Label(
            hdr,
            text="Memverifikasi dekripsi AES-256-GCM, tanda tangan Ed25519 dokter, dan keutuhan piksel ROI (SHA-256).",
            font=("Segoe UI", 9),
            bg=BG_MAIN,
            fg=COLOR_MUTED,
        ).pack(anchor="w")

        # Panel Kiri
        left = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=18, pady=14)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 12))

        tk.Label(left, text="Citra Stego untuk Diverifikasi:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        r_img = tk.Frame(left, bg=BG_CARD)
        r_img.pack(fill="x", pady=(3, 8))
        self.verify_img_entry = tk.Entry(r_img, font=("Segoe UI", 9), relief="solid", bd=1)
        self.verify_img_entry.pack(side="left", fill="x", expand=True, ipady=3, padx=(0, 6))
        tk.Button(r_img, text="Browse", width=9, bg="#E2E8F0", relief="flat", cursor="hand2", command=self._browse_verify_image).pack(side="left", ipady=2)

        tk.Label(left, text="Kunci Publik Dokter (Ed25519 .pem):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        r_pub = tk.Frame(left, bg=BG_CARD)
        r_pub.pack(fill="x", pady=(3, 8))
        self.verify_pubkey_entry = tk.Entry(r_pub, font=("Segoe UI", 9), relief="solid", bd=1)
        self.verify_pubkey_entry.pack(side="left", fill="x", expand=True, ipady=3, padx=(0, 6))
        tk.Button(r_pub, text="Browse", width=9, bg="#E2E8F0", relief="flat", cursor="hand2", command=self._browse_pubkey).pack(side="left", ipady=2)

        tk.Label(left, text="Password Dekripsi:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.verify_pw_entry = tk.Entry(left, show="*", font=("Segoe UI", 9), relief="solid", bd=1)
        self.verify_pw_entry.pack(fill="x", ipady=3, pady=(3, 4))

        self.verify_show_pw = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            left,
            text="Tampilkan Password",
            variable=self.verify_show_pw,
            command=lambda: self.verify_pw_entry.config(show="" if self.verify_show_pw.get() else "*"),
        ).pack(anchor="w", pady=(0, 8))

        # Banner Status Berwarna (Hijau / Kuning / Merah)
        self.verify_banner = tk.Label(
            left,
            text="STATUS: MENUNGGU VERIFIKASI",
            bg="#E2E8F0",
            fg=COLOR_TEXT,
            font=("Segoe UI", 11, "bold"),
            pady=8,
            relief="solid",
            bd=1,
        )
        self.verify_banner.pack(fill="x", pady=(0, 8))

        self.verify_result_text = tk.Text(left, height=9, font=("Consolas", 9), bg="#F8FAFC", relief="solid", bd=1, wrap="word")
        self.verify_result_text.pack(fill="both", expand=True, pady=(0, 10))
        self.verify_result_text.config(state="disabled")

        btn_row = tk.Frame(left, bg=BG_CARD)
        btn_row.pack(fill="x", side="bottom")
        tk.Button(
            btn_row, text="Verifikasi Citra", width=16, bg=COLOR_PRIMARY, fg="#FFFFFF",
            font=("Segoe UI", 9, "bold"), relief="flat", cursor="hand2", command=self._run_verify
        ).pack(side="right", ipady=5)
        tk.Button(
            btn_row, text="Export Laporan (.txt)", width=18, bg="#E2E8F0", fg=COLOR_TEXT,
            font=("Segoe UI", 9), relief="flat", cursor="hand2", command=self._export_report
        ).pack(side="right", padx=8, ipady=5)
        tk.Button(
            btn_row, text="Clear", width=8, bg="#E2E8F0", fg=COLOR_TEXT,
            font=("Segoe UI", 9), relief="flat", cursor="hand2", command=self._clear_verify
        ).pack(side="right", ipady=5)

        # Panel Kanan: Pratinjau Citra Stego
        right = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=16, pady=14)
        right.grid(row=1, column=1, sticky="nsew")

        tk.Label(right, text="Pratinjau Citra Stego & ROI", font=("Segoe UI", 10, "bold"), bg=BG_CARD, fg=COLOR_TEXT).pack(anchor="w", pady=(0, 6))
        self.verify_preview_lbl = tk.Label(
            right,
            text="Belum ada citra dipilih",
            bg=BG_MAIN,
            fg=COLOR_MUTED,
            font=("Segoe UI", 9),
            relief="solid",
            bd=1,
        )
        self.verify_preview_lbl.pack(fill="both", expand=True, pady=(0, 10))

        self.verify_meta_lbl = tk.Label(
            right,
            text="File: -\nFormat: -",
            bg=BG_CARD,
            fg=COLOR_MUTED,
            font=("Segoe UI", 9),
            justify="left",
        )
        self.verify_meta_lbl.pack(anchor="w")

        return page

    # =========================================================================
    # 3. HALAMAN KEYS (GENERATE KEYPAIR DOKTER ED25519)
    # =========================================================================
    def _build_keys_page(self) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG_MAIN)

        tk.Label(page, text="Manajemen Kunci Dokter (Ed25519)", font=("Segoe UI", 14, "bold"), bg=BG_MAIN, fg=COLOR_TEXT).pack(anchor="w")
        tk.Label(
            page,
            text="Bangkitkan pasangan kunci privat (untuk menandatangani saat Encode) dan kunci publik (untuk verifikasi).",
            font=("Segoe UI", 9),
            bg=BG_MAIN,
            fg=COLOR_MUTED,
        ).pack(anchor="w", pady=(0, 12))

        card = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=20, pady=18)
        card.pack(fill="x", pady=(0, 12))

        tk.Label(card, text="Nama / Prefix Kunci Dokter:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.key_prefix_entry = tk.Entry(card, font=("Segoe UI", 9), relief="solid", bd=1)
        self.key_prefix_entry.insert(0, "dr_rad01")
        self.key_prefix_entry.pack(fill="x", ipady=4, pady=(4, 10))

        tk.Label(card, text="Folder Penyimpanan Kunci PEM:", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        r_dir = tk.Frame(card, bg=BG_CARD)
        r_dir.pack(fill="x", pady=(4, 10))
        self.key_dir_entry = tk.Entry(r_dir, font=("Segoe UI", 9), relief="solid", bd=1)
        self.key_dir_entry.insert(0, KEYS_DIR)
        self.key_dir_entry.pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 8))
        tk.Button(r_dir, text="Pilih Folder", width=12, bg="#E2E8F0", relief="flat", cursor="hand2", command=self._browse_key_dir).pack(side="left", ipady=3)

        tk.Label(card, text="Passphrase Proteksi Kunci Privat PEM (Disarankan - BestAvailableEncryption):", bg=BG_CARD, fg=COLOR_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.key_passphrase_entry = tk.Entry(card, show="*", font=("Segoe UI", 9), relief="solid", bd=1)
        self.key_passphrase_entry.pack(fill="x", ipady=4, pady=(4, 4))

        self.key_show_pw = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            card,
            text="Tampilkan Passphrase (kosongkan jika tanpa enkripsi file PEM)",
            variable=self.key_show_pw,
            command=lambda: self.key_passphrase_entry.config(show="" if self.key_show_pw.get() else "*"),
        ).pack(anchor="w", pady=(0, 12))

        tk.Button(
            card,
            text="Generate Keypair Dokter (Ed25519)",
            bg=COLOR_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=18,
            pady=7,
            cursor="hand2",
            command=self._generate_keys_action,
        ).pack(anchor="w")

        self.key_status_text = tk.Text(card, height=6, font=("Consolas", 9), bg="#F8FAFC", relief="solid", bd=1)
        self.key_status_text.pack(fill="x", pady=(12, 0))
        self.key_status_text.insert("1.0", "Belum ada keypair dibuat pada sesi ini.")
        self.key_status_text.config(state="disabled")

        return page

    # =========================================================================
    # 4. HALAMAN HISTORY (LOG AUDIT TANPA DATA PASIEN & PASSWORD)
    # =========================================================================
    def _build_history_page(self) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG_MAIN)

        top = tk.Frame(page, bg=BG_MAIN)
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="Log Audit Keamanan", font=("Segoe UI", 14, "bold"), bg=BG_MAIN, fg=COLOR_TEXT).pack(side="left")
        tk.Button(top, text="Clear Log", bg="#E2E8F0", relief="flat", padx=12, cursor="hand2", command=self._clear_history).pack(side="right", ipady=3)
        tk.Button(top, text="Refresh", bg="#E2E8F0", relief="flat", padx=12, cursor="hand2", command=self._refresh_history).pack(side="right", padx=6, ipady=3)

        tk.Label(
            page,
            text="Privasi: history.json hanya mencatat metadata teknis (waktu, aksi, nama file, status, fingerprint kunci) — TANPA data pasien dan TANPA password.",
            font=("Segoe UI", 9),
            bg=BG_MAIN,
            fg=COLOR_MUTED,
        ).pack(anchor="w", pady=(0, 10))

        card = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=14, pady=14)
        card.pack(fill="both", expand=True)

        cols = ("time", "action", "file", "status", "fp", "details")
        self.history_tree = ttk.Treeview(card, columns=cols, show="headings")
        for col, title, w in [
            ("time", "Waktu (UTC)", 145),
            ("action", "Aksi", 75),
            ("file", "File Citra", 150),
            ("status", "Status", 125),
            ("fp", "PubKey FP", 115),
            ("details", "Detail", 160),
        ]:
            self.history_tree.heading(col, text=title)
            self.history_tree.column(col, width=w)
        self.history_tree.pack(fill="both", expand=True)
        return page

    # =========================================================================
    # 5. HALAMAN HELP & EVALUASI
    # =========================================================================
    def _build_help_page(self) -> tk.Frame:
        page = tk.Frame(self.container, bg=BG_MAIN)
        tk.Label(page, text="Panduan, Arsitektur & Evaluasi", font=("Segoe UI", 14, "bold"), bg=BG_MAIN, fg=COLOR_TEXT).pack(anchor="w", pady=(0, 12))

        card = tk.Frame(page, bg=BG_CARD, highlightbackground=COLOR_BORDER, highlightthickness=1, padx=22, pady=18)
        card.pack(fill="both", expand=True)

        help_body = (
            "Sistem Penyisipan Data Pasien Terenkripsi & Terautentikasi pada Citra Medis\n\n"
            "1. Tiga Properti Keamanan:\n"
            "   • Kerahasiaan: AES-256-GCM + PBKDF2-HMAC-SHA256 (600.000 iterasi, salt acak 16B) + HKDF-Expand.\n"
            "   • Integritas: SHA-256 piksel ROI (area diagnostik) + tag autentikasi AES-GCM (16B) & AAD versi.\n"
            "   • Autentikasi & Nirsangkal: Tanda tangan Ed25519 (64B) dengan pengikatan fingerprint kunci publik\n"
            "     dokter (doctor_key_fp) di dalam payload & dukungan enkripsi kunci privat PEM (BestAvailableEncryption).\n\n"
            "2. Perlindungan ROI / RONI (Margin 15%):\n"
            "   • Piksel ROI di tengah citra TIDAK PERNAH dimodifikasi (identik 100%).\n"
            "   • Salt 16B di posisi awal RONI; sisa frame disisipkan acak dengan CSPRNG ChaCha20 dari stego_key.\n\n"
            "3. Keterbatasan Sistem (Jujur) & Pengembangan Lanjutan:\n"
            "   • Steganalisis: uji chi-square bukan bukti 'tidak terdeteksi'; RS/SPA Analysis tetap bisa mendeteksi LSB.\n"
            "   • Distribusi kunci simetris: pengirim & penerima harus berbagi password (solusi lanjutan: hibrida X25519).\n"
            "   • Tanpa perlindungan replay: timestamp diisi sisi pengirim (belum menggunakan TSA / server nonce).\n"
            "   • Kompresi lossy JPEG merusak bit LSB; standar medis klinis nyata adalah DICOM (bukan 8-bit PNG)."
        )
        tk.Label(card, text=help_body, bg=BG_CARD, fg=COLOR_TEXT, justify="left", wraplength=700, font=("Segoe UI", 10)).pack(anchor="nw")

        eval_box = tk.Frame(card, bg=BG_CARD)
        eval_box.pack(fill="x", pady=(16, 0))
        tk.Button(
            eval_box,
            text="Jalankan Evaluasi (PSNR, SSIM, Chi-Square & Grafik)",
            bg=COLOR_PRIMARY,
            fg="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=6,
            cursor="hand2",
            command=self._run_evaluation_from_gui,
        ).pack(side="left")

        return page

    # =========================================================================
    # EVENT HANDLERS
    # =========================================================================
    def _browse_hide_image(self) -> None:
        path = filedialog.askopenfilename(title="Pilih Citra Medis PNG", filetypes=[("PNG/Lossless Image", "*.png *.bmp *.tif *.tiff"), ("All Files", "*.*")])
        if not path:
            return
        ok, msg = validate_cover_image_path(path)
        if not ok:
            messagebox.showerror("Citra Tidak Valid", msg)
            return
        self.hide_img_entry.delete(0, "end")
        self.hide_img_entry.insert(0, path)
        self._refresh_hide_preview()

    def _create_and_load_dummy_phantom(self) -> None:
        dummy_path = os.path.join(ASSETS_DIR, "dummy_thorax_512.png")
        create_dummy_medical_phantom(dummy_path, width=512, height=512)
        self.hide_img_entry.delete(0, "end")
        self.hide_img_entry.insert(0, dummy_path)
        self._refresh_hide_preview()
        self.status_var.set("Citra phantom medis dummy 512x512 siap digunakan.")

    def _refresh_hide_preview(self) -> None:
        path = self.hide_img_entry.get().strip()
        if not path or not os.path.isfile(path):
            return
        try:
            self.hide_preview_photo = render_preview_with_roi(path, show_roi_overlay=self.show_roi_var.get())
            self.hide_preview_lbl.config(image=self.hide_preview_photo, text="")
            with Image.open(path) as raw:
                norm = normalize_image(raw)
                arr = np.asarray(norm)
                w, h = norm.size
                y0, y1, x0, x1 = get_roi_bounds(h, w, RONI_MARGIN_RATIO)
                self.hide_max_capacity_bytes = get_max_ciphertext_bytes(arr.shape)
                self.hide_meta_lbl.config(
                    text=(
                        f"File: {os.path.basename(path)}\n"
                        f"Mode / Ukuran: {norm.mode} ({w} x {h} px)\n"
                        f"Batas ROI: x=[{x0}..{x1}], y=[{y0}..{y1}]"
                    )
                )
            self._update_capacity_indicator()
        except Exception as exc:
            messagebox.showerror("Gagal Memuat Pratinjau", str(exc))

    def _update_capacity_indicator(self, _event=None) -> None:
        if self.hide_max_capacity_bytes <= 0:
            return
        req = estimate_required_ciphertext_bytes(
            patient_id=self.patient_id_entry.get() or "PSN",
            notes=self.notes_text.get("1.0", "end-1c"),
            doctor_id=self.doctor_id_entry.get() or "DR",
        )
        pct = min(100.0, (req / self.hide_max_capacity_bytes) * 100.0)
        self.cap_bar["value"] = pct
        over = req > self.hide_max_capacity_bytes
        color = "#DC2626" if over else "#166534"
        status_txt = "MELEBIHI KAPASITAS!" if over else f"{pct:.2f}% terpakai"
        self.cap_label.config(
            text=f"Kapasitas RONI: Dibutuhkan {req:,} B / Tersedia {self.hide_max_capacity_bytes:,} B ({status_txt})",
            fg=color,
        )

    def _browse_privkey(self) -> None:
        path = filedialog.askopenfilename(initialdir=KEYS_DIR, title="Pilih Kunci Privat Ed25519", filetypes=[("PEM Key", "*.pem")])
        if path:
            self.hide_privkey_entry.delete(0, "end")
            self.hide_privkey_entry.insert(0, path)

    def _browse_pubkey(self) -> None:
        path = filedialog.askopenfilename(initialdir=KEYS_DIR, title="Pilih Kunci Publik Ed25519", filetypes=[("PEM Key", "*.pem")])
        if path:
            self.verify_pubkey_entry.delete(0, "end")
            self.verify_pubkey_entry.insert(0, path)

    def _browse_verify_image(self) -> None:
        path = filedialog.askopenfilename(title="Pilih Citra Medis untuk Diverifikasi", filetypes=[("Images", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff"), ("All Files", "*.*")])
        if not path:
            return
        self.verify_img_entry.delete(0, "end")
        self.verify_img_entry.insert(0, path)
        try:
            self.verify_preview_photo = render_preview_with_roi(path, show_roi_overlay=True)
            self.verify_preview_lbl.config(image=self.verify_preview_photo, text="")
            with Image.open(path) as raw:
                self.verify_meta_lbl.config(text=f"File: {os.path.basename(path)}\nFormat: {raw.format} | Ukuran: {raw.size[0]}x{raw.size[1]} px")
        except Exception:
            self.verify_preview_lbl.config(image="", text="Pratinjau tidak tersedia")

    def _run_encode(self) -> None:
        img_path = self.hide_img_entry.get().strip()
        priv_path = self.hide_privkey_entry.get().strip()
        pid = self.patient_id_entry.get().strip()
        did = self.doctor_id_entry.get().strip()
        notes = self.notes_text.get("1.0", "end-1c").strip()
        pw = self.hide_pw_entry.get()

        if not img_path or not priv_path or not pid or not did or not pw:
            messagebox.showwarning("Input Belum Lengkap", "Lengkapi citra PNG, kunci privat dokter, ID pasien dummy, ID dokter, dan password.")
            return

        default_out = os.path.splitext(os.path.basename(img_path))[0] + "_stego.png"
        out_path = filedialog.asksaveasfilename(
            initialdir=OUTPUTS_DIR,
            initialfile=default_out,
            defaultextension=".png",
            filetypes=[("PNG Lossless Image", "*.png")],
        )
        if not out_path:
            return

        try:
            key_pass = self.hide_key_pass_entry.get() or None
            res = encode_medical_image(
                input_image_path=img_path,
                output_image_path=out_path,
                patient_id=pid,
                notes=notes,
                doctor_id=did,
                password=pw,
                private_key_path=priv_path,
                private_key_passphrase=key_pass,
            )
            self.status_var.set(f"Encode berhasil -> {os.path.basename(out_path)}")
            messagebox.showinfo(
                "Encode Berhasil",
                f"Data pasien dummy berhasil dienkripsi, ditandatangani, dan disisipkan ke RONI!\n\n"
                f"Output PNG : {out_path}\n"
                f"Payload    : {res['ciphertext_bytes']:,} / {res['max_capacity_bytes']:,} byte\n"
                f"SHA-256 ROI: {res['roi_hash'][:32]}...\n"
                f"Area ROI 100% tidak disentuh.",
            )
        except CapacityError as exc:
            messagebox.showerror("Kapasitas RONI Tidak Mencukupi", str(exc))
        except Exception as exc:
            messagebox.showerror("Gagal Encode", str(exc))

    def _run_verify(self) -> None:
        img_path = self.verify_img_entry.get().strip()
        pub_path = self.verify_pubkey_entry.get().strip()
        pw = self.verify_pw_entry.get()

        if not img_path or not pub_path:
            messagebox.showwarning("Input Belum Lengkap", "Pilih citra dan file kunci publik dokter terlebih dahulu.")
            return

        res = verify_medical_image(img_path, password=pw, public_key_path=pub_path)
        self.last_verify_result = res

        status = res["status"]
        bg_c, fg_c = STATUS_COLORS.get(status, ("#FEE2E2", "#991B1B"))
        self.verify_banner.config(text=f"STATUS VERIFIKASI: {status}", bg=bg_c, fg=fg_c)

        rec = res.get("record") or {}
        lines = [
            f"Status       : {status}",
            f"Keterangan   : {res['reason']}",
            f"PubKey FP    : {res['public_key_fp']}",
            f"AES-256-GCM  : {'BERHASIL' if res['decryption_ok'] else 'GAGAL'}",
            f"Ed25519 Sign : {'VALID' if res['signature_valid'] else 'TIDAK VALID'}",
            "-" * 52,
            f"ID Pasien    : {rec.get('patient_id', '-')}",
            f"ID Dokter    : {rec.get('doctor_id', '-')}",
            f"Timestamp    : {rec.get('timestamp', '-')}",
            f"Catatan      : {rec.get('notes', '-')}",
            "-" * 52,
            f"ROI Tersimpan: {res['roi_hash_stored'] or '-'}",
            f"ROI Aktual   : {res['roi_hash_actual'] or '-'}",
        ]
        self.verify_result_text.config(state="normal")
        self.verify_result_text.delete("1.0", "end")
        self.verify_result_text.insert("1.0", "\n".join(lines))
        self.verify_result_text.config(state="disabled")
        self.status_var.set(f"Verifikasi selesai: {status}")

    def _export_report(self) -> None:
        if not self.last_verify_result:
            messagebox.showwarning("Belum Ada Hasil", "Lakukan verifikasi citra terlebih dahulu sebelum mengekspor laporan.")
            return
        save_path = filedialog.asksaveasfilename(
            initialdir=OUTPUTS_DIR,
            initialfile="laporan_verifikasi.txt",
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt")],
        )
        if not save_path:
            return
        export_verification_report(self.last_verify_result, save_path)
        self.status_var.set(f"Laporan verifikasi disimpan ke {os.path.basename(save_path)}")
        messagebox.showinfo("Export Berhasil", f"Laporan verifikasi tersimpan di:\n{save_path}")

    def _browse_key_dir(self) -> None:
        folder = filedialog.askdirectory(initialdir=KEYS_DIR)
        if folder:
            self.key_dir_entry.delete(0, "end")
            self.key_dir_entry.insert(0, folder)

    def _generate_keys_action(self) -> None:
        prefix = self.key_prefix_entry.get().strip() or "doctor"
        out_dir = self.key_dir_entry.get().strip() or KEYS_DIR
        passphrase = self.key_passphrase_entry.get() or None
        priv_path = os.path.join(out_dir, f"{prefix}_private.pem")
        pub_path = os.path.join(out_dir, f"{prefix}_public.pem")

        priv, pub = generate_doctor_keypair()
        save_private_key_pem(priv, priv_path, passphrase=passphrase)
        save_public_key_pem(pub, pub_path)
        fp = get_public_key_fingerprint(pub)
        enc_label = "Terenkripsi Passphrase (BestAvailableEncryption)" if passphrase else "Tanpa Passphrase"
        add_audit_log("KEYGEN", f"{prefix}_*.pem", "BERHASIL", fp, f"Ed25519 ({enc_label})")

        # Otomatis isi ke field Hide dan Verify agar pengguna langsung siap uji coba
        self.hide_privkey_entry.delete(0, "end")
        self.hide_privkey_entry.insert(0, priv_path)
        self.hide_key_pass_entry.delete(0, "end")
        if passphrase:
            self.hide_key_pass_entry.insert(0, passphrase)
        self.verify_pubkey_entry.delete(0, "end")
        self.verify_pubkey_entry.insert(0, pub_path)

        msg = (
            f"Keypair Ed25519 berhasil dibuat! ({enc_label})\n"
            f"Private Key : {priv_path}\n"
            f"Public Key  : {pub_path}\n"
            f"Fingerprint : {fp}\n"
            f"(Path kunci telah diisikan otomatis ke halaman Hide & Verify)"
        )
        self.key_status_text.config(state="normal")
        self.key_status_text.delete("1.0", "end")
        self.key_status_text.insert("1.0", msg)
        self.key_status_text.config(state="disabled")
        self.status_var.set(f"Keypair Ed25519 dibuat (FP: {fp}).")

    def _run_evaluation_from_gui(self) -> None:
        self.status_var.set("Menjalankan evaluasi PSNR, SSIM, kapasitas & chi-square...")
        self.update_idletasks()
        try:
            res = run_full_evaluation(OUTPUTS_DIR)
            self.status_var.set("Evaluasi selesai! Grafik tersimpan di folder outputs/.")
            messagebox.showinfo(
                "Evaluasi Selesai",
                "3 grafik evaluasi resolusi tinggi (300 DPI) berhasil dibuat:\n\n"
                + "\n".join(f"• {p}" for p in res["charts"].values()),
            )
        except Exception as exc:
            messagebox.showerror("Evaluasi Gagal", str(exc))

    def _clear_hide(self) -> None:
        self.hide_img_entry.delete(0, "end")
        self.hide_key_pass_entry.delete(0, "end")
        self.patient_id_entry.delete(0, "end")
        self.doctor_id_entry.delete(0, "end")
        self.notes_text.delete("1.0", "end")
        self.hide_pw_entry.delete(0, "end")
        self.hide_preview_lbl.config(image="", text="Belum ada citra dipilih")
        self.hide_meta_lbl.config(text="File: -\nMode / Ukuran: -\nBatas ROI (15% margin): -")
        self.hide_max_capacity_bytes = 0
        self.cap_bar["value"] = 0
        self.cap_label.config(text="Kapasitas RONI: Pilih citra untuk melihat kapasitas", fg=COLOR_MUTED)

    def _clear_verify(self) -> None:
        self.verify_img_entry.delete(0, "end")
        self.verify_pw_entry.delete(0, "end")
        self.verify_preview_lbl.config(image="", text="Belum ada citra dipilih")
        self.verify_meta_lbl.config(text="File: -\nFormat: -")
        self.verify_banner.config(text="STATUS: MENUNGGU VERIFIKASI", bg="#E2E8F0", fg=COLOR_TEXT)
        self.verify_result_text.config(state="normal")
        self.verify_result_text.delete("1.0", "end")
        self.verify_result_text.config(state="disabled")
        self.last_verify_result = None

    def _refresh_history(self) -> None:
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        for row in load_audit_log():
            self.history_tree.insert(
                "",
                "end",
                values=(
                    row.get("timestamp", "-"),
                    row.get("action", "-"),
                    row.get("image_file", "-"),
                    row.get("status", "-"),
                    row.get("doctor_key_fp", "-"),
                    row.get("details", ""),
                ),
            )

    def _clear_history(self) -> None:
        if messagebox.askyesno("Konfirmasi", "Hapus seluruh log audit?"):
            clear_audit_log()
            self._refresh_history()


if __name__ == "__main__":
    app = MedicalStegoApp()
    app.mainloop()
