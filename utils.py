"""
utils.py - Modul utilitas validasi citra, pembuat citra phantom medis dummy,
ekspor laporan verifikasi, dan log audit (history.json).

ATURAN PRIVASI LOG AUDIT:
File `assets/history.json` HANYA boleh mencatat metadata teknis (waktu, aksi,
nama file, status verifikasi, fingerprint kunci publik). Data pasien (ID, catatan)
dan password DILARANG keras ditulis ke log audit.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from PIL import Image

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.join(BASE_DIR, "assets")
KEYS_DIR = os.path.join(BASE_DIR, "keys")
OUTPUTS_DIR = os.path.join(BASE_DIR, "outputs")
HISTORY_FILE = os.path.join(ASSETS_DIR, "history.json")

LOSSLESS_EXTENSIONS = {".png", ".bmp", ".tif", ".tiff"}
LOSSY_EXTENSIONS = {".jpg", ".jpeg", ".webp"}


def ensure_project_dirs() -> None:
    """Memastikan direktori kerja (assets, keys, outputs) tersedia."""
    os.makedirs(ASSETS_DIR, exist_ok=True)
    os.makedirs(KEYS_DIR, exist_ok=True)
    os.makedirs(OUTPUTS_DIR, exist_ok=True)


def validate_cover_image_path(file_path: str) -> Tuple[bool, str]:
    """
    Memvalidasi citra input untuk proses ENCODE.
    Wajib citra lossless (diutamakan PNG) agar representasi piksel bersih dan
    tidak membawa artefak kompresi lossy.
    """
    if not file_path or not os.path.isfile(file_path):
        return False, "File citra tidak ditemukan."

    ext = os.path.splitext(file_path)[1].lower()
    if ext in LOSSY_EXTENSIONS:
        return False, (
            f"Format '{ext}' adalah format lossy. Untuk citra medis steganografi, "
            "gunakan citra berformat PNG (lossless)."
        )
    if ext not in LOSSLESS_EXTENSIONS:
        return False, f"Format '{ext}' tidak didukung. Gunakan file citra PNG."

    try:
        with Image.open(file_path) as img:
            img.verify()
    except Exception as exc:
        return False, f"File citra rusak atau tidak dapat dibaca: {exc}"

    return True, "OK"


def inspect_verify_image_path(file_path: str) -> Tuple[bool, bool, str]:
    """
    Memvalidasi citra input untuk proses DECODE / VERIFIKASI.
    Mengembalikan tuple: (is_readable, is_jpeg_lossy, message).

    KENAPA JPEG dideteksi secara eksplisit saat verifikasi?
    Agar jika pengguna tidak sengaja mengunggah citra yang pernah dikonversi ke
    JPEG (misalnya lewat aplikasi chat), sistem langsung memberi pesan yang jelas
    bahwa kompresi lossy JPEG merusak bit LSB.
    """
    if not file_path or not os.path.isfile(file_path):
        return False, False, "File citra tidak ditemukan."

    ext = os.path.splitext(file_path)[1].lower()
    try:
        with Image.open(file_path) as img:
            fmt = (img.format or "").upper()
            img.verify()
    except Exception as exc:
        return False, False, f"File citra rusak atau bukan gambar yang valid: {exc}"

    if fmt == "JPEG" or ext in (".jpg", ".jpeg"):
        return (
            True,
            True,
            "Citra berformat JPEG (kompresi lossy). Kompresi JPEG menghancurkan bit LSB di RONI "
            "sehingga data tidak dapat diekstrak; citra stego wajib tetap berformat PNG (lossless).",
        )

    return True, False, "OK"


def create_dummy_medical_phantom(
    output_path: str,
    width: int = 512,
    height: int = 512,
    seed: int = 42,
) -> str:
    """
    Membuat citra phantom rontgen thorax sintetis (8-bit Grayscale PNG) 100% DUMMY.

    KENAPA membuat phantom sintetis?
    Sesuai etika privasi medis, kita tidak boleh menggunakan data/citra pasien asli.
    Citra phantom ini meniru karakteristik citra rontgen (latar gelap di tepi RONI,
    area toraks/paru bergradien di tengah ROI, dan noise sensor ringan) untuk pengujian
    dan evaluasi objektif.
    """
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:height, 0:width]
    yn = (yy - height / 2.0) / (height / 2.0)
    xn = (xx - width / 2.0) / (width / 2.0)

    # Latar gelap dengan sedikit gradien alami
    img = 25.0 + 18.0 * np.exp(-(xn**2 + yn**2) * 1.4)

    # Siluet rongga dada (toraks) terang
    thorax = np.exp(-((xn / 0.72) ** 2 + (yn / 0.80) ** 2) * 2.2) * 145.0
    img += thorax

    # Dua area paru-paru lebih gelap di kiri & kanan ROI
    left_lung = np.exp(-(((xn + 0.24) / 0.22) ** 2 + ((yn + 0.04) / 0.45) ** 2) * 2.5) * 95.0
    right_lung = np.exp(-(((xn - 0.24) / 0.22) ** 2 + ((yn + 0.04) / 0.45) ** 2) * 2.5) * 95.0
    img -= (left_lung + right_lung)

    # Kolom tulang belakang terang di tengah
    spine = np.exp(-((xn / 0.07) ** 2 + (yn / 0.78) ** 2) * 2.0) * 85.0
    img += spine

    # Garis lengkung mirip tulang rusuk di area toraks
    ribs = (np.sin(yn * 26.0 + xn**2 * 3.0) * 0.5 + 0.5) * 18.0 * (thorax / 145.0)
    img += ribs

    # Noise sensor rontgen ringan di seluruh citra (termasuk RONI agar realistis)
    noise = rng.normal(0.0, 4.5, size=(height, width))
    img = np.clip(img + noise, 0, 255).astype(np.uint8)

    pil_img = Image.fromarray(img, mode="L")
    pil_img.save(output_path, format="PNG")
    return output_path


def load_audit_log() -> List[Dict[str, Any]]:
    """Membaca daftar log audit dari `assets/history.json`."""
    ensure_project_dirs()
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def add_audit_log(
    action: str,
    image_file: str,
    status: str,
    doctor_key_fp: str = "-",
    details: str = "",
) -> Dict[str, Any]:
    """
    Menambahkan entri log audit ke `assets/history.json`.

    KENAPA tidak ada parameter `patient_id`, `notes`, atau `password` di sini?
    Dengan membatasi tanda tangan fungsi sejak awal, kode tidak mungkin secara
    tidak sengaja membocorkan data pasien atau password ke file log di disk.
    """
    ensure_project_dirs()
    logs = load_audit_log()
    entry = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "action": action,
        "image_file": os.path.basename(image_file) if image_file else "-",
        "status": status,
        "doctor_key_fp": doctor_key_fp or "-",
        "details": details,
    }
    logs.insert(0, entry)
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(logs[:100], f, indent=2, ensure_ascii=False)
    return entry


def clear_audit_log() -> None:
    """Menghapus seluruh entri log audit."""
    ensure_project_dirs()
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump([], f)


def export_verification_report(result: Dict[str, Any], output_path: str) -> str:
    """
    Mengekspor laporan hasil verifikasi citra medis ke file teks (.txt)
    agar mudah dilampirkan untuk dokumentasi atau pemeriksaan klinis.
    """
    if not output_path.lower().endswith(".txt"):
        output_path += ".txt"
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    rec = result.get("record") or {}
    lines = [
        "================================================================",
        "   LAPORAN VERIFIKASI CITRA MEDIS - STEGANOCRYPTO MEDIS",
        "================================================================",
        f"Waktu Pemeriksaan   : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"File Citra          : {result.get('image_file', '-')}",
        f"Status Verifikasi   : {result.get('status', '-')}",
        f"Keterangan          : {result.get('reason', '-')}",
        f"Fingerprint PubKey  : {result.get('public_key_fp', '-')}",
        "----------------------------------------------------------------",
        "DATA PASIEN (DUMMY) & INTEGRITAS:",
        f"  ID Pseudonim      : {rec.get('patient_id', '-')}",
        f"  ID Dokter         : {rec.get('doctor_id', '-')}",
        f"  Timestamp Encode  : {rec.get('timestamp', '-')}",
        f"  Catatan Singkat   : {rec.get('notes', '-')}",
        "----------------------------------------------------------------",
        "PEMERIKSAAN KRIPTOGRAFI:",
        f"  Dekripsi AES-GCM  : {'BERHASIL' if result.get('decryption_ok') else 'GAGAL'}",
        f"  Tanda Tangan Ed25519 : {'VALID' if result.get('signature_valid') else 'TIDAK VALID'}",
        f"  Hash ROI Tersimpan: {result.get('roi_hash_stored') or '-'}",
        f"  Hash ROI Aktual   : {result.get('roi_hash_actual') or '-'}",
        "================================================================",
    ]
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return output_path
