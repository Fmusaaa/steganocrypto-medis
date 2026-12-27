"""
roi.py - Modul pembagian wilayah ROI/RONI dan perhitungan hash integritas ROI.

Konsep utama pada citra medis:
- ROI (Region of Interest): persegi panjang di bagian tengah citra yang memuat
  area diagnostik utama (misalnya organ/paru pada rontgen). Piksel di ROI
  TIDAK BOLEH dimodifikasi sama sekali agar tidak mengganggu diagnosis dokter.
- RONI (Region of Non-Interest): area tepi (margin) di sekeliling ROI. Seluruh
  data terenkripsi hanya boleh disisipkan pada LSB piksel di wilayah RONI.
"""

import hashlib
from typing import Tuple
import numpy as np
from PIL import Image

# =============================================================================
# KONSTANTA PEMBAGIAN ROI/RONI
# =============================================================================
# KENAPA aturan margin ditetapkan sebagai konstanta tetap (15% tiap sisi)?
# Karena saat proses decode/verifikasi, penerima hanya menerima citra PNG
# tanpa header koordinat tambahan. Jika aturan pembagian ROI/RONI bersifat
# deterministik berdasarkan konstanta ini, sisi decode dapat menghitung ulang
# posisi persis ROI dan RONI hanya dari dimensi (tinggi x lebar) citra.
# Selain itu, tidak adanya header koordinat juga mengurangi jejak steganalisis.
RONI_MARGIN_RATIO: float = 0.15


class ROIError(ValueError):
    """Exception ketika citra tidak valid untuk pembagian ROI/RONI."""


def normalize_image(image: Image.Image) -> Image.Image:
    """
    Menyeragamkan citra ke format 8-bit Grayscale ('L') atau 8-bit RGB ('RGB').

    KENAPA perlu dinormalisasi sebelum diproses?
    - Citra medis bisa datang dalam berbagai mode: RGBA (punya kanal transparansi),
      palette ('P'), 16-bit grayscale ('I;16'), atau grayscale dengan alpha ('LA').
    - Operasi LSB kita bekerja pada integer 8-bit (0..255).
    - Kita mempertahankan grayscale ('L', 1 kanal) jika sumbernya memang grayscale
      supaya citra rontgen tidak dipaksa menjadi RGB 3 kanal (yang akan membesarkan
      file 3x dan bisa memunculkan anomali R!=G!=B yang mudah dideteksi steganalisis).
    - Jika citra sumber memang berwarna, kita konversi ke 'RGB' (3 kanal, tanpa alpha).
    """
    if image.mode in ("L", "1", "I", "F", "LA", "I;16", "I;16B", "I;16L"):
        if image.mode == "L":
            return image.copy()
        # Khusus 16-bit ('I;16'), PIL .convert('L') bisa memotong nilai >255,
        # jadi kita skalakan ke 0..255 terlebih dahulu secara aman.
        arr = np.asarray(image)
        if arr.dtype != np.uint8:
            arr_min, arr_max = float(arr.min()), float(arr.max())
            if arr_max > arr_min:
                scaled = ((arr.astype(np.float64) - arr_min) / (arr_max - arr_min) * 255.0).astype(np.uint8)
            else:
                scaled = np.zeros(arr.shape, dtype=np.uint8)
            return Image.fromarray(scaled, mode="L")
        return image.convert("L")

    if image.mode == "RGB":
        return image.copy()

    return image.convert("RGB")


def get_roi_bounds(
    height: int,
    width: int,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> Tuple[int, int, int, int]:
    """
    Menghitung batas persegi panjang ROI: (y_start, y_end, x_start, x_end).
    Area ROI adalah piksel pada [y_start:y_end, x_start:x_end].

    KENAPA ada validasi ukuran minimum?
    Jika gambar terlalu kecil (misalnya 4x4 piksel), margin 15% akan dibulatkan
    menjadi 0 piksel sehingga tidak ada wilayah RONI untuk menyisipkan data,
    atau sebaliknya ROI menjadi kosong. Validasi ini mencegah bug senyap.
    """
    if not (0.0 < margin_ratio < 0.5):
        raise ROIError("margin_ratio harus berada di antara 0 dan 0.5.")
    if height < 16 or width < 16:
        raise ROIError(f"Ukuran citra terlalu kecil ({width}x{height}). Minimal 16x16 piksel.")

    margin_y = max(1, int(round(height * margin_ratio)))
    margin_x = max(1, int(round(width * margin_ratio)))

    y_start = margin_y
    y_end = height - margin_y
    x_start = margin_x
    x_end = width - margin_x

    if y_end <= y_start or x_end <= x_start:
        raise ROIError("Area ROI kosong karena rasio margin terlalu besar untuk dimensi citra.")

    return y_start, y_end, x_start, x_end


def create_roni_mask(
    height: int,
    width: int,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> np.ndarray:
    """
    Membuat mask boolean 2D berukuran (height, width):
    - True  = piksel RONI (BOLEH disisipi bit LSB)
    - False = piksel ROI  (DILARANG disentuh)

    KENAPA menggunakan numpy boolean mask?
    Pengindeksan dengan mask numpy berjalan di level C (sangat cepat untuk citra
    medis beresolusi tinggi seperti 1024x1024 atau 2048x2048) dan menjamin secara
    matematis bahwa piksel ROI tidak pernah masuk daftar target penyisipan.
    """
    y_start, y_end, x_start, x_end = get_roi_bounds(height, width, margin_ratio)
    mask = np.ones((height, width), dtype=bool)
    mask[y_start:y_end, x_start:x_end] = False
    return mask


def extract_roi_pixels(
    img_array: np.ndarray,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> np.ndarray:
    """
    Mengambil potongan array piksel pada area ROI.
    Mendukung citra 2D grayscale (H, W) maupun 3D RGB (H, W, 3).
    """
    if img_array.ndim not in (2, 3):
        raise ROIError(f"Dimensi array citra harus 2D (L) atau 3D (RGB), diterima {img_array.ndim}D.")
    height, width = img_array.shape[:2]
    y_start, y_end, x_start, x_end = get_roi_bounds(height, width, margin_ratio)
    return img_array[y_start:y_end, x_start:x_end]


def compute_roi_hash(
    image_or_array: Image.Image | np.ndarray,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> str:
    """
    Menghitung hash SHA-256 (hexadecimal 64 karakter) dari piksel ROI.

    KENAPA kita ikut memasukkan metadata shape dan dtype sebelum byte piksel ROI?
    Tanpa metadata dimensi, dua array ROI berbeda bentuk (misal 100x200 vs 200x100)
    yang kebetulan punya urutan byte sama bisa menghasilkan hash identik.
    Dengan mengikat dimensi dan tipe data ke dalam SHA-256, perubahan sekecil
    1 piksel atau perubahan ukuran citra pasti mengubah nilai hash.
    """
    if isinstance(image_or_array, Image.Image):
        norm_img = normalize_image(image_or_array)
        img_array = np.asarray(norm_img, dtype=np.uint8)
    else:
        img_array = np.asarray(image_or_array, dtype=np.uint8)

    roi_pixels = np.ascontiguousarray(extract_roi_pixels(img_array, margin_ratio))

    hasher = hashlib.sha256()
    # Ikat shape dan dtype ROI ke hash agar tidak ambigu terhadap dimensi
    shape_meta = f"{roi_pixels.shape}|{roi_pixels.dtype}|".encode("ascii")
    hasher.update(shape_meta)
    hasher.update(roi_pixels.tobytes())
    return hasher.hexdigest()

