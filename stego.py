"""
stego.py - Modul Steganografi LSB pada wilayah RONI dengan urutan piksel acak (PRNG).

Format frame biner yang disisipkan ke RONI (TANPA header tetap seperti 'STEG'):
  [ salt (16 B) ] | [ nonce (12 B) ] | [ ct_len (4 B, uint32 BE) ] | [ ciphertext+tag (ct_len B) ]

Aturan penempatan bit di RONI:
1. 128 bit pertama (16 byte salt) ditulis BERURUTAN di 128 slot bit awal RONI.
2. Sisa frame (nonce + ct_len + ciphertext+tag) disisipkan secara ACAK di sisa
   slot bit RONI menggunakan PRNG yang di-seed dari kunci turunan kedua (stego_key).
"""

import struct
from typing import Tuple
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from roi import RONI_MARGIN_RATIO, create_roni_mask, normalize_image

# Nonce tetap 16 byte untuk ChaCha20 CSPRNG permutasi RONI.
# KENAPA nonce tetap di sini AMAN?
# Karena `stego_key` (32 byte) selalu diturunkan dari `salt` acak 16 byte yang BARU
# untuk setiap citra. Artinya pasangan (stego_key, nonce) tidak pernah dipakai ulang.
_CHACHA20_PERM_NONCE: bytes = b"RONI-PERM-V1\x00\x00\x00\x00"

# Ukuran field frame biner (dalam byte)
SALT_LEN: int = 16          # 128 bit - ditulis di posisi tetap di awal RONI
NONCE_LEN: int = 12         # 96 bit - standar nonce AES-GCM
CT_LEN_SIZE: int = 4        # 32 bit unsigned int big-endian
MIN_GCM_TAG_LEN: int = 16   # AES-GCM selalu menambahkan tag autentikasi 16 byte

SALT_BITS: int = SALT_LEN * 8
BODY_HEADER_BYTES: int = NONCE_LEN + CT_LEN_SIZE  # 16 byte (nonce + ct_len)
BODY_HEADER_BITS: int = BODY_HEADER_BYTES * 8     # 128 bit
FIXED_OVERHEAD_BYTES: int = SALT_LEN + BODY_HEADER_BYTES  # 32 byte total metadata frame


class StegoError(Exception):
    """Exception dasar untuk kesalahan operasi steganografi."""


class CapacityError(StegoError):
    """Exception ketika ukuran data melebihi kapasitas bit di wilayah RONI."""


class StegoExtractionError(StegoError):
    """
    Exception ketika ekstraksi gagal, misalnya panjang ciphertext tidak masuk akal
    (tanda bahwa citra bukan hasil stego, password salah, terkompresi JPEG, atau dimanipulasi).
    """


def get_roni_flat_indices(
    img_shape: Tuple[int, ...],
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> np.ndarray:
    """
    Mengembalikan array indeks 1D (pada array piksel yang diratakan) untuk seluruh
    kanal piksel yang berada di wilayah RONI.

    KENAPA diubah ke indeks 1D?
    Supaya logika penyisipan bit identik dan bersih baik untuk citra 2D grayscale
    (1 kanal per piksel) maupun 3D RGB (3 kanal per piksel), tanpa cabang if-else rumit.
    """
    height, width = img_shape[:2]
    roni_mask_2d = create_roni_mask(height, width, margin_ratio)

    if len(img_shape) == 2:
        full_mask = roni_mask_2d
    elif len(img_shape) == 3:
        channels = img_shape[2]
        # Perluas mask 2D ke seluruh kanal warna (R, G, B) pada setiap piksel RONI
        full_mask = np.repeat(roni_mask_2d[:, :, np.newaxis], channels, axis=2)
    else:
        raise StegoError(f"Bentuk array citra tidak didukung: {img_shape}")

    return np.flatnonzero(full_mask.reshape(-1))


def get_roni_bit_capacity(
    img_shape: Tuple[int, ...],
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> int:
    """Menghitung total kapasitas bit yang tersedia di wilayah RONI."""
    return int(len(get_roni_flat_indices(img_shape, margin_ratio)))


def get_max_ciphertext_bytes(
    img_shape: Tuple[int, ...],
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> int:
    """
    Menghitung kapasitas maksimal (dalam byte) untuk field ciphertext+tag
    setelah dikurangi ruang salt (16B), nonce (12B), dan ct_len (4B).
    """
    total_bytes = get_roni_bit_capacity(img_shape, margin_ratio) // 8
    return max(0, total_bytes - FIXED_OVERHEAD_BYTES)


def generate_roni_permutation(num_slots: int, stego_key: bytes) -> np.ndarray:
    """
    Membangkitkan permutasi acak deterministik sepanjang `num_slots` menggunakan
    CSPRNG berbasis stream cipher **ChaCha20** yang dikunci dengan `stego_key` (32 byte).

    KENAPA menggunakan ChaCha20 CSPRNG, BUKAN PCG64 / Mersenne Twister (`np.random`)?
    1. PCG64 adalah PRNG statistik (tidak aman secara kriptografi): jika sebagian
       state/urutannya diketahui, posisi piksel berikutnya dapat diprediksi.
    2. ChaCha20 dari library standar `cryptography` menghasilkan keystream yang secara
       komputasional tidak dapat dibedakan dari acak sejati tanpa mengetahui `stego_key`.
    3. Setiap slot RONI diberi kunci acak 64-bit dari keystream ChaCha20 lalu diurutkan
       dengan `argsort(kind='mergesort')` (stabil dan 100% deterministik lintas platform).
    """
    if not stego_key or len(stego_key) != 32:
        raise StegoError("stego_key harus tepat 32 byte (256-bit) untuk ChaCha20 CSPRNG.")
    if num_slots <= 0:
        return np.array([], dtype=np.int64)

    encryptor = Cipher(algorithms.ChaCha20(stego_key, _CHACHA20_PERM_NONCE), mode=None).encryptor()
    keystream = encryptor.update(bytes(num_slots * 8)) + encryptor.finalize()
    random_scores = np.frombuffer(keystream, dtype="<u8")
    return np.argsort(random_scores, kind="mergesort")


def embed_frame_roni(
    image: Image.Image,
    salt: bytes,
    nonce: bytes,
    ciphertext_and_tag: bytes,
    stego_key: bytes,
    margin_ratio: float = RONI_MARGIN_RATIO,
    sequential: bool = False,
) -> Image.Image:
    """
    Menyisipkan frame biner [salt | nonce | ct_len | ciphertext+tag] ke LSB piksel RONI.

    KENAPA `salt` ditulis berurutan di awal RONI sedangkan sisanya diacak?
    Saat decode, penerima belum memiliki `stego_key` (karena `stego_key` diturunkan dari
    password + salt). Tanpa mengetahui posisi `salt` terlebih dahulu, penerima tidak bisa
    membangkitkan urutan acak yang sama. Meletakkan `salt` di 128 slot pertama RONI
    memecahkan masalah tersebut dengan aman karena `salt` memang tidak rahasia dan acak seragam.

    Parameter `sequential=True` disediakan khusus untuk eksperimen evaluasi
    (membandingkan uji chi-square penyisipan acak vs berurutan).
    """
    if len(salt) != SALT_LEN:
        raise StegoError(f"Panjang salt harus tepat {SALT_LEN} byte.")
    if len(nonce) != NONCE_LEN:
        raise StegoError(f"Panjang nonce harus tepat {NONCE_LEN} byte.")
    if len(ciphertext_and_tag) < MIN_GCM_TAG_LEN:
        raise StegoError(f"Ciphertext+tag minimal {MIN_GCM_TAG_LEN} byte.")

    norm_img = normalize_image(image)
    pixels = np.array(norm_img, dtype=np.uint8, copy=True)
    roni_indices = get_roni_flat_indices(pixels.shape, margin_ratio)

    # Susun bagian tubuh frame setelah salt: nonce(12B) | ct_len(4B) | ciphertext+tag
    ct_len_bytes = struct.pack(">I", len(ciphertext_and_tag))
    body_bytes = nonce + ct_len_bytes + ciphertext_and_tag

    total_required_bits = SALT_BITS + len(body_bytes) * 8
    if total_required_bits > len(roni_indices):
        max_ct = get_max_ciphertext_bytes(pixels.shape, margin_ratio)
        raise CapacityError(
            f"Kapasitas RONI tidak mencukupi! Dibutuhkan {len(ciphertext_and_tag):,} byte "
            f"ciphertext+tag, sedangkan kapasitas maksimal RONI hanya {max_ct:,} byte."
        )

    flat = pixels.reshape(-1)

    # 1. Tulis salt (128 bit) secara BERURUTAN pada 128 slot pertama RONI
    salt_bits = np.unpackbits(np.frombuffer(salt, dtype=np.uint8))
    salt_slots = roni_indices[:SALT_BITS]
    flat[salt_slots] = (flat[salt_slots] & 0xFE) | salt_bits

    # 2. Tulis sisa frame pada sisa slot RONI secara ACAK (atau berurutan jika eksperimen)
    remaining_slots = roni_indices[SALT_BITS:]
    body_bits = np.unpackbits(np.frombuffer(body_bytes, dtype=np.uint8))

    if sequential:
        target_slots = remaining_slots[: len(body_bits)]
    else:
        perm = generate_roni_permutation(len(remaining_slots), stego_key)
        target_slots = remaining_slots[perm[: len(body_bits)]]

    flat[target_slots] = (flat[target_slots] & 0xFE) | body_bits

    return Image.fromarray(flat.reshape(pixels.shape), mode=norm_img.mode)


def extract_salt_roni(
    image: Image.Image,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> bytes:
    """
    Mengekstrak 16 byte (128 bit) salt dari posisi tetap di awal wilayah RONI.

    KENAPA fungsi ini dipisah dari ekstraksi isi frame?
    Karena alur dekripsi membutuhkan 2 tahap:
    Tahap 1: baca `salt` dari citra -> turunkan `enc_key` dan `stego_key` dengan PBKDF2+HKDF.
    Tahap 2: gunakan `stego_key` untuk mengekstrak sisa frame yang posisinya diacak.
    """
    norm_img = normalize_image(image)
    pixels = np.asarray(norm_img, dtype=np.uint8)
    roni_indices = get_roni_flat_indices(pixels.shape, margin_ratio)

    if len(roni_indices) < SALT_BITS + BODY_HEADER_BITS:
        raise StegoExtractionError("Citra terlalu kecil untuk menampung frame steganografi.")

    flat = pixels.reshape(-1)
    salt_lsb = flat[roni_indices[:SALT_BITS]] & 1
    return np.packbits(salt_lsb).tobytes()


def extract_frame_body_roni(
    image: Image.Image,
    stego_key: bytes,
    margin_ratio: float = RONI_MARGIN_RATIO,
    sequential: bool = False,
) -> Tuple[bytes, bytes]:
    """
    Mengekstrak (nonce, ciphertext_and_tag) dari sisa slot RONI memakai `stego_key`.

    KENAPA kita wajib memvalidasi `ct_len` sebelum membaca bit ciphertext?
    Citra masukan adalah input yang TIDAK TEPERCAYA (bisa gambar biasa bukan stego,
    password salah sehingga PRNG membaca bit acak, gambar pernah disimpan ulang sebagai JPEG,
    atau penyerang sengaja memanipulasi 4 byte panjang frame).
    Validasi `MIN_GCM_TAG_LEN <= ct_len <= max_ct_bytes` memastikan kita langsung berhenti
    secara aman sebelum mencoba membaca di luar batas array atau mengalokasikan memori besar.
    """
    norm_img = normalize_image(image)
    pixels = np.asarray(norm_img, dtype=np.uint8)
    roni_indices = get_roni_flat_indices(pixels.shape, margin_ratio)

    remaining_slots = roni_indices[SALT_BITS:]
    max_ct_bytes = get_max_ciphertext_bytes(pixels.shape, margin_ratio)
    if len(remaining_slots) < BODY_HEADER_BITS:
        raise StegoExtractionError("Kapasitas RONI tidak cukup untuk membaca header frame.")

    flat = pixels.reshape(-1)

    if sequential:
        ordered_slots = remaining_slots
    else:
        perm = generate_roni_permutation(len(remaining_slots), stego_key)
        ordered_slots = remaining_slots[perm]

    # Baca 16 byte pertama dari urutan sisa RONI: nonce (12B) + ct_len (4B)
    header_lsb = flat[ordered_slots[:BODY_HEADER_BITS]] & 1
    header_bytes = np.packbits(header_lsb).tobytes()

    nonce = header_bytes[:NONCE_LEN]
    ct_len = struct.unpack(">I", header_bytes[NONCE_LEN:BODY_HEADER_BYTES])[0]

    # Validasi ketat terhadap panjang ciphertext sebelum membaca data
    if ct_len < MIN_GCM_TAG_LEN or ct_len > max_ct_bytes:
        raise StegoExtractionError(
            f"Panjang frame tidak valid ({ct_len} byte, batas sah {MIN_GCM_TAG_LEN}..{max_ct_bytes} byte). "
            "Kemungkinan password salah, citra bukan hasil steganografi, pernah dikompresi JPEG, "
            "atau panjang data telah dimanipulasi."
        )

    ct_bits_start = BODY_HEADER_BITS
    ct_bits_end = BODY_HEADER_BITS + ct_len * 8
    ct_lsb = flat[ordered_slots[ct_bits_start:ct_bits_end]] & 1
    ciphertext_and_tag = np.packbits(ct_lsb).tobytes()

    return nonce, ciphertext_and_tag

