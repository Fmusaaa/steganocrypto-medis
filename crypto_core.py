"""
crypto_core.py - Modul inti kriptografi simetris dan derivasi kunci.

Menggunakan library standar `cryptography` (tanpa membuat algoritma kriptografi sendiri):
1. PBKDF2-HMAC-SHA256 (600.000 iterasi + salt acak 16 byte) untuk memperlambat
   serangan brute-force terhadap password.
2. HKDF-Expand (SHA-256) untuk memisahkan kunci master menjadi dua kunci independen:
   - `enc_key` (32 byte): kunci enkripsi AES-256-GCM.
   - `stego_key` (32 byte): seed PRNG urutan piksel acak di RONI.
3. AES-256-GCM (nonce acak 12 byte + AAD versi protokol) untuk menjamin
   kerahasiaan (confidentiality) dan integritas ciphertext (AEAD).
"""

import os
from typing import Tuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Minimal 600.000 iterasi mengikuti rekomendasi OWASP untuk PBKDF2-HMAC-SHA256
# agar proses menebak password secara offline menjadi sangat lambat bagi penyerang.
PBKDF2_ITERATIONS: int = 600_000
SALT_SIZE: int = 16       # 128-bit salt acak (mencegah rainbow table)
NONCE_SIZE: int = 12      # 96-bit nonce acak (ukuran standar optimal AES-GCM)
KEY_SIZE: int = 32        # 256-bit kunci AES-256

# Associated Authenticated Data (AAD) berupa konstanta versi protokol.
# KENAPA memakai AAD? AAD ikut diautentikasi oleh tag GCM tanpa ikut dienkripsi
# dan tanpa memakan ruang RONI, sehingga ciphertext terikat pada versi protokol ini.
PROTOCOL_AAD: bytes = b"MEDSTEGO-V1"

# Label pemisah domain (domain separation) untuk HKDF-Expand
_INFO_ENC_KEY: bytes = b"medstego-v1-aes256-gcm"
_INFO_STEGO_KEY: bytes = b"medstego-v1-roni-prng"


class CryptoError(Exception):
    """Exception dasar untuk kesalahan operasi kriptografi."""


class DecryptionError(CryptoError):
    """Exception ketika dekripsi AES-GCM gagal (password salah atau data rusak)."""


def generate_salt() -> bytes:
    """Membangkitkan 16 byte salt acak dari sumber acak kriptografis OS."""
    return os.urandom(SALT_SIZE)


def derive_keys(
    password: str,
    salt: bytes,
    iterations: int = PBKDF2_ITERATIONS,
) -> Tuple[bytes, bytes]:
    """
    Menurunkan dua kunci independen (enc_key, stego_key) dari password + salt.

    KENAPA menggunakan PBKDF2 (32B) lalu dipecah dengan HKDF-Expand,
    alih-alih memakai 1 kunci yang sama atau PBKDF2 64B langsung?
    1. Prinsip key separation: kunci enkripsi AES dan seed PRNG steganografi
       tidak boleh identik agar kelemahan di satu sisi tidak membocorkan sisi lain.
    2. PBKDF2-HMAC-SHA256 dengan output 64 byte memaksa 2 blok iterasi penuh
       (2x waktu kerja untuk pengguna) tanpa keamanan ganda yang sebanding.
       Dengan PBKDF2 32 byte sekali jalan + HKDF-Expand, kita tetap mencapai
       600.000 iterasi sekaligus pemisahan domain kriptografis yang standar.
    """
    if not password:
        raise CryptoError("Password tidak boleh kosong.")
    if len(salt) != SALT_SIZE:
        raise CryptoError(f"Panjang salt harus tepat {SALT_SIZE} byte.")
    if iterations < PBKDF2_ITERATIONS:
        raise CryptoError(
            f"Jumlah iterasi PBKDF2 minimal {PBKDF2_ITERATIONS:,} demi ketahanan brute-force."
        )

    pbkdf2 = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    master_key = pbkdf2.derive(password.encode("utf-8"))

    enc_key = HKDFExpand(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        info=_INFO_ENC_KEY,
    ).derive(master_key)

    stego_key = HKDFExpand(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        info=_INFO_STEGO_KEY,
    ).derive(master_key)

    return enc_key, stego_key


def encrypt_aes_gcm(
    plaintext: bytes,
    enc_key: bytes,
    aad: bytes = PROTOCOL_AAD,
) -> Tuple[bytes, bytes]:
    """
    Mengenkripsi plaintext dengan AES-256-GCM menggunakan nonce acak 12 byte baru.
    Mengembalikan tuple: (nonce, ciphertext_and_tag).

    KENAPA nonce harus selalu acak baru setiap kali encrypt dipanggil?
    Pada AES-GCM, memakai ulang pasangan (kunci, nonce) yang sama untuk dua pesan
    berbeda dapat membocorkan plaintext dan merusak autentikasi tag secara fatal.
    """
    if len(enc_key) != KEY_SIZE:
        raise CryptoError(f"Panjang kunci AES-256 harus tepat {KEY_SIZE} byte.")

    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(enc_key)
    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext_and_tag


def decrypt_aes_gcm(
    nonce: bytes,
    ciphertext_and_tag: bytes,
    enc_key: bytes,
    aad: bytes = PROTOCOL_AAD,
) -> bytes:
    """
    Mendekripsi ciphertext AES-256-GCM dan memverifikasi tag autentikasi GCM.

    KENAPA error InvalidTag ditangani secara spesifik?
    AES-GCM secara otomatis memverifikasi tag 16 byte sebelum mengembalikan plaintext.
    Jika password salah, 1 bit ciphertext berubah, atau AAD tidak cocok, `InvalidTag`
    akan dilempar sehingga data korup tidak pernah lolos ke tahap selanjutnya.
    """
    if len(enc_key) != KEY_SIZE:
        raise CryptoError(f"Panjang kunci AES-256 harus tepat {KEY_SIZE} byte.")
    if len(nonce) != NONCE_SIZE:
        raise DecryptionError(f"Panjang nonce harus tepat {NONCE_SIZE} byte.")

    aesgcm = AESGCM(enc_key)
    try:
        return aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag as exc:
        raise DecryptionError(
            "Password salah atau data terenkripsi telah rusak (verifikasi tag AES-GCM gagal)."
        ) from exc

