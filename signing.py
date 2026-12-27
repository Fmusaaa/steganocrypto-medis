"""
signing.py - Modul tanda tangan digital dokter menggunakan Ed25519.

Tujuan keamanan yang dipenuhi modul ini:
1. Autentikasi: membuktikan bahwa data pasien + roi_hash benar-benar berasal
   dari dokter pemegang kunci privat yang sah.
2. Nirsangkal (Non-repudiation): dokter tidak dapat menyangkal telah menandatangani
   paket data tersebut karena hanya kunci privatnya yang mampu membuat signature valid.

KENAPA memilih Ed25519 dibanding RSA?
- Ukuran tanda tangan Ed25519 hanya 64 byte (bandingkan dengan RSA-2048 yang 256 byte),
  sehingga sangat hemat kapasitas RONI pada citra medis.
- Proses sign & verify deterministik (tidak butuh RNG saat sign) dan sangat cepat.
"""

import hashlib
import os
from typing import Optional, Tuple
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ED25519_SIGNATURE_LEN: int = 64


class SigningError(Exception):
    """Exception untuk kesalahan pemuatan/penyimpanan kunci atau penandatanganan."""


def generate_doctor_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Membuat pasangan kunci baru Ed25519 (private_key, public_key) untuk dokter."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def save_private_key_pem(
    private_key: Ed25519PrivateKey,
    file_path: str,
    passphrase: Optional[str] = None,
) -> None:
    """
    Menyimpan kunci privat dokter ke file PEM (format PKCS8).

    Catatan keamanan:
    Jika `passphrase` diberikan, file kunci privat dienkripsi dengan
    `BestAvailableEncryption`. Pada proyek kuliah/demo, `passphrase=None`
    diperbolehkan agar mudah diuji, namun di rumah sakit nyata kunci privat
    dokter wajib dilindungi passphrase atau HSM/smartcard.
    """
    parent = os.path.dirname(os.path.abspath(file_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()

    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    with open(file_path, "wb") as f:
        f.write(pem_bytes)


def save_public_key_pem(public_key: Ed25519PublicKey, file_path: str) -> None:
    """Menyimpan kunci publik dokter ke file PEM (format SubjectPublicKeyInfo)."""
    parent = os.path.dirname(os.path.abspath(file_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(file_path, "wb") as f:
        f.write(pem_bytes)


def load_private_key_pem(
    file_path: str,
    passphrase: Optional[str] = None,
) -> Ed25519PrivateKey:
    """Memuat kunci privat Ed25519 dari file PEM dengan validasi tipe kunci."""
    if not file_path or not os.path.isfile(file_path):
        raise SigningError(f"File kunci privat tidak ditemukan: {file_path}")
    try:
        with open(file_path, "rb") as f:
            key = serialization.load_pem_private_key(
                f.read(),
                password=passphrase.encode("utf-8") if passphrase else None,
            )
    except Exception as exc:
        raise SigningError(f"Gagal membaca file kunci privat PEM: {exc}") from exc

    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("File kunci privat bukan kunci Ed25519 yang valid.")
    return key


def load_public_key_pem(file_path: str) -> Ed25519PublicKey:
    """Memuat kunci publik Ed25519 dari file PEM dengan validasi tipe kunci."""
    if not file_path or not os.path.isfile(file_path):
        raise SigningError(f"File kunci publik tidak ditemukan: {file_path}")
    try:
        with open(file_path, "rb") as f:
            key = serialization.load_pem_public_key(f.read())
    except Exception as exc:
        raise SigningError(f"Gagal membaca file kunci publik PEM: {exc}") from exc

    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("File kunci publik bukan kunci Ed25519 yang valid.")
    return key


def sign_message(message_bytes: bytes, private_key: Ed25519PrivateKey) -> bytes:
    """Menandatangani byte pesan secara deterministik dengan kunci privat Ed25519 (hasil 64 byte)."""
    return private_key.sign(message_bytes)


def verify_signature(
    message_bytes: bytes,
    signature: bytes,
    public_key: Ed25519PublicKey,
) -> bool:
    """
    Memverifikasi tanda tangan Ed25519 terhadap `message_bytes` menggunakan kunci publik dokter.
    Mengembalikan True jika sah, dan False jika tidak cocok atau panjang signature salah.
    """
    if len(signature) != ED25519_SIGNATURE_LEN:
        return False
    try:
        public_key.verify(signature, message_bytes)
        return True
    except InvalidSignature:
        return False


def get_public_key_fingerprint(public_key: Ed25519PublicKey, full: bool = False) -> str:
    """
    Menghasilkan sidik jari SHA-256 dari kunci publik Ed25519 dokter.
    - `full=True`  : 64 karakter hex penuh (256-bit) untuk diikat di dalam payload
      yang ditandatangani (`doctor_key_fp`), agar identitas kunci publik terikat
      secara kriptografis pada data pasien.
    - `full=False` : 16 karakter hex singkat untuk tampilan GUI & log audit.
    """
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    digest = hashlib.sha256(raw).hexdigest()
    return digest if full else digest[:16].upper()

