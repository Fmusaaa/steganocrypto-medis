"""
payload.py - Modul serialisasi dan deserialisasi data pasien, paket bertanda tangan,
serta frame biner steganografi.

Struktur 2 tingkat yang dikelola di sini:
1. Plaintext bertanda tangan (sebelum dienkripsi AES-GCM):
   [ msg_len (4 B, uint32 BE) ] | [ message_bytes (JSON UTF-8 kanonis) ] | [ signature (64 B) ]
2. Frame biner luar (setelah dienkripsi, TANPA header tetap seperti 'STEG'):
   [ salt (16 B) ] | [ nonce (12 B) ] | [ ct_len (4 B, uint32 BE) ] | [ ciphertext+tag (ct_len B) ]
"""

import json
import struct
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from crypto_core import NONCE_SIZE, SALT_SIZE
from signing import ED25519_SIGNATURE_LEN

REQUIRED_RECORD_FIELDS = (
    "patient_id",
    "notes",
    "timestamp",
    "doctor_id",
    "doctor_key_fp",
    "roi_hash",
)


class PayloadError(ValueError):
    """Exception ketika struktur payload atau frame biner tidak valid."""


def build_patient_record_bytes(
    patient_id: str,
    notes: str,
    doctor_id: str,
    roi_hash: str,
    doctor_key_fp: str,
    timestamp: Optional[str] = None,
) -> bytes:
    """
    Menyusun data pasien DUMMY + roi_hash + fingerprint kunci publik dokter ke JSON UTF-8 kanonis.

    KENAPA `doctor_key_fp` (SHA-256 64-hex dari kunci publik dokter) ikut dimasukkan ke sini?
    Karena `doctor_id` hanyalah teks bebas, sedangkan penerima memilih file `.pem`
    secara manual saat verifikasi. Dengan mengikat `doctor_key_fp` ke dalam `message_bytes`
    yang ditandatangani Ed25519, kunci publik dokter terikat secara kriptografis pada payload
    dan dicocokkan ulang saat verifikasi.
    """
    if not patient_id or not patient_id.strip():
        raise PayloadError("ID pseudonim pasien (dummy) tidak boleh kosong.")
    if not doctor_id or not doctor_id.strip():
        raise PayloadError("ID dokter tidak boleh kosong.")
    if not roi_hash or len(roi_hash) != 64:
        raise PayloadError("roi_hash harus berupa string SHA-256 hex 64 karakter.")
    if not doctor_key_fp or len(doctor_key_fp) != 64:
        raise PayloadError("doctor_key_fp harus berupa string SHA-256 hex 64 karakter.")

    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record: Dict[str, str] = {
        "patient_id": patient_id.strip(),
        "notes": (notes or "").strip(),
        "timestamp": ts,
        "doctor_id": doctor_id.strip(),
        "doctor_key_fp": doctor_key_fp.lower(),
        "roi_hash": roi_hash.lower(),
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pack_signed_payload(message_bytes: bytes, signature: bytes) -> bytes:
    """
    Membungkus `message_bytes` dan `signature` (64 byte Ed25519) ke format biner ringkas:
      [ msg_len (4B) ] | [ message_bytes ] | [ signature (64B) ]

    KENAPA tidak memasukkan signature ke dalam JSON dengan Base64?
    1. Lebih hemat ruang RONI (Base64 membesar ~33%).
    2. Saat verifikasi, kita langsung memverifikasi `message_bytes` asli byte-per-byte
       tanpa risiko gagal akibat perbedaan serialisasi ulang JSON.
    """
    if not message_bytes:
        raise PayloadError("message_bytes tidak boleh kosong.")
    if len(signature) != ED25519_SIGNATURE_LEN:
        raise PayloadError(f"Signature Ed25519 harus tepat {ED25519_SIGNATURE_LEN} byte.")

    return struct.pack(">I", len(message_bytes)) + message_bytes + signature


def unpack_signed_payload(plaintext_bytes: bytes) -> Tuple[bytes, Dict[str, Any], bytes]:
    """
    Membongkar paket plaintext hasil dekripsi AES-GCM menjadi:
      (raw_message_bytes, record_dict, signature_bytes).
    Memeriksa konsistensi panjang dan kelengkapan field wajib.
    """
    min_len = 4 + ED25519_SIGNATURE_LEN + 2
    if len(plaintext_bytes) < min_len:
        raise PayloadError("Payload hasil dekripsi terlalu pendek atau rusak.")

    msg_len = struct.unpack(">I", plaintext_bytes[:4])[0]
    expected_total = 4 + msg_len + ED25519_SIGNATURE_LEN
    if len(plaintext_bytes) != expected_total:
        raise PayloadError(
            f"Panjang payload tidak konsisten (tercatat {expected_total} byte, aktual {len(plaintext_bytes)} byte)."
        )

    raw_message_bytes = plaintext_bytes[4 : 4 + msg_len]
    signature = plaintext_bytes[4 + msg_len :]

    try:
        record = json.loads(raw_message_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PayloadError("Isi JSON data pasien tidak valid atau korup.") from exc

    if not isinstance(record, dict):
        raise PayloadError("Format data pasien harus berupa objek JSON.")

    for field in REQUIRED_RECORD_FIELDS:
        if field not in record:
            raise PayloadError(f"Field wajib '{field}' tidak ditemukan pada data pasien.")

    return raw_message_bytes, record, signature


def serialize_binary_frame(salt: bytes, nonce: bytes, ciphertext_and_tag: bytes) -> bytes:
    """
    Menyusun representasi utuh frame biner (tanpa header tetap seperti 'STEG'):
      salt(16) | nonce(12) | ct_len(4) | ciphertext+tag
    """
    if len(salt) != SALT_SIZE:
        raise PayloadError(f"Panjang salt harus {SALT_SIZE} byte.")
    if len(nonce) != NONCE_SIZE:
        raise PayloadError(f"Panjang nonce harus {NONCE_SIZE} byte.")
    if len(ciphertext_and_tag) < 16:
        raise PayloadError("ciphertext_and_tag minimal 16 byte (tag AES-GCM).")

    return salt + nonce + struct.pack(">I", len(ciphertext_and_tag)) + ciphertext_and_tag


def deserialize_binary_frame(frame_bytes: bytes) -> Tuple[bytes, bytes, bytes]:
    """Mengurai frame biner utuh kembali menjadi (salt, nonce, ciphertext_and_tag)."""
    header_size = SALT_SIZE + NONCE_SIZE + 4
    if len(frame_bytes) < header_size + 16:
        raise PayloadError("Frame biner terlalu pendek.")

    salt = frame_bytes[:SALT_SIZE]
    nonce = frame_bytes[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ct_len = struct.unpack(">I", frame_bytes[SALT_SIZE + NONCE_SIZE : header_size])[0]

    ciphertext_and_tag = frame_bytes[header_size:]
    if len(ciphertext_and_tag) != ct_len:
        raise PayloadError(
            f"Panjang ciphertext pada frame tidak sesuai (header={ct_len}, aktual={len(ciphertext_and_tag)})."
        )

    return salt, nonce, ciphertext_and_tag

