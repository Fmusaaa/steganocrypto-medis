"""
pipeline.py - Orkestrasi lengkap alur ENCODE dan VERIFIKASI citra medis.

KENAPA alur dipusatkan di `pipeline.py`?
Supaya skrip terminal (`cli_demo.py`), evaluasi (`evaluation.py`), unit test,
dan antarmuka GUI (`Main.py`) semuanya memanggil satu implementasi protokol
yang sama persis — tidak ada duplikasi logika keamanan.
"""

import hmac
import os
from typing import Any, Dict, Optional
import numpy as np
from PIL import Image

from crypto_core import (
    DecryptionError,
    decrypt_aes_gcm,
    derive_keys,
    encrypt_aes_gcm,
    generate_salt,
)
from payload import (
    PayloadError,
    build_patient_record_bytes,
    pack_signed_payload,
    unpack_signed_payload,
)
from roi import RONI_MARGIN_RATIO, compute_roi_hash, normalize_image
from signing import (
    ED25519_SIGNATURE_LEN,
    SigningError,
    get_public_key_fingerprint,
    load_private_key_pem,
    load_public_key_pem,
    sign_message,
    verify_signature,
)
from stego import (
    CapacityError,
    MIN_GCM_TAG_LEN,
    StegoExtractionError,
    embed_frame_roni,
    extract_frame_body_roni,
    extract_salt_roni,
    get_max_ciphertext_bytes,
)
from utils import (
    add_audit_log,
    inspect_verify_image_path,
    validate_cover_image_path,
)

# Tepat tiga status verifikasi yang ditampilkan ke pengguna
STATUS_ASLI = "ASLI"
STATUS_ROI_TAMPERED = "ROI DIMANIPULASI"
STATUS_INVALID = "TIDAK VALID"


def estimate_required_ciphertext_bytes(
    patient_id: str,
    notes: str,
    doctor_id: str,
    timestamp: Optional[str] = None,
) -> int:
    """
    Menghitung kebutuhan byte ciphertext+tag secara akurat sebelum proses encode.
    Digunakan oleh GUI untuk menampilkan indikator kapasitas (byte tersedia vs dibutuhkan).
    """
    dummy_hash = "0" * 64
    msg_bytes = build_patient_record_bytes(
        patient_id=patient_id or "PSN-DUMMY",
        notes=notes or "",
        doctor_id=doctor_id or "DR-DUMMY",
        roi_hash=dummy_hash,
        doctor_key_fp=dummy_hash,
        timestamp=timestamp,
    )
    # Plaintext = 4 byte msg_len + len(msg_bytes) + 64 byte Ed25519 signature
    plaintext_len = 4 + len(msg_bytes) + ED25519_SIGNATURE_LEN
    # AES-GCM ciphertext+tag = plaintext_len + 16 byte tag autentikasi
    return plaintext_len + MIN_GCM_TAG_LEN


def encode_medical_image(
    input_image_path: str,
    output_image_path: str,
    patient_id: str,
    notes: str,
    doctor_id: str,
    password: str,
    private_key_path: str,
    private_key_passphrase: Optional[str] = None,
    timestamp: Optional[str] = None,
    margin_ratio: float = RONI_MARGIN_RATIO,
    sequential: bool = False,
    log_audit: bool = True,
) -> Dict[str, Any]:
    """
    Menjalankan seluruh 8 langkah ENCODE:
    1. Validasi & normalisasi citra PNG (8-bit L atau RGB).
    2. Hitung SHA-256 piksel ROI (`roi_hash`).
    3. Susun payload plaintext: data pasien dummy + `roi_hash` + `doctor_key_fp`
       (mengikat identitas kunci publik dokter secara kriptografis ke payload).
    4. Tanda tangani payload dengan kunci privat Ed25519 dokter & gabungkan signature.
    5. Turunkan `enc_key` & `stego_key` dengan PBKDF2 (600.000 iterasi) + HKDF,
       lalu enkripsi menggunakan AES-256-GCM (nonce acak 12B, AAD versi protokol).
    6. Sisipkan frame biner [salt | nonce | ct_len | ciphertext+tag] ke LSB RONI saja
       menggunakan pengacakan ChaCha20 CSPRNG dari `stego_key`.
    7. Simpan sebagai PNG lossless tanpa menimpa citra asli.
    8. Catat log audit tanpa menyimpan data pasien maupun password.
    """
    is_valid, msg = validate_cover_image_path(input_image_path)
    if not is_valid:
        raise ValueError(msg)

    if not output_image_path or not output_image_path.lower().endswith(".png"):
        raise ValueError("Citra hasil steganografi wajib disimpan dalam format .png (lossless).")

    if os.path.abspath(input_image_path).lower() == os.path.abspath(output_image_path).lower():
        raise ValueError("Pilih nama file baru agar citra medis asli tidak tertimpa.")

    private_key = load_private_key_pem(private_key_path, passphrase=private_key_passphrase)
    pub_key = private_key.public_key()
    pub_fp_short = get_public_key_fingerprint(pub_key, full=False)
    pub_fp_full = get_public_key_fingerprint(pub_key, full=True)

    with Image.open(input_image_path) as raw_img:
        norm_img = normalize_image(raw_img)

    # Langkah 2: Hitung hash integritas area diagnostik (ROI)
    roi_hash = compute_roi_hash(norm_img, margin_ratio=margin_ratio)

    # Langkah 3: Susun JSON data pasien dummy + roi_hash + fingerprint kunci publik dokter
    message_bytes = build_patient_record_bytes(
        patient_id=patient_id,
        notes=notes,
        doctor_id=doctor_id,
        roi_hash=roi_hash,
        doctor_key_fp=pub_fp_full,
        timestamp=timestamp,
    )

    # Langkah 4: Tanda tangani dengan kunci privat Ed25519 dokter (Sign-then-Encrypt)
    signature = sign_message(message_bytes, private_key)
    plaintext_payload = pack_signed_payload(message_bytes, signature)

    # Langkah 5: PBKDF2-HMAC-SHA256 (600.000 iter) + HKDF -> AES-256-GCM
    salt = generate_salt()
    enc_key, stego_key = derive_keys(password, salt)
    nonce, ciphertext_and_tag = encrypt_aes_gcm(plaintext_payload, enc_key)

    # Langkah 6 & 7: Sisipkan ke LSB wilayah RONI saja (ChaCha20 CSPRNG)
    shape = np.asarray(norm_img).shape
    max_capacity = get_max_ciphertext_bytes(shape, margin_ratio=margin_ratio)

    try:
        stego_img = embed_frame_roni(
            norm_img,
            salt=salt,
            nonce=nonce,
            ciphertext_and_tag=ciphertext_and_tag,
            stego_key=stego_key,
            margin_ratio=margin_ratio,
            sequential=sequential,
        )
    except CapacityError:
        if log_audit:
            add_audit_log("ENCODE", input_image_path, "GAGAL (KAPASITAS)", pub_fp_short)
        raise

    # Langkah 8: Simpan sebagai PNG lossless
    out_parent = os.path.dirname(os.path.abspath(output_image_path))
    if out_parent:
        os.makedirs(out_parent, exist_ok=True)
    stego_img.save(output_image_path, format="PNG", optimize=False)

    if log_audit:
        add_audit_log(
            action="ENCODE",
            image_file=output_image_path,
            status="BERHASIL",
            doctor_key_fp=pub_fp_short,
            details=f"mode={stego_img.mode}, ct={len(ciphertext_and_tag)}B/{max_capacity}B",
        )

    return {
        "output_path": output_image_path,
        "mode": stego_img.mode,
        "size": stego_img.size,
        "roi_hash": roi_hash,
        "ciphertext_bytes": len(ciphertext_and_tag),
        "max_capacity_bytes": max_capacity,
        "doctor_key_fp": pub_fp_short,
    }


def verify_medical_image(
    stego_image_path: str,
    password: str,
    public_key_path: str,
    margin_ratio: float = RONI_MARGIN_RATIO,
    sequential: bool = False,
    log_audit: bool = True,
) -> Dict[str, Any]:
    """
    Menjalankan seluruh 6 langkah DECODE & VERIFIKASI dan mengembalikan tepat
    salah satu dari 3 status:
      - ASLI             : Dekripsi OK, tanda tangan dokter VALID, hash ROI COCOK.
      - ROI DIMANIPULASI : Dekripsi OK, tanda tangan dokter VALID, tetapi hash ROI BERUBAH.
      - TIDAK VALID      : JPEG/format rusak, bukan citra stego, panjang dimanipulasi,
                           password salah, atau tanda tangan dokter tidak cocok.
    """
    result: Dict[str, Any] = {
        "status": STATUS_INVALID,
        "reason": "",
        "image_file": os.path.basename(stego_image_path) if stego_image_path else "-",
        "public_key_fp": "-",
        "decryption_ok": False,
        "signature_valid": False,
        "roi_hash_stored": None,
        "roi_hash_actual": None,
        "record": None,
    }

    # Muat kunci publik dokter terlebih dahulu
    try:
        public_key = load_public_key_pem(public_key_path)
        pub_fp_short = get_public_key_fingerprint(public_key, full=False)
        pub_fp_full = get_public_key_fingerprint(public_key, full=True)
        result["public_key_fp"] = pub_fp_short
    except SigningError as exc:
        result["reason"] = str(exc)
        return result

    # Periksa file citra (deteksi JPEG secara eksplisit)
    readable, is_jpeg, inspect_msg = inspect_verify_image_path(stego_image_path)
    if not readable or is_jpeg:
        result["reason"] = inspect_msg
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "JPEG/File tidak valid")
        return result

    if not password:
        result["reason"] = "Password wajib diisi untuk dekripsi."
        return result

    with Image.open(stego_image_path) as raw_img:
        norm_img = normalize_image(raw_img)

    # Langkah 1 & 2: Ekstrak salt -> turunkan kunci -> validasi panjang & ekstrak frame
    try:
        salt = extract_salt_roni(norm_img, margin_ratio=margin_ratio)
        enc_key, stego_key = derive_keys(password, salt)
        nonce, ciphertext_and_tag = extract_frame_body_roni(
            norm_img,
            stego_key=stego_key,
            margin_ratio=margin_ratio,
            sequential=sequential,
        )
    except StegoExtractionError as exc:
        result["reason"] = f"Password salah / data rusak. ({exc})"
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Ekstraksi RONI gagal")
        return result
    except Exception as exc:
        result["reason"] = f"Password salah / data rusak: {exc}"
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Error ekstraksi")
        return result

    # Langkah 3: Dekripsi AES-256-GCM (termasuk validasi tag autentikasi GCM & AAD)
    try:
        plaintext_payload = decrypt_aes_gcm(nonce, ciphertext_and_tag, enc_key)
        result["decryption_ok"] = True
    except DecryptionError:
        result["reason"] = (
            "Password salah / data rusak (dekripsi AES-256-GCM gagal; "
            "bisa disebabkan password salah, citra bukan hasil stego, atau pernah terkompresi JPEG)."
        )
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Dekripsi GCM gagal")
        return result

    # Bongkar payload menjadi data pasien + tanda tangan
    try:
        raw_message_bytes, record, signature = unpack_signed_payload(plaintext_payload)
    except PayloadError as exc:
        result["reason"] = f"Struktur data terdekripsi rusak: {exc}"
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Payload rusak")
        return result

    # Langkah 4: Verifikasi tanda tangan digital Ed25519 + pengikatan fingerprint kunci publik
    sig_ok = verify_signature(raw_message_bytes, signature, public_key)
    stored_key_fp = str(record.get("doctor_key_fp", "")).lower()
    key_fp_match = hmac.compare_digest(stored_key_fp, pub_fp_full.lower())

    result["signature_valid"] = bool(sig_ok and key_fp_match)
    if not sig_ok:
        result["reason"] = (
            "Tanda tangan digital TIDAK VALID! Kunci publik dokter tidak cocok "
            "atau pesan tidak ditandatangani oleh dokter yang bersangkutan."
        )
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Signature tidak valid")
        return result

    if not key_fp_match:
        result["reason"] = (
            "Pengikatan kunci publik GAGAL! Fingerprint kunci publik di dalam payload "
            "yang ditandatangani tidak cocok dengan file kunci publik dokter yang digunakan."
        )
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_INVALID, result["public_key_fp"], "Key fingerprint mismatch")
        return result

    # Langkah 5: Hitung ulang SHA-256 ROI dan bandingkan dengan roi_hash yang ditandatangani
    actual_roi_hash = compute_roi_hash(norm_img, margin_ratio=margin_ratio)
    stored_roi_hash = record["roi_hash"]
    result["record"] = record
    result["roi_hash_stored"] = stored_roi_hash
    result["roi_hash_actual"] = actual_roi_hash

    if actual_roi_hash != stored_roi_hash:
        result["status"] = STATUS_ROI_TAMPERED
        result["reason"] = (
            "Tanda tangan dokter sah, TETAPI area diagnostik (ROI) telah dimodifikasi! "
            "Hash SHA-256 ROI aktual tidak cocok dengan hash yang ditandatangani dokter."
        )
        if log_audit:
            add_audit_log("VERIFY", stego_image_path, STATUS_ROI_TAMPERED, result["public_key_fp"], "ROI hash mismatch")
        return result

    # Langkah 6: Semua pemeriksaan lolos -> ASLI
    result["status"] = STATUS_ASLI
    result["reason"] = (
        "Citra medis ASLI dan TERAUTENTIKASI. Dekripsi AES-256-GCM sukses, "
        "tanda tangan Ed25519 dokter sah, dan seluruh piksel ROI 100% utuh."
    )
    if log_audit:
        add_audit_log("VERIFY", stego_image_path, STATUS_ASLI, result["public_key_fp"], "Terverifikasi utuh")
    return result

