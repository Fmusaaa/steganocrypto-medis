"""
tests/test_crypto_core.py - Unit test untuk modul crypto_core.py.
"""

import pytest

from crypto_core import (
    PBKDF2_ITERATIONS,
    CryptoError,
    DecryptionError,
    decrypt_aes_gcm,
    derive_keys,
    encrypt_aes_gcm,
    generate_salt,
)


def test_derive_keys_separation_and_determinism():
    salt = generate_salt()
    enc1, stego1 = derive_keys("PasswordMedis#2026", salt)
    enc2, stego2 = derive_keys("PasswordMedis#2026", salt)

    assert len(enc1) == 32 and len(stego1) == 32
    # Deterministik untuk password dan salt yang sama
    assert enc1 == enc2
    assert stego1 == stego2
    # Key separation: enc_key dan stego_key WAJIB berbeda
    assert enc1 != stego1

    # Salt berbeda menghasilkan kunci berbeda
    enc_other, _ = derive_keys("PasswordMedis#2026", generate_salt())
    assert enc_other != enc1


def test_derive_keys_rejects_low_iterations_or_empty_password():
    salt = generate_salt()
    with pytest.raises(CryptoError):
        derive_keys("", salt)
    with pytest.raises(CryptoError):
        derive_keys("abc", salt, iterations=PBKDF2_ITERATIONS - 1)


def test_aes_gcm_roundtrip_and_wrong_key_or_tamper():
    salt = generate_salt()
    enc_key, _ = derive_keys("KunciAman!99", salt)
    wrong_key, _ = derive_keys("KunciSalah!00", salt)

    plaintext = b"Data pasien dummy terenkripsi AES-256-GCM"
    nonce, ct = encrypt_aes_gcm(plaintext, enc_key)

    assert len(nonce) == 12
    assert decrypt_aes_gcm(nonce, ct, enc_key) == plaintext

    # Password/kunci salah -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_aes_gcm(nonce, ct, wrong_key)

    # Ubah 1 bit ciphertext -> tag GCM harus mendeteksi
    tampered_ct = bytearray(ct)
    tampered_ct[0] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt_aes_gcm(nonce, bytes(tampered_ct), enc_key)

    # AAD tidak cocok -> tag GCM harus menolak
    with pytest.raises(DecryptionError):
        decrypt_aes_gcm(nonce, ct, enc_key, aad=b"VERSI-LAIN")

