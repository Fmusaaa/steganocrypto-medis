"""
tests/test_signing.py - Unit test untuk modul signing.py (Ed25519 & PEM).
"""

import pytest
from signing import (
    ED25519_SIGNATURE_LEN,
    SigningError,
    generate_doctor_keypair,
    get_public_key_fingerprint,
    load_private_key_pem,
    load_public_key_pem,
    save_private_key_pem,
    save_public_key_pem,
    sign_message,
    verify_signature,
)


def test_ed25519_sign_verify_and_wrong_key():
    priv1, pub1 = generate_doctor_keypair()
    _, pub2 = generate_doctor_keypair()

    msg = b'{"doctor_id":"DR-01","patient_id":"PSN-001"}'
    sig = sign_message(msg, priv1)

    assert len(sig) == ED25519_SIGNATURE_LEN
    assert verify_signature(msg, sig, pub1) is True
    # Kunci publik dokter lain harus gagal verifikasi
    assert verify_signature(msg, sig, pub2) is False
    # Pesan diubah 1 byte -> verifikasi harus gagal
    assert verify_signature(msg + b" ", sig, pub1) is False


def test_pem_save_and_load_roundtrip(tmp_path):
    priv, pub = generate_doctor_keypair()
    priv_path = tmp_path / "doctor_private.pem"
    pub_path = tmp_path / "doctor_public.pem"

    save_private_key_pem(priv, str(priv_path))
    save_public_key_pem(pub, str(pub_path))

    loaded_priv = load_private_key_pem(str(priv_path))
    loaded_pub = load_public_key_pem(str(pub_path))

    msg = b"Uji tanda tangan PEM"
    sig = sign_message(msg, loaded_priv)
    assert verify_signature(msg, sig, loaded_pub) is True
    assert get_public_key_fingerprint(pub) == get_public_key_fingerprint(loaded_pub)
    assert len(get_public_key_fingerprint(pub, full=True)) == 64


def test_encrypted_private_key_pem_requires_correct_passphrase(tmp_path):
    priv, pub = generate_doctor_keypair()
    priv_path = tmp_path / "encrypted_doctor.pem"
    save_private_key_pem(priv, str(priv_path), passphrase="PassDokterRahasia!99")

    # Tanpa passphrase -> harus gagal
    with pytest.raises(SigningError):
        load_private_key_pem(str(priv_path))

    # Passphrase salah -> harus gagal
    with pytest.raises(SigningError):
        load_private_key_pem(str(priv_path), passphrase="Salah")

    # Passphrase benar -> berhasil dan valid menandatangani
    loaded = load_private_key_pem(str(priv_path), passphrase="PassDokterRahasia!99")
    sig = sign_message(b"uji", loaded)
    assert verify_signature(b"uji", sig, pub) is True

