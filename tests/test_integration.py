"""
tests/test_integration.py - Pengujian integrasi menyeluruh untuk seluruh 8 skenario wajib:
1. Password benar -> ASLI
2. Password salah -> TIDAK VALID
3. Tanda tangan dari kunci lain -> TIDAK VALID
4. ROI diubah beberapa piksel -> ROI DIMANIPULASI
5. Pesan melebihi kapasitas -> CapacityError
6. Gambar bukan hasil stego -> TIDAK VALID
7. Gambar yang dikonversi ke JPEG (langsung .jpg dan JPEG->PNG) -> TIDAK VALID dgn pesan jelas
8. Gambar dengan panjang frame yang dimanipulasi -> TIDAK VALID
Plus validasi privasi log audit (tanpa data pasien dan tanpa password).
"""

import json
import struct
import numpy as np
import pytest
from PIL import Image

import utils
from crypto_core import derive_keys
from pipeline import (
    STATUS_ASLI,
    STATUS_INVALID,
    STATUS_ROI_TAMPERED,
    encode_medical_image,
    verify_medical_image,
)
from roi import get_roi_bounds
from signing import generate_doctor_keypair, save_private_key_pem, save_public_key_pem
from stego import (
    BODY_HEADER_BITS,
    SALT_BITS,
    CapacityError,
    extract_salt_roni,
    generate_roni_permutation,
    get_roni_flat_indices,
)
from utils import create_dummy_medical_phantom


@pytest.fixture
def med_env(tmp_path, monkeypatch):
    """Menyiapkan citra phantom dummy, dua keypair dokter, dan file log audit terisolasi."""
    hist_file = tmp_path / "history.json"
    monkeypatch.setattr(utils, "HISTORY_FILE", str(hist_file))

    cover_path = tmp_path / "phantom_cover.png"
    create_dummy_medical_phantom(str(cover_path), width=256, height=256)

    priv1, pub1 = generate_doctor_keypair()
    priv2, pub2 = generate_doctor_keypair()

    priv1_path = tmp_path / "dr1_priv.pem"
    pub1_path = tmp_path / "dr1_pub.pem"
    pub2_path = tmp_path / "dr2_pub.pem"
    save_private_key_pem(priv1, str(priv1_path))
    save_public_key_pem(pub1, str(pub1_path))
    save_public_key_pem(pub2, str(pub2_path))

    return {
        "tmp_path": tmp_path,
        "cover": str(cover_path),
        "stego": str(tmp_path / "phantom_stego.png"),
        "priv1": str(priv1_path),
        "pub1": str(pub1_path),
        "pub2": str(pub2_path),
        "history": hist_file,
        "password": "PassMedis!Strong2026",
    }


def test_1_valid_encode_and_verify_returns_asli(med_env):
    encode_medical_image(
        input_image_path=med_env["cover"],
        output_image_path=med_env["stego"],
        patient_id="PSN-DUMMY-101",
        notes="Hasil rontgen normal (dummy).",
        doctor_id="DR-RAD-01",
        password=med_env["password"],
        private_key_path=med_env["priv1"],
    )

    res = verify_medical_image(med_env["stego"], med_env["password"], med_env["pub1"])
    assert res["status"] == STATUS_ASLI
    assert res["decryption_ok"] is True
    assert res["signature_valid"] is True
    assert res["record"]["patient_id"] == "PSN-DUMMY-101"
    assert len(res["record"]["doctor_key_fp"]) == 64
    assert res["roi_hash_stored"] == res["roi_hash_actual"]

    # Pastikan log audit TIDAK menyimpan data pasien atau password
    raw_log = med_env["history"].read_text(encoding="utf-8")
    assert "PSN-DUMMY-101" not in raw_log
    assert "Hasil rontgen normal" not in raw_log
    assert med_env["password"] not in raw_log
    assert len(json.loads(raw_log)) == 2


def test_2_wrong_password_returns_tidak_valid(med_env):
    encode_medical_image(
        med_env["cover"], med_env["stego"], "PSN-002", "Dummy", "DR-01", med_env["password"], med_env["priv1"]
    )
    res = verify_medical_image(med_env["stego"], "PasswordSalah999", med_env["pub1"])
    assert res["status"] == STATUS_INVALID
    assert res["record"] is None


def test_3_wrong_doctor_public_key_returns_tidak_valid(med_env):
    encode_medical_image(
        med_env["cover"], med_env["stego"], "PSN-003", "Dummy", "DR-01", med_env["password"], med_env["priv1"]
    )
    # Verifikasi memakai kunci publik dokter lain (pub2)
    res = verify_medical_image(med_env["stego"], med_env["password"], med_env["pub2"])
    assert res["status"] == STATUS_INVALID
    assert res["decryption_ok"] is True
    assert res["signature_valid"] is False
    assert "Tanda tangan" in res["reason"]


def test_4_roi_tampered_pixels_returns_roi_dimanipulasi(med_env):
    encode_medical_image(
        med_env["cover"], med_env["stego"], "PSN-004", "Dummy", "DR-01", med_env["password"], med_env["priv1"]
    )

    # Ubah 3 piksel di tengah area ROI tanpa menyentuh RONI
    tampered_path = med_env["tmp_path"] / "roi_tampered.png"
    with Image.open(med_env["stego"]) as img:
        arr = np.array(img, dtype=np.uint8, copy=True)
    y0, y1, x0, x1 = get_roi_bounds(arr.shape[0], arr.shape[1])
    cy, cx = (y0 + y1) // 2, (x0 + x1) // 2
    arr[cy : cy + 3, cx] = (arr[cy : cy + 3, cx].astype(int) + 25) % 256
    Image.fromarray(arr, mode="L").save(str(tampered_path), format="PNG")

    res = verify_medical_image(str(tampered_path), med_env["password"], med_env["pub1"])
    assert res["status"] == STATUS_ROI_TAMPERED
    assert res["decryption_ok"] is True
    assert res["signature_valid"] is True
    assert res["roi_hash_stored"] != res["roi_hash_actual"]


def test_5_message_exceeds_capacity_raises_error(med_env):
    tiny_cover = med_env["tmp_path"] / "tiny_64.png"
    create_dummy_medical_phantom(str(tiny_cover), width=64, height=64)

    huge_notes = "A" * 5000  # jauh melebihi kapasitas RONI 64x64 grayscale
    with pytest.raises(CapacityError):
        encode_medical_image(
            str(tiny_cover), med_env["stego"], "PSN-005", huge_notes, "DR-01", med_env["password"], med_env["priv1"]
        )


def test_6_non_stego_image_returns_tidak_valid(med_env):
    # Verifikasi langsung pada citra cover asli yang tidak pernah disisipi data
    res = verify_medical_image(med_env["cover"], med_env["password"], med_env["pub1"])
    assert res["status"] == STATUS_INVALID
    assert res["record"] is None


def test_7_jpeg_converted_image_fails_with_clear_message(med_env):
    encode_medical_image(
        med_env["cover"], med_env["stego"], "PSN-007", "Dummy", "DR-01", med_env["password"], med_env["priv1"]
    )

    # Kasus 7a: langsung file .jpg
    jpg_path = med_env["tmp_path"] / "converted.jpg"
    with Image.open(med_env["stego"]) as img:
        img.save(str(jpg_path), format="JPEG", quality=92)

    res_jpg = verify_medical_image(str(jpg_path), med_env["password"], med_env["pub1"])
    assert res_jpg["status"] == STATUS_INVALID
    assert "JPEG" in res_jpg["reason"]

    # Kasus 7b: sudah pernah jadi JPEG lalu disimpan ulang ke PNG
    re_png_path = med_env["tmp_path"] / "from_jpg_to_png.png"
    with Image.open(str(jpg_path)) as jimg:
        jimg.save(str(re_png_path), format="PNG")

    res_repng = verify_medical_image(str(re_png_path), med_env["password"], med_env["pub1"])
    assert res_repng["status"] == STATUS_INVALID


def test_8_manipulated_frame_length_returns_tidak_valid(med_env):
    encode_medical_image(
        med_env["cover"], med_env["stego"], "PSN-008", "Dummy", "DR-01", med_env["password"], med_env["priv1"]
    )

    # Palsukan 4 byte ct_len di dalam RONI menggunakan stego_key yang sama
    with Image.open(med_env["stego"]) as img:
        salt = extract_salt_roni(img)
        _, stego_key = derive_keys(med_env["password"], salt)
        arr = np.array(img, dtype=np.uint8, copy=True)

    flat = arr.reshape(-1)
    roni_indices = get_roni_flat_indices(arr.shape)
    remaining = roni_indices[SALT_BITS:]
    perm = generate_roni_permutation(len(remaining), stego_key)

    fake_len_bits = np.unpackbits(np.frombuffer(struct.pack(">I", 999_999), dtype=np.uint8))
    len_slots = remaining[perm[12 * 8 : BODY_HEADER_BITS]]
    flat[len_slots] = (flat[len_slots] & 0xFE) | fake_len_bits

    tampered_len_path = med_env["tmp_path"] / "tampered_len.png"
    Image.fromarray(flat.reshape(arr.shape), mode="L").save(str(tampered_len_path), format="PNG")

    res = verify_medical_image(str(tampered_len_path), med_env["password"], med_env["pub1"])
    assert res["status"] == STATUS_INVALID
    assert "Panjang frame tidak valid" in res["reason"]


def test_9_encrypted_pem_passphrase_and_key_binding_end_to_end(med_env):
    """Menguji enkripsi PEM dengan passphrase (BestAvailableEncryption) & pengikatan doctor_key_fp."""
    priv_enc, pub_enc = generate_doctor_keypair()
    enc_priv_path = med_env["tmp_path"] / "dr_enc_priv.pem"
    enc_pub_path = med_env["tmp_path"] / "dr_enc_pub.pem"
    save_private_key_pem(priv_enc, str(enc_priv_path), passphrase="PassPEM!Strong")
    save_public_key_pem(pub_enc, str(enc_pub_path))

    out_path = str(med_env["tmp_path"] / "stego_enc_pem.png")
    encode_medical_image(
        input_image_path=med_env["cover"],
        output_image_path=out_path,
        patient_id="PSN-DUMMY-009",
        notes="Uji PEM terenkripsi",
        doctor_id="DR-RAD-09",
        password=med_env["password"],
        private_key_path=str(enc_priv_path),
        private_key_passphrase="PassPEM!Strong",
    )

    res = verify_medical_image(out_path, med_env["password"], str(enc_pub_path))
    assert res["status"] == STATUS_ASLI
    assert res["record"]["doctor_key_fp"].upper().startswith(res["public_key_fp"])

