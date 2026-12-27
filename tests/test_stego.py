"""
tests/test_stego.py - Unit test untuk modul stego.py.
Menguji penyisipan & ekstraksi LSB pada RONI (grayscale & RGB), jaminan piksel ROI
100% identik, penolakan kapasitas berlebih, password/stego_key salah, gambar bukan stego,
serta manipulasi panjang frame.
"""

import io
import os
import struct
import numpy as np
import pytest
from PIL import Image

from roi import extract_roi_pixels
from stego import (
    BODY_HEADER_BITS,
    SALT_BITS,
    CapacityError,
    StegoExtractionError,
    embed_frame_roni,
    extract_frame_body_roni,
    extract_salt_roni,
    generate_roni_permutation,
    get_max_ciphertext_bytes,
    get_roni_flat_indices,
)


def _make_dummy_xray(height=256, width=256, mode="L"):
    """Membuat citra medis sintetis/dummy (bukan data pasien nyata)."""
    rng = np.random.default_rng(1234)
    if mode == "L":
        arr = rng.integers(20, 235, size=(height, width), dtype=np.uint8)
        return Image.fromarray(arr, mode="L")
    arr = rng.integers(20, 235, size=(height, width, 3), dtype=np.uint8)
    return Image.fromarray(arr, mode="RGB")


@pytest.mark.parametrize("mode", ["L", "RGB"])
@pytest.mark.parametrize("sequential", [False, True])
def test_embed_and_extract_roundtrip_and_roi_untouched(mode, sequential):
    cover = _make_dummy_xray(256, 256, mode=mode)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = os.urandom(320)  # simulasi ciphertext + tag 16B
    stego_key = os.urandom(32)

    stego = embed_frame_roni(cover, salt, nonce, ciphertext, stego_key, sequential=sequential)

    # 1. Mode dan ukuran citra tetap sama
    assert stego.mode == cover.mode
    assert stego.size == cover.size

    # 2. Area ROI wajib 100% identik tanpa 1 bit pun berubah
    roi_before = extract_roi_pixels(np.asarray(cover))
    roi_after = extract_roi_pixels(np.asarray(stego))
    assert np.array_equal(roi_before, roi_after)

    # 3. Ekstraksi salt dan isi frame harus persis sama
    ext_salt = extract_salt_roni(stego)
    assert ext_salt == salt

    ext_nonce, ext_ct = extract_frame_body_roni(stego, stego_key, sequential=sequential)
    assert ext_nonce == nonce
    assert ext_ct == ciphertext


def test_capacity_exceeded_raises_error():
    small_cover = _make_dummy_xray(64, 64, mode="L")
    max_bytes = get_max_ciphertext_bytes((64, 64))
    oversized_ct = os.urandom(max_bytes + 1)

    with pytest.raises(CapacityError):
        embed_frame_roni(small_cover, os.urandom(16), os.urandom(12), oversized_ct, os.urandom(32))


def test_wrong_stego_key_fails_or_corrupts_extraction():
    cover = _make_dummy_xray(256, 256, mode="L")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = os.urandom(200)
    correct_key = b"A" * 32
    wrong_key = b"B" * 32

    stego = embed_frame_roni(cover, salt, nonce, ciphertext, correct_key)

    # Dengan stego_key salah, ct_len yang terbaca acak -> hampir pasti gagal validasi panjang,
    # atau jika kebetulan masuk rentang kapasitas, isi nonce/ciphertext tidak akan cocok.
    try:
        ext_nonce, ext_ct = extract_frame_body_roni(stego, wrong_key)
        assert (ext_nonce, ext_ct) != (nonce, ciphertext)
    except StegoExtractionError:
        pass


def test_manipulated_length_rejected():
    """Menguji manipulasi 4 byte panjang ciphertext agar melebihi kapasitas RONI."""
    cover = _make_dummy_xray(128, 128, mode="L")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = os.urandom(64)
    stego_key = b"K" * 32

    stego = embed_frame_roni(cover, salt, nonce, ciphertext, stego_key)

    # Palsukan 4 byte ct_len di dalam RONI menjadi angka sangat besar (0x7FFFFFFF)
    arr = np.array(stego, dtype=np.uint8, copy=True)
    flat = arr.reshape(-1)
    roni_indices = get_roni_flat_indices(arr.shape)
    remaining = roni_indices[SALT_BITS:]
    perm = generate_roni_permutation(len(remaining), stego_key)

    fake_len_bits = np.unpackbits(np.frombuffer(struct.pack(">I", 0x7FFFFFFF), dtype=np.uint8))
    len_slots = remaining[perm[12 * 8 : BODY_HEADER_BITS]]
    flat[len_slots] = (flat[len_slots] & 0xFE) | fake_len_bits
    tampered_img = Image.fromarray(flat.reshape(arr.shape), mode=stego.mode)

    with pytest.raises(StegoExtractionError):
        extract_frame_body_roni(tampered_img, stego_key)


def test_jpeg_recompression_breaks_lsb():
    """Konversi ke JPEG (lossy) merusak bit LSB sehingga ekstraksi harus gagal atau korup."""
    cover = _make_dummy_xray(256, 256, mode="L")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = os.urandom(256)
    stego_key = b"S" * 32

    stego = embed_frame_roni(cover, salt, nonce, ciphertext, stego_key)

    # Simpan sebagai JPEG lalu baca kembali
    buf = io.BytesIO()
    stego.save(buf, format="JPEG", quality=90)
    buf.seek(0)
    jpeg_img = Image.open(buf)

    # Salt pasti ikut rusak oleh kompresi JPEG
    assert extract_salt_roni(jpeg_img) != salt

