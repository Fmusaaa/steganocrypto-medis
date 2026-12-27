"""
tests/test_roi.py - Unit test untuk modul roi.py.
Memastikan pembagian ROI/RONI deterministik, normalisasi mode citra aman,
dan hash SHA-256 ROI sensitif terhadap perubahan sekecil 1 piksel.
"""

import numpy as np
import pytest
from PIL import Image

from roi import (
    RONI_MARGIN_RATIO,
    ROIError,
    compute_roi_hash,
    create_roni_mask,
    extract_roi_pixels,
    get_roi_bounds,
    normalize_image,
)


def test_roi_bounds_and_mask_consistency():
    h, w = 200, 300
    y0, y1, x0, x1 = get_roi_bounds(h, w, RONI_MARGIN_RATIO)
    assert (y0, y1, x0, x1) == (30, 170, 45, 255)

    mask = create_roni_mask(h, w, RONI_MARGIN_RATIO)
    assert mask.shape == (h, w)
    # Seluruh area dalam ROI harus False (terlarang untuk penyisipan)
    assert np.all(mask[y0:y1, x0:x1] == False)
    # Tepi atas, bawah, kiri, kanan harus True (wilayah RONI)
    assert np.all(mask[:y0, :] == True)
    assert np.all(mask[y1:, :] == True)
    assert np.all(mask[:, :x0] == True)
    assert np.all(mask[:, x1:] == True)


def test_roi_too_small_raises_error():
    with pytest.raises(ROIError):
        get_roi_bounds(8, 8)


def test_normalize_image_preserves_grayscale_and_rgb():
    gray = Image.fromarray(np.full((64, 64), 120, dtype=np.uint8), mode="L")
    assert normalize_image(gray).mode == "L"

    rgba = Image.fromarray(np.full((64, 64, 4), 200, dtype=np.uint8), mode="RGBA")
    assert normalize_image(rgba).mode == "RGB"

    gray_16 = Image.fromarray(np.linspace(0, 65535, 64 * 64, dtype=np.uint16).reshape(64, 64))
    norm_16 = normalize_image(gray_16)
    assert norm_16.mode == "L"
    assert np.asarray(norm_16).dtype == np.uint8


def test_roi_hash_detects_single_pixel_change_in_roi_only():
    rng = np.random.default_rng(42)
    arr = rng.integers(0, 256, size=(128, 128), dtype=np.uint8)
    original_hash = compute_roi_hash(arr)

    # Ubah 1 piksel di area RONI (pojok kiri atas) -> hash ROI HARUS tetap sama
    arr_roni_modified = arr.copy()
    arr_roni_modified[0, 0] ^= 1
    assert compute_roi_hash(arr_roni_modified) == original_hash

    # Ubah 1 piksel di area ROI (tengah gambar) -> hash ROI HARUS berubah
    arr_roi_modified = arr.copy()
    arr_roi_modified[64, 64] ^= 1
    assert compute_roi_hash(arr_roi_modified) != original_hash


def test_extract_roi_pixels_shape():
    arr_rgb = np.zeros((100, 100, 3), dtype=np.uint8)
    roi = extract_roi_pixels(arr_rgb, margin_ratio=0.15)
    # 100 - 2*15 = 70
    assert roi.shape == (70, 70, 3)

