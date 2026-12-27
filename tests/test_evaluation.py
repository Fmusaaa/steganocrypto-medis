"""
tests/test_evaluation.py - Unit test untuk modul evaluation.py.
"""

import os
from PIL import Image
import numpy as np

from evaluation import (
    chi_square_pov_test,
    compute_quality_metrics,
    evaluate_capacities,
    run_full_evaluation,
)


def test_quality_metrics_identical_images():
    arr = np.linspace(0, 255, 128 * 128, dtype=np.uint8).reshape(128, 128)
    img = Image.fromarray(arr, mode="L")
    m = compute_quality_metrics(img, img)
    assert m["mse"] == 0.0
    assert m["ssim"] == 1.0
    assert m["roi_identical"] is True
    assert m["roi_max_abs_diff"] == 0


def test_evaluate_capacities_scaling():
    rows = evaluate_capacities(sizes=[(256, 256), (512, 512)])
    assert len(rows) == 2
    assert rows[1]["gray_bytes"] > rows[0]["gray_bytes"]
    assert rows[0]["rgb_bytes"] > rows[0]["gray_bytes"] * 2.5


def test_chi_square_pov_detects_equalized_pairs():
    # Nilai pasangan (2k, 2k+1) yang persis sama jumlahnya menghasilkan p-value ~ 1.0
    equalized = np.repeat(np.arange(0, 256, dtype=np.uint8), 20)
    stat, p_val = chi_square_pov_test(equalized)
    assert stat == 0.0
    assert p_val == 1.0


def test_run_full_evaluation_creates_charts(tmp_path):
    res = run_full_evaluation(output_dir=str(tmp_path))
    for path in res["charts"].values():
        assert os.path.isfile(path)
        assert os.path.getsize(path) > 1000
    # Pastikan seluruh eksperimen menjaga ROI 100% identik
    for row in res["quality_by_fill"]:
        assert row["roi_identical"] is True

