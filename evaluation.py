"""
evaluation.py - Modul evaluasi kuantitatif kualitas citra & ketahanan steganalisis.

Metrik yang diukur:
1. PSNR (Peak Signal-to-Noise Ratio) dan SSIM (Structural Similarity Index) seluruh citra.
2. Verifikasi integritas diagnostik: membuktikan area ROI 100% identik (selisih piksel = 0).
3. Kapasitas efektif RONI pada berbagai ukuran citra (256x256 hingga 2048x2048, Grayscale & RGB).
4. Uji Chi-Square (Westfeld & Pfitzmann - Pairs of Values) sebelum vs sesudah penyisipan,
   membandingkan penyisipan urutan BERURUTAN (sequential) vs ACAK (PRNG).

Menghasilkan 3 grafik PNG resolusi tinggi (300 DPI) di folder `outputs/` untuk laporan.
"""

import os
from typing import Any, Dict, List, Tuple
import matplotlib
import numpy as np
from PIL import Image
from scipy.stats import chi2
from skimage.metrics import peak_signal_noise_ratio, structural_similarity

# Gunakan backend non-interaktif 'Agg' agar pembuatan grafik berjalan lancar
# dari terminal maupun saat dipanggil dari thread/GUI tanpa membuka jendela plot baru.
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from crypto_core import derive_keys, encrypt_aes_gcm, generate_salt
from roi import RONI_MARGIN_RATIO, extract_roi_pixels, normalize_image
from stego import (
    embed_frame_roni,
    get_max_ciphertext_bytes,
    get_roni_flat_indices,
)
from utils import OUTPUTS_DIR, create_dummy_medical_phantom, ensure_project_dirs


def compute_quality_metrics(
    original_img: Image.Image,
    stego_img: Image.Image,
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> Dict[str, Any]:
    """
    Menghitung PSNR, SSIM seluruh citra, serta memeriksa apakah piksel ROI 100% identik.
    """
    orig_arr = np.asarray(normalize_image(original_img), dtype=np.uint8)
    stego_arr = np.asarray(normalize_image(stego_img), dtype=np.uint8)

    if orig_arr.shape != stego_arr.shape:
        raise ValueError("Dimensi citra asli dan stego harus sama.")

    mse = float(np.mean((orig_arr.astype(np.float64) - stego_arr.astype(np.float64)) ** 2))
    if mse == 0.0:
        psnr_val = float("inf")
    else:
        psnr_val = float(peak_signal_noise_ratio(orig_arr, stego_arr, data_range=255))

    channel_axis = -1 if orig_arr.ndim == 3 else None
    ssim_val = float(
        structural_similarity(orig_arr, stego_arr, data_range=255, channel_axis=channel_axis)
    )

    # Pemeriksaan ketat: ROI tidak boleh berubah 1 piksel pun
    roi_orig = extract_roi_pixels(orig_arr, margin_ratio=margin_ratio)
    roi_stego = extract_roi_pixels(stego_arr, margin_ratio=margin_ratio)
    roi_diff = np.abs(roi_orig.astype(np.int16) - roi_stego.astype(np.int16))
    roi_identical = bool(np.all(roi_diff == 0))
    roi_identical_pct = float(np.mean(roi_diff == 0) * 100.0)

    return {
        "mse": round(mse, 6),
        "psnr_db": round(psnr_val, 3) if np.isfinite(psnr_val) else 100.0,
        "ssim": round(ssim_val, 6),
        "roi_identical": roi_identical,
        "roi_identical_pct": round(roi_identical_pct, 4),
        "roi_max_abs_diff": int(roi_diff.max()),
    }


def chi_square_pov_test(pixel_values: np.ndarray) -> Tuple[float, float]:
    """
    Menghitung uji Chi-Square Pairs of Values (Westfeld & Pfitzmann, 1999)
    pada array nilai piksel 8-bit 1D.

    KENAPA uji ini penting untuk steganalisis LSB?
    Pada citra alami, frekuensi pasangan nilai (2k, 2k+1) seperti (40, 41) biasanya
    tidak sama persis. Saat bit acak (ciphertext) disisipkan ke LSB, nilai 2k dan 2k+1
    saling bertukar sehingga frekuensinya cenderung menyatu (50:50).
    - p-value mendekati 1.0 -> distribusi pasangan terlalu seragam -> TERINDIKASI kuat ada LSB!
    - p-value mendekati 0.0 -> distribusi tampak alami -> tidak terdeteksi oleh chi-square ini.
    """
    hist = np.bincount(pixel_values.astype(np.uint8), minlength=256).astype(np.float64)
    even_counts = hist[0::2]  # frekuensi nilai 2k
    odd_counts = hist[1::2]   # frekuensi nilai 2k+1
    expected = (even_counts + odd_counts) / 2.0

    # Hanya pasangan yang memiliki sampel (expected > 0) yang dihitung
    valid = expected > 0
    df = int(np.sum(valid)) - 1
    if df <= 0:
        return 0.0, 0.0

    chi2_stat = float(np.sum(((even_counts[valid] - expected[valid]) ** 2) / expected[valid]))
    p_value = float(chi2.sf(chi2_stat, df))
    return chi2_stat, p_value


def chi_square_prefix_curve(
    image: Image.Image,
    percentages: List[int],
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> List[float]:
    """
    Menghitung kurva p-value chi-square pada potongan awal (prefix) RONI:
    misalnya 5%, 10%, 15%, ..., 100% dari slot RONI.

    Kurva inilah yang memperlihatkan perbedaan paling jelas antara:
    - Penyisipan BERURUTAN (p-value melonjak ke ~1.0 di awal RONI saat payload masih aktif),
    - Penyisipan ACAK PRNG (bit tersebar merata ke seluruh RONI sehingga tidak terjadi
      lonjakan mencolok di awal RONI).
    """
    arr = np.asarray(normalize_image(image), dtype=np.uint8)
    roni_indices = get_roni_flat_indices(arr.shape, margin_ratio=margin_ratio)
    roni_values = arr.reshape(-1)[roni_indices]

    p_values: List[float] = []
    n = len(roni_values)
    for pct in percentages:
        end_idx = max(64, int(round(n * pct / 100.0)))
        _, p_val = chi_square_pov_test(roni_values[:end_idx])
        p_values.append(p_val)
    return p_values


def evaluate_capacities(
    sizes: List[Tuple[int, int]] = ((256, 256), (512, 512), (1024, 1024), (2048, 2048)),
    margin_ratio: float = RONI_MARGIN_RATIO,
) -> List[Dict[str, Any]]:
    """Menghitung kapasitas efektif RONI pada berbagai resolusi citra (Grayscale & RGB)."""
    rows = []
    for w, h in sizes:
        gray_bytes = get_max_ciphertext_bytes((h, w), margin_ratio=margin_ratio)
        rgb_bytes = get_max_ciphertext_bytes((h, w, 3), margin_ratio=margin_ratio)
        rows.append(
            {
                "label": f"{w}x{h}",
                "width": w,
                "height": h,
                "gray_bytes": gray_bytes,
                "gray_kb": round(gray_bytes / 1024.0, 2),
                "rgb_bytes": rgb_bytes,
                "rgb_kb": round(rgb_bytes / 1024.0, 2),
            }
        )
    return rows


def run_full_evaluation(output_dir: str = OUTPUTS_DIR) -> Dict[str, Any]:
    """
    Menjalankan rangkaian evaluasi lengkap dan menyimpan 3 grafik ke `output_dir`:
    1. `eval_capacity_sizes.png`
    2. `eval_psnr_ssim.png`
    3. `eval_chisquare_comparison.png`
    """
    ensure_project_dirs()
    os.makedirs(output_dir, exist_ok=True)

    # Buat citra phantom medis dummy 512x512 (bukan citra pasien nyata)
    phantom_path = os.path.join(output_dir, "_eval_phantom_512.png")
    create_dummy_medical_phantom(phantom_path, width=512, height=512, seed=2026)
    with Image.open(phantom_path) as img:
        cover_img = normalize_image(img)

    # -------------------------------------------------------------------------
    # 1. Evaluasi Kapasitas pada Berbagai Ukuran Citra
    # -------------------------------------------------------------------------
    cap_rows = evaluate_capacities()
    labels = [r["label"] for r in cap_rows]
    gray_kb = [r["gray_kb"] for r in cap_rows]
    rgb_kb = [r["rgb_kb"] for r in cap_rows]

    x = np.arange(len(labels))
    bar_w = 0.36
    fig, ax = plt.subplots(figsize=(7.5, 4.5))
    b1 = ax.bar(x - bar_w / 2, gray_kb, width=bar_w, label="Grayscale 8-bit (1 kanal)", color="#1E3A8A")
    b2 = ax.bar(x + bar_w / 2, rgb_kb, width=bar_w, label="RGB 8-bit (3 kanal)", color="#3B82F6")
    ax.set_title("Kapasitas Penyimpanan Efektif RONI (Margin 15%) pada Berbagai Resolusi")
    ax.set_xlabel("Resolusi Citra (piksel)")
    ax.set_ylabel("Kapasitas Maksimum Ciphertext+Tag (KB)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()
    for bars in (b1, b2):
        for bar in bars:
            h_val = bar.get_height()
            ax.annotate(f"{h_val:.1f}", (bar.get_x() + bar.get_width() / 2, h_val),
                        ha="center", va="bottom", fontsize=8, xytext=(0, 3), textcoords="offset points")
    cap_chart_path = os.path.join(output_dir, "eval_capacity_sizes.png")
    fig.tight_layout()
    fig.savefig(cap_chart_path, dpi=300)
    plt.close(fig)

    # -------------------------------------------------------------------------
    # 2. Evaluasi PSNR, SSIM, dan Identitas ROI 100% terhadap Rasio Payload
    # -------------------------------------------------------------------------
    max_ct = get_max_ciphertext_bytes(np.asarray(cover_img).shape)
    fill_ratios = [5, 15, 30, 50, 75, 95]
    psnr_list, ssim_list, quality_rows = [], [], []

    salt = generate_salt()
    enc_key, stego_key = derive_keys("EvalPass!2026", salt)

    for pct in fill_ratios:
        target_plain_len = max(32, int(max_ct * pct / 100.0) - 16)
        dummy_plain = os.urandom(target_plain_len)
        nonce, ct = encrypt_aes_gcm(dummy_plain, enc_key)
        stego_img = embed_frame_roni(cover_img, salt, nonce, ct, stego_key, sequential=False)
        metrics = compute_quality_metrics(cover_img, stego_img)
        assert metrics["roi_identical"] is True, "ROI HARUS 100% identik!"

        psnr_list.append(metrics["psnr_db"])
        ssim_list.append(metrics["ssim"])
        quality_rows.append({"fill_pct": pct, "bytes": len(ct), **metrics})

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 4.2))
    ax1.plot(fill_ratios, psnr_list, marker="o", linewidth=2, color="#1D4ED8")
    ax1.set_title("PSNR Seluruh Citra vs Pengisian RONI\n(Citra Phantom 512x512 Grayscale)")
    ax1.set_xlabel("Pengisian Kapasitas RONI (%)")
    ax1.set_ylabel("PSNR (dB)")
    ax1.grid(True, linestyle="--", alpha=0.4)

    ax2.plot(fill_ratios, ssim_list, marker="s", linewidth=2, color="#0F766E")
    ax2.set_title("SSIM Seluruh Citra vs Pengisian RONI\n(Area ROI Terbukti 100% Identik)")
    ax2.set_xlabel("Pengisian Kapasitas RONI (%)")
    ax2.set_ylabel("SSIM")
    ax2.set_ylim(0.995, 1.0005)
    ax2.grid(True, linestyle="--", alpha=0.4)

    quality_chart_path = os.path.join(output_dir, "eval_psnr_ssim.png")
    fig.tight_layout()
    fig.savefig(quality_chart_path, dpi=300)
    plt.close(fig)

    # -------------------------------------------------------------------------
    # 3. Uji Chi-Square Steganalisis: Cover Asli vs Berurutan vs Acak (PRNG)
    # -------------------------------------------------------------------------
    # Kita sisipkan payload sebesar 30% kapasitas RONI untuk melihat perbedaan pola statistik
    payload_30 = os.urandom(int(max_ct * 0.30) - 16)
    nonce_c, ct_c = encrypt_aes_gcm(payload_30, enc_key)
    stego_seq = embed_frame_roni(cover_img, salt, nonce_c, ct_c, stego_key, sequential=True)
    stego_rnd = embed_frame_roni(cover_img, salt, nonce_c, ct_c, stego_key, sequential=False)

    prefixes = list(range(5, 105, 5))
    p_cover = chi_square_prefix_curve(cover_img, prefixes)
    p_seq = chi_square_prefix_curve(stego_seq, prefixes)
    p_rnd = chi_square_prefix_curve(stego_rnd, prefixes)

    fig, ax = plt.subplots(figsize=(8.2, 4.6))
    ax.plot(prefixes, p_cover, linestyle="--", marker="^", markersize=4, color="#475569", label="Citra Asli (Cover)")
    ax.plot(prefixes, p_seq, marker="o", markersize=5, linewidth=2, color="#DC2626", label="LSB Berurutan (Sequential, 30% RONI)")
    ax.plot(prefixes, p_rnd, marker="s", markersize=5, linewidth=2, color="#2563EB", label="LSB Acak (CSPRNG ChaCha20, 30% RONI)")
    ax.set_title("Uji Steganalisis Chi-Square (Westfeld-Pfitzmann) pada Prefix RONI")
    ax.set_xlabel("Persentase Prefix Wilayah RONI yang Dianalisis (%)")
    ax.set_ylabel("p-value Chi-Square (mendekati 1 = terindikasi LSB)")
    ax.set_ylim(-0.05, 1.08)
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(loc="best")

    chi_chart_path = os.path.join(output_dir, "eval_chisquare_comparison.png")
    fig.tight_layout()
    fig.savefig(chi_chart_path, dpi=300)
    plt.close(fig)

    # Bersihkan file sementara phantom evaluasi
    if os.path.exists(phantom_path):
        os.remove(phantom_path)

    return {
        "capacities": cap_rows,
        "quality_by_fill": quality_rows,
        "chi_square_summary": {
            "payload_fill_pct": 30,
            "prefix_20pct_p_cover": round(p_cover[3], 6),
            "prefix_20pct_p_sequential": round(p_seq[3], 6),
            "prefix_20pct_p_random": round(p_rnd[3], 6),
            "full_roni_p_cover": round(p_cover[-1], 6),
            "full_roni_p_sequential": round(p_seq[-1], 6),
            "full_roni_p_random": round(p_rnd[-1], 6),
        },
        "charts": {
            "capacity": cap_chart_path,
            "psnr_ssim": quality_chart_path,
            "chi_square": chi_chart_path,
        },
    }


if __name__ == "__main__":
    summary = run_full_evaluation()
    print("=== HASIL EVALUASI STEGANOCRYPTO MEDIS ===")
    print("\n1. Kapasitas RONI (Margin 15%):")
    for r in summary["capacities"]:
        print(f"   {r['label']:>9} -> Grayscale: {r['gray_kb']:>7.2f} KB | RGB: {r['rgb_kb']:>8.2f} KB")

    print("\n2. Kualitas Citra (Phantom 512x512 Grayscale):")
    for q in summary["quality_by_fill"]:
        print(
            f"   Fill {q['fill_pct']:>2}% ({q['bytes']:>5} B) -> "
            f"PSNR: {q['psnr_db']:>6.3f} dB | SSIM: {q['ssim']:.6f} | ROI Identik: {q['roi_identical_pct']}%"
        )

    cs = summary["chi_square_summary"]
    print("\n3. Uji Chi-Square (Payload 30% RONI):")
    print(f"   Prefix 20% RONI -> Cover: {cs['prefix_20pct_p_cover']} | Berurutan: {cs['prefix_20pct_p_sequential']} | Acak PRNG: {cs['prefix_20pct_p_random']}")
    print(f"   Penuh 100% RONI -> Cover: {cs['full_roni_p_cover']} | Berurutan: {cs['full_roni_p_sequential']} | Acak PRNG: {cs['full_roni_p_random']}")

    print("\n4. Grafik tersimpan di:")
    for name, path in summary["charts"].items():
        print(f"   - {name}: {path}")

