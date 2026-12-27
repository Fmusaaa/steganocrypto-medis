# SteganoCrypto Medis

**Sistem Penyisipan Data Pasien Terenkripsi dan Terautentikasi pada Citra Medis menggunakan Steganografi LSB (RONI), AES-256-GCM, dan Tanda Tangan Digital Ed25519.**

Aplikasi desktop berbasis Python (Tkinter) untuk menyisipkan data pasien (*dummy*) beserta bukti keaslian dokter ke dalam citra medis PNG tanpa menyentuh area diagnostik utama (**ROI**).

---

## Daftar Isi
1. [Latar Belakang & Tiga Properti Keamanan](#1-latar-belakang--tiga-properti-keamanan)
2. [Konsep ROI / RONI](#2-konsep-roi--roni)
3. [Alur Kerja Lengkap (Encode & Verifikasi)](#3-alur-kerja-lengkap-encode--verifikasi)
4. [Format Data & Frame Biner](#4-format-data--frame-biner)
5. [Penjelasan Lengkap Setiap File & Fungsinya](#5-penjelasan-lengkap-setiap-file--fungsinya)
6. [Instalasi & Persyaratan](#6-instalasi--persyaratan)
7. [Panduan Cara Menjalankan](#7-panduan-cara-menjalankan)
8. [Arti 3 Status Verifikasi](#8-arti-3-status-verifikasi)
9. [Pengujian (`pytest`) & Evaluasi Grafik](#9-pengujian-pytest--evaluasi-grafik)
10. [Keterbatasan Sistem, Etika Data & Pengembangan Lanjutan](#10-keterbatasan-sistem-etika-data--pengembangan-lanjutan)

---

## 1. Latar Belakang & Tiga Properti Keamanan

Citra medis (seperti rontgen) dan catatan pasien sering disimpan secara terpisah sehingga berisiko tertukar, bocor, atau dimanipulasi. Sistem ini menyatukan keduanya di dalam satu citra PNG dengan tiga jaminan kriptografi:

| Properti Keamanan | Mekanisme yang Digunakan | Tujuan |
| :--- | :--- | :--- |
| **Kerahasiaan** (*Confidentiality*) | **AES-256-GCM** + **PBKDF2-HMAC-SHA256** (`600.000` iterasi, salt acak 16 B) + **HKDF-Expand** | Data pasien tidak dapat dibaca pihak yang tidak mengetahui password, dan serangan *brute-force* diperlambat drastis. |
| **Integritas** (*Integrity*) | **SHA-256 piksel ROI** + **Tag Autentikasi AES-GCM (16 B)** + **AAD versi (`MEDSTEGO-V1`)** | Mendeteksi perubahan sekecil 1 piksel di area diagnostik (ROI) maupun 1 bit di data terenkripsi (RONI). |
| **Autentikasi & Nirsangkal** (*Authentication & Non-Repudiation*) | **Tanda Tangan Digital Ed25519 (64 B)** + pengikatan **fingerprint kunci publik (`doctor_key_fp`)** + enkripsi file PEM (`BestAvailableEncryption`) | Membuktikan data pasien + hash ROI benar-benar ditandatangani oleh pemegang kunci privat yang sah, sekaligus mengikat identitas kunci publik dokter secara kriptografis ke payload. |

---

## 2. Konsep ROI / RONI

Citra dibagi secara otomatis menjadi dua wilayah berdasarkan konstanta margin **15% di setiap sisi** (`RONI_MARGIN_RATIO = 0.15`):

```text
+-----------------------------------------------+
|               RONI (15% atas)                 |
|      +---------------------------------+      |
|      |                                 |      |
| RONI |      ROI (Area Diagnostik)      | RONI |
| 15%  |    70% x 70% bagian tengah      | 15%  |
| kiri |  PIKSEL TIDAK BOLEH BERUBAH 0%  | kanan|
|      |                                 |      |
|      +---------------------------------+      |
|               RONI (15% bawah)                |
+-----------------------------------------------+
```

- **ROI (*Region of Interest*)**: Persegi panjang di tengah citra (70% × 70%). Piksel ROI **tidak pernah disentuh** saat penyisipan agar tidak mengganggu diagnosis dokter (selisih piksel = `0`, identik **100%**).
- **RONI (*Region of Non-Interest*)**: Area tepi di sekeliling ROI. Seluruh bit frame terenkripsi hanya disisipkan pada LSB piksel di wilayah RONI.
- **Mengapa margin 15% ditetapkan sebagai konstanta?** Supaya saat proses *decode*, penerima dapat menghitung ulang koordinat ROI dan RONI hanya dari lebar × tinggi citra tanpa perlu menyisipkan header koordinat tambahan.
- **Mode citra**: Citra grayscale dipertahankan sebagai **8-bit `L`** (1 bit/piksel RONI) agar tidak memicu anomali antar-kanal warna `R≠G≠B`, sedangkan citra berwarna diproses sebagai **8-bit `RGB`** (3 bit/piksel RONI).

---

## 3. Alur Kerja Lengkap (Encode & Verifikasi)

### A. Alur Encode (Hide Data)
1. **Validasi & Normalisasi**: Citra PNG dibaca dan dinormalisasi ke 8-bit `L` atau `RGB`.
2. **Hitung Hash ROI**: `SHA-256` dihitung dari metadata dimensi (`shape|dtype`) + seluruh byte piksel ROI → menghasilkan `roi_hash`.
3. **Susun Data Pasien**: Data pasien *dummy* (`patient_id`, `notes`, `timestamp`, `doctor_id`) digabung dengan `roi_hash` dan **`doctor_key_fp`** (SHA-256 64-hex dari kunci publik dokter) menjadi JSON UTF-8 kanonis (`message_bytes`).
4. **Tanda Tangan Dokter (*Sign-then-Encrypt*)**: Dokter menandatangani `message_bytes` dengan kunci privat **Ed25519** (file PEM mendukung proteksi *passphrase* via `BestAvailableEncryption`), menghasilkan tanda tangan 64 byte, lalu digabung menjadi `plaintext_payload`.
5. **Derivasi 2 Kunci (*Key Separation*)**: Password + `salt` acak 16 byte diproses dengan **PBKDF2-HMAC-SHA256 (600.000 iterasi)** menjadi `master_key` (32 B), lalu dipecah via **HKDF-Expand** menjadi:
   - `enc_key` (32 B) untuk enkripsi AES-256-GCM.
   - `stego_key` (32 B) untuk kunci CSPRNG urutan piksel RONI.
6. **Enkripsi AES-256-GCM**: `plaintext_payload` dienkripsi memakai `enc_key`, `nonce` acak 12 byte, dan `AAD = b"MEDSTEGO-V1"` → menghasilkan `ciphertext + tag (16 B)`.
7. **Penyisipan LSB di RONI**: `salt` (128 bit) ditulis berurutan di awal RONI; sisa frame (`nonce | ct_len | ciphertext+tag`) disisipkan secara acak di sisa RONI memakai **CSPRNG berbasis ChaCha20** dari `stego_key`.
8. **Simpan Lossless & Log Audit**: Citra disimpan sebagai **PNG lossless** (gambar asli tidak diubah), dan metadata teknis dicatat ke `assets/history.json` (**tanpa data pasien dan tanpa password**).

### B. Alur Decode & Verifikasi
1. **Cek Format**: Jika citra berformat JPEG, langsung ditolak dengan status **`TIDAK VALID`** dan penjelasan bahwa kompresi JPEG merusak bit LSB.
2. **Ekstrak `salt` & Turunkan Kunci**: Baca 128 bit pertama RONI untuk mendapatkan `salt`, lalu turunkan `enc_key` dan `stego_key` dari password.
3. **Validasi Panjang Frame**: Bangkitkan permutasi RONI dari `stego_key`, baca `nonce` (12 B) + `ct_len` (4 B), lalu cek `16 <= ct_len <= kapasitas_sisa_roni` sebelum membaca bit ciphertext (melindungi dari gambar bukan stego atau panjang yang dimanipulasi).
4. **Dekripsi AES-256-GCM**: Dekripsi dan verifikasi tag autentikasi GCM. Jika gagal → status **`TIDAK VALID`**.
5. **Verifikasi Tanda Tangan Ed25519 & Pengikatan Kunci Publik**: Cocokkan tanda tangan 64 byte terhadap `message_bytes` memakai kunci publik dokter (`.pem`), **dan** pastikan `doctor_key_fp` di dalam payload yang ditandatangani sama persis dengan SHA-256 file kunci publik tersebut. Jika salah satu gagal → status **`TIDAK VALID`**.
6. **Bandingkan `roi_hash`**: Hitung ulang `SHA-256` dari piksel ROI citra saat ini dan bandingkan dengan `roi_hash` yang ditandatangani dokter:
   - Jika berbeda → status **`ROI DIMANIPULASI`**.
   - Jika sama → status **`ASLI`**.

---

## 4. Format Data & Frame Biner

### Lapisan Dalam (Plaintext sebelum dienkripsi)
```text
+-------------------+---------------------------------------------+----------------------+
| msg_len (4 byte)  |      message_bytes (JSON UTF-8 kanonis)     |  signature (64 byte) |
| uint32 big-endian | {doctor_id,doctor_key_fp,notes,patient_id,  |       Ed25519        |
|                   |             roi_hash,timestamp}             |                      |
+-------------------+---------------------------------------------+----------------------+
```

### Lapisan Luar (Frame biner yang disisipkan ke RONI — TANPA header tetap `"STEG"`)
```text
+---------------+----------------+----------------------+------------------------------+
|  salt (16 B)  |  nonce (12 B)  | ct_len (4 B, uint32) |  ciphertext + GCM tag (N B)  |
+---------------+----------------+----------------------+------------------------------+
 <-- 128 bit --> <------------------- (16 + N) * 8 bit ------------------------------->
 Posisi TETAP     Posisi ACAK di sisa slot RONI (CSPRNG ChaCha20 dari stego_key)
 di awal RONI
```

- **Mengapa tanpa header tetap seperti `"STEG"`?** Header tetap mudah dicari oleh alat steganalisis untuk menandai bahwa gambar berisi pesan rahasia.
- **Mengapa `salt` tetap berada di posisi awal RONI?** Karena penerima belum memiliki `stego_key` sebelum membaca `salt` terlebih dahulu. Karena `salt` bersifat acak seragam dan bukan rahasia, posisi tetap ini aman.

---

## 5. Penjelasan Lengkap Setiap File & Fungsinya

### Struktur Folder
```text
stegano-crypto-app/
├── roi.py              # Pembagian ROI/RONI & hash integritas ROI
├── stego.py            # Steganografi LSB pada RONI dengan CSPRNG ChaCha20
├── crypto_core.py      # Derivasi 2 kunci (PBKDF2 + HKDF) & AES-256-GCM
├── signing.py          # Pembuatan kunci & tanda tangan digital Ed25519
├── payload.py          # Serialisasi/deserialisasi payload & frame biner
├── pipeline.py         # Orkestrasi penuh Encode & Verify (dipakai GUI & CLI)
├── utils.py            # Validasi gambar, phantom dummy, log audit, ekspor laporan
├── evaluation.py       # Metrik PSNR, SSIM, kapasitas, chi-square & grafik PNG
├── cli_demo.py         # Antarmuka terminal (demo, keygen, encode, verify)
├── Main.py             # Antarmuka desktop Tkinter (5 halaman)
├── requirements.txt    # Daftar dependensi Python
├── pytest.ini          # Konfigurasi pytest
├── outputs/            # 3 grafik evaluasi (300 DPI) siap masuk laporan
└── tests/              # 8 file pytest (35 skenario uji otomatis)
```

### Rincian Fungsi Tiap Modul

| File | Fungsi / Kelas Utama | Kegunaan |
| :--- | :--- | :--- |
| **`roi.py`** | `normalize_image(image)` | Menyeragamkan citra ke 8-bit `L` (grayscale) atau 8-bit `RGB`. |
| | `get_roi_bounds(h, w)` | Menghitung koordinat `(y_start, y_end, x_start, x_end)` dengan margin 15%. |
| | `create_roni_mask(h, w)` | Membuat mask boolean 2D (`True` = RONI, `False` = ROI). |
| | `extract_roi_pixels(arr)` | Mengambil potongan array piksel di dalam area ROI. |
| | `compute_roi_hash(img)` | Menghitung `SHA-256` dari `shape\|dtype` + byte piksel ROI. |
| **`stego.py`** | `get_roni_flat_indices(shape)` | Mendapatkan indeks 1D seluruh slot bit di wilayah RONI (2D/3D). |
| | `get_max_ciphertext_bytes(shape)` | Menghitung kapasitas maksimum byte `ciphertext+tag` di RONI. |
| | `generate_roni_permutation(n, key)` | Membentuk permutasi indeks acak deterministik memakai **CSPRNG ChaCha20**. |
| | `embed_frame_roni(...)` | Menyisipkan `salt` (berurutan) + `nonce\|ct_len\|ct` (acak) ke LSB RONI. |
| | `extract_salt_roni(img)` | Membaca 16 byte `salt` dari 128 bit pertama RONI. |
| | `extract_frame_body_roni(...)` | Memvalidasi `ct_len` terhadap kapasitas RONI lalu mengekstrak `nonce` & `ct`. |
| **`crypto_core.py`** | `generate_salt()` | Membangkitkan 16 byte `salt` acak kriptografis (`os.urandom`). |
| | `derive_keys(password, salt)` | Menurunkan `(enc_key, stego_key)` via PBKDF2 (`600.000` iter) + HKDF-Expand. |
| | `encrypt_aes_gcm(pt, key)` | Enkripsi AES-256-GCM dengan nonce acak 12 B dan `AAD = b"MEDSTEGO-V1"`. |
| | `decrypt_aes_gcm(nonce, ct, key)` | Dekripsi AES-256-GCM sekaligus verifikasi tag autentikasi 16 B. |
| **`signing.py`** | `generate_doctor_keypair()` | Membuat pasangan kunci `(private_key, public_key)` Ed25519 baru. |
| | `save/load_private_key_pem(...)` | Menyimpan & memuat kunci privat Ed25519 (PKCS8 PEM) dengan dukungan enkripsi *passphrase* (`BestAvailableEncryption`). |
| | `save/load_public_key_pem(...)` | Menyimpan & memuat kunci publik Ed25519 dalam format PEM. |
| | `sign_message(msg, priv_key)` | Menandatangani byte pesan (menghasilkan signature 64 byte). |
| | `verify_signature(msg, sig, pub)` | Memverifikasi tanda tangan Ed25519 (`True`/`False`). |
| | `get_public_key_fingerprint(pub, full)` | Menghasilkan SHA-256 kunci publik: **64 hex penuh** (`full=True`) untuk diikat ke payload (`doctor_key_fp`), dan **16 hex singkat** (`full=False`) khusus untuk tampilan GUI & log audit. |
| **`payload.py`** | `build_patient_record_bytes(...)` | Menyusun data pasien *dummy* + `roi_hash` + `doctor_key_fp` (64 hex) ke JSON UTF-8 kanonis. |
| | `pack_signed_payload(msg, sig)` | Mengemas `msg_len(4B) \| msg \| sig(64B)` sebelum dienkripsi. |
| | `unpack_signed_payload(pt)` | Membongkar plaintext hasil dekripsi menjadi `(raw_msg, dict, sig)`. |
| | `serialize/deserialize_binary_frame` | Utilitas serialisasi/deserialisasi frame biner utuh. |
| **`pipeline.py`** | `estimate_required_ciphertext_bytes` | Menghitung estimasi kebutuhan byte untuk indikator kapasitas GUI. |
| | `encode_medical_image(...)` | Menjalankan seluruh 8 langkah encode dari citra PNG input hingga PNG output. |
| | `verify_medical_image(...)` | Menjalankan seluruh 6 langkah decode & mengembalikan 1 dari 3 status resmi. |
| **`utils.py`** | `validate_cover_image_path(path)` | Memvalidasi citra input encode (wajib lossless, menolak JPEG). |
| | `inspect_verify_image_path(path)` | Memeriksa citra verifikasi & mendeteksi format JPEG secara eksplisit. |
| | `create_dummy_medical_phantom(...)` | Membuat citra phantom rontgen sintetis 8-bit PNG (100% dummy). |
| | `load/add/clear_audit_log(...)` | Mengelola `assets/history.json` **tanpa data pasien dan tanpa password**. |
| | `export_verification_report(...)` | Mengekspor hasil verifikasi lengkap ke file laporan `.txt`. |
| **`evaluation.py`** | `compute_quality_metrics(orig, stego)` | Menghitung MSE, PSNR, SSIM, dan memastikan ROI identik 100%. |
| | `chi_square_pov_test(pixels)` | Menghitung statistik & `p-value` uji Chi-Square (Westfeld-Pfitzmann). |
| | `evaluate_capacities(sizes)` | Menghitung kapasitas RONI pada resolusi 256² hingga 2048². |
| | `run_full_evaluation(output_dir)` | Menjalankan semua eksperimen & menyimpan 3 grafik PNG 300 DPI. |
| **`Main.py`** | `MedicalStegoApp` | Aplikasi GUI Tkinter dengan 5 halaman (`Hide`, `Verify`, `Doctor Keys`, `Audit History`, `Help & Eval`), preview batas ROI, indikator kapasitas, banner warna status, & ekspor laporan. |
| **`cli_demo.py`** | `main()` | CLI untuk menjalankan `demo`, `keygen`, `encode`, dan `verify` lewat terminal. |

---

## 6. Instalasi & Persyaratan

- **Python 3.10+** (diuji pada Python 3.13)
- Instal seluruh dependensi:
  ```bash
  pip install -r requirements.txt
  ```
  Library yang digunakan: `Pillow`, `cryptography`, `numpy`, `scikit-image`, `matplotlib`, dan `pytest`.

---

## 7. Panduan Cara Menjalankan

### A. Menjalankan Aplikasi GUI
```bash
python Main.py
```
Langkah cepat mencoba dari awal di GUI:
1. Klik menu **Doctor Keys** di sidebar kiri → (disarankan) isi *Passphrase Proteksi Kunci Privat PEM* → klik **Generate Keypair Dokter (Ed25519)**. Kunci privat dan publik otomatis tersimpan di folder `keys/` dan langsung terisi ke form *Hide* dan *Verify*.
2. Klik menu **Hide (Encode)** → klik tombol **Dummy PNG** (untuk membuat & memuat citra phantom 512×512 dengan garis kotak hijau penanda ROI), isi `ID Pseudonim Pasien` (mis. `PSN-DUMMY-001`), `ID Dokter` (mis. `DR-RAD-01`), `Catatan Singkat`, dan `Password`. Perhatikan indikator kapasitas RONI di bawahnya, lalu klik **Encode & Simpan PNG**.
3. Klik menu **Verify (Decode)** → pilih file `_stego.png` hasil encode, masukkan password yang sama, lalu klik **Verifikasi Citra**. Kamu juga bisa menekan **Export Laporan (.txt)** untuk menyimpan hasil verifikasi.

### B. Menjalankan lewat Terminal (`cli_demo.py`)
```bash
# 1. Jalankan demo end-to-end otomatis (buat phantom, keypair, encode, verify benar & salah)
python cli_demo.py demo

# 2. Generate keypair dokter manual (dengan passphrase PEM)
python cli_demo.py keygen --out-dir keys --prefix dr_rad01 --key-passphrase "PassPEM#2026"

# 3. Encode manual
python cli_demo.py encode ^
  --input assets/dummy_thorax_512.png ^
  --output outputs/stego.png ^
  --patient-id PSN-DUMMY-01 ^
  --doctor-id DR-RAD-01 ^
  --notes "Rontgen thorax dummy normal" ^
  --password "PasswordKuat#2026" ^
  --privkey keys/dr_rad01_private.pem ^
  --key-passphrase "PassPEM#2026"

# 4. Verify manual
python cli_demo.py verify ^
  --input outputs/stego.png ^
  --password "PasswordKuat#2026" ^
  --pubkey keys/dr_rad01_public.pem
```

---

## 8. Arti 3 Status Verifikasi

| Status | Warna di GUI | Makna Teknis |
| :--- | :---: | :--- |
| **`ASLI`** | Hijau | Dekripsi AES-256-GCM berhasil, tanda tangan Ed25519 dokter sah, `doctor_key_fp` cocok, dan hash SHA-256 ROI cocok 100%. Citra dan data pasien asli serta utuh. |
| **`ROI DIMANIPULASI`** | Kuning | Dekripsi berhasil dan tanda tangan dokter sah, **tetapi** piksel di area diagnostik (ROI) telah diubah sehingga hash ROI tidak cocok. |
| **`TIDAK VALID`** | Merah | Password salah, tanda tangan / `doctor_key_fp` tidak cocok dengan kunci publik dokter, citra bukan hasil stego, panjang frame dimanipulasi, atau citra pernah dikompresi ke JPEG. |

---

## 9. Pengujian (`pytest`) & Evaluasi Grafik

### Menjalankan Seluruh 35 Pengujian Otomatis
```bash
python -m pytest -v
```
Skenario yang diuji di folder `tests/` meliputi:
- Password benar (`ASLI`), password salah (`TIDAK VALID`), kunci publik dokter lain (`TIDAK VALID`).
- Enkripsi kunci privat PEM dengan *passphrase* (`BestAvailableEncryption`) & pengikatan `doctor_key_fp` 64-hex.
- Manipulasi piksel di area ROI (`ROI DIMANIPULASI`).
- Pesan melebihi kapasitas RONI (`CapacityError`), citra bukan hasil stego (`TIDAK VALID`).
- Konversi ke JPEG baik langsung `.jpg` maupun JPEG→PNG (`TIDAK VALID` dengan pesan jelas).
- Manipulasi 4 byte panjang frame (`TIDAK VALID`).
- Jaminan piksel ROI identik 100% dan log audit bebas data pasien/password.

### Menjalankan Evaluasi & Membuat Grafik Laporan
```bash
python evaluation.py
```
Menghasilkan 3 grafik PNG resolusi tinggi (300 DPI) di folder `outputs/`:
1. `outputs/eval_capacity_sizes.png` — Perbandingan kapasitas efektif RONI (KB) pada resolusi 256×256, 512×512, 1024×1024, dan 2048×2048 (Grayscale & RGB).
2. `outputs/eval_psnr_ssim.png` — Grafik PSNR (dB) dan SSIM seluruh citra terhadap rasio pengisian RONI (5%–95%) dengan verifikasi ROI 100% identik.
3. `outputs/eval_chisquare_comparison.png` — Perbandingan kurva `p-value` uji Chi-Square (Westfeld-Pfitzmann) pada prefix RONI antara Citra Asli, LSB Berurutan (*sequential*), dan LSB Acak (**CSPRNG ChaCha20**).

---

## 10. Keterbatasan Sistem, Etika Data & Pengembangan Lanjutan

1. **Hanya Data Dummy**: Proyek ini dirancang hanya menggunakan data pasien *dummy* dan citra phantom sintetis/dataset publik — **dilarang** memasukkan data pasien asli. File `assets/history.json` juga tidak pernah mencatat data pasien maupun password.
2. **Distribusi Kunci Simetris (Berbagi Password)**: Saat ini pengirim dan penerima masih harus menyepakati *password* yang sama untuk dekripsi AES-256-GCM (masalah klasik distribusi kunci simetris). **Pengembangan lanjutan**: gunakan **kriptografi hibrida** (misalnya **X25519 ECDH + HKDF + AES-256-GCM**) agar pengirim dapat mengenkripsi memakai kunci publik penerima tanpa perlu berbagi password terlebih dahulu.
3. **Timestamp & Perlindungan *Replay***: Nilai `timestamp` saat ini diisi dari jam sisi pengirim tanpa *Trusted Timestamping Authority (TSA)* maupun registri server. Artinya, sistem belum mencegah *replay attack* (payload valid lama dipakai ulang pada citra yang sama).
4. **Steganalisis (Chi-Square Bukan Bukti "Tidak Terdeteksi")**: Meskipun pengacakan berbasis **ChaCha20 CSPRNG** menekan lonjakan lokal uji chi-square secara signifikan dibanding penyisipan berurutan, lolos uji chi-square **tidak** membuktikan citra mustahil dideteksi. Teknik steganalisis lanjutan seperti **RS Analysis** atau **Sample Pair Analysis (SPA)** tetap dapat mendeteksi penyisipan LSB, terutama pada rasio pengisian tinggi.
5. **Kompresi Lossy (JPEG)**: Kompresi *lossy* (JPEG), *resize*, atau *crop* akan merusak bit LSB dan menyebabkan verifikasi gagal (`TIDAK VALID`). Citra hasil wajib disimpan dan dikirim dalam format **PNG (lossless)**.
6. **Cakupan Format Citra (Bukan DICOM)**: Lingkungan rumah sakit nyata menggunakan standar **DICOM** (12/16-bit dengan tag metadata klinis standar). Proyek ini membatasi cakupan pada citra **8-bit PNG** sebagai pembuktian konsep akademik.
