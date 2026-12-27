<!-- Laporan tugas kuliah Kriptografi: SteganoCrypto Medis. Versi Word: Laporan SteganoCrypto Medis.docx -->

**LAPORAN TUGAS MATA KULIAH KRIPTOGRAFI**

**IMPLEMENTASI AES-256-GCM, ED25519, DAN STEGANOGRAFI LSB BERBASIS RONI UNTUK PENGAMANAN DATA PASIEN PADA CITRA MEDIS**

**(Studi Kasus: Aplikasi SteganoCrypto Medis)**

[Logo Universitas]

Disusun oleh:

[Nama Mahasiswa]

NIM: [NIM]

Mata Kuliah: [Mata Kuliah Kriptografi]

Dosen Pengampu: [Dosen Pengampu]

**PROGRAM STUDI [PROGRAM STUDI]**

**[UNIVERSITAS]**

**2026**

# KATA PENGANTAR

Puji syukur penulis panjatkan ke hadirat Tuhan Yang Maha Esa karena atas rahmat-Nya laporan tugas mata kuliah [Mata Kuliah Kriptografi] yang berjudul "Implementasi AES-256-GCM, Ed25519, dan Steganografi LSB Berbasis RONI untuk Pengamanan Data Pasien pada Citra Medis (Studi Kasus: Aplikasi SteganoCrypto Medis)" dapat diselesaikan.

Laporan ini membahas rancangan, implementasi, dan pengujian aplikasi SteganoCrypto Medis, yaitu sistem yang mengenkripsi data pasien dengan AES-256-GCM, menandatanganinya dengan Ed25519, lalu menyisipkannya ke bagian tepi (RONI) citra medis PNG tanpa menyentuh area diagnostik (ROI). Seluruh data pasien yang digunakan dalam laporan ini adalah data dummy dan citra yang digunakan adalah phantom sintetis, bukan citra pasien nyata.

Penulis mengucapkan terima kasih kepada [Dosen Pengampu] selaku dosen pengampu atas bimbingan selama perkuliahan. Penulis menyadari bahwa laporan ini masih memiliki kekurangan, sehingga kritik dan saran yang membangun sangat diharapkan.

[Kota], Desember 2026

Penulis

# DAFTAR ISI

- [BAB I PENDAHULUAN](#bab-i-pendahuluan)
    - [1.1 Latar Belakang](#11-latar-belakang)
    - [1.2 Rumusan Masalah](#12-rumusan-masalah)
    - [1.3 Tujuan](#13-tujuan)
    - [1.4 Batasan Masalah](#14-batasan-masalah)
    - [1.5 Manfaat](#15-manfaat)
- [BAB II LANDASAN TEORI](#bab-ii-landasan-teori)
    - [2.1 Konsep Dasar Kriptografi dan Tujuan Keamanan](#21-konsep-dasar-kriptografi-dan-tujuan-keamanan)
    - [2.2 Advanced Encryption Standard (AES)](#22-advanced-encryption-standard-aes)
    - [2.3 Mode Galois/Counter (GCM) dan AEAD](#23-mode-galoiscounter-gcm-dan-aead)
    - [2.4 Fungsi Hash SHA-256](#24-fungsi-hash-sha-256)
    - [2.5 HMAC, PBKDF2, dan HKDF](#25-hmac-pbkdf2-dan-hkdf)
    - [2.6 Tanda Tangan Digital Ed25519](#26-tanda-tangan-digital-ed25519)
    - [2.7 ChaCha20 sebagai CSPRNG](#27-chacha20-sebagai-csprng)
    - [2.8 Komposisi Tanda Tangan dan Enkripsi](#28-komposisi-tanda-tangan-dan-enkripsi)
    - [2.9 Steganografi dan Metode LSB](#29-steganografi-dan-metode-lsb)
    - [2.10 ROI dan RONI pada Citra Medis](#210-roi-dan-roni-pada-citra-medis)
    - [2.11 Metrik Kualitas Citra: MSE, PSNR, dan SSIM](#211-metrik-kualitas-citra-mse-psnr-dan-ssim)
    - [2.12 Steganalisis Chi-Square dan RS Analysis](#212-steganalisis-chi-square-dan-rs-analysis)
    - [2.13 Regulasi Perlindungan Data Kesehatan di Indonesia](#213-regulasi-perlindungan-data-kesehatan-di-indonesia)
    - [2.14 Penelitian Terkait](#214-penelitian-terkait)
- [BAB III METODE DAN PERANCANGAN ALGORITMA](#bab-iii-metode-dan-perancangan-algoritma)
    - [3.1 Arsitektur Sistem](#31-arsitektur-sistem)
    - [3.2 Alur Proses Encode (Penyisipan)](#32-alur-proses-encode-penyisipan)
    - [3.3 Alur Proses Decode dan Verifikasi](#33-alur-proses-decode-dan-verifikasi)
    - [3.4 Derivasi Kunci dan Enkripsi](#34-derivasi-kunci-dan-enkripsi)
    - [3.5 Struktur Payload dan Frame Biner](#35-struktur-payload-dan-frame-biner)
    - [3.6 Penyisipan LSB Acak di RONI](#36-penyisipan-lsb-acak-di-roni)
    - [3.7 Log Audit](#37-log-audit)
    - [3.8 Pseudocode Algoritma](#38-pseudocode-algoritma)
- [BAB IV IMPLEMENTASI, TAMPILAN GUI, DAN HASIL PENGUJIAN](#bab-iv-implementasi-tampilan-gui-dan-hasil-pengujian)
    - [4.1 Lingkungan Implementasi](#41-lingkungan-implementasi)
    - [4.2 Tampilan GUI dan Skenario Penggunaan](#42-tampilan-gui-dan-skenario-penggunaan)
        - [4.2.1 Halaman Awal](#421-halaman-awal)
        - [4.2.2 Pembangkitan Kunci Dokter](#422-pembangkitan-kunci-dokter)
        - [4.2.3 Penyisipan Data Pasien](#423-penyisipan-data-pasien)
        - [4.2.4 Verifikasi Citra Stego](#424-verifikasi-citra-stego)
        - [4.2.5 Log Audit](#425-log-audit)
        - [4.2.6 Panduan dan Evaluasi dari GUI](#426-panduan-dan-evaluasi-dari-gui)
    - [4.3 Hasil Pengujian](#43-hasil-pengujian)
        - [4.3.1 Pengujian Otomatis (pytest)](#431-pengujian-otomatis-pytest)
        - [4.3.2 Kualitas Citra (PSNR dan SSIM)](#432-kualitas-citra-psnr-dan-ssim)
        - [4.3.3 Kapasitas dan Steganalisis Chi-Square](#433-kapasitas-dan-steganalisis-chi-square)
        - [4.3.4 Uji Manipulasi (Tamper Test)](#434-uji-manipulasi-tamper-test)
        - [4.3.5 Waktu Eksekusi](#435-waktu-eksekusi)
    - [4.4 Pembahasan](#44-pembahasan)
- [BAB V PENUTUP](#bab-v-penutup)
    - [5.1 Kesimpulan](#51-kesimpulan)
    - [5.2 Saran](#52-saran)
- [DAFTAR PUSTAKA](#daftar-pustaka)

# DAFTAR GAMBAR

- Gambar 3.1 Arsitektur sistem berlapis SteganoCrypto Medis
- Gambar 3.2 Diagram use case SteganoCrypto Medis
- Gambar 3.3 Sequence diagram interaksi dokter pengirim, aplikasi, berkas stego, dan penerima
- Gambar 3.4 Flowchart proses encode (penyisipan) data pasien
- Gambar 3.5 Flowchart proses decode dan verifikasi dengan tiga status
- Gambar 3.6 Derivasi kunci PBKDF2-HMAC-SHA256 dan HKDF-Expand menjadi enc_key dan stego_key
- Gambar 3.7 Struktur JSON kanonis, plaintext bertanda tangan, dan layout frame biner
- Gambar 3.8 Pembagian ROI/RONI pada citra dummy_thorax_512.png: (a) batas ROI, (b) mask RONI dan lokasi 128 slot salt, (c) peta piksel yang berubah setelah encode
- Gambar 4.1 Tampilan awal aplikasi SteganoCrypto Medis (halaman Hide/Encode dengan sidebar navigasi)
- Gambar 4.2 Halaman manajemen kunci dokter (Ed25519) sebelum pembangkitan kunci
- Gambar 4.3 Pasangan kunci Ed25519 dokter berhasil dibangkitkan
- Gambar 4.4 Halaman Hide setelah citra medis dimuat: pratinjau dengan batas ROI dan indikator kapasitas RONI
- Gambar 4.5 Formulir penyisipan data pasien (dummy) yang sudah lengkap sebelum proses encode
- Gambar 4.6 Dialog konfirmasi encode berhasil
- Gambar 4.7 Hasil verifikasi citra stego dengan kunci publik dan password yang benar: status ASLI
- Gambar 4.8 Pengujian negatif 1: verifikasi dengan password salah menghasilkan status TIDAK VALID
- Gambar 4.9 Pengujian negatif 2: citra yang dimanipulasi 1 piksel pada ROI terdeteksi sebagai ROI DIMANIPULASI
- Gambar 4.10 Pengujian negatif 3: citra stego yang dikonversi ke JPEG ditolak (TIDAK VALID)
- Gambar 4.11 Halaman log audit keamanan berisi riwayat aktivitas skenario pengujian
- Gambar 4.12 Halaman panduan, arsitektur, dan evaluasi
- Gambar 4.13 Hasil menjalankan evaluasi dari GUI: dialog konfirmasi tiga grafik evaluasi
- Gambar 4.14 Grafik kapasitas penyimpanan efektif RONI (margin 15%) pada berbagai resolusi citra
- Gambar 4.15 Grafik PSNR dan SSIM seluruh citra terhadap persentase pengisian RONI (citra phantom 512 × 512, keluaran evaluasi GUI)
- Gambar 4.16 Grafik uji steganalisis chi-square (Westfeld–Pfitzmann) pada prefix RONI: LSB berurutan, LSB acak (ChaCha20), dan citra asli
- Gambar 4.17 Grafik PSNR dan SSIM seluruh citra terhadap pengisian RONI (run evaluasi yang sama dengan Tabel 4.5)
- Gambar 4.18 Grafik p-value uji chi-square pada prefix RONI: cover, LSB berurutan, dan LSB acak ChaCha20 (payload 30%)

# DAFTAR TABEL

- Tabel 2.1 Pemetaan tujuan keamanan ke mekanisme SteganoCrypto Medis
- Tabel 2.2 Perbandingan kriptografi, steganografi, dan watermarking
- Tabel 2.3 Pemetaan prinsip Permenkes 24/2022 Pasal 29 ke mekanisme aplikasi
- Tabel 2.4 Perbandingan penelitian terkait dengan aplikasi SteganoCrypto Medis
- Tabel 3.1 Modul dan fungsi utama aplikasi
- Tabel 3.2 Parameter kriptografi aplikasi
- Tabel 3.3 Kondisi tiga status verifikasi
- Tabel 3.4 Layout frame biner yang disisipkan ke RONI
- Tabel 3.5 Kapasitas RONI pada berbagai resolusi (margin 15%)
- Tabel 4.1 Lingkungan pengujian
- Tabel 4.2 Isi log audit pada skenario GUI (terbaru di atas, tanggal 2026-12-18)
- Tabel 4.3 Ringkasan skenario GUI
- Tabel 4.4 Hasil pengujian otomatis per berkas test
- Tabel 4.5 PSNR dan SSIM seluruh citra terhadap rasio pengisian RONI
- Tabel 4.6 Hasil uji chi-square (p-value) pada payload 30%
- Tabel 4.7 Hasil 21 skenario uji manipulasi
- Tabel 4.8 Waktu eksekusi (rata-rata ± SD, 10 pengulangan, Apple M4)

# BAB I PENDAHULUAN

## 1.1 Latar Belakang

Citra medis seperti foto rontgen toraks semakin sering dikirim secara elektronik antarfasilitas kesehatan untuk telekonsultasi dan rujukan. Bersama citra tersebut ikut terkirim data yang sangat sensitif: identitas pasien, catatan klinis, dan identitas dokter yang membuat diagnosis. Di Indonesia, data kesehatan termasuk **data pribadi yang bersifat spesifik** menurut Pasal 4 ayat (2) Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi [1]. Peraturan Menteri Kesehatan Nomor 24 Tahun 2022 tentang Rekam Medis juga mewajibkan rekam medis elektronik memenuhi prinsip **kerahasiaan, integritas, dan ketersediaan** (Pasal 29) serta menjaga kerahasiaan isi rekam medis (Pasal 32) [2].

Tiga ancaman muncul ketika citra dan data pasien dikirim terpisah atau tanpa pengamanan. Pertama, data dapat dibaca pihak yang tidak berwenang (pelanggaran kerahasiaan). Kedua, citra atau datanya dapat diubah tanpa terdeteksi, misalnya area diagnostik dimodifikasi (pelanggaran integritas). Ketiga, penerima tidak dapat memastikan bahwa data benar-benar berasal dari dokter tertentu, dan dokter dapat menyangkal pernah membuatnya (masalah autentikasi dan nirsangkal). Kriptografi menjawab ketiga ancaman tersebut, sedangkan steganografi menambahkan satu sifat lagi: keberadaan data itu sendiri disembunyikan di dalam citra [3], [4].

Penyisipan data ke citra medis memiliki batasan khusus. Citra diagnostik tidak boleh berubah pada area yang dibaca dokter. Karena itu, literatur citra medis membagi citra menjadi **ROI** (*Region of Interest*, area diagnostik) dan **RONI** (*Region of Non-Interest*, area tepi yang tidak bernilai diagnostik), lalu hanya menyisipkan data di RONI [5], [6]. Beberapa penelitian juga mengenkripsi data pasien sebelum disisipkan dan menyimpan hash ROI untuk mendeteksi manipulasi [7], [8], [9].

Aplikasi SteganoCrypto Medis yang dibahas dalam laporan ini menggabungkan pendekatan tersebut dengan primitif kriptografi terstandar. Data pasien diikat dengan hash SHA-256 dari piksel ROI, ditandatangani dengan Ed25519, dienkripsi dengan AES-256-GCM yang kuncinya diturunkan dari password melalui PBKDF2 dan HKDF, lalu disisipkan dengan LSB secara acak di RONI menggunakan urutan dari CSPRNG ChaCha20. Laporan ini menjelaskan landasan teori, algoritma, tampilan antarmuka, serta hasil pengujian aplikasi tersebut.

## 1.2 Rumusan Masalah

1. Bagaimana merancang sistem yang menjamin kerahasiaan, integritas, autentikasi, dan nirsangkal data pasien yang disisipkan ke dalam citra medis?
2. Bagaimana menyisipkan data terenkripsi ke dalam citra medis tanpa mengubah satu piksel pun pada area diagnostik (ROI)?
3. Bagaimana sistem membedakan citra yang asli, citra yang area diagnostiknya dimanipulasi, dan citra atau kredensial yang tidak valid?
4. Bagaimana kualitas citra hasil penyisipan (PSNR, SSIM), kapasitas, dan ketahanannya terhadap steganalisis chi-square dan berbagai skenario manipulasi?

## 1.3 Tujuan

1. Menjelaskan dan mengimplementasikan kombinasi AES-256-GCM, PBKDF2-HMAC-SHA256, HKDF, Ed25519, SHA-256, dan ChaCha20 dalam satu protokol penyisipan data pasien.
2. Menerapkan steganografi LSB acak yang hanya mengubah piksel RONI, sementara ROI dijaga identik bit demi bit.
3. Menghasilkan mekanisme verifikasi dengan tiga status: **ASLI**, **ROI DIMANIPULASI**, dan **TIDAK VALID**.
4. Mengukur kualitas citra, kapasitas, waktu eksekusi, ketahanan terhadap uji chi-square, dan respons sistem terhadap 21 skenario manipulasi.

## 1.4 Batasan Masalah

1. Citra masukan berformat lossless (PNG, BMP, TIFF) dan citra keluaran wajib PNG. JPEG ditolak.
2. ROI didefinisikan secara geometris sebagai persegi tengah dengan margin 15% dari setiap sisi, tanpa segmentasi anatomi.
3. Penyisipan memakai 1 bit LSB per kanal piksel pada RONI (1 bit per piksel untuk grayscale, 3 bit untuk RGB).
4. Seluruh data pasien bersifat **dummy** (misalnya `PSN-0001` dan `PSN-DUMMY-042`), dan citra uji adalah phantom toraks sintetis `dummy_thorax_512.png` (512 × 512, grayscale), bukan citra pasien nyata.
5. Distribusi kunci publik dokter dan kesepakatan password dilakukan di luar sistem (*out-of-band*). Sistem tidak menyediakan infrastruktur kunci publik (PKI).
6. Steganalisis yang diuji terbatas pada uji chi-square Westfeld–Pfitzmann. Analisis RS dan SPA tidak diuji.

## 1.5 Manfaat

Bagi penulis, laporan ini memperdalam pemahaman tentang penerapan primitif kriptografi modern dalam sistem nyata, termasuk cara memilih parameter yang sesuai standar. Bagi pembaca dan bidang informatika kesehatan, laporan ini memberikan contoh rancangan berlapis yang memetakan kewajiban regulasi (kerahasiaan, integritas, ketersediaan) ke mekanisme teknis yang dapat diuji. Hasil pengujian dan keterbatasan yang ditemukan juga dapat menjadi titik awal pengembangan lebih lanjut.

# BAB II LANDASAN TEORI

## 2.1 Konsep Dasar Kriptografi dan Tujuan Keamanan

Kriptografi adalah ilmu untuk mengamankan informasi dengan teknik matematis. FIPS 199 mendefinisikan tiga tujuan keamanan informasi, yaitu kerahasiaan (*confidentiality*), integritas (*integrity*), dan ketersediaan (*availability*), yang dikenal sebagai **CIA triad**. Integritas dalam definisi tersebut mencakup jaminan keaslian (*authenticity*) dan nirsangkal (*non-repudiation*) [10]. Tanda tangan digital secara khusus memberikan integritas, autentikasi asal data (identitas penanda tangan), dan dukungan nirsangkal [11].

Kriptografi dibagi menjadi dua kelompok. **Kriptografi simetris** memakai satu kunci rahasia yang sama untuk enkripsi dan dekripsi, contohnya AES dan ChaCha20. **Kriptografi asimetris** memakai pasangan kunci privat dan publik, contohnya RSA dan EdDSA. Kode autentikasi pesan (MAC) simetris tidak dapat memberikan nirsangkal karena kedua pihak memegang kunci yang sama, sehingga siapa pun di antara mereka dapat membuat tag yang sah. Tanda tangan asimetris hanya dapat dibuat oleh pemegang kunci privat, tetapi dapat diverifikasi oleh siapa pun yang memegang kunci publik.

Desain sistem kriptografi modern mengikuti **prinsip Kerckhoffs**: keamanan sistem harus bergantung hanya pada kerahasiaan kunci, bukan pada kerahasiaan algoritma [12]. Karena itu SteganoCrypto Medis memakai algoritma publik dan terstandar. Steganografi LSB sendiri tidak memenuhi prinsip ini jika berdiri sendiri, sehingga payload selalu dienkripsi lebih dahulu. Pemetaan tujuan keamanan ke mekanisme aplikasi ditunjukkan pada Tabel 2.1.

**Tabel 2.1** Pemetaan tujuan keamanan ke mekanisme SteganoCrypto Medis

| Tujuan keamanan | Mekanisme pada aplikasi |
|---|---|
| Kerahasiaan | AES-256-GCM dengan kunci turunan PBKDF2 + HKDF; payload tersembunyi di RONI |
| Integritas payload | Tag GCM 128 bit beserta AAD `MEDSTEGO-V1` |
| Integritas area diagnostik | Hash SHA-256 piksel ROI yang ikut ditandatangani |
| Autentikasi asal data | Tanda tangan Ed25519 dan pengikatan *fingerprint* kunci publik dokter |
| Nirsangkal | Ed25519 (kunci privat hanya dimiliki dokter penanda tangan) |
| Kerahasiaan lokasi bit | Permutasi slot RONI dari CSPRNG ChaCha20 berkunci `stego_key` |

## 2.2 Advanced Encryption Standard (AES)

AES adalah *block cipher* berstruktur *substitution–permutation network* dengan ukuran blok 128 bit yang distandarkan NIST dalam FIPS 197 (diperbarui secara editorial pada 2023) [13]. AES-256 memakai kunci 256 bit (Nk = 8 word) dan 14 ronde (Nr = 14). State AES berupa matriks 4 × 4 byte, dan *key expansion* AES-256 menghasilkan Nb(Nr + 1) = 60 word atau 15 kunci ronde 128 bit. Setiap ronde terdiri atas empat transformasi:

1. **SubBytes**: substitusi nonlinear per byte menggunakan S-box, yaitu invers multiplikatif di GF(2⁸) modulo m(x) = x⁸ + x⁴ + x³ + x + 1 diikuti transformasi affine. Transformasi ini memberikan *confusion*.
2. **ShiftRows**: baris ke-r digeser siklis ke kiri sebanyak r byte (r = 0, …, 3).
3. **MixColumns**: setiap kolom dikalikan dengan polinomial tetap a(x) = {03}x³ + {01}x² + {01}x + {02} modulo x⁴ + 1. Bersama ShiftRows, transformasi ini memberikan *diffusion*.
4. **AddRoundKey**: state di-XOR dengan kunci ronde.

Secara ringkas, enkripsi AES-256 dapat ditulis sebagai berikut, dengan ronde terakhir tanpa MixColumns.

$$
\begin{gathered}
\mathrm{State}_0 = P \oplus K_0 \\
\mathrm{State}_i = \mathrm{MixColumns}(\mathrm{ShiftRows}(\mathrm{SubBytes}(\mathrm{State}_{i-1}))) \oplus K_i \\
\text{untuk } i = 1, \ldots, 13 \\
C = \mathrm{ShiftRows}(\mathrm{SubBytes}(\mathrm{State}_{13})) \oplus K_{14}
\end{gathered} \tag{2.1}
$$

## 2.3 Mode Galois/Counter (GCM) dan AEAD

Block cipher hanya mengenkripsi satu blok, sehingga diperlukan mode operasi. GCM yang distandarkan dalam NIST SP 800-38D menggabungkan mode *counter* (CTR) untuk kerahasiaan dengan GHASH, yaitu fungsi hash universal di GF(2¹²⁸), untuk autentikasi [14]. Hasilnya adalah skema **AEAD** (*Authenticated Encryption with Associated Data*): satu operasi memberikan kerahasiaan plaintext, integritas ciphertext, dan autentikasi data tambahan (AAD) yang tidak dienkripsi. Untuk IV 96 bit, GCM didefinisikan sebagai berikut.

$$
H = E_K(0^{128}), \qquad J_0 = \mathrm{IV} \,\|\, 0^{31} \,\|\, 1, \qquad C = \mathrm{GCTR}_K(\mathrm{inc}_{32}(J_0),\ P) \tag{2.2}
$$

$$
\begin{gathered}
S = \mathrm{GHASH}_H(A \,\|\, 0^{v} \,\|\, C \,\|\, 0^{u} \,\|\, [\mathrm{len}(A)]_{64} \,\|\, [\mathrm{len}(C)]_{64}) \\
T = \mathrm{MSB}_t(\mathrm{GCTR}_K(J_0,\ S))
\end{gathered} \tag{2.3}
$$

$$
\begin{gathered}
\text{GHASH:}\quad X_0 = 0, \qquad X_i = (X_{i-1} \oplus B_i) \bullet H \\
\text{di } \mathrm{GF}(2^{128}) \text{ dengan polinomial } x^{128} + x^{7} + x^{2} + x + 1
\end{gathered} \tag{2.4}
$$

SP 800-38D merekomendasikan IV 96 bit dan mengizinkan tag 128, 120, 112, 104, atau 96 bit. Jika IV dibangkitkan secara acak, jumlah pemanggilan enkripsi per kunci tidak boleh melebihi 2³². Saat dekripsi, tag dihitung ulang, dan jika tidak cocok fungsi mengembalikan FAIL tanpa mengeluarkan plaintext [14]. Syarat terpenting GCM adalah pasangan (kunci, IV) tidak boleh dipakai ulang, karena pemakaian ulang membocorkan XOR dua plaintext dan membuka peluang pemalsuan tag.

## 2.4 Fungsi Hash SHA-256

SHA-256 yang distandarkan dalam FIPS 180-4 adalah fungsi hash berkonstruksi Merkle–Damgård dengan blok 512 bit, digest 256 bit, dan 64 ronde [15]. Pesan di-*padding* menjadi M ‖ 1 ‖ 0ᵏ ‖ [len(M)]₆₄ hingga panjangnya kelipatan 512 bit. Setiap ronde memakai fungsi berikut.

$$
\begin{gathered}
\mathrm{Ch}(x,y,z) = (x \wedge y) \oplus (\neg x \wedge z) \\
\mathrm{Maj}(x,y,z) = (x \wedge y) \oplus (x \wedge z) \oplus (y \wedge z)
\end{gathered} \tag{2.5}
$$

$$
\begin{gathered}
\Sigma_0(a) = \mathrm{ROTR}^{2}(a) \oplus \mathrm{ROTR}^{13}(a) \oplus \mathrm{ROTR}^{22}(a) \\
\Sigma_1(e) = \mathrm{ROTR}^{6}(e) \oplus \mathrm{ROTR}^{11}(e) \oplus \mathrm{ROTR}^{25}(e)
\end{gathered} \tag{2.6}
$$

$$
T_1 = h + \Sigma_1(e) + \mathrm{Ch}(e,f,g) + K_t + W_t, \qquad T_2 = \Sigma_0(a) + \mathrm{Maj}(a,b,c) \tag{2.7}
$$

Fungsi hash kriptografis harus memenuhi tiga sifat: tahan *preimage* (diberi y, sulit mencari x dengan H(x) = y), tahan *second-preimage*, dan tahan *collision*. Secara generik, mencari collision SHA-256 memerlukan sekitar 2¹²⁸ operasi (batas *birthday*), sedangkan preimage sekitar 2²⁵⁶. Sifat lain yang penting adalah efek longsor (*avalanche effect*): perubahan satu bit masukan mengubah sekitar separuh bit keluaran. Sifat inilah yang membuat perubahan satu piksel ROI menghasilkan hash yang sama sekali berbeda. Perlu dicatat bahwa hash saja tidak memberikan autentikasi, karena penyerang dapat mengganti data sekaligus hash-nya. Oleh karena itu hash ROI pada aplikasi ini selalu dilindungi tanda tangan digital.

## 2.5 HMAC, PBKDF2, dan HKDF

**HMAC** adalah MAC berbasis fungsi hash yang didefinisikan dalam RFC 2104 [16]:

$$
\mathrm{HMAC}(K, m) = H((K' \oplus \mathrm{opad}) \,\|\, H((K' \oplus \mathrm{ipad}) \,\|\, m)) \tag{2.8}
$$

dengan ipad = 0x36 dan opad = 0x5C yang diulang sepanjang blok B (64 byte untuk SHA-256), serta K′ adalah kunci yang di-*padding* nol (atau di-hash lebih dahulu jika lebih panjang dari B). HMAC dipakai sebagai fungsi pseudoacak (PRF) di dalam PBKDF2 dan HKDF.

**PBKDF2** (RFC 8018) mengubah password berentropi rendah menjadi kunci kriptografis dengan menerapkan PRF secara iteratif sebanyak c kali bersama salt [17]:

$$
\begin{gathered}
\mathrm{DK} = T_1 \,\|\, T_2 \,\|\, \cdots \,\|\, T_l, \qquad T_i = U_1 \oplus U_2 \oplus \cdots \oplus U_c \\
U_1 = \mathrm{PRF}(P,\ S \,\|\, \mathrm{INT}_{32}(i)), \qquad U_j = \mathrm{PRF}(P,\ U_{j-1})
\end{gathered} \tag{2.9}
$$

Iterasi membuat setiap tebakan password menjadi mahal (*key stretching*), dan salt yang unik mencegah serangan *rainbow table*. NIST SP 800-132 mensyaratkan salt minimal 128 bit dari pembangkit bilangan acak yang disetujui [18], sedangkan OWASP saat ini merekomendasikan **600.000 iterasi untuk PBKDF2-HMAC-SHA256** [19]. OWASP juga mencatat bahwa Argon2id dan scrypt lebih diutamakan karena bersifat *memory-hard*.

**HKDF** (RFC 5869) menurunkan satu atau beberapa kunci dari materi kunci awal melalui dua tahap, *extract* dan *expand* [20]:

$$
\begin{gathered}
\mathrm{PRK} = \mathrm{HMAC\text{-}Hash}(\mathrm{salt},\ \mathrm{IKM}), \qquad T(0) = \text{""} \\
T(i) = \mathrm{HMAC\text{-}Hash}(\mathrm{PRK},\ T(i-1) \,\|\, \mathrm{info} \,\|\, i) \\
\mathrm{OKM} = T(1) \,\|\, T(2) \,\|\, \cdots
\end{gathered} \tag{2.10}
$$

Parameter `info` memberikan **pemisahan kunci** (*key separation*): kunci untuk keperluan berbeda tetap independen secara kriptografis walaupun berasal dari rahasia yang sama. Tahap *extract* dapat dilewati jika materi masukan sudah berupa kunci pseudoacak berentropi penuh, misalnya keluaran PBKDF2 [20].

## 2.6 Tanda Tangan Digital Ed25519

Ed25519 adalah instans EdDSA di atas kurva *twisted Edwards* yang ekuivalen birasional dengan Curve25519, diperkenalkan oleh Bernstein dkk. [21] dan distandarkan dalam RFC 8032 [22]. Sejak Februari 2023, EdDSA (Ed25519 dan Ed448) termasuk algoritma tanda tangan yang disetujui dalam FIPS 186-5 [11]. Parameter Ed25519 adalah p = 2²⁵⁵ − 19, kurva −x² + y² = 1 + d·x²·y² dengan d = −121665/121666 mod p, orde subgrup prima L = 2²⁵² + 27742317777372353535851937790883648493, kofaktor 8, dan fungsi hash SHA-512. Kunci privat (seed) dan kunci publik masing-masing 32 byte, sedangkan tanda tangan 64 byte, dengan tingkat keamanan sekitar 2¹²⁸ [21].

Pembangkitan kunci dimulai dari seed acak k (32 byte). Nilai h = SHA-512(k) dihitung, separuh pertamanya di-*clamp* menjadi skalar a, dan kunci publik adalah A = [a]B dengan B titik basis. Penandatanganan dan verifikasi pesan M dirumuskan sebagai berikut [22].

$$
\begin{gathered}
r = \mathrm{SHA\text{-}512}(h[32..63] \,\|\, M) \bmod L, \qquad R = [r]B \\
S = (r + \mathrm{SHA\text{-}512}(R \,\|\, A \,\|\, M) \cdot a) \bmod L, \qquad \sigma = R \,\|\, S
\end{gathered} \tag{2.11}
$$

$$
\begin{gathered}
\text{Verifikasi:}\quad k = \mathrm{SHA\text{-}512}(R \,\|\, A \,\|\, M) \\
\text{terima jika } [8][S]B = [8]R + [8][k]A
\end{gathered} \tag{2.12}
$$

Nonce r ditentukan secara deterministik dari hash, sehingga penandatanganan tidak bergantung pada kualitas pembangkit acak saat itu. Ukuran tanda tangan yang hanya 64 byte juga menghemat kapasitas penyisipan. Perlu ditegaskan bahwa Ed25519 memakai SHA-512 secara internal, sedangkan SHA-256 pada aplikasi ini dipakai untuk hash ROI, *fingerprint* kunci, dan sebagai fungsi dasar HMAC pada PBKDF2/HKDF.

## 2.7 ChaCha20 sebagai CSPRNG

ChaCha20 adalah *stream cipher* berbasis operasi ARX (*Add–Rotate–XOR*) yang distandarkan untuk protokol IETF dalam RFC 8439 [23]. State awalnya berupa 16 word 32 bit: empat konstanta "expand 32-byte k", delapan word kunci 256 bit, satu word counter, dan tiga word nonce. Fungsi intinya adalah *quarter round*:

$$
\begin{gathered}
a \leftarrow a + b, \qquad d \leftarrow (d \oplus a) \lll 16 \\
c \leftarrow c + d, \qquad b \leftarrow (b \oplus c) \lll 12 \\
a \leftarrow a + b, \qquad d \leftarrow (d \oplus a) \lll 8 \\
c \leftarrow c + d, \qquad b \leftarrow (b \oplus c) \lll 7
\end{gathered} \tag{2.13}
$$

dengan + penjumlahan modulo 2³², ⊕ XOR, dan ⋘ rotasi bit ke kiri. Satu *double round* terdiri atas empat quarter round kolom dan empat quarter round diagonal, diulang 10 kali (20 ronde). Keluaran blok adalah state akhir ditambah state awal (mod 2³²), menghasilkan 64 byte keystream [23]. Karena fungsi blok ini berperilaku sebagai PRF, keystream ChaCha20 dengan kunci rahasia dapat dipakai sebagai pembangkit bilangan acak kriptografis (CSPRNG) yang deterministik: kunci yang sama selalu menghasilkan urutan yang sama, tetapi tanpa kunci urutan tersebut tidak dapat dibedakan dari acak. Sifat ini dibutuhkan untuk menentukan urutan piksel penyisipan yang dapat direproduksi oleh penerima yang sah.

## 2.8 Komposisi Tanda Tangan dan Enkripsi

Menggabungkan tanda tangan dan enkripsi tidak sesederhana menjalankan keduanya berurutan. Davis menunjukkan bahwa pola *sign-then-encrypt* yang naif rentan terhadap *surreptitious forwarding*: penerima dapat mendekripsi pesan bertanda tangan lalu mengenkripsinya ulang untuk pihak ketiga seolah-olah pesan itu dikirim langsung oleh penanda tangan. Perbaikannya adalah mengikat konteks, misalnya identitas penerima, ke dalam data yang ditandatangani [24]. An, Dodis, dan Rabin kemudian memformalkan keamanan gabungan tanda tangan dan enkripsi serta menunjukkan bahwa kedua urutan dapat aman jika identitas pihak-pihak terkait ikut diikat [25]. Konsep ini relevan karena SteganoCrypto Medis memakai pola *sign-then-encrypt* (Subbab 3.4).

## 2.9 Steganografi dan Metode LSB

Steganografi adalah teknik menyembunyikan **keberadaan** pesan di dalam media penampung (*cover*) yang tampak wajar, sedangkan kriptografi hanya menyembunyikan **makna** pesan. Model klasiknya adalah *prisoners' problem* dari Simmons: dua tahanan hanya boleh berkomunikasi melalui sipir yang membaca setiap pesan, sehingga pesan rahasia harus disembunyikan di dalam pesan yang tampak biasa [26]. Petitcolas dkk. membedakan steganografi (komunikasi tersembunyi, yang mengutamakan kerahasiaan keberadaan pesan) dari *watermarking* (penandaan yang mengutamakan ketahanan terhadap penghapusan) [3]. Perbandingan ketiganya ditunjukkan pada Tabel 2.2.

**Tabel 2.2** Perbandingan kriptografi, steganografi, dan watermarking

| Aspek | Kriptografi | Steganografi | Watermarking |
|---|---|---|---|
| Yang disembunyikan | Makna pesan | Keberadaan pesan | Tanda yang melekat pada media |
| Tujuan utama | Kerahasiaan | Saluran tersembunyi | Kepemilikan, integritas, autentikasi |
| Prioritas ketahanan | Tidak relevan | Rendah–sedang | Tinggi (robust) atau sengaja rapuh (fragile) |
| Penyerang dianggap berhasil jika | Plaintext terungkap | Keberadaan pesan terdeteksi | Tanda terhapus atau terpalsukan |

Setiap skema penyembunyian data menghadapi tarik-ulur antara kapasitas, ketidaktampakan (*imperceptibility*), dan ketahanan (*robustness*). Metode domain spasial seperti LSB unggul pada kapasitas dan ketidaktampakan tetapi rapuh, sedangkan metode domain transformasi (DCT, DWT) lebih tahan terhadap kompresi dengan kapasitas lebih kecil [4].

**LSB substitution** mengganti bit paling tidak signifikan dari piksel terpilih dengan satu bit pesan. Untuk piksel 8 bit p ∈ {0, …, 255} dan bit pesan m ∈ {0, 1}:

$$
\begin{gathered}
p' = 2\lfloor p/2 \rfloor + m = (p\ \mathrm{AND}\ \mathrm{0xFE})\ \mathrm{OR}\ m \\
\text{ekstraksi: } m = p' \bmod 2
\end{gathered} \tag{2.14}
$$

Setiap piksel hanya berubah paling banyak ±1 tingkat keabuan. Jika bit yang disisipkan berupa ciphertext (yang secara statistik menyerupai bit acak), sekitar separuh piksel yang dipakai sudah memiliki LSB yang sama dengan bit pesan sehingga tidak berubah. Penyisipan LSB berurutan dari awal citra mudah dideteksi, sehingga digunakan urutan pseudoacak berkunci: bit ke-i disisipkan ke piksel π(i), dengan π permutasi yang dibangkitkan dari kunci rahasia [27]. LSB hanya dapat bertahan pada format lossless seperti PNG. Kompresi JPEG mengkuantisasi koefisien DCT sehingga nilai piksel hasil dekompresi berubah lebih dari ±1 dan bit LSB rusak [4].

## 2.10 ROI dan RONI pada Citra Medis

Citra medis berbeda dari citra biasa karena area diagnostiknya tidak boleh terdistorsi. Nyeem, Boles, dan Boyd merumuskan kebutuhan *watermarking* citra medis untuk teleradiologi, yaitu keaslian, integritas, penyembunyian rekam medis elektronik, dan ketidaktampakan yang menjaga nilai diagnostik, serta menjadikan pembagian ROI/RONI sebagai pola desain utama [5]. Dalam pola ini, ROI dibiarkan utuh atau hanya diberi data yang dapat dipulihkan, sementara data pasien, hash, dan data pemulihan disimpan di RONI.

Pada aplikasi ini ROI didefinisikan secara geometris. Untuk citra berukuran H × W dengan rasio margin r = 0,15, margin vertikal dan horizontal adalah $m_y = \max(1, \mathrm{round}(r \cdot H))$ dan $m_x = \max(1, \mathrm{round}(r \cdot W))$. ROI adalah persegi panjang $[m_y : H - m_y,\ m_x : W - m_x]$, dan RONI adalah bingkai di luarnya. Kapasitas RONI dalam bit untuk c kanal (c = 1 untuk grayscale, c = 3 untuk RGB) adalah:

$$
C_{\mathrm{bit}} = c \cdot [H \cdot W - (H - 2m_y)(W - 2m_x)] \tag{2.15}
$$

Dengan r = 0,15, ROI menempati sekitar 0,70 × 0,70 ≈ 49% piksel, dan RONI sekitar 51%.

## 2.11 Metrik Kualitas Citra: MSE, PSNR, dan SSIM

Kualitas citra stego dibandingkan dengan citra cover menggunakan MSE dan PSNR, yang mengukur galat per piksel:

$$
\mathrm{MSE} = \frac{1}{M \cdot N} \sum_{i=1}^{M} \sum_{j=1}^{N} \left[I(i,j) - K(i,j)\right]^2 \tag{2.16}
$$

$$
\begin{gathered}
\mathrm{PSNR} = 10 \cdot \log_{10} \frac{\mathrm{MAX}_I^2}{\mathrm{MSE}}\ \text{dB} \\
\text{dengan } \mathrm{MAX}_I = 255 \text{ untuk citra 8 bit}
\end{gathered} \tag{2.17}
$$

dengan I citra cover, K citra stego, dan M × N ukuran citra. PSNR bernilai tak hingga jika kedua citra identik. SSIM dari Wang dkk. mengukur kemiripan struktur dan lebih sesuai dengan persepsi visual [28]:

$$
\begin{gathered}
\mathrm{SSIM}(x,y) = \frac{(2\mu_x\mu_y + C_1)(2\sigma_{xy} + C_2)}{(\mu_x^2 + \mu_y^2 + C_1)(\sigma_x^2 + \sigma_y^2 + C_2)} \\
C_1 = (0{,}01 \cdot L)^2, \qquad C_2 = (0{,}03 \cdot L)^2
\end{gathered} \tag{2.18}
$$

dengan μ rerata, σ² varians, σₓᵧ kovarians lokal, dan L = 255. Nilai SSIM 1 berarti identik. Dalam literatur steganografi, **PSNR di atas sekitar 40 dB lazim dianggap tidak dapat dibedakan secara visual**. Ambang ini adalah konvensi yang banyak dipakai, bukan standar resmi. Penelitian steganografi medis umumnya melaporkan PSNR sekitar 50–70 dB, misalnya PSNR rata-rata 67,55 dB dengan SSIM 0,9887 [29] dan PSNR di atas 55 dB dengan SSIM mendekati 1 [30].

## 2.12 Steganalisis Chi-Square dan RS Analysis

Penyisipan LSB *replacement* hanya menukar nilai dalam pasangan nilai (*pairs of values*, PoV) (2i, 2i + 1). Dengan pesan acak, frekuensi kedua nilai dalam setiap pasangan cenderung menjadi sama. Westfeld dan Pfitzmann memanfaatkan gejala ini dalam uji chi-square [27]. Jika hⱼ adalah jumlah piksel bernilai j, maka:

$$
\begin{gathered}
n_i^{*} = \frac{h_{2i} + h_{2i+1}}{2}, \qquad n_i = h_{2i} \\
\chi^2 = \sum_{i=1}^{k} \frac{(n_i - n_i^{*})^2}{n_i^{*}} \quad \text{dengan derajat bebas } k - 1
\end{gathered} \tag{2.19}
$$

$$
p = 1 - F_{\chi^2}(\chi^2;\ k - 1) \tag{2.20}
$$

Nilai p yang **mendekati 1** berarti histogram tampak sudah "disamakan" sehingga kemungkinan besar terdapat penyisipan. Nilai p **mendekati 0** berarti tidak ada bukti penyisipan LSB. Uji asli menghitung p pada awalan (*prefix*) citra yang makin panjang. Pesan yang disisipkan berurutan menghasilkan p ≈ 1 sampai panjang pesan, lalu p turun [27].

RS analysis dari Fridrich, Goljan, dan Du lebih kuat. Metode ini mengelompokkan piksel, mengukur kehalusan kelompok sebelum dan sesudah LSB dibalik, lalu memperkirakan panjang pesan yang disisipkan, termasuk pada penyisipan yang tersebar acak [31]. Artinya, lolos uji chi-square tidak sama dengan tidak terdeteksi.

## 2.13 Regulasi Perlindungan Data Kesehatan di Indonesia

UU Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi membagi data pribadi menjadi data spesifik dan data umum. Pasal 4 ayat (2) memasukkan data dan informasi kesehatan sebagai data pribadi spesifik, sehingga pemrosesannya memerlukan perlindungan yang lebih ketat [1]. Permenkes Nomor 24 Tahun 2022 tentang Rekam Medis mewajibkan rekam medis elektronik memenuhi prinsip keamanan data dan informasi (Pasal 29 ayat 1). Kerahasiaan diartikan sebagai perlindungan dari pihak tanpa hak akses, integritas sebagai jaminan bahwa data hanya diubah oleh pihak yang berhak, dan ketersediaan sebagai jaminan bahwa data dapat diakses oleh pihak yang berhak (Pasal 29 ayat 2–4). Isi rekam medis juga wajib dijaga kerahasiaannya oleh semua pihak, bahkan setelah pasien meninggal (Pasal 32 ayat 1) [2]. Tabel 2.3 memetakan prinsip tersebut ke mekanisme aplikasi.

**Tabel 2.3** Pemetaan prinsip Permenkes 24/2022 Pasal 29 ke mekanisme aplikasi

| Prinsip | Mekanisme SteganoCrypto Medis |
|---|---|
| Kerahasiaan | AES-256-GCM, data tersembunyi di RONI, log audit tanpa data pasien |
| Integritas | Tanda tangan Ed25519, tag GCM, hash SHA-256 ROI |
| Ketersediaan | Ekstraksi oleh pihak sah yang memegang password dan kunci publik dokter |

## 2.14 Penelitian Terkait

Pemisahan ROI/RONI merupakan pola dominan dalam penyembunyian data pada citra medis. Al-Dmour dan Al-Ani menyisipkan data pasien terenkripsi hanya di RONI menggunakan piksel tepi dan pengodean ±1, serta menguji ketahanannya terhadap steganalisis [6]. Eswaraiah dan Reddy menyisipkan hash ROI dan data pemulihan ROI ke RONI dalam domain IWT untuk mendeteksi dan memulihkan manipulasi [7]. Sinhal dkk. menyisipkan hash SHA-256 ROI dan delapan segmen RONI dengan LSB di RONI sebagai *fragile watermark* [8]. Meng dkk. mengenkripsi data pasien dengan AES-GCM sebelum disisipkan ke RONI, sehingga menjadi pembanding terdekat dari sisi kriptografi [9]. Hameed dkk. menyisipkan payload di RONI dengan LSB replacement dan menyebut hash SHA-256 data DICOM sebagai "tanda tangan digital" [29]. Singh dkk. menyisipkan rekam kesehatan terenkripsi dan bit pemulihan di RoNI dengan DWT-SVD [30]. Dari Indonesia, Prihanto dkk. membandingkan PVD dan LSB 1 bit untuk menyisipkan data diagnosis COVID-19 pada citra X-ray [32], sedangkan Sadikin dan Wardhani mengimplementasikan RSA-2048, AES-256, dan tanda tangan digital untuk rekam kesehatan elektronik tanpa steganografi [33]. Ringkasannya ditunjukkan pada Tabel 2.4.

**Tabel 2.4** Perbandingan penelitian terkait dengan aplikasi SteganoCrypto Medis

| Penelitian | Penanganan ROI/RONI | Metode penyisipan | Kriptografi / integritas | Hasil yang dilaporkan |
|---|---|---|---|---|
| Al-Dmour & Al-Ani (2016) [6] | Hanya RONI, ROI utuh | Piksel tepi, ±1, Hamming/STC | Enkripsi simetris data pasien | Kapasitas besar tanpa distorsi berarti; diuji steganalisis |
| Eswaraiah & Reddy (2015) [7] | Hash dan data pemulihan ROI di RONI | IWT | Hash ROI | Lokalisasi dan pemulihan manipulasi ROI |
| Sinhal dkk. (2022) [8] | Hash ROI dan RONI di RONI | Transformasi + LSB fragile | SHA-256 | Deteksi manipulasi sempurna, ROI 100% pulih |
| Meng dkk. (2024) [9] | RONI dari segmentasi intensitas | Fused transform-based | AES-GCM sebelum penyisipan | Keamanan lebih baik dari pembanding |
| Hameed dkk. (2024) [29] | Payload di RONI | LSB replacement | Enkripsi ANC, hash SHA-256 | PSNR 67,55 dB; SSIM 0,9887 |
| Singh dkk. (2025) [30] | Tanpa penyisipan di RoI | DWT-SVD | Enkripsi magic square | PSNR > 55 dB; SSIM ≈ 1 |
| Prihanto dkk. (2020) [32] | Tanpa pemisahan ROI/RONI | PVD vs LSB 1 bit | Tidak ada | PSNR dilaporkan > 60 |
| Sadikin & Wardhani (2016) [33] | Bukan citra | Tanpa steganografi | RSA-2048, AES-256, tanda tangan digital | Implementasi aplikasi rekam medis |
| **Laporan ini** | ROI geometris 70% × 70% tidak diubah | LSB acak (permutasi ChaCha20) di RONI | AES-256-GCM, PBKDF2 + HKDF, Ed25519, hash SHA-256 ROI | Lihat Bab IV |

Nilai PSNR antarpenelitian tidak dapat dibandingkan secara langsung karena ukuran payload, jenis citra, dan wilayah perhitungan PSNR berbeda. Dari sisi desain, aplikasi ini berbeda dalam tiga hal. Pertama, aplikasi memakai tanda tangan kunci publik Ed25519, bukan hash saja (hash dapat dihitung ulang oleh siapa pun sehingga bukan tanda tangan). Kedua, enkripsinya AEAD terstandar dengan derivasi kunci sesuai rekomendasi OWASP. Ketiga, urutan penyisipan diacak dengan CSPRNG berkunci dan dievaluasi dengan uji chi-square. Dalam penelusuran terbatas penulis, belum ditemukan penelitian yang menggabungkan kelima unsur tersebut dalam satu sistem.

# BAB III METODE DAN PERANCANGAN ALGORITMA

## 3.1 Arsitektur Sistem

Aplikasi dibangun dengan Python dan pustaka `cryptography` (pyca) yang menyediakan AES-GCM, PBKDF2, HKDF, Ed25519, dan ChaCha20 di atas OpenSSL [34]. Arsitekturnya berlapis (Gambar 3.1). Lapisan antarmuka terdiri atas GUI Tkinter (`Main.py`, kelas `MedicalStegoApp`) dan antarmuka baris perintah (`cli_demo.py`). Lapisan orkestrasi protokol hanya berisi `pipeline.py`, yang memusatkan alur encode dan verifikasi sehingga GUI, CLI, pengujian otomatis, dan modul evaluasi memanggil satu implementasi protokol yang sama. Lapisan primitif terdiri atas lima modul inti, didukung modul utilitas dan evaluasi (Tabel 3.1).

![Gambar 3.1 Arsitektur sistem berlapis SteganoCrypto Medis](figures/fig01_arsitektur_sistem.png)

*Gambar 3.1 Arsitektur sistem berlapis SteganoCrypto Medis*

**Tabel 3.1** Modul dan fungsi utama aplikasi

| Modul | Tanggung jawab | Fungsi utama |
|---|---|---|
| `pipeline.py` | Orkestrasi encode dan verifikasi, tiga status | `encode_medical_image`, `verify_medical_image` |
| `roi.py` | Normalisasi citra, batas ROI, mask RONI, hash ROI | `normalize_image`, `get_roi_bounds`, `create_roni_mask`, `compute_roi_hash` |
| `stego.py` | Slot RONI, kapasitas, permutasi ChaCha20, sisip/ekstrak LSB | `generate_roni_permutation`, `embed_frame_roni`, `extract_salt_roni`, `extract_frame_body_roni` |
| `crypto_core.py` | Salt, derivasi kunci, AES-256-GCM | `generate_salt`, `derive_keys`, `encrypt_aes_gcm`, `decrypt_aes_gcm` |
| `signing.py` | Kunci Ed25519 (PEM), tanda tangan, *fingerprint* | `generate_doctor_keypair`, `sign_message`, `verify_signature`, `get_public_key_fingerprint` |
| `payload.py` | JSON kanonis, plaintext bertanda tangan, frame biner | `build_patient_record_bytes`, `pack_signed_payload`, `unpack_signed_payload` |
| `utils.py` | Validasi format, log audit, ekspor laporan | `add_audit_log`, validasi citra |
| `evaluation.py` | PSNR, SSIM, chi-square, kapasitas, grafik | `compute_quality_metrics`, `chi_square_pov_test`, `run_full_evaluation` |

Interaksi pengguna dengan sistem dimodelkan pada diagram *use case* (Gambar 3.2). Dokter pengirim membangkitkan pasangan kunci, menyisipkan data pasien, dan melihat log audit. Penerima atau dokter verifikator memverifikasi citra stego dan mengekspor laporan. Urutan pesan antaraktor ditunjukkan pada *sequence diagram* (Gambar 3.3). Kunci publik `.pem` dan password dikirim melalui jalur terpisah di luar sistem, sedangkan citra stego PNG dikirim melalui kanal biasa.

![Gambar 3.2 Diagram use case SteganoCrypto Medis](figures/fig08_use_case.png)

*Gambar 3.2 Diagram use case SteganoCrypto Medis*

![Gambar 3.3 Sequence diagram interaksi dokter pengirim, aplikasi, berkas stego, dan penerima](figures/fig07_sequence_diagram.png)

*Gambar 3.3 Sequence diagram interaksi dokter pengirim, aplikasi, berkas stego, dan penerima*

Parameter kriptografi yang dipakai di seluruh sistem dirangkum pada Tabel 3.2.

**Tabel 3.2** Parameter kriptografi aplikasi

| Komponen | Parameter | Dasar pemilihan |
|---|---|---|
| Salt | 16 byte, `os.urandom` | ≥ 128 bit sesuai SP 800-132 [18] |
| PBKDF2-HMAC-SHA256 | 600.000 iterasi, keluaran 32 byte | Rekomendasi OWASP [19] |
| HKDF-Expand SHA-256 | `info` = `medstego-v1-aes256-gcm` dan `medstego-v1-roni-prng`, masing-masing 32 byte | Pemisahan kunci [20] |
| AES-256-GCM | Kunci 32 byte, nonce acak 12 byte, tag 16 byte, AAD `MEDSTEGO-V1` | SP 800-38D [14] |
| Ed25519 | Kunci privat PEM terenkripsi passphrase, tanda tangan 64 byte | RFC 8032, FIPS 186-5 [22], [11] |
| SHA-256 | Hash ROI dan *fingerprint* kunci publik (64 hex) | FIPS 180-4 [15] |
| ChaCha20 | Kunci `stego_key`, nonce tetap `RONI-PERM-V1\0\0\0\0` (16 byte) | RFC 8439 [23] |
| RONI | Margin 15% per sisi, 1 bit per kanal | Pola ROI/RONI [5] |

## 3.2 Alur Proses Encode (Penyisipan)

Fungsi `encode_medical_image()` menerapkan pola *sign-then-encrypt*. Alur lengkapnya, termasuk cabang galat `ValueError` dan `CapacityError`, ditunjukkan pada Gambar 3.4 dan dapat diuraikan sebagai berikut.

1. **Validasi masukan.** Citra masukan harus lossless (`.png`, `.bmp`, `.tif`, `.tiff`) dan dapat dibaca; JPEG dan WEBP ditolak. Berkas keluaran wajib berekstensi `.png` dan tidak boleh sama dengan berkas masukan.
2. **Memuat kunci privat dokter** dari berkas PEM (dengan passphrase jika terenkripsi) dan menghitung *fingerprint* kunci publik: 64 hex untuk payload dan 16 hex untuk log.
3. **Normalisasi citra** ke mode 8 bit `L` (grayscale) atau `RGB`. Citra 16 bit diskalakan ke 0–255, dan mode lain dikonversi ke RGB.
4. **Menghitung hash ROI**: SHA-256 atas metadata dimensi dan seluruh byte piksel ROI.
5. **Menyusun rekam data pasien** sebagai JSON kanonis berisi enam field.
6. **Menandatangani** JSON dengan Ed25519, lalu membentuk plaintext bertanda tangan.
7. **Menurunkan kunci**: salt acak 16 byte, PBKDF2, lalu HKDF menghasilkan `enc_key` dan `stego_key`.
8. **Mengenkripsi** plaintext dengan AES-256-GCM (nonce acak 12 byte, AAD `MEDSTEGO-V1`).
9. **Menyisipkan frame** ke LSB RONI: salt pada 128 slot pertama secara berurutan, sisa frame pada posisi acak dari permutasi ChaCha20. Jika kapasitas tidak cukup, proses berhenti dengan `CapacityError` dan kegagalan dicatat di log.
10. **Menyimpan** citra stego sebagai PNG dan mencatat log audit `ENCODE` tanpa data pasien.

![Gambar 3.4 Flowchart proses encode (penyisipan) data pasien](figures/fig02_flowchart_encode.png)

*Gambar 3.4 Flowchart proses encode (penyisipan) data pasien*

## 3.3 Alur Proses Decode dan Verifikasi

Fungsi `verify_medical_image()` mengembalikan tepat satu dari tiga status (Gambar 3.5). Status awal selalu **TIDAK VALID**. Status baru dapat naik menjadi **ROI DIMANIPULASI** atau **ASLI** jika dekripsi GCM, pembongkaran payload, verifikasi tanda tangan Ed25519, dan pencocokan *fingerprint* kunci publik semuanya berhasil. Urutan pemeriksaannya adalah sebagai berikut.

1. Kunci publik PEM dimuat; jika gagal, status TIDAK VALID.
2. Citra diperiksa; berkas yang rusak atau JPEG (dideteksi dari format berkas maupun ekstensi `.jpg`/`.jpeg`) menghasilkan TIDAK VALID dengan log "JPEG/File tidak valid".
3. Password tidak boleh kosong.
4. Salt diekstrak, kunci diturunkan, lalu badan frame diekstrak. Jika panjang ciphertext `ct_len` di luar batas sah, status TIDAK VALID dengan log "Ekstraksi RONI gagal".
5. Ciphertext didekripsi dengan AES-256-GCM; tag yang tidak cocok menghasilkan TIDAK VALID.
6. Payload dibongkar dan strukturnya divalidasi.
7. Tanda tangan Ed25519 diverifikasi dengan kunci publik dokter.
8. *Fingerprint* kunci publik yang tersimpan di payload dibandingkan dengan *fingerprint* kunci publik yang dipakai, menggunakan perbandingan waktu-konstan `hmac.compare_digest`.
9. Hash ROI aktual dihitung ulang dan dibandingkan dengan hash ROI yang ditandatangani. Jika berbeda, status **ROI DIMANIPULASI**; jika sama, status **ASLI**.

![Gambar 3.5 Flowchart proses decode dan verifikasi dengan tiga status](figures/fig03_flowchart_decode_verifikasi.png)

*Gambar 3.5 Flowchart proses decode dan verifikasi dengan tiga status*

Kondisi tepat untuk setiap status dirangkum pada Tabel 3.3. Karena tanda tangan diverifikasi sebelum hash ROI dibandingkan, status ROI DIMANIPULASI hanya muncul jika payload terbukti berasal dari dokter. Artinya, hash ROI acuan yang dipakai sebagai pembanding juga sudah terautentikasi.

**Tabel 3.3** Kondisi tiga status verifikasi

| Status | Kondisi |
|---|---|
| ASLI | Kunci publik valid, bukan JPEG, password terisi, 16 ≤ `ct_len` ≤ kapasitas maksimum, tag GCM valid, payload utuh (6 field), tanda tangan Ed25519 valid, `doctor_key_fp` cocok, hash ROI aktual sama dengan hash tersimpan |
| ROI DIMANIPULASI | Semua pemeriksaan di atas lolos, tetapi hash ROI aktual berbeda dari hash tersimpan |
| TIDAK VALID | Salah satu pemeriksaan 1–8 gagal |

## 3.4 Derivasi Kunci dan Enkripsi

Satu password menghasilkan dua kunci yang independen (Gambar 3.6). Password (UTF-8) dan salt acak 16 byte diproses PBKDF2-HMAC-SHA256 dengan 600.000 iterasi menjadi `master_key` 32 byte. Dari `master_key`, dua pemanggilan HKDF-Expand SHA-256 dengan label `info` berbeda menghasilkan `enc_key` untuk AES-256-GCM dan `stego_key` untuk CSPRNG ChaCha20. Fungsi `derive_keys` menolak password kosong, salt yang bukan 16 byte, dan jumlah iterasi di bawah 600.000.

![Gambar 3.6 Derivasi kunci PBKDF2-HMAC-SHA256 dan HKDF-Expand menjadi enc_key dan stego_key](figures/fig04_derivasi_kunci.png)

*Gambar 3.6 Derivasi kunci PBKDF2-HMAC-SHA256 dan HKDF-Expand menjadi enc_key dan stego_key*

Ada dua alasan desain. Pertama, pemisahan kunci membuat kunci enkripsi dan kunci pengacak posisi tidak saling membocorkan [20]. Kedua, meminta PBKDF2 menghasilkan 64 byte sekaligus akan menggandakan waktu kerja pengguna sah, padahal penyerang cukup menghitung satu blok untuk menguji tebakan password. Tahap *extract* HKDF dilewati karena keluaran PBKDF2 sudah berupa kunci pseudoacak berentropi penuh. Karena salt baru dibangkitkan setiap kali penyisipan, kunci turunan selalu baru, sehingga pasangan (kunci, nonce) GCM praktis tidak pernah berulang. Salt dan nonce memang tidak dimasukkan ke AAD, tetapi keduanya tetap terlindungi secara implisit: perubahan salt mengubah kunci turunan, dan perubahan nonce membuat tag GCM gagal (dibuktikan pada uji tamper, Subbab 4.3.4).

Urutan *sign-then-encrypt* dipilih agar tanda tangan ikut terenkripsi, sehingga identitas penanda tangan tidak terlihat oleh pihak yang tidak mengetahui password. Integritas ciphertext sendiri sudah dijamin tag GCM. Sesuai temuan Davis [24], konteks perlu diikat ke data yang ditandatangani. Aplikasi ini mengikat hash ROI, *fingerprint* kunci dokter, dan timestamp, tetapi belum mengikat identitas penerima maupun parameter frame (lihat Saran).

## 3.5 Struktur Payload dan Frame Biner

Payload dibangun dalam dua lapis (Gambar 3.7). Lapis pertama adalah JSON kanonis UTF-8 dengan kunci terurut dan tanpa spasi (`sort_keys=True`, `separators=(",", ":")`). JSON ini berisi enam field wajib: `doctor_id`, `doctor_key_fp`, `notes`, `patient_id`, `roi_hash`, dan `timestamp`. `patient_id` dan `doctor_id` tidak boleh kosong, sedangkan `roi_hash` dan `doctor_key_fp` harus tepat 64 karakter heksadesimal. Timestamp ditulis dalam UTC berformat `YYYY-MM-DDTHH:MM:SSZ`. Serialisasi kanonis menjamin byte yang ditandatangani identik dengan byte yang diverifikasi.

Lapis kedua adalah plaintext bertanda tangan `msg_len (4 B, uint32 big-endian) ‖ message_bytes ‖ signature (64 B)`, yang lebih hemat sekitar 33% dibanding Base64. Plaintext ini dienkripsi menjadi `ciphertext ‖ tag`. Frame yang disisipkan adalah `salt (16) ‖ nonce (12) ‖ ct_len (4) ‖ ciphertext+tag (ct_len)` tanpa *magic header*, sehingga tanpa password penerima bahkan tidak dapat menentukan panjang pesan.

![Gambar 3.7 Struktur JSON kanonis, plaintext bertanda tangan, dan layout frame biner](figures/fig05_layout_frame_payload.png)

*Gambar 3.7 Struktur JSON kanonis, plaintext bertanda tangan, dan layout frame biner*

**Tabel 3.4** Layout frame biner yang disisipkan ke RONI

| Offset byte | Isi | Ukuran | Penempatan bit |
|---|---|---|---|
| 0–15 | salt | 16 B | 128 slot RONI pertama, urutan raster (tetap) |
| 16–27 | nonce AES-GCM | 12 B | Permutasi ChaCha20 |
| 28–31 | `ct_len` (uint32 BE) | 4 B | Permutasi ChaCha20 |
| 32 – (31 + `ct_len` − 16) | ciphertext | `ct_len` − 16 B | Permutasi ChaCha20 |
| 16 byte terakhir | tag GCM | 16 B | Permutasi ChaCha20 |

Ukuran payload dapat dihitung secara eksak. Overhead tetap JSON (nama kunci, tanda kutip, dua hash 64 hex, dan timestamp 20 karakter) adalah 239 byte, sehingga:

$$
\begin{gathered}
|\mathrm{JSON}| = 239 + |\text{patient\_id}| + |\text{doctor\_id}| + |\text{notes}| \\
\text{ct\_len} = 4 + |\mathrm{JSON}| + 64 + 16 \\
\text{ct\_len} = 323 + |\text{patient\_id}| + |\text{doctor\_id}| + |\text{notes}|
\end{gathered} \tag{3.1}
$$

$$
\text{Jumlah bit frame} = 8 \times (32 + \text{ct\_len}) \tag{3.2}
$$

Sebagai contoh, data uji `PSN-DUMMY-042` (13 B), `DR-RAD-001` (10 B), dan catatan 70 B menghasilkan JSON 332 B, plaintext 400 B, ciphertext+tag 416 B, dan frame 448 B (3.584 bit).

## 3.6 Penyisipan LSB Acak di RONI

Pembagian ROI/RONI pada citra uji 512 × 512 ditunjukkan pada Gambar 3.8. Margin 15% menghasilkan m = 77 piksel, sehingga ROI adalah [77:435, 77:435] berukuran 358 × 358 = **128.164 piksel (48,89%)**, dan RONI berisi **133.980 piksel (51,11%)**. Panel (c) pada gambar berasal dari salah satu proses encode data dummy, yang mengubah 1.771 piksel, semuanya di RONI, dengan selisih maksimum 1. Jumlah ini sedikit berbeda dari proses lain karena salt dan nonce acak membuat ciphertext dan posisinya berbeda setiap kali encode.

![Gambar 3.8 Pembagian ROI/RONI pada citra dummy_thorax_512.png](figures/fig06_roi_roni_dummy_thorax.png)

*Gambar 3.8 Pembagian ROI/RONI pada citra dummy_thorax_512.png: (a) batas ROI, (b) mask RONI dan lokasi 128 slot salt, (c) peta piksel yang berubah setelah encode*

Daftar slot RONI diperoleh dari mask boolean yang diratakan dalam urutan raster (baris, kolom, kanal). Untuk citra RGB, setiap piksel menyumbang tiga slot. Kapasitas maksimum ciphertext+tag dalam byte adalah:

$$
C_{\mathrm{ct}} = \left\lfloor \frac{C_{\mathrm{bit}}}{8} \right\rfloor - 32, \qquad \text{syarat penyisipan: } \text{ct\_len} \le C_{\mathrm{ct}} \tag{3.3}
$$

Salt harus dapat dibaca sebelum `stego_key` diketahui, sehingga 128 bit salt ditulis secara berurutan pada 128 slot pertama (untuk citra grayscale 512 × 512, baris 0 kolom 0–127). Sisa frame disebar menurut permutasi pseudoacak: ChaCha20 dengan kunci `stego_key` mengenkripsi byte nol sepanjang 8 × (jumlah slot) byte, keystream ditafsirkan sebagai bilangan `uint64 little-endian` per slot, lalu `argsort` dengan *mergesort* yang stabil menghasilkan permutasi deterministik. Nonce ChaCha20 dibuat tetap (`RONI-PERM-V1\0\0\0\0`) karena kuncinya selalu baru untuk setiap citra. Kapasitas berbagai resolusi ditunjukkan pada Tabel 3.5. Pada citra 512 × 512 grayscale dengan ID contoh, panjang catatan maksimum adalah 16.715 − 323 − 23 = 16.369 byte.

**Tabel 3.5** Kapasitas RONI pada berbagai resolusi (margin 15%)

| Resolusi | Batas ROI (y₀, y₁, x₀, x₁) | Slot RONI (grayscale) | Maks. ct+tag grayscale (B) | Maks. ct+tag RGB (B) |
|---|---|---|---|---|
| 64 × 64 | 10, 54, 10, 54 | 2.160 | 238 | 778 |
| 256 × 256 | 38, 218, 38, 218 | 33.136 | 4.110 | 12.394 |
| 512 × 512 | 77, 435, 77, 435 | 133.980 | 16.715 | 50.210 |
| 1024 × 1024 | 154, 870, 154, 870 | 535.920 | 66.958 | 200.938 |
| 2048 × 2048 | 307, 1741, 307, 1741 | 2.137.948 | 267.211 | 801.698 |

Distorsi yang diharapkan juga dapat diperkirakan secara analitis. Karena ciphertext menyerupai bit acak, sekitar separuh bit yang disisipkan mengubah piksel sebesar tepat 1. Untuk $n_{\mathrm{bit}}$ bit frame pada citra berisi $N$ piksel:

$$
\mathrm{MSE} \approx 0{,}5 \cdot \frac{n_{\mathrm{bit}}}{N}, \qquad \mathrm{PSNR} \approx 10 \cdot \log_{10} \frac{255^2}{0{,}5 \cdot n_{\mathrm{bit}} / N} \tag{3.4}
$$

Untuk frame 3.584 bit pada citra 262.144 piksel, persamaan (3.4) memberikan MSE ≈ 0,0068 dan PSNR ≈ 69,8 dB. Angka ini sesuai dengan hasil pengukuran pada Bab IV.

## 3.7 Log Audit

Setiap aksi `ENCODE`, `VERIFY`, dan `KEYGEN` dicatat ke `assets/history.json` dengan enam field: timestamp UTC, aksi, nama berkas citra, status, *fingerprint* kunci 16 hex, dan detail singkat. Fungsi `add_audit_log` sengaja tidak menerima parameter data pasien atau password, sehingga log tidak dapat memuat data tersebut. Log dibatasi 100 entri terbaru.

## 3.8 Pseudocode Algoritma

Pseudocode berikut ditranskripsikan langsung dari kode sumber aplikasi.

**Algoritma 3.1** Derivasi kunci

```
INPUT  password (string), salt (16 B)
1. if password kosong or |salt| != 16 -> error
2. master_key <- PBKDF2-HMAC-SHA256(password_utf8, salt, iter = 600000, dkLen = 32)
3. enc_key   <- HKDF-Expand-SHA256(master_key, info = "medstego-v1-aes256-gcm", L = 32)
4. stego_key <- HKDF-Expand-SHA256(master_key, info = "medstego-v1-roni-prng",  L = 32)
OUTPUT (enc_key, stego_key)
```

**Algoritma 3.2** Penandatanganan rekam data pasien

```
INPUT  citra I (8-bit L/RGB), patient_id, notes, doctor_id, sk_dokter (Ed25519)
1. R <- I[m_y : H-m_y, m_x : W-m_x]          ; m = max(1, round(0.15 * dimensi))
2. roi_hash <- SHA-256( ascii(str(shape(R)) + "|" + dtype + "|") || bytes(R) )
3. fp <- SHA-256(raw_public_key_32B(pk_dokter))               ; 64 hex
4. ts <- waktu UTC "YYYY-MM-DDTHH:MM:SSZ"
5. M  <- JSON_kanonis({doctor_id, doctor_key_fp: fp, notes, patient_id, roi_hash, timestamp: ts})
6. S  <- Ed25519-Sign(sk_dokter, M)                            ; 64 B
OUTPUT (M, S)
```

**Algoritma 3.3** Enkripsi

```
INPUT  message_bytes M, signature S (64 B), enc_key (32 B)
1. P <- uint32_BE(|M|) || M || S
2. nonce <- CSPRNG_OS(12 B)
3. C || T <- AES-256-GCM-Encrypt(enc_key, nonce, P, AAD = "MEDSTEGO-V1")   ; |T| = 16
OUTPUT (nonce, C || T)
```

**Algoritma 3.4** Penyisipan (embedding)

```
INPUT  citra I, salt (16), nonce (12), CT = C || T, stego_key
1. Idx <- daftar indeks slot RONI (urutan raster; RGB: 3 slot/piksel)
2. B   <- nonce || uint32_BE(|CT|) || CT
3. if 128 + 8|B| > |Idx| -> CapacityError
4. for i in 0..127: I[Idx[i]] <- (I[Idx[i]] AND 0xFE) OR bit_i(salt)       ; posisi tetap
5. Rem  <- Idx[128:]
6. KS   <- ChaCha20(stego_key, nonce16 = "RONI-PERM-V1\0\0\0\0").keystream(8|Rem|)
7. perm <- argsort_mergesort( uint64_LE(KS) )
8. for i in 0..8|B|-1: s <- Rem[perm[i]]; I[s] <- (I[s] AND 0xFE) OR bit_i(B)   ; posisi acak
9. simpan I sebagai PNG
```

**Algoritma 3.5** Ekstraksi

```
INPUT  citra I', password
1. Idx <- slot RONI; salt <- packbits(LSB(I'[Idx[0..127]]))
2. (enc_key, stego_key) <- Algoritma 3.1(password, salt)
3. Rem <- Idx[128:]; perm <- permutasi ChaCha20(stego_key) seperti Algoritma 3.4 langkah 6-7
4. Hd <- packbits(LSB(I'[Rem[perm[0..127]]])); nonce <- Hd[0..11]; L <- uint32_BE(Hd[12..15])
5. if L < 16 or L > floor(|Idx|/8) - 32 -> TIDAK VALID ("Panjang frame tidak valid")
6. CT <- packbits(LSB(I'[Rem[perm[128 .. 128+8L-1]]]))
OUTPUT (enc_key, nonce, CT)
```

**Algoritma 3.6** Verifikasi

```
INPUT  citra I', password, pk_dokter (.pem)
1. if pk gagal dimuat or I' JPEG/rusak or password kosong -> TIDAK VALID
2. (enc_key, nonce, CT) <- Algoritma 3.5(I', password)             ; gagal -> TIDAK VALID
3. P <- AES-256-GCM-Decrypt(enc_key, nonce, CT, AAD = "MEDSTEGO-V1") ; tag salah -> TIDAK VALID
4. (M, rec, S) <- unpack(P)                                         ; struktur rusak -> TIDAK VALID
5. if not Ed25519-Verify(pk, M, S) -> TIDAK VALID
6. if not ConstTimeEq(rec.doctor_key_fp, SHA-256(raw(pk))) -> TIDAK VALID
7. h' <- roi_hash(I')
8. if h' != rec.roi_hash -> ROI DIMANIPULASI else -> ASLI
9. add_audit_log("VERIFY", ...)
```

# BAB IV IMPLEMENTASI, TAMPILAN GUI, DAN HASIL PENGUJIAN

## 4.1 Lingkungan Implementasi

Aplikasi diimplementasikan dalam Python dengan antarmuka Tkinter. Pengujian dan evaluasi dijalankan pada lingkungan yang tercantum pada Tabel 4.1.

**Tabel 4.1** Lingkungan pengujian

| Komponen | Spesifikasi |
|---|---|
| Perangkat keras | Apple M4 |
| Sistem operasi | macOS 27.2.1 |
| Bahasa dan GUI | Python 3.13.7, Tkinter (Tk 8.6) |
| Pustaka kriptografi | `cryptography` 51.0.1 |
| Pustaka lain | NumPy 2.5.5, Pillow 13.0.0, scikit-image 0.26.0, SciPy 1.18.1, matplotlib 3.11.2 |
| Pengujian otomatis | pytest 9.2.0 |
| Citra uji | `assets/dummy_thorax_512.png` (phantom toraks sintetis 512 × 512, grayscale) dan phantom sintetis 512 × 512 (seed 2026) untuk evaluasi |
| Data pasien | Seluruhnya **data dummy** |

## 4.2 Tampilan GUI dan Skenario Penggunaan

Subbab ini menyajikan tangkapan layar aplikasi asli (`Main.py`, kelas `MedicalStegoApp`) sesuai urutan pemakaian, mulai dari pembangkitan kunci sampai hasil evaluasi. Semua aksi memanggil fungsi asli aplikasi. Data yang dipakai seluruhnya dummy: ID pasien `PSN-0001`, ID dokter `dr_rad01`, catatan klinis dummy, password enkripsi dummy, dan passphrase PEM dummy. Isi kunci privat tidak pernah ditampilkan. Ada dua catatan teknis pengambilan gambar. Pertama, tema terang dipaksakan karena sistem sedang dalam *dark mode*. Kedua, tombol `tk.Button` bawaan macOS mengabaikan warna latar, sehingga saat pengambilan gambar tombol diganti label datar dengan warna yang sama seperti di kode. Logika aplikasi tidak diubah. Angka pada subbab ini berasal dari satu sesi GUI tersendiri (payload 466 B). Angka pada Subbab 4.3 berasal dari proses pengujian terpisah (payload 416 B). Karena salt dan nonce dibangkitkan acak, ciphertext dan posisi bit selalu berbeda antarproses, sehingga jumlah piksel yang berubah dan nilai PSNR sedikit berbeda.

### 4.2.1 Halaman Awal

![Gambar 4.1 Tampilan awal aplikasi SteganoCrypto Medis](figures/gui_01_beranda.png)

*Gambar 4.1 Tampilan awal aplikasi SteganoCrypto Medis (halaman Hide/Encode dengan sidebar navigasi)*

Saat dibuka, aplikasi langsung menampilkan halaman *Hide (Encode)*. Sidebar kiri berwarna navy berisi judul aplikasi dan lima menu: *Hide (Encode)*, *Verify (Decode)*, *Doctor Keys*, *Audit History*, dan *Help & Eval*. Menu yang aktif ditandai warna biru. Bagian bawah sidebar menampilkan ringkasan parameter keamanan "ROI/RONI 15% | AES-256-GCM | PBKDF2 600k | Ed25519". Area utama terbagi dua: panel kiri berisi formulir penyisipan (citra masukan, kunci privat dokter, passphrase PEM, ID pseudonim pasien, ID dokter, catatan klinis, password enkripsi, indikator kapasitas RONI, serta tombol *Clear* dan *Encode & Simpan PNG*), sedangkan panel kanan adalah area pratinjau citra yang masih kosong. Status bar di bawah mengingatkan pengguna untuk memakai data pasien dummy saat pengujian.

### 4.2.2 Pembangkitan Kunci Dokter

![Gambar 4.2 Halaman manajemen kunci dokter (Ed25519) sebelum pembangkitan kunci](figures/gui_02_kunci_form.png)

*Gambar 4.2 Halaman manajemen kunci dokter (Ed25519) sebelum pembangkitan kunci*

Sebelum menyisipkan data, dokter membangkitkan pasangan kunci di halaman *Doctor Keys*. Pengguna mengisi nama atau prefix kunci (`dr_rad01`), memilih folder penyimpanan berkas PEM, dan mengisi passphrase untuk melindungi kunci privat. Passphrase disamarkan dengan tanda bintang dan dapat ditampilkan melalui kotak centang *Tampilkan Passphrase*. Kotak status di bawah masih menunjukkan bahwa belum ada pasangan kunci yang dibuat pada sesi ini.

![Gambar 4.3 Pasangan kunci Ed25519 dokter berhasil dibangkitkan](figures/gui_03_kunci_berhasil.png)

*Gambar 4.3 Pasangan kunci Ed25519 dokter berhasil dibangkitkan*

Setelah tombol *Generate Keypair Dokter (Ed25519)* ditekan, kotak status melaporkan bahwa pasangan kunci berhasil dibuat dan kunci privat terenkripsi passphrase (`BestAvailableEncryption`). Kotak status juga menampilkan lokasi berkas `dr_rad01_private.pem` dan `dr_rad01_public.pem`, *fingerprint* kunci **C5FAF8F453A74428**, dan keterangan bahwa lokasi kunci sudah diisikan otomatis ke halaman Hide dan Verify. Kunci privat dipakai dokter untuk menandatangani saat encode, sedangkan kunci publik dikirim ke penerima untuk verifikasi. *Fingerprint* menjadi identitas ringkas kunci tersebut di log audit.

### 4.2.3 Penyisipan Data Pasien

![Gambar 4.4 Halaman Hide setelah citra medis dimuat](figures/gui_04_sisip_muat_citra.png)

*Gambar 4.4 Halaman Hide setelah citra medis dimuat: pratinjau dengan batas ROI dan indikator kapasitas RONI*

Pengguna memilih citra `dummy_thorax_512.png` melalui tombol *Browse*, lalu aplikasi memvalidasi bahwa formatnya lossless. Panel kanan menampilkan pratinjau citra dengan **kotak hijau sebagai batas ROI**, yaitu area diagnostik yang tidak akan disentuh. Area di luar kotak adalah RONI yang menampung data. Kotak hijau hanya digambar di pratinjau dan tidak mengubah berkas. Metadata di bawah pratinjau menunjukkan mode L (grayscale), ukuran 512 × 512 piksel, dan batas ROI x = [77..435], y = [77..435], sesuai perhitungan pada Subbab 3.6. Indikator kapasitas menampilkan estimasi awal "Dibutuhkan 328 B / Tersedia 16,715 B (1.96% terpakai)" karena field data pasien belum diisi.

![Gambar 4.5 Formulir penyisipan data pasien (dummy) yang sudah lengkap](figures/gui_05_sisip_form_terisi.png)

*Gambar 4.5 Formulir penyisipan data pasien (dummy) yang sudah lengkap sebelum proses encode*

Pengguna kemudian mengisi ID pseudonim pasien `PSN-0001`, ID dokter `dr_rad01`, catatan klinis dummy ("DATA DUMMY. Foto toraks PA: corakan bronkovaskular normal, tidak tampak infiltrat. Kesan: dalam batas normal. Kontrol 2 minggu."), dan password enkripsi yang disamarkan. Indikator kapasitas diperbarui otomatis saat pengguna mengetik dan kini menunjukkan "Dibutuhkan 466 B / Tersedia 16,715 B (2.79% terpakai)" dalam warna hijau. Angka 466 B sesuai dengan persamaan (3.1): 323 + 8 + 8 + 127 byte catatan. Jika kebutuhan melebihi kapasitas, label berubah merah dengan tulisan "MELEBIHI KAPASITAS!".

![Gambar 4.6 Dialog konfirmasi encode berhasil](figures/gui_06_sisip_dialog_berhasil.png)

*Gambar 4.6 Dialog konfirmasi encode berhasil*

Setelah tombol *Encode & Simpan PNG* ditekan dan nama berkas keluaran `dummy_thorax_512_stego.png` dipilih, aplikasi menjalankan seluruh Algoritma 3.1–3.4 lalu menampilkan dialog "Encode Berhasil". Dialog tersebut melaporkan bahwa data pasien dummy berhasil dienkripsi, ditandatangani, dan disisipkan ke RONI, beserta lokasi berkas PNG, ukuran payload **466 / 16.715 byte**, hash SHA-256 ROI (diawali `7e80d6bb224936980cda564ac5d38645…`), dan pernyataan bahwa area ROI 100% tidak disentuh. Dialog tampil gelap karena merupakan dialog bawaan macOS yang mengikuti *dark mode*. Pemeriksaan tambahan di luar GUI terhadap berkas hasil menunjukkan **2.014 piksel berubah, semuanya di RONI**, PSNR 69,28 dB, SSIM 0,999926, dan seluruh piksel ROI identik dengan citra asli. Jumlah piksel yang berubah sekitar separuh dari 3.984 bit frame, sesuai perkiraan pada Subbab 3.6.

### 4.2.4 Verifikasi Citra Stego

![Gambar 4.7 Hasil verifikasi dengan kunci publik dan password yang benar: status ASLI](figures/gui_07_verifikasi_asli.png)

*Gambar 4.7 Hasil verifikasi citra stego dengan kunci publik dan password yang benar: status ASLI*

Di halaman *Verify (Decode)*, penerima memilih citra stego, kunci publik dokter `dr_rad01_public.pem` (terisi otomatis), dan mengisi password. Setelah tombol *Verifikasi Citra* ditekan, banner berwarna hijau menampilkan **"STATUS VERIFIKASI: ASLI"**. Kotak hasil menjelaskan bahwa dekripsi AES-256-GCM berhasil, tanda tangan Ed25519 dokter sah, dan seluruh piksel ROI utuh. Kotak tersebut juga menampilkan *fingerprint* kunci C5FAF8F453A74428, data pasien hasil ekstraksi (ID pasien `PSN-0001`, ID dokter `dr_rad01`, timestamp 2026-12-18T15:01:17Z, dan catatan klinis), serta dua hash ROI, yaitu hash tersimpan dan hash aktual, yang sama persis. Panel kanan menampilkan pratinjau citra stego dengan batas ROI dan keterangan format PNG. Tombol *Export Laporan (.txt)* dapat dipakai untuk menyimpan hasil verifikasi. Aplikasi memakai tiga warna banner: hijau untuk ASLI, kuning untuk ROI DIMANIPULASI, dan merah untuk TIDAK VALID.

![Gambar 4.8 Pengujian negatif 1: password salah menghasilkan status TIDAK VALID](figures/gui_08_verifikasi_password_salah.png)

*Gambar 4.8 Pengujian negatif 1: verifikasi dengan password salah menghasilkan status TIDAK VALID*

Pada pengujian negatif pertama, citra stego dan kunci publik yang sama diverifikasi dengan password yang salah (dummy). Banner merah menampilkan **"STATUS VERIFIKASI: TIDAK VALID"** dengan keterangan bahwa panjang frame tidak valid (1.441.369.570 byte, padahal batas sah 16..16.715 byte). Keterangan tersebut juga menyebut kemungkinan penyebabnya: password salah, citra bukan hasil steganografi, citra pernah dikompresi JPEG, atau panjang data dimanipulasi. Status AES-256-GCM dan Ed25519 bernilai GAGAL dan TIDAK VALID, dan seluruh field data pasien berisi "-". Hal ini terjadi karena password menentukan `enc_key` sekaligus `stego_key`. Dengan password salah, urutan slot yang dibaca keliru, sehingga `ct_len` yang terbaca berupa angka acak di luar batas. Tidak ada data pasien yang bocor.

![Gambar 4.9 Pengujian negatif 2: manipulasi 1 piksel ROI terdeteksi sebagai ROI DIMANIPULASI](figures/gui_09_verifikasi_roi_dimanipulasi.png)

*Gambar 4.9 Pengujian negatif 2: citra yang dimanipulasi 1 piksel pada ROI terdeteksi sebagai ROI DIMANIPULASI*

Pada pengujian negatif kedua, dibuat salinan citra stego bernama `dummy_thorax_512_stego_tampered.png` dengan mengubah **satu piksel ROI** di koordinat (256, 256) dari nilai 255 menjadi 254. Perubahan sebesar satu tingkat keabuan ini tidak terlihat oleh mata. Dengan password dan kunci publik yang benar, banner kuning menampilkan **"STATUS VERIFIKASI: ROI DIMANIPULASI"**. Keterangannya menyatakan bahwa tanda tangan dokter sah, tetapi area diagnostik telah dimodifikasi karena hash SHA-256 ROI aktual tidak cocok dengan hash yang ditandatangani. Dekripsi dan verifikasi tanda tangan tetap berhasil dan data pasien tetap terbaca, tetapi hash ROI tersimpan `7e80d6bb…7bec0d1` berbeda dengan hash ROI aktual `d3eee0c8…65526236`. Hasil ini menunjukkan efek longsor SHA-256: perubahan satu piksel menghasilkan hash yang sepenuhnya berbeda.

![Gambar 4.10 Pengujian negatif 3: citra stego yang dikonversi ke JPEG ditolak](figures/gui_10_verifikasi_jpeg_ditolak.png)

*Gambar 4.10 Pengujian negatif 3: citra stego yang dikonversi ke JPEG ditolak (TIDAK VALID)*

Pada pengujian negatif ketiga, citra stego disimpan ulang sebagai `dummy_thorax_512_stego.jpg` dengan kualitas JPEG 95. Banner merah menampilkan **"STATUS VERIFIKASI: TIDAK VALID"** dengan penjelasan bahwa kompresi JPEG (lossy) merusak bit LSB di RONI sehingga data tidak dapat diekstrak, dan citra stego wajib tetap berformat PNG. Panel kanan menampilkan "Format: JPEG | Ukuran: 512x512 px". Sistem mendeteksi format lossy secara eksplisit sebelum mencoba ekstraksi, sehingga pengguna mendapat pesan yang jelas, bukan kegagalan tanpa penjelasan.

### 4.2.5 Log Audit

![Gambar 4.11 Halaman log audit keamanan](figures/gui_11_riwayat_audit.png)

*Gambar 4.11 Halaman log audit keamanan berisi riwayat aktivitas skenario pengujian*

Halaman *Audit History* menampilkan tabel riwayat dengan kolom waktu (UTC), aksi, berkas citra, status, *fingerprint* kunci publik, dan detail. Halaman ini memiliki tombol *Refresh* dan *Clear Log*, serta keterangan privasi bahwa `history.json` hanya mencatat metadata teknis tanpa data pasien dan tanpa password. Isi log pada skenario ini ditunjukkan pada Tabel 4.2. Semua entri tercatat dengan *fingerprint* C5FAF8F453A74428. Log ini memberikan akuntabilitas, yaitu siapa melakukan apa dan kapan, tanpa membocorkan data pasien. Selama pengambilan gambar, log dialihkan ke berkas sementara sehingga berkas `assets/history.json` proyek tidak berubah.

**Tabel 4.2** Isi log audit pada skenario GUI (terbaru di atas, tanggal 2026-12-18)

| Waktu (UTC) | Aksi | Berkas | Status | Detail |
|---|---|---|---|---|
| 15:02:11 | VERIFY | dummy_thorax_512_stego.jpg | TIDAK VALID | JPEG/File tidak valid |
| 15:02:02 | VERIFY | dummy_thorax_512_stego_tampered.png | ROI DIMANIPULASI | ROI hash mismatch |
| 15:01:53 | VERIFY | dummy_thorax_512_stego.png | TIDAK VALID | Ekstraksi RONI gagal (password salah) |
| 15:01:44 | VERIFY | dummy_thorax_512_stego.png | ASLI | Terverifikasi utuh |
| 15:01:17 | ENCODE | dummy_thorax_512_stego.png | BERHASIL | mode=L, ct=466B/16715B |
| 15:00:48 | KEYGEN | dr_rad01_*.pem | BERHASIL | Ed25519 (Terenkripsi Passphrase) |

### 4.2.6 Panduan dan Evaluasi dari GUI

![Gambar 4.12 Halaman panduan, arsitektur, dan evaluasi](figures/gui_12_bantuan_evaluasi.png)

*Gambar 4.12 Halaman panduan, arsitektur, dan evaluasi*

Halaman *Help & Eval* merangkum tiga properti keamanan aplikasi: kerahasiaan (AES-256-GCM, PBKDF2-HMAC-SHA256 600.000 iterasi, salt 16 B, HKDF-Expand), integritas (SHA-256 piksel ROI, tag GCM 16 B, dan AAD versi), serta autentikasi dan nirsangkal (tanda tangan Ed25519 64 B dengan pengikatan *fingerprint* kunci publik dokter). Halaman ini juga menjelaskan perlindungan ROI/RONI dan secara terbuka mencantumkan keterbatasan sistem, yaitu kerentanan terhadap steganalisis RS/SPA, distribusi kunci simetris, belum adanya perlindungan *replay* atau *timestamp authority*, kerusakan akibat JPEG, dan fakta bahwa standar klinis yang sebenarnya adalah DICOM. Tombol *Jalankan Evaluasi* menjalankan evaluasi PSNR, SSIM, chi-square, dan pembuatan grafik.

![Gambar 4.13 Dialog hasil evaluasi dari GUI](figures/gui_13_evaluasi_selesai.png)

*Gambar 4.13 Hasil menjalankan evaluasi dari GUI: dialog konfirmasi tiga grafik evaluasi*

Setelah tombol evaluasi ditekan, fungsi `run_full_evaluation` dijalankan dan dialog "Evaluasi Selesai" melaporkan bahwa tiga grafik resolusi 300 DPI berhasil dibuat: `eval_capacity_sizes.png`, `eval_psnr_ssim.png`, dan `eval_chisquare_comparison.png`. Status bar menampilkan teks tetap dari aplikasi bahwa grafik tersimpan di folder `outputs/`; pada pengujian ini grafik sebenarnya disimpan ke folder sementara. Aplikasi tidak menampilkan grafik di jendelanya sendiri, sehingga ketiga grafik disajikan pada Gambar 4.14–4.16.

![Gambar 4.14 Grafik kapasitas efektif RONI pada berbagai resolusi](figures/gui_14_grafik_kapasitas.png)

*Gambar 4.14 Grafik kapasitas penyimpanan efektif RONI (margin 15%) pada berbagai resolusi citra*

Grafik kapasitas menunjukkan kapasitas maksimum ciphertext+tag dalam kilobyte. Untuk grayscale, kapasitasnya 4,0 KB (256²), 16,3 KB (512²), 65,4 KB (1024²), dan 260,9 KB (2048²). Untuk RGB, kapasitasnya 12,1; 49,0; 196,2; dan 782,9 KB. Kapasitas naik sebanding dengan jumlah piksel dan jumlah kanal, dengan RGB sekitar tiga kali grayscale. Payload skenario GUI (466 B) hanya memakai sekitar 2,8% kapasitas citra 512 × 512 grayscale.

![Gambar 4.15 Grafik PSNR dan SSIM terhadap persentase pengisian RONI (dari GUI)](figures/gui_15_grafik_psnr_ssim.png)

*Gambar 4.15 Grafik PSNR dan SSIM seluruh citra terhadap persentase pengisian RONI (citra phantom 512 × 512, keluaran evaluasi GUI)*

Grafik PSNR dan SSIM dari GUI menunjukkan PSNR turun dari sekitar 66,8 dB pada pengisian 5% menjadi sekitar 54,3 dB pada pengisian 95%. SSIM tetap di atas 0,9976 pada semua tingkat pengisian. Judul grafik menegaskan bahwa area ROI terbukti 100% identik.

![Gambar 4.16 Grafik uji chi-square pada prefix RONI (dari GUI)](figures/gui_16_grafik_chisquare.png)

*Gambar 4.16 Grafik uji steganalisis chi-square (Westfeld–Pfitzmann) pada prefix RONI: LSB berurutan, LSB acak (ChaCha20), dan citra asli*

Grafik chi-square menunjukkan bahwa penyisipan berurutan (30% RONI) menghasilkan p-value sekitar 0,92–1,0 pada prefix 5–35%, sehingga mudah terdeteksi. Penyisipan acak berbasis ChaCha20 yang dipakai aplikasi menghasilkan p-value rendah (≤ 0,17) yang mendekati pola citra asli. Sesuai keterangan di halaman panduan, hasil ini bukan bukti bahwa penyisipan tidak dapat dideteksi, karena metode lain seperti RS/SPA tetap dapat mendeteksi LSB.

**Tabel 4.3** Ringkasan skenario GUI

| No. | Langkah | Hasil |
|---|---|---|
| 1 | Membuka aplikasi | Halaman Hide dengan sidebar lima menu |
| 2–3 | Membangkitkan kunci Ed25519 `dr_rad01` dengan passphrase PEM | Berhasil, *fingerprint* C5FAF8F453A74428 |
| 4–5 | Memuat citra dan mengisi data pasien dummy serta password | Pratinjau ROI; kebutuhan 466 B dari 16.715 B (2,79%) |
| 6 | Encode | Berhasil; ROI tidak disentuh; PSNR 69,28 dB |
| 7 | Verifikasi dengan password benar | **ASLI** |
| 8 | Verifikasi dengan password salah | **TIDAK VALID**; data tidak bocor |
| 9 | Verifikasi setelah 1 piksel ROI diubah | **ROI DIMANIPULASI** |
| 10 | Verifikasi setelah dikonversi ke JPEG | **TIDAK VALID**; format lossy ditolak |
| 11 | Melihat log audit | 6 entri tanpa data pasien dan password |
| 12–16 | Panduan dan evaluasi | Tiga grafik: kapasitas, PSNR/SSIM, chi-square |

## 4.3 Hasil Pengujian

### 4.3.1 Pengujian Otomatis (pytest)

Perintah `python -m pytest -v` menjalankan **35 test dan seluruhnya lulus (35/35, 100%)** dalam 8,73 detik, tanpa test yang gagal atau dilewati. Rincian per berkas ditunjukkan pada Tabel 4.4. Sembilan skenario integrasi mencakup password benar (ASLI), password salah (TIDAK VALID tanpa data), kunci publik dokter lain (TIDAK VALID meskipun dekripsi berhasil), tiga piksel ROI ditambah 25 (ROI DIMANIPULASI), catatan 5.000 karakter pada citra 64 × 64 (`CapacityError`), citra cover bukan stego (TIDAK VALID), JPEG dan JPEG yang disimpan ulang ke PNG (TIDAK VALID dengan pesan "JPEG"), `ct_len` dipalsukan menjadi 999.999 ("Panjang frame tidak valid"), serta kunci PEM terenkripsi passphrase dengan pengikatan `doctor_key_fp` (ASLI). Test GUI hanya memeriksa pembangunan halaman dan kontrol secara headless, bukan interaksi visual.

**Tabel 4.4** Hasil pengujian otomatis per berkas test

| Berkas test | Jumlah test | Lulus |
|---|---|---|
| `test_crypto_core.py` | 3 | 3 |
| `test_evaluation.py` | 4 | 4 |
| `test_gui.py` | 1 | 1 |
| `test_integration.py` | 9 | 9 |
| `test_payload.py` | 2 | 2 |
| `test_roi.py` | 5 | 5 |
| `test_signing.py` | 3 | 3 |
| `test_stego.py` | 8 | 8 |
| **Total** | **35** | **35 (100%)** |

### 4.3.2 Kualitas Citra (PSNR dan SSIM)

Evaluasi kualitas memakai phantom sintetis 512 × 512 grayscale (seed 2026) dengan payload acak terenkripsi AES-GCM pada rasio pengisian RONI 5–95%. Tabel 4.5 menampilkan hasil satu kali eksekusi `evaluation.py` dan rata-rata ± simpangan baku dari 10 pengulangan dengan salt dan payload berbeda. Grafiknya ditunjukkan pada Gambar 4.17. Pada semua rasio pengisian, **ROI identik 100%** dengan selisih piksel maksimum 0.

**Tabel 4.5** PSNR dan SSIM seluruh citra terhadap rasio pengisian RONI

| Isi RONI | ct+tag (B) | PSNR (dB), 1 run | SSIM, 1 run | PSNR (dB), 10 run (rata-rata ± SD) | ROI identik |
|---|---|---|---|---|---|
| 5% | 835 | 66,927 | 0,999871 | 66,920 ± 0,046 | 100% |
| 15% | 2.507 | 62,248 | 0,999620 | 62,254 ± 0,030 | 100% |
| 30% | 5.014 | 59,265 | 0,999243 | 59,276 ± 0,022 | 100% |
| 50% | 8.357 | 57,060 | 0,998743 | 57,061 ± 0,017 | 100% |
| 75% | 12.536 | 55,289 | 0,998110 | 55,306 ± 0,015 | 100% |
| 95% | 15.879 | 54,276 | 0,997614 | 54,279 ± 0,011 | 100% |

![Gambar 4.17 Grafik PSNR dan SSIM terhadap pengisian RONI (run evaluasi untuk Tabel 4.5)](figures/eval_psnr_ssim.png)

*Gambar 4.17 Grafik PSNR dan SSIM seluruh citra terhadap pengisian RONI (run evaluasi yang sama dengan Tabel 4.5)*

Pada encode data pasien dummy dengan payload 416 B (2,7% kapasitas) pada `dummy_thorax_512.png`, MSE yang terukur adalah 0,00671, **PSNR 69,864 dB**, dan **SSIM 0,999936**. Sebanyak 1.759 dari 262.144 piksel berubah (semuanya di RONI, selisih maksimum 1), dan **piksel ROI yang berubah = 0**. Angka ini sesuai dengan perkiraan analitis persamaan (3.4). Encode pada versi RGB citra yang sama menghasilkan PSNR 74,664 dB, SSIM 0,999979, ROI identik 100%, dan status verifikasi ASLI. Simpangan baku PSNR yang kecil (≤ 0,046 dB) menunjukkan bahwa salt acak tidak membuat kualitas berfluktuasi berarti.

### 4.3.3 Kapasitas dan Steganalisis Chi-Square

Kapasitas efektif RONI (Tabel 3.5) dihasilkan oleh evaluasi yang sama dan grafiknya identik dengan Gambar 4.14. Uji chi-square dijalankan dengan payload 30% kapasitas pada prefix RONI 5–100% untuk tiga kondisi: citra cover, penyisipan berurutan, dan penyisipan acak ChaCha20. Hasilnya ditunjukkan pada Tabel 4.6 dan Gambar 4.18.

**Tabel 4.6** Hasil uji chi-square (p-value) pada payload 30%

| Kondisi | Prefix 20%, 1 run | Prefix 20%, 10 run: rata-rata (min–maks) | Prefix 100% |
|---|---|---|---|
| Citra cover | 1,1 × 10⁻⁵ | 1,08 × 10⁻⁵ (konstan) | 5,95 × 10⁻⁴² |
| LSB berurutan | **0,997166** | **0,9535** (0,7791–0,999997) | ≈ 1,9 × 10⁻¹⁴ |
| LSB acak ChaCha20 (aplikasi) | **0,012007** | **0,0632** (0,0009–0,1935) | ≈ 1,2 × 10⁻¹³ |

![Gambar 4.18 Grafik p-value uji chi-square pada prefix RONI (run evaluasi untuk Tabel 4.6)](figures/eval_chisquare_comparison.png)

*Gambar 4.18 Grafik p-value uji chi-square pada prefix RONI: cover, LSB berurutan, dan LSB acak ChaCha20 (payload 30%)*

Penyisipan berurutan terdeteksi kuat: p-value mendekati 1 sampai prefix sekitar 35–40%, lalu turun setelah melewati ujung pesan, sesuai pola klasik Westfeld–Pfitzmann [27]. Penyisipan acak tetap rendah di seluruh prefix. Nilai p ≈ 0 pada prefix 100% untuk penyisipan berurutan tidak berarti penyisipan tidak terdeteksi; payload hanya mengisi 30% RONI sehingga 70% piksel alami mendominasi statistik. Pada encode data dummy 416 B, chi-square seluruh RONI menghasilkan p = 6,8 × 10⁻⁴⁰ untuk cover dan 1,9 × 10⁻³⁶ untuk stego. Keduanya mendekati 0, sehingga tidak terindikasi penyisipan. Karena p-value acak bervariasi antarproses (0,0009–0,19), yang dilaporkan adalah rata-rata dan rentangnya.

### 4.3.4 Uji Manipulasi (Tamper Test)

Sebanyak 21 skenario dijalankan terhadap citra stego dari `dummy_thorax_512.png` dengan password dummy dan kunci dokter A yang dibangkitkan khusus untuk pengujian. Hasilnya ditunjukkan pada Tabel 4.7.

**Tabel 4.7** Hasil 21 skenario uji manipulasi

| No. | Skenario | Status | Dekripsi | Tanda tangan | Penyebab |
|---|---|---|---|---|---|
| 1 | Citra stego utuh, password dan kunci benar | ASLI | OK | OK | Semua pemeriksaan lolos |
| 2 | 1 piksel pusat ROI ditambah 1 | ROI DIMANIPULASI | OK | OK | Hash ROI berbeda |
| 3 | Flip LSB 1 piksel pojok ROI (77, 77) | ROI DIMANIPULASI | OK | OK | Hash ROI berbeda |
| 4 | Flip LSB 1 slot RONI yang tidak dipakai frame | ASLI | OK | OK | RONI di luar frame tidak diautentikasi |
| 5 | Flip 1 bit ciphertext | TIDAK VALID | Gagal | – | Tag GCM gagal |
| 6 | Flip 1 bit salt | TIDAK VALID | Gagal | – | Kunci berbeda, `ct_len` acak 2.650.931.836 di luar batas |
| 7 | Flip 1 bit nonce | TIDAK VALID | Gagal | – | Tag GCM gagal |
| 8 | `ct_len` dipalsukan 999.999 | TIDAK VALID | Gagal | – | Panjang frame di luar batas 16..16.715 |
| 9 | Password salah | TIDAK VALID | Gagal | – | `ct_len` acak di luar batas |
| 10 | Kunci publik dokter lain | TIDAK VALID | OK | Gagal | Verifikasi Ed25519 gagal |
| 11 | Citra cover (bukan stego) | TIDAK VALID | Gagal | – | `ct_len` acak di luar batas |
| 12 | Disimpan sebagai .jpg kualitas 100/95/75 | TIDAK VALID | – | – | Ditolak sebagai JPEG sebelum ekstraksi |
| 13 | JPEG q100/q95/q75 lalu disimpan ulang PNG | TIDAK VALID | Gagal | – | LSB RONI berubah 9,21% / 50,05% / 49,94% |
| 14 | Resize 512 → 511 | TIDAK VALID | Gagal | – | Geometri ROI/RONI bergeser |
| 15 | Crop 1 piksel (511 × 511) | TIDAK VALID | Gagal | – | Geometri ROI/RONI bergeser |
| 16 | PNG diganti ekstensi .jpg | TIDAK VALID | – | – | Deteksi JPEG berdasarkan ekstensi |
| 17 | Password kosong | TIDAK VALID | – | – | Password wajib diisi |
| 18 | Ditandatangani dokter A tetapi `doctor_key_fp` milik dokter B | TIDAK VALID | OK | Sah, tetapi pengikatan gagal | *Key fingerprint mismatch* |
| 19 | Catatan 17.000 B pada 512 × 512 grayscale | `CapacityError` | – | – | Dibutuhkan 17.346 B, maksimum 16.715 B |
| 20 | Passphrase PEM salah saat encode | `SigningError` | – | – | Kunci privat tidak dapat didekripsi |
| 21 | Citra RGB, alur normal | ASLI | OK | OK | Kapasitas 50.210 B |

Semua perubahan pada frame (salt, nonce, `ct_len`, ciphertext), password atau kunci publik yang salah, pemalsuan *fingerprint*, JPEG, resize, crop, dan citra bukan stego menghasilkan TIDAK VALID. Perubahan satu piksel, bahkan satu bit LSB, di ROI menghasilkan ROI DIMANIPULASI. Skenario 13 menunjukkan bahwa JPEG kualitas 100 pun mengubah sekitar 9% LSB RONI, sehingga ekstraksi gagal. Skenario 4 memperlihatkan keterbatasan desain: bit RONI yang tidak dipakai frame tidak dilindungi secara kriptografis, sehingga perubahannya tidak terdeteksi. Skenario 16 adalah positif palsu yang aman, karena PNG sah yang diberi ekstensi `.jpg` ikut ditolak.

### 4.3.5 Waktu Eksekusi

Waktu eksekusi diukur 10 kali pada Apple M4 (Tabel 4.8). Biaya terbesar adalah PBKDF2 dengan 600.000 iterasi, yaitu sekitar 43 ms per derivasi. Biaya ini dirasakan pengguna sah sekali per operasi, tetapi berlipat sangat besar bagi penyerang yang mencoba banyak tebakan password. Angka waktu bergantung pada perangkat keras dan dapat beberapa kali lebih lambat pada laptop lain.

**Tabel 4.8** Waktu eksekusi (rata-rata ± SD, 10 pengulangan, Apple M4)

| Operasi | Waktu (ms) |
|---|---|
| Derivasi kunci (PBKDF2 600.000 iterasi + 2 × HKDF) | 43,15 ± 0,65 |
| Encode penuh (memuat PEM terenkripsi, PBKDF2, menyimpan PNG) | 56,62 ± 0,86 |
| Verifikasi penuh | 53,36 ± 0,25 |
| Pembangkitan permutasi ChaCha20 (133.852 slot) | 8,35 ± 0,13 |

## 4.4 Pembahasan

Hasil pengujian menunjukkan bahwa rancangan berlapis bekerja sesuai tujuan. Dari sisi **kerahasiaan**, tidak ada skenario dengan password salah, citra bukan stego, atau frame rusak yang menghasilkan data pasien. Password yang salah bahkan gagal pada tahap ekstraksi, sebelum dekripsi, karena urutan slot ikut bergantung pada password. Dari sisi **integritas**, setiap bit frame terlindungi: perubahan ciphertext dan nonce ditolak oleh tag GCM, perubahan salt mengubah kunci, dan perubahan satu bit LSB pada ROI terdeteksi oleh hash SHA-256 yang ditandatangani. Dari sisi **autentikasi dan nirsangkal**, kunci publik dokter lain ditolak, dan skenario 18 menunjukkan bahwa pengikatan *fingerprint* menutup celah ketika tanda tangan sah tetapi identitas kunci di dalam payload tidak sesuai.

Dari sisi **kualitas citra**, semua nilai PSNR (54,3–69,9 dB pada grayscale) jauh di atas konvensi 40 dB dan sebanding dengan rentang 50–70 dB pada penelitian steganografi medis [29], [30]. Perbandingan ini hanya bersifat indikatif karena payload dan citra uji berbeda. Hal yang lebih penting bagi diagnosis adalah ROI identik 100% pada semua pengujian, sehingga PSNR ROI tak hingga dan nilai diagnostiknya tidak berubah sama sekali, sesuai kebutuhan yang dirumuskan Nyeem dkk. [5]. Kesesuaian antara PSNR terukur dan persamaan (3.4) juga menunjukkan bahwa ciphertext AES-GCM berperilaku seperti bit acak saat disisipkan.

Dari sisi **steganalisis**, pengacakan posisi dengan ChaCha20 efektif terhadap uji chi-square berbasis prefix, dengan rata-rata p = 0,063 dibanding 0,954 untuk penyisipan berurutan. Namun hasil ini harus dibaca hati-hati. RS analysis dirancang untuk memperkirakan panjang pesan bahkan pada penyisipan yang tersebar acak [31], dan tidak diuji dalam laporan ini. Selain itu, karena payload hanya berada di tepi citra, penyerang yang mengetahui skema dapat membandingkan statistik LSB RONI dan ROI secara terpisah. Bingkai rontgen yang sering berisi area hitam atau jenuh yang seragam juga membuat perubahan ±1 lebih mencolok secara statistik.

Evaluasi ini memiliki keterbatasan. Pengujian hanya memakai satu phantom sintetis dan satu citra dummy, bukan dataset citra medis publik, sehingga generalisasi nilai PSNR/SSIM masih terbatas. Waktu eksekusi diukur pada satu perangkat. Skenario rotasi, penambahan derau, konversi mode warna setelah encode, dan *replay* payload ke citra lain dengan ROI identik juga belum diuji.

# BAB V PENUTUP

## 5.1 Kesimpulan

1. Aplikasi SteganoCrypto Medis berhasil menggabungkan AES-256-GCM (kunci dari PBKDF2-HMAC-SHA256 600.000 iterasi dan HKDF), tanda tangan Ed25519, hash SHA-256 ROI, dan steganografi LSB acak berbasis ChaCha20 dalam satu protokol *sign-then-encrypt*. Protokol ini memenuhi kerahasiaan, integritas, autentikasi, dan nirsangkal sesuai prinsip Permenkes 24/2022 Pasal 29.
2. Area diagnostik terjaga sepenuhnya. Pada semua pengujian, piksel ROI yang berubah = 0, sedangkan PSNR seluruh citra berada pada 54,3–69,9 dB (grayscale) dengan SSIM ≥ 0,9976.
3. Mekanisme tiga status bekerja tepat. Citra utuh menghasilkan **ASLI**, perubahan satu piksel atau satu bit LSB di ROI menghasilkan **ROI DIMANIPULASI**, dan semua manipulasi frame, kredensial salah, JPEG, resize, crop, serta citra bukan stego menghasilkan **TIDAK VALID**. Seluruh 35 test otomatis lulus.
4. Pengacakan posisi dengan ChaCha20 menurunkan p-value chi-square pada prefix 20% dari rata-rata 0,954 (berurutan) menjadi 0,063, sehingga uji chi-square klasik tidak mendeteksi penyisipan. Hasil ini belum menjamin ketahanan terhadap RS analysis.
5. Kapasitas RONI 16.715 B pada citra 512 × 512 grayscale (50.210 B pada RGB) jauh melampaui kebutuhan rekam data pasien tipikal (416–466 B pada pengujian ini). Biaya komputasi juga rendah, sekitar 57 ms untuk encode dan 53 ms untuk verifikasi.

## 5.2 Saran

Berdasarkan hasil pengujian dan penelaahan kode, penulis menyarankan pengembangan berikut.

1. **Ketahanan terhadap steganalisis.** LSB *replacement* rentan terhadap RS analysis [31]. Disarankan beralih ke LSB *matching* (±1) atau pengodean *syndrome-trellis* (STC) seperti pada Al-Dmour dan Al-Ani [6], melewati piksel jenuh atau seragam di tepi citra, dan menambahkan uji RS/SPA ke modul evaluasi.
2. **Pengikatan konteks pada *sign-then-encrypt*.** Siapa pun yang mengetahui password dapat mendekripsi paket bertanda tangan lalu menyisipkannya ulang ke citra lain yang ROI-nya identik. Sesuai Davis [24] dan An dkk. [25], data yang ditandatangani sebaiknya juga memuat identitas penerima dan konteks citra, misalnya hash seluruh citra cover atau hash RONI. Versi format, salt, dan nonce sebaiknya juga dimasukkan ke AAD GCM, dan perlu ditambahkan perlindungan *replay* atau *timestamp authority*.
3. **Bit RONI yang tidak dipakai.** Skenario 4 menunjukkan bahwa perubahan pada bit RONI di luar frame tidak terdeteksi. Jika integritas seluruh citra dibutuhkan, tambahkan hash bagian RONI di luar slot frame ke data yang ditandatangani, dengan LSB slot payload dinolkan saat hashing.
4. **Dependensi.** `evaluation.py` mengimpor `scipy.stats.chi2`, dan `Main.py` mengimpor `evaluation`, tetapi `scipy` tidak tercantum di `requirements.txt`. Instalasi murni dari berkas tersebut dapat membuat GUI gagal dijalankan, sehingga `scipy` perlu ditambahkan.
5. **Konsistensi dokumentasi.** README menyebut `doctor_key_fp` sebagai SHA-256 "file kunci publik", padahal kode meng-hash 32 byte kunci publik mentah, bukan isi berkas PEM. Komentar `Main.py` juga menyebut garis ROI berwarna "biru terang", padahal warnanya hijau. Keduanya perlu diselaraskan.
6. **Log audit.** Dua cabang verifikasi awal (kunci publik gagal dimuat dan password kosong) tidak dicatat ke log. Log juga tidak ditandatangani atau di-hash berantai sehingga dapat diedit tanpa terdeteksi. Selain itu, laporan `.txt` hasil ekspor memuat data pasien sehingga perlu diperlakukan sebagai dokumen rahasia. Disarankan mencatat semua cabang, menambahkan *hash chain* atau tanda tangan pada log, dan memberi peringatan saat ekspor.
7. **Kerapuhan terhadap JPEG dan pemrosesan citra.** Kompresi JPEG, resize, dan crop menggagalkan ekstraksi. Untuk alur klinis nyata yang memakai DICOM dan PACS, perlu dipertimbangkan integrasi dengan format DICOM atau penyisipan di domain transformasi yang lebih tahan, misalnya DWT-SVD [30], dengan konsekuensi kapasitas yang lebih kecil.
8. **Derivasi kunci dan distribusi kunci.** PBKDF2 tidak *memory-hard*, sehingga Argon2id atau scrypt yang direkomendasikan OWASP [19] lebih tahan terhadap serangan GPU. Distribusi kunci publik dan password masih manual, sehingga perlu dipertimbangkan PKI atau sertifikat dokter, serta skema tanda tangan pascakuantum untuk jangka panjang.
9. **ROI adaptif dan evaluasi lebih luas.** ROI geometris 15% dapat memotong anatomi atau penanda (misalnya label L/R) pada sebagian citra. Segmentasi ROI adaptif dan evaluasi pada dataset citra medis publik dengan berbagai modalitas akan memperkuat hasil. Pemeriksaan kapasitas juga sebaiknya dilakukan sebelum PBKDF2 agar komputasi tidak terbuang ketika payload terlalu besar.

# DAFTAR PUSTAKA

[1] Republik Indonesia, *Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi*, 2022. [Daring]. Tersedia: https://peraturan.bpk.go.id/Home/Details/229798

[2] Kementerian Kesehatan Republik Indonesia, *Peraturan Menteri Kesehatan Nomor 24 Tahun 2022 tentang Rekam Medis*, Berita Negara RI Tahun 2022 Nomor 829, 2022. [Daring]. Tersedia: https://jdih.kemkes.go.id/common/dokumen/2022permenkes024.pdf

[3] F. A. P. Petitcolas, R. J. Anderson, dan M. G. Kuhn, "Information hiding—a survey," *Proceedings of the IEEE*, vol. 87, no. 7, pp. 1062–1078, Jul. 1999, doi: 10.1109/5.771065.

[4] A. Cheddad, J. Condell, K. Curran, dan P. Mc Kevitt, "Digital image steganography: Survey and analysis of current methods," *Signal Processing*, vol. 90, no. 3, pp. 727–752, 2010, doi: 10.1016/j.sigpro.2009.08.010.

[5] H. Nyeem, W. Boles, dan C. Boyd, "A review of medical image watermarking requirements for teleradiology," *Journal of Digital Imaging*, vol. 26, no. 2, pp. 326–343, 2013, doi: 10.1007/s10278-012-9527-x.

[6] H. Al-Dmour dan A. Al-Ani, "Quality optimized medical image information hiding algorithm that employs edge detection and data coding," *Computer Methods and Programs in Biomedicine*, vol. 127, pp. 24–43, 2016, doi: 10.1016/j.cmpb.2016.01.011.

[7] R. Eswaraiah dan E. Sreenivasa Reddy, "Robust medical image watermarking technique for accurate detection of tampers inside region of interest and recovering original region of interest," *IET Image Processing*, vol. 9, no. 8, pp. 615–625, 2015, doi: 10.1049/iet-ipr.2014.0986.

[8] R. Sinhal, S. Sharma, I. A. Ansari, dan V. Bajaj, "Multipurpose medical image watermarking for effective security solutions," *Multimedia Tools and Applications*, vol. 81, pp. 14045–14063, 2022, doi: 10.1007/s11042-022-12082-0.

[9] B. Meng, X. Yuan, Q. Zhang, C.-T. Lam, dan G. Huang, "Encryption-then-embedding-based hybrid data hiding scheme for medical images," *Journal of King Saud University – Computer and Information Sciences*, vol. 36, no. 1, Art. no. 101932, 2024, doi: 10.1016/j.jksuci.2024.101932.

[10] National Institute of Standards and Technology, "Standards for Security Categorization of Federal Information and Information Systems," FIPS PUB 199, Feb. 2004, doi: 10.6028/NIST.FIPS.199.

[11] National Institute of Standards and Technology, "Digital Signature Standard (DSS)," FIPS PUB 186-5, Feb. 2023, doi: 10.6028/NIST.FIPS.186-5.

[12] A. Kerckhoffs, "La cryptographie militaire," *Journal des sciences militaires*, vol. 9, pp. 5–38 dan 161–191, Jan.–Feb. 1883.

[13] National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," FIPS PUB 197 (updated May 9, 2023), 2001, doi: 10.6028/NIST.FIPS.197-upd1.

[14] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST SP 800-38D, Nov. 2007, doi: 10.6028/NIST.SP.800-38D.

[15] National Institute of Standards and Technology, "Secure Hash Standard (SHS)," FIPS PUB 180-4, Aug. 2015, doi: 10.6028/NIST.FIPS.180-4.

[16] H. Krawczyk, M. Bellare, dan R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, IETF, Feb. 1997, doi: 10.17487/RFC2104.

[17] K. Moriarty, B. Kaliski, dan A. Rusch, "PKCS #5: Password-Based Cryptography Specification Version 2.1," RFC 8018, IETF, Jan. 2017, doi: 10.17487/RFC8018.

[18] M. S. Turan, E. Barker, W. Burr, dan L. Chen, "Recommendation for Password-Based Key Derivation, Part 1: Storage Applications," NIST SP 800-132, Dec. 2010, doi: 10.6028/NIST.SP.800-132.

[19] OWASP Foundation, "Password Storage Cheat Sheet," OWASP Cheat Sheet Series. Diakses: Des. 2026. [Daring]. Tersedia: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

[20] H. Krawczyk dan P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, IETF, May 2010, doi: 10.17487/RFC5869.

[21] D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, dan B.-Y. Yang, "High-speed high-security signatures," *Journal of Cryptographic Engineering*, vol. 2, pp. 77–89, 2012, doi: 10.1007/s13389-012-0027-1.

[22] S. Josefsson dan I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)," RFC 8032, IRTF, Jan. 2017, doi: 10.17487/RFC8032.

[23] Y. Nir dan A. Langley, "ChaCha20 and Poly1305 for IETF Protocols," RFC 8439, IRTF, Jun. 2018, doi: 10.17487/RFC8439.

[24] D. Davis, "Defective Sign & Encrypt in S/MIME, PKCS#7, MOSS, PEM, PGP, and XML," dalam *Proc. USENIX Annual Technical Conference*, Boston, MA, USA, Jun. 2001, pp. 65–78.

[25] J. H. An, Y. Dodis, dan T. Rabin, "On the Security of Joint Signature and Encryption," dalam *Advances in Cryptology – EUROCRYPT 2002*, LNCS 2332, Springer, 2002, pp. 83–107, doi: 10.1007/3-540-46035-7_6.

[26] G. J. Simmons, "The Prisoners' Problem and the Subliminal Channel," dalam *Advances in Cryptology: Proceedings of Crypto '83*, D. Chaum, Ed. Boston, MA, USA: Springer, 1984, pp. 51–67, doi: 10.1007/978-1-4684-4730-9_5.

[27] A. Westfeld dan A. Pfitzmann, "Attacks on Steganographic Systems," dalam *Information Hiding (IH 1999)*, LNCS 1768, Springer, 2000, doi: 10.1007/10719724_5.

[28] Z. Wang, A. C. Bovik, H. R. Sheikh, dan E. P. Simoncelli, "Image quality assessment: From error visibility to structural similarity," *IEEE Transactions on Image Processing*, vol. 13, no. 4, pp. 600–612, Apr. 2004, doi: 10.1109/TIP.2003.819861.

[29] M. A. Hameed, M. Hassaballah, R. Abdelazim, dan A. K. Sahu, "A novel medical steganography technique based on Adversarial Neural Cryptography and digital signature using least significant bit replacement," *International Journal of Cognitive Computing in Engineering*, vol. 5, pp. 379–397, 2024, doi: 10.1016/j.ijcce.2024.08.002.

[30] P. Singh, K. J. Devi, A. A. Nizami, dkk., "Ensuring integrity and security of medical image transmission in IoMT using highly imperceptible and robust watermarking approach," *Scientific Reports*, vol. 15, 2025, doi: 10.1038/s41598-025-11023-9.

[31] J. Fridrich, M. Goljan, dan R. Du, "Detecting LSB steganography in color and gray-scale images," *IEEE Multimedia*, vol. 8, no. 4, pp. 22–28, 2001, doi: 10.1109/93.959097.

[32] A. Prihanto, A. Prapanca, dan D. R. Prehanto, "Penyisipan Data Diagnosa Pasien Covid-19 Dalam Citra Medis Digital X-Ray," *Journal of Informatics Engineering and Educational Technology (JIEET)*, vol. 4, no. 2, pp. 53–59, 2020, doi: 10.26740/jieet.v4n2.p53-59.

[33] M. A. Sadikin dan R. W. Wardhani, "Implementation of RSA 2048-bit and AES 256-bit with Digital Signature for Secure Electronic Health Record Application," *CommIT (Communication and Information Technology) Journal*, vol. 10, no. 2, pp. 63–69, 2016, doi: 10.21512/commit.v10i2.1549.

[34] Python Cryptographic Authority, *cryptography* (pustaka Python), versi 51.0.1. [Daring]. Tersedia: https://cryptography.io
