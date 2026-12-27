"""
cli_demo.py - Skrip terminal untuk menguji integrasi penuh Encode & Verifikasi
citra medis (Fase d) tanpa perlu membuka GUI.

Contoh pemakaian:
  python cli_demo.py demo
  python cli_demo.py keygen --out-dir keys --prefix dr_rad01
  python cli_demo.py encode --input assets/dummy_thorax.png --output outputs/stego.png ...
  python cli_demo.py verify --input outputs/stego.png --pubkey keys/dr_rad01_public.pem --password ...
"""

import argparse
import os

from pipeline import encode_medical_image, verify_medical_image
from signing import generate_doctor_keypair, save_private_key_pem, save_public_key_pem
from utils import ASSETS_DIR, KEYS_DIR, OUTPUTS_DIR, create_dummy_medical_phantom, ensure_project_dirs


def run_quick_demo() -> None:
    """Menjalankan simulasi lengkap end-to-end dengan citra phantom & data pasien DUMMY."""
    ensure_project_dirs()
    cover_path = os.path.join(ASSETS_DIR, "dummy_thorax_512.png")
    stego_path = os.path.join(OUTPUTS_DIR, "demo_stego_thorax.png")
    priv_path = os.path.join(KEYS_DIR, "dummy_doctor_private.pem")
    pub_path = os.path.join(KEYS_DIR, "dummy_doctor_public.pem")

    print("[1] Membuat citra phantom medis sintetis (512x512 Grayscale PNG)...")
    create_dummy_medical_phantom(cover_path, width=512, height=512)

    key_passphrase = "PassphraseKunciDokter!2026"
    print("[2] Membuat pasangan kunci Ed25519 dokter (PEM terenkripsi passphrase)...")
    priv, pub = generate_doctor_keypair()
    save_private_key_pem(priv, priv_path, passphrase=key_passphrase)
    save_public_key_pem(pub, pub_path)

    password = "PasswordRS#Dummy2026"
    print("[3] Menyisipkan data pasien DUMMY + tanda tangan dokter ke RONI (ChaCha20 CSPRNG)...")
    enc_res = encode_medical_image(
        input_image_path=cover_path,
        output_image_path=stego_path,
        patient_id="PSN-DUMMY-042",
        notes="Kontrol rontgen thorax rutin, tidak tampak kelainan akut (DATA DUMMY).",
        doctor_id="DR-RAD-001",
        password=password,
        private_key_path=priv_path,
        private_key_passphrase=key_passphrase,
    )
    print(f"    -> Tersimpan di : {enc_res['output_path']}")
    print(f"    -> Mode & Ukuran: {enc_res['mode']} {enc_res['size']}")
    print(f"    -> Payload RONI : {enc_res['ciphertext_bytes']} / {enc_res['max_capacity_bytes']} byte")
    print(f"    -> SHA-256 ROI  : {enc_res['roi_hash']}")

    print("\n[4] Memverifikasi citra stego dengan password & kunci publik yang BENAR...")
    ver_ok = verify_medical_image(stego_path, password=password, public_key_path=pub_path)
    print(f"    -> Status: {ver_ok['status']} | {ver_ok['reason']}")
    print(f"    -> Pasien: {ver_ok['record']['patient_id']} | Dokter: {ver_ok['record']['doctor_id']}")

    print("\n[5] Menguji dengan password SALAH...")
    ver_bad_pw = verify_medical_image(stego_path, password="PasswordSalah", public_key_path=pub_path)
    print(f"    -> Status: {ver_bad_pw['status']} | {ver_bad_pw['reason']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="CLI SteganoCrypto Medis (LSB RONI + AES-256-GCM + Ed25519)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Jalankan demo otomatis lengkap dengan citra & data dummy")

    p_key = sub.add_parser("keygen", help="Buat keypair Ed25519 dokter baru (PEM)")
    p_key.add_argument("--out-dir", default=KEYS_DIR)
    p_key.add_argument("--prefix", default="doctor")
    p_key.add_argument("--key-passphrase", default=None, help="Passphrase untuk mengenkripsi kunci privat PEM")

    p_enc = sub.add_parser("encode", help="Sisipkan data pasien dummy terenkripsi & bertanda tangan")
    p_enc.add_argument("--input", required=True)
    p_enc.add_argument("--output", required=True)
    p_enc.add_argument("--patient-id", required=True)
    p_enc.add_argument("--notes", default="")
    p_enc.add_argument("--doctor-id", required=True)
    p_enc.add_argument("--password", required=True)
    p_enc.add_argument("--privkey", required=True)
    p_enc.add_argument("--key-passphrase", default=None, help="Passphrase kunci privat PEM jika terenkripsi")

    p_ver = sub.add_parser("verify", help="Ekstrak dan verifikasi citra medis")
    p_ver.add_argument("--input", required=True)
    p_ver.add_argument("--password", required=True)
    p_ver.add_argument("--pubkey", required=True)

    args = parser.parse_args()

    if args.command == "demo":
        run_quick_demo()
    elif args.command == "keygen":
        priv, pub = generate_doctor_keypair()
        priv_path = os.path.join(args.out_dir, f"{args.prefix}_private.pem")
        pub_path = os.path.join(args.out_dir, f"{args.prefix}_public.pem")
        save_private_key_pem(priv, priv_path, passphrase=args.key_passphrase)
        save_public_key_pem(pub, pub_path)
        enc_note = "terenkripsi passphrase" if args.key_passphrase else "tanpa passphrase"
        print(f"Keypair dokter berhasil dibuat ({enc_note}):\n  Private: {priv_path}\n  Public : {pub_path}")
    elif args.command == "encode":
        res = encode_medical_image(
            input_image_path=args.input,
            output_image_path=args.output,
            patient_id=args.patient_id,
            notes=args.notes,
            doctor_id=args.doctor_id,
            password=args.password,
            private_key_path=args.privkey,
            private_key_passphrase=args.key_passphrase,
        )
        print("ENCODE BERHASIL:", res)
    elif args.command == "verify":
        res = verify_medical_image(
            stego_image_path=args.input,
            password=args.password,
            public_key_path=args.pubkey,
        )
        print(f"STATUS : {res['status']}")
        print(f"ALASAN : {res['reason']}")
        if res["record"]:
            print("DATA   :", res["record"])


if __name__ == "__main__":
    main()

