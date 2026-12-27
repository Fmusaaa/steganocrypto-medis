"""
tests/test_gui.py - Smoke test untuk antarmuka Tkinter di Main.py.
Memastikan seluruh 5 halaman (Hide, Verify, Keys, History, Help), pratinjau
batas ROI, indikator kapasitas, dan tombol generate keypair berjalan tanpa error.
"""

import os
import utils
from Main import MedicalStegoApp


def test_gui_all_pages_and_controls(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "HISTORY_FILE", str(tmp_path / "history.json"))

    app = MedicalStegoApp()
    try:
        for page in ("hide", "verify", "keys", "history", "help"):
            app.show_page(page)
            app.update_idletasks()

        # Uji generate keypair dokter terenkripsi passphrase ke folder sementara
        app.key_dir_entry.delete(0, "end")
        app.key_dir_entry.insert(0, str(tmp_path))
        app.key_prefix_entry.delete(0, "end")
        app.key_prefix_entry.insert(0, "dr_test")
        app.key_passphrase_entry.delete(0, "end")
        app.key_passphrase_entry.insert(0, "PassPEMTest!123")
        app._generate_keys_action()

        assert os.path.isfile(tmp_path / "dr_test_private.pem")
        assert os.path.isfile(tmp_path / "dr_test_public.pem")
        assert app.hide_privkey_entry.get().endswith("dr_test_private.pem")
        assert app.hide_key_pass_entry.get() == "PassPEMTest!123"
        assert app.verify_pubkey_entry.get().endswith("dr_test_public.pem")

        # Uji muat phantom dummy + preview ROI + indikator kapasitas
        app._create_and_load_dummy_phantom()
        assert app.hide_max_capacity_bytes > 10000
        assert app.hide_preview_photo is not None
    finally:
        app.destroy()

