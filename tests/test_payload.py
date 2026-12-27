"""
tests/test_payload.py - Unit test untuk modul payload.py.
"""

import os
import pytest

from payload import (
    PayloadError,
    build_patient_record_bytes,
    deserialize_binary_frame,
    pack_signed_payload,
    serialize_binary_frame,
    unpack_signed_payload,
)


def test_signed_payload_pack_and_unpack():
    fake_hash = "a" * 64
    fake_key_fp = "b" * 64
    msg_bytes = build_patient_record_bytes(
        patient_id="PSN-DUMMY-01",
        notes="Rontgen thorax normal (dummy)",
        doctor_id="DR-RAD-01",
        roi_hash=fake_hash,
        doctor_key_fp=fake_key_fp,
        timestamp="2026-12-07T06:00:00Z",
    )
    fake_sig = os.urandom(64)

    packed = pack_signed_payload(msg_bytes, fake_sig)
    raw_msg, record, sig = unpack_signed_payload(packed)

    assert raw_msg == msg_bytes
    assert sig == fake_sig
    assert record["patient_id"] == "PSN-DUMMY-01"
    assert record["roi_hash"] == fake_hash
    assert record["doctor_key_fp"] == fake_key_fp


def test_binary_frame_roundtrip_and_tampered_length():
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ct = os.urandom(120)

    frame = serialize_binary_frame(salt, nonce, ct)
    # Tidak ada header tetap seperti 'STEG' di awal frame
    assert not frame.startswith(b"STEG")
    assert frame[:16] == salt

    out_salt, out_nonce, out_ct = deserialize_binary_frame(frame)
    assert (out_salt, out_nonce, out_ct) == (salt, nonce, ct)

    with pytest.raises(PayloadError):
        deserialize_binary_frame(frame[:-5])

