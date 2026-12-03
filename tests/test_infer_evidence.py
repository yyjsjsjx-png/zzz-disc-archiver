"""Regression cases for ambiguous, repeated and account-specific inference evidence."""

import json

from test_infer import SEED, synthetic_build as synthetic_build

from zzz_disc_archiver import infer
from zzz_disc_archiver.infer_numeric import NumberField
from zzz_disc_archiver.wire import Field


def test_same_field_with_two_equally_supported_xors_is_unresolved():
    pairs = [
        ([Field(1, 0, raw)] if raw is not None else [], expected)
        for raw, expected in [(11, 1), (11, 1), (8, 1), (8, 1), (None, 0), (None, 0)]
    ]

    # Each XOR agrees on its two present values and the two absent zeros.
    assert infer._solve_attr(pairs, int, [NumberField(1)]) is None
    assert infer._solve_attr(pairs[::-1], int, [NumberField(1)]) is None


def test_present_field_cannot_agree_with_an_omitted_zero():
    xor = 7
    pairs = [([Field(1, 0, value ^ xor)], value) for value in (5, 6, 0, 0)]

    # Counting encoded zero as agreement would give the mapping a share of 1.0.
    assert infer._solve_attr(pairs, int, [NumberField(1)]) is None


def test_duplicate_ciphertext_does_not_confirm_a_session_candidate(monkeypatch):
    monkeypatch.setattr(infer, "_SEED_WINDOW", 0)
    monkeypatch.setattr(infer, "_plausible", lambda body, pad: True)
    session = infer._Session(server_key=17)
    timestamp = 1_800_000_000.0

    for _ in range(3):
        infer._advance_session(session, 1, timestamp, b"a" * 32)
    assert session.pad is None

    infer._advance_session(session, 1, timestamp, b"b" * 32)
    assert session.pad is None
    infer._advance_session(session, 1, timestamp, b"c" * 32)
    assert session.pad is not None


def test_confirmation_checks_the_entire_message_beyond_its_first_1024_bytes():
    wire_data = b"\x08\x01" * 512
    assert infer._plausible(wire_data, b"\0")
    assert not infer._plausible(wire_data + b"\0", b"\0")


def test_session_key_candidates_use_login_time_when_inventory_is_delayed(monkeypatch):
    monkeypatch.setattr(infer, "_SEED_WINDOW", 0)
    login = 1_800_000_000.0
    server_key = 17
    key = server_key ^ infer.client_random_key(int(login))
    pad = infer.xor_pad(key, session=True)
    monkeypatch.setattr(infer, "_plausible", lambda body, candidate_pad: candidate_pad == pad)
    session = infer._Session(server_key=server_key, login_timestamp=login)

    for index, body in enumerate((b"a" * 32, b"b" * 32, b"c" * 32)):
        infer._advance_session(session, 1, login + 30 + index, body)

    assert session.session_key == key


def test_inference_report_omits_capture_basename_and_player_uid(tmp_path, synthetic_build):
    _, _, capture, baseline, snapshot = synthetic_build
    private_marker = "synthetic-private-nickname"
    capture = capture.rename(capture.with_name(f"{private_marker}-{snapshot.player_uid}.pcapng"))
    out = tmp_path / "evidence-profile"

    infer.infer_profile([capture], baseline, out, version="9.9", seeds={"Asia": f"{SEED:016X}"})

    report_text = (out / "inference.json").read_text(encoding="utf-8")
    assert private_marker not in report_text
    assert snapshot.player_uid not in report_text
    report = json.loads(report_text)
    assert report["capture_count"] == 1
    assert "xor" not in report["login"]["uid"]
    assert report["verification"]["player_uid_matches_baseline"]
