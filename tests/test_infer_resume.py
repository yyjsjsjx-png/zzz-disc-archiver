"""Recordings that start after login: session-key reuse in inference and replay."""

import json
import struct

import pytest
from test_infer import SERVER_KEY, SEED, TIMESTAMP, synthetic_build  # noqa: F401  (fixture)

from zzz_disc_archiver.capture import PcapngWriter, UdpPacket, iter_pcapng_udp
from zzz_disc_archiver.cli import main
from zzz_disc_archiver.crypto import client_random_key
from zzz_disc_archiver.infer import InferenceError, infer_profile

SESSION_KEY = SERVER_KEY ^ client_random_key(TIMESTAMP)
_SN_OFFSET = 16  # conv, token, cmd, frag, wnd, ts precede the KCP sequence number


def _split(capture, login_path, resumed_path, login_messages=6):
    """Write the login and full sync to one file and the later sync notifies, mid-session, to another."""
    packets = list(iter_pcapng_udp(capture))
    with_login = PcapngWriter(login_path, overwrite=False)
    resumed = PcapngWriter(resumed_path, overwrite=False)
    try:
        for index, packet in enumerate(packets):
            if index < login_messages:
                with_login.write_udp(packet)
                continue
            payload = bytearray(packet.payload)
            struct.pack_into("<I", payload, _SN_OFFSET, 5000 + index)
            resumed.write_udp(UdpPacket(packet.timestamp + 60, packet.src_ip, packet.src_port,
                                        packet.dst_ip, packet.dst_port, bytes(payload)))
    finally:
        with_login.close()
        resumed.close()


@pytest.fixture
def split_build(tmp_path, synthetic_build):  # noqa: F811  (pytest fixture)
    truth, datamine, capture, baseline_path, snapshot = synthetic_build
    login, resumed = tmp_path / "login.pcapng", tmp_path / "resumed.pcapng"
    _split(capture, login, resumed)
    return truth, datamine, login, resumed, baseline_path, snapshot


def test_a_resumed_recording_reuses_the_session_key_of_its_login(tmp_path, split_build):
    _, datamine, login, resumed, baseline_path, snapshot = split_build

    alone = infer_profile([login], baseline_path, tmp_path / "alone", version="9.9", seeds={"Asia": f"{SEED:016X}"})
    assert any(item.startswith("sync.") for item in alone.report["unresolved"])

    both = infer_profile([login, resumed], baseline_path, tmp_path / "both", version="9.9", seeds={"Asia": f"{SEED:016X}"})
    assert both.report["unresolved"] == []
    assert [s["resumed"] for s in both.report["sessions"]] == [False, True]
    assert json.loads((tmp_path / "both" / "datamine.json").read_text(encoding="utf-8")) == datamine
    verification = both.report["verification"]
    assert verification["player_uid_matches_baseline"]
    assert verification["counts"]["discs"] == len(snapshot.discs)


def test_inference_needs_a_login_even_with_a_session_key(tmp_path, split_build):
    _, _, _, resumed, baseline_path, _ = split_build
    with pytest.raises(InferenceError):
        infer_profile([resumed], baseline_path, tmp_path / "out", version="9.9", seeds={"Asia": f"{SEED:016X}"},
                      known_sessions={(77, 88): (SESSION_KEY, "Asia")})


def test_replay_decodes_a_resumed_recording_with_a_session_file(tmp_path, split_build, capsys):
    truth, _, _, resumed, _, _ = split_build
    session = tmp_path / "last_session.json"
    session.write_text(json.dumps({
        "protocol_version": "9.9", "conv": 77, "token": 88, "session_key": SESSION_KEY,
        "region": "Asia", "player_uid": "31415926",
    }), encoding="utf-8")
    out = tmp_path / "replay"

    assert main(["replay", str(resumed), "--profile", str(truth), "--out", str(out), "--json"]) == 1
    capsys.readouterr()
    assert main(["replay", str(resumed), "--profile", str(truth), "--session", str(session),
                 "--out", str(out), "--json"]) == 0
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (final["kind"], final["region"], final["complete"]) == ("replay_finished", "Asia", False)
    assert final["total_discs"] == 2 and final["agents_count"] == 1
