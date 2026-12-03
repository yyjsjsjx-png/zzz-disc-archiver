import base64
import csv
import json
import struct
import xml.etree.ElementTree as ET

import pytest

from zzz_disc_archiver.cli import main
from zzz_disc_archiver.capture import PcapngWriter, UdpPacket, iter_pcapng_udp
from zzz_disc_archiver.crypto import MT19937_64, client_random_key, xor_bytes, xor_pad
from zzz_disc_archiver.paths import ASSETS_DIR
from zzz_disc_archiver.protocol import ZzzProtocolDecoder


TIMESTAMP = 1_700_000_000
CONV = 12
TOKEN = 34
PLAYER_UID = 42
DISC_UID = 201
DISC_ID = 31041


def _varint(value):
    raw = bytearray()
    while value > 127:
        raw.append(0x80 | (value & 0x7F))
        value >>= 7
    raw.append(value)
    return bytes(raw)


def _spec(schema, number):
    return next(field for field in schema["fields"] if field["number"] == number)


def _uint(schema, number, value):
    return _varint(number << 3) + _varint(value ^ int(_spec(schema, number).get("xor_value") or 0))


def _blob(number, content):
    return _varint((number << 3) | 2) + _varint(len(content)) + content


def _encrypted_server_key(server_key):
    root = ET.parse(ASSETS_DIR / "client_key.xml").getroot()
    modulus = base64.b64decode(root.findtext("Modulus"))
    exponent = int.from_bytes(base64.b64decode(root.findtext("Exponent")), "big")
    # A deterministic PKCS#1 v1.5 block for synthetic test data.
    plain = b"\0\2" + b"\xA5" * (len(modulus) - 11) + b"\0" + server_key.to_bytes(8, "little")
    cipher = pow(int.from_bytes(plain, "big"), exponent, int.from_bytes(modulus, "big"))
    return base64.b64encode(cipher.to_bytes(len(modulus), "big"))


def _message(cmd, body, pad):
    return struct.pack(">IHHI", 0x01234567, cmd, 0, len(body)) + xor_bytes(body, pad)


def _segment(seq, frag, data):
    return struct.pack("<IIBBHIIII", CONV, TOKEN, 81, frag, 0, 0, seq, 0, len(data)) + data


def _packet(seq, frag, data):
    return UdpPacket(TIMESTAMP, "192.0.2.1", 20501, "192.0.2.2", 60000, _segment(seq, frag, data))


def _feed(decoder, packet):
    return decoder.feed_udp(packet.payload, packet.timestamp, packet.direction, packet.flow_id)


def _inventory(decoder):
    data = decoder.datamine
    wrapper = decoder.schemas_by_cmd[decoder.cmd_discs]
    inventory_field = data["equipData"]["discs"]
    disc_schema = decoder.schemas_by_name[_spec(wrapper, inventory_field)["type"]]
    disc = data["discInfo"]
    stat_schema = decoder.schemas_by_name[_spec(disc_schema, disc["mainStat"])["type"]]
    stat = data["discStat"]
    main_stat = _uint(stat_schema, stat["key"], 11103) + _uint(stat_schema, stat["base_value"], 550)
    sub_stat = _uint(stat_schema, stat["key"], 12103) + _uint(stat_schema, stat["base_value"], 19)
    disc_body = b"".join([
        _uint(disc_schema, disc["uid"], DISC_UID),
        _uint(disc_schema, disc["id"], DISC_ID),
        _uint(disc_schema, disc["level"], 12),
        _uint(disc_schema, disc["locked"], 1),
        _blob(disc["mainStat"], main_stat),
        _blob(disc["subStats"], sub_stat),
    ])
    return _blob(inventory_field, disc_body)


def test_mt19937_64_matches_reference():
    assert MT19937_64(5489).next_u64() == 14514284786278117030


def test_detects_asia_and_decodes_full_inventory_from_pcapng(tmp_path, capsys):
    decoder = ZzzProtocolDecoder()
    data = decoder.datamine
    login_schema = decoder.schemas_by_cmd[decoder.cmd_token]
    uid_field = data["tokenRsp"]["uid"]
    server_key_field = next(field["number"] for field in login_schema["fields"] if field["type"] == "string")
    server_key = 0x1122334455667788
    login = _uint(login_schema, uid_field, PLAYER_UID) + _blob(server_key_field, _encrypted_server_key(server_key))
    login_message = _message(decoder.cmd_token, login, xor_pad(decoder.seeds["Asia"], session=False))

    session_key = server_key ^ client_random_key(TIMESTAMP)
    pad = xor_pad(session_key, session=True)
    inventory = _inventory(decoder)
    # The decoder needs two corroborating messages before it accepts a candidate session key.
    candidate_message = _message(decoder.cmd_discs, inventory * 2, pad)
    full_message = _message(decoder.cmd_discs, inventory, pad)
    packets = [
        _packet(0, 0, login_message),
        _packet(1, 0, candidate_message),
        _packet(2, 1, full_message[:20]),
        _packet(3, 0, full_message[20:]),
    ]
    path = tmp_path / "synthetic.pcapng"
    writer = PcapngWriter(path, overwrite=False)
    try:
        for packet in packets:
            writer.write_udp(packet)
    finally:
        assert writer.close() == len(packets)

    replayed = list(iter_pcapng_udp(path))
    assert replayed == packets
    events = [event for packet in replayed for event in _feed(decoder, packet)]
    assert [event["kind"] for event in events] == ["login_detected", "session_ready", "discs_full", "discs_full"]
    assert events[0]["region"] == events[1]["region"] == "Asia"
    assert events[0]["player_uid"] == events[1]["player_uid"] == str(PLAYER_UID)
    assert events[1]["session_key"] == session_key
    disc, = events[-1]["discs"]
    assert (disc["uid"], disc["id"], disc["level"], disc["locked"]) == (DISC_UID, DISC_ID, 12, True)
    assert disc["main_stat"] == {"property_id": 11103, "base_value": 550, "add_value": 1}
    assert disc["sub_stats"] == [{"property_id": 12103, "base_value": 19, "add_value": 1}]

    out = tmp_path / "replay"
    assert main(["replay", str(path), "--out", str(out), "--lang", "en", "--json"]) == 0
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (final["kind"], final["region"], final["complete"], final["total_discs"]) == (
        "replay_finished", "Asia", True, 1,
    )
    snapshot = json.loads((out / "snapshot.json").read_text(encoding="utf-8"))
    assert snapshot["schema_version"] == final["schema_version"] == "1"
    exported, = snapshot["discs"]
    assert (exported["uid"], exported["set_id"], exported["set_key"]) == (
        str(DISC_UID), 31000, "woodpecker-electro",
    )
    assert exported["main_stat"]["key"] == "hp"
    with (out / "discs.csv").open(encoding="utf-8-sig", newline="") as file:
        row, = csv.DictReader(file)
    assert (row["uid"], row["Set"], row["Main stat"]) == (str(DISC_UID), "Woodpecker Electro", "HP")
    assert {file.name for file in out.iterdir() if file.suffix in {".json", ".csv"}} == {"snapshot.json", "discs.csv"}


def test_resume_decodes_a_fragmented_first_message():
    session_key = 0x1122334455667788
    decoder = ZzzProtocolDecoder(resume_sessions={(CONV, TOKEN): session_key})
    pad = xor_pad(session_key, session=True)
    inventory = _message(decoder.cmd_discs, _inventory(decoder), pad)

    start = _feed(decoder, _packet(647, 1, inventory[:20]))
    end = _feed(decoder, _packet(648, 0, inventory[20:]))

    assert [event["kind"] for event in start] == ["session_resumed"]
    assert [event["kind"] for event in end] == ["discs_full"]
    assert end[0]["discs"][0]["uid"] == DISC_UID


def test_on_message_hook_sees_established_traffic_and_cannot_break_decoding():
    session_key = 0x1122334455667788
    seen = []

    def hook(timestamp, cmd, body_len, relevant):
        seen.append((cmd, relevant))
        raise RuntimeError("diagnostics failure")

    decoder = ZzzProtocolDecoder(resume_sessions={(CONV, TOKEN): session_key}, on_message=hook)
    pad = xor_pad(session_key, session=True)
    message = _message(decoder.cmd_discs, _inventory(decoder), pad)

    events = _feed(decoder, _packet(647, 0, message))

    assert [event["kind"] for event in events] == ["session_resumed", "discs_full"]
    assert seen == [(decoder.cmd_discs, True)]


def test_capture_can_refuse_to_overwrite(tmp_path):
    path = tmp_path / "existing.pcapng"
    path.write_bytes(b"previous capture")

    with pytest.raises(FileExistsError):
        PcapngWriter(path, overwrite=False)

    assert path.read_bytes() == b"previous capture"
