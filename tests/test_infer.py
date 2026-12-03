"""Profile inference against a synthetic game build with reshuffled protocol numbers."""

import base64
import json
import random
import struct
import xml.etree.ElementTree as ET

import pytest

from zzz_disc_archiver.archive import GameCatalog, LiveDiscArchive
from zzz_disc_archiver.capture import PcapngWriter, UdpPacket, iter_pcapng_udp
from zzz_disc_archiver.cli import main
from zzz_disc_archiver.crypto import client_random_key, xor_bytes, xor_pad
from zzz_disc_archiver.infer import InferenceError, infer_profile
from zzz_disc_archiver.paths import ASSETS_DIR
from zzz_disc_archiver.protocol import ZzzProtocolDecoder

TIMESTAMP = 1_800_000_000
SEED = 0x0123456789ABCDEF
SERVER_KEY = 0x5566778899AABBCC
PLAYER_UID = 31_415_926

# Message layouts. Every build renumbers fields and re-rolls XOR values; the names are only
# for this test's encoder.
_LAYOUT = {
    "Token": ["uid", ("retcode", "int"), ("server_key", "string")],
    "Disc": ["uid", "id", "level", "exp", "break_level", ("locked", "bool"), ("discarded", "bool"),
             ("is_new", "bool"), ("mainStat", "Stat*"), ("subStats", "Stat*"), "unused"],
    "Stat": ["key", "base_value", "add_value"],
    "Weapon": ["id", "uid", "level", "phase", "modification", "exp", ("locked", "bool"), ("is_new", "bool")],
    "Agent": ["id", "level", "promotion", "weaponUid", "mindscape", ("skills", "Skill*"),
              ("dressed_equips", "Equip*"), "unused", "potentialId", ("potentialActive", "bool")],
    "Skill": ["skill_type", "level"],
    "Equip": ["uid", "slot"],
    "Material": ["id", "count"],
    "EquipRsp": [("retcode", "int"), ("discs", "Disc*")],
    "WeaponRsp": [("weapons", "Weapon*"), ("retcode", "int")],
    "AvatarRsp": [("agents", "Agent*")],
    "ItemRsp": [("materials", "Material*"), ("currencies", "Material*")],
    "Sync": [("itemSync", "ItemSync"), ("avatarSync", "AvatarSync"), ("misc", "int"), ("teamSync", "TeamSync")],
    "ItemSync": [("discUpserts", "Disc*"), ("discDeletes", "packed"), ("weaponUpserts", "Weapon*"),
                 ("weaponDeletes", "packed"), ("materialUpserts", "Material*")],
    "AvatarSync": [("avatarUpserts", "Agent*")],
    "TeamRsp": [("members", "TeamMember*"), ("retcode", "int")],
    "TeamMember": ["agentId", ("holder", "TeamHolder"), "unused"],
    "TeamHolder": [("stats", "StatEntry*"), "level"],
    "TeamSync": [("members", "TeamMember*")],
    # Protobuf map entries always use fields 1 and 2 without XOR.
    "StatEntry": [("key", "map"), ("value", "map")],
}
_COMMANDS = ["Token", "EquipRsp", "WeaponRsp", "AvatarRsp", "ItemRsp", "Sync", "TeamRsp"]


def _varint(value):
    raw = bytearray()
    while value > 127:
        raw.append(0x80 | (value & 0x7F))
        value >>= 7
    raw.append(value)
    return bytes(raw)


def _blob(number, content):
    return _varint((number << 3) | 2) + _varint(len(content)) + content


def _build_profile(rng):
    """Return a truth profile: ``nap`` entries by name, command IDs and a datamine."""
    cmds = dict(zip(_COMMANDS, rng.sample(range(1000, 9999), len(_COMMANDS))))
    nap = {}
    for name, fields in _LAYOUT.items():
        numbers = [1, 2] if name == "StatEntry" else rng.sample(range(1, 16), len(fields))
        specs = []
        for number, spec in zip(numbers, fields):
            fname, kind = (spec, "int") if isinstance(spec, str) else spec
            entry = {"number": number, "name": fname, "repeated": kind.endswith("*") or kind == "packed",
                     "is_native_type": not kind[0].isupper(), "is_enum": False, "xor_value": 0}
            if kind == "map":
                entry.update(type="uint32")
            elif kind == "int":
                entry.update(type="uint32", xor_value=rng.randrange(16384))
            elif kind in ("bool", "string"):
                entry.update(type=kind)
            elif kind == "packed":
                entry.update(type="uint32")
            else:
                entry.update(type=kind.rstrip("*"))
            specs.append(entry)
        nap[name] = {"name": name, "fields": specs}
        if name in cmds:
            nap[name]["cmd_id"] = cmds[name]

    def num(message, field):
        return next(f["number"] for f in nap[message]["fields"] if f["name"] == field)

    def nums(message, fields):
        return {f: num(message, f) for f in fields}

    datamine = {
        "xorSeeds": {"Asia": f"{SEED:016X}"},
        "cmdPlayerGetTokenScRsp": cmds["Token"],
        "tokenRsp": {"uid": num("Token", "uid")},
        "cmdGetEquipDataScRsp": cmds["EquipRsp"],
        "cmdGetWeaponDataScRsp": cmds["WeaponRsp"],
        "cmdGetAvatarDataScRsp": cmds["AvatarRsp"],
        "cmdGetItemDataScRsp": cmds["ItemRsp"],
        "cmdPlayerSyncNotify": cmds["Sync"],
        "itemData": {"materials": num("ItemRsp", "materials")},
        "materialInfo": nums("Material", ["id", "count"]),
        "syncNotify": nums("Sync", ["itemSync", "avatarSync"])
        | nums("ItemSync", ["discUpserts", "discDeletes", "weaponUpserts", "weaponDeletes", "materialUpserts"])
        | nums("AvatarSync", ["avatarUpserts"]),
        "agentData": {"agents": num("AvatarRsp", "agents")},
        "agentInfo": nums("Agent", ["id", "level", "promotion", "weaponUid", "mindscape", "skills", "dressed_equips",
                                    "potentialId", "potentialActive"]),
        "cmdTeamPanelScRsp": cmds["TeamRsp"],
        "teamPanel": {"members": [num("TeamRsp", "members")], "agentId": num("TeamMember", "agentId"),
                      "stats": [num("TeamMember", "holder"), num("TeamHolder", "stats")]},
        "teamPanelSync": [num("Sync", "teamSync"), num("TeamSync", "members")],
        "agentSkill": nums("Skill", ["skill_type", "level"]),
        "agentEquip": nums("Equip", ["uid", "slot"]),
        "equipData": {"discs": num("EquipRsp", "discs")},
        "discInfo": nums("Disc", ["uid", "id", "level", "exp", "break_level", "locked", "discarded", "is_new",
                                  "mainStat", "subStats"]),
        "discStat": nums("Stat", ["key", "base_value", "add_value"]),
        "weaponData": {"weapons": num("WeaponRsp", "weapons")},
        "weaponInfo": nums("Weapon", ["id", "uid", "level", "phase", "modification", "exp", "locked", "is_new"]),
    }
    return nap, datamine


def _encoded_int(value, scalar_type):
    if scalar_type in {"sint32", "sint64"}:
        return 0, _varint(2 * value if value >= 0 else -2 * value - 1)
    if scalar_type == "fixed32":
        return 5, value.to_bytes(4, "little")
    if scalar_type == "fixed64":
        return 1, value.to_bytes(8, "little")
    return 0, _varint(value)


def _encode(nap, name, values):
    out = b""
    for spec in nap[name]["fields"]:
        if spec["name"] not in values:
            continue
        value = values[spec["name"]]
        number, xor = spec["number"], spec["xor_value"]
        if spec["is_native_type"] and spec["repeated"]:
            if value:
                out += _blob(number, b"".join(_encoded_int(int(v) ^ xor, spec["type"])[1] for v in value))
            continue
        for item in value if spec["repeated"] else [value]:
            if not spec["is_native_type"]:
                out += _blob(number, _encode(nap, spec["type"], item))
            elif spec["type"] == "string":
                out += _blob(number, item)
            elif int(item):  # the server omits zero values
                wire, payload = _encoded_int(int(item) ^ xor, spec["type"])
                out += _varint((number << 3) | wire) + payload
    return out


def _inventory(rng):
    catalog = GameCatalog()
    templates = sorted(t for t, meta in catalog.equipment.items() if int(meta["rarity"]) == 4)
    stat_ids = sorted(catalog.stat_map)
    discs = []
    for i in range(48):
        level = rng.choice([0, 3, 9, 12, 15, 15])
        subs = rng.sample(stat_ids, 4)
        discs.append({
            "uid": 400 + 7 * i, "id": rng.choice(templates), "level": level, "exp": rng.choice([0, 120, 480]),
            "break_level": rng.choice([0, 1]), "locked": rng.random() < 0.4, "discarded": i % 11 == 3,
            "is_new": i % 9 == 4, "unused": rng.randrange(1, 99),
            "mainStat": [{"key": rng.choice(stat_ids), "base_value": rng.randrange(100, 2000), "add_value": 1}],
            "subStats": [{"key": s, "base_value": rng.randrange(9, 500), "add_value": 1 + level // 6 * (j == 0)}
                         for j, s in enumerate(subs)],
        })
    weapons = [{
        "uid": 2 + 5 * i, "id": 12001 + i, "level": rng.choice([0, 0, 10, 60]), "phase": rng.randrange(1, 6),
        "modification": rng.randrange(0, 6), "exp": rng.choice([0, 300]), "locked": i % 3 == 0, "is_new": i % 5 == 1,
    } for i in range(20)]
    agents = []
    for i, agent_id in enumerate([1011, 1021, 1031, 1041, 1051, 1061]):
        equips = [{"uid": discs[i * 6 + s]["uid"], "slot": s + 1} for s in range(6) if (i + s) % 4]
        agents.append({
            "id": agent_id, "level": rng.randrange(1, 61), "promotion": rng.randrange(1, 7),
            "mindscape": rng.randrange(0, 7), "weaponUid": weapons[i]["uid"], "unused": 7,
            "skills": [{"skill_type": t, "level": rng.randrange(1, 8 if t == 5 else 13)} for t in (0, 1, 2, 3, 5, 6)],
            "dressed_equips": equips,
            # Four agents have potential awakening, with the toggle both on and off.
            "potentialId": agent_id * 100 + rng.randrange(0, 6) if i < 4 else 0,
            "potentialActive": i < 4 and i % 2 == 0,
        })
    materials = [{"id": 100000 + 37 * i, "count": rng.randrange(1, 5000)} for i in range(30)]
    return discs, weapons, agents, materials


def _encrypted_server_key():
    root = ET.parse(ASSETS_DIR / "client_key.xml").getroot()
    modulus = base64.b64decode(root.findtext("Modulus"))
    exponent = int.from_bytes(base64.b64decode(root.findtext("Exponent")), "big")
    plain = b"\0\2" + b"\x5A" * (len(modulus) - 11) + b"\0" + SERVER_KEY.to_bytes(8, "little")
    cipher = pow(int.from_bytes(plain, "big"), exponent, int.from_bytes(modulus, "big"))
    return base64.b64encode(cipher.to_bytes(len(modulus), "big"))


def _write_capture(path, nap, rng, extra_bodies=None, *, sync_delay=0):
    discs, weapons, agents, materials = _inventory(rng)
    session_pad = xor_pad(SERVER_KEY ^ client_random_key(TIMESTAMP), session=True)
    new_disc = dict(discs[-1], uid=99_001, is_new=True, level=0)
    upgraded = dict(discs[0], level=min(15, discs[0]["level"] + 3))
    stat_keys = sorted(GameCatalog().stat_map)

    def panel(agent):
        keys = [111, 121, 131, 201, 211, *rng.sample(stat_keys, 6)]
        return {"agentId": agent["id"], "unused": 9, "holder": {
            "level": agent["level"], "stats": [{"key": k, "value": rng.randrange(1, 20000)} for k in keys],
        }}
    bodies = [
        ("Token", {"uid": PLAYER_UID, "retcode": 0, "server_key": _encrypted_server_key()},
         xor_pad(SEED, session=False)),
        ("WeaponRsp", {"weapons": weapons, "retcode": 3}, session_pad),
        ("EquipRsp", {"discs": discs, "retcode": 1}, session_pad),
        ("ItemRsp", {"materials": materials, "currencies": [{"id": 10, "count": 999}]}, session_pad),
        ("AvatarRsp", {"agents": agents}, session_pad),
        ("TeamRsp", {"members": [panel(a) for a in agents[:3]], "retcode": 4}, session_pad),
        ("Sync", {"teamSync": {"members": [panel(a) for a in agents[3:]]}}, session_pad),
        ("Sync", {"itemSync": {"discUpserts": [new_disc, upgraded], "discDeletes": [discs[-2]["uid"]],
                               "weaponUpserts": [dict(weapons[2], level=20)], "weaponDeletes": [weapons[-1]["uid"]],
                               "materialUpserts": [dict(materials[0], count=1)]},
                  "misc": 5}, session_pad),
        ("Sync", {"avatarSync": {"avatarUpserts": [dict(agents[0], level=agents[0]["level"] + 1)]}}, session_pad),
    ]
    if extra_bodies:
        bodies.extend(extra_bodies(discs, session_pad))
    writer = PcapngWriter(path, overwrite=False)
    try:
        for sn, (name, values, pad) in enumerate(bodies):
            body = _encode(nap, name, values)
            message = struct.pack(">IHHI", 0x01234567, nap[name]["cmd_id"], 0, len(body)) + xor_bytes(body, pad)
            segment = struct.pack("<IIBBHIIII", 77, 88, 81, 0, 0, 0, sn, 0, len(message)) + message
            timestamp = TIMESTAMP + sync_delay if sn else TIMESTAMP
            writer.write_udp(UdpPacket(timestamp, "198.51.100.1", 20501, "198.51.100.2", 50000, segment))
    finally:
        writer.close()


def _replay(profile, capture):
    decoder = ZzzProtocolDecoder(profile)
    archive = LiveDiscArchive(protocol_version=decoder.protocol_version)
    for packet in iter_pcapng_udp(capture):
        for event in decoder.feed_udp(packet.payload, packet.timestamp, packet.direction, packet.flow_id):
            archive.apply_event(event)
    return archive.snapshot()


def _comparable(snapshot):
    data = snapshot.model_dump(mode="json", exclude={"updated_at", "last_full_sync", "protocol_version"})
    for disc in data["discs"]:
        disc.pop("updated_at")
        disc.pop("first_seen_at")
    return data


@pytest.fixture
def synthetic_build(tmp_path):
    rng = random.Random(20261204)
    nap, datamine = _build_profile(rng)
    truth = tmp_path / "truth-profile"
    truth.mkdir()
    (truth / "manifest.json").write_text(json.dumps({"version": "9.9"}), encoding="utf-8")
    (truth / "datamine.json").write_text(json.dumps(datamine), encoding="utf-8")
    (truth / "nap.json").write_text(json.dumps(list(nap.values())), encoding="utf-8")
    capture = tmp_path / "new-build.pcapng"
    _write_capture(capture, nap, rng)
    # The previous build's export of the same account is the known plaintext. It predates a
    # couple of later changes, as a real baseline would.
    snapshot = _replay(truth, capture)
    assert snapshot.complete and len(snapshot.discs) == 48 and all(a.skills for a in snapshot.agents)
    baseline = snapshot.model_copy(deep=True)
    baseline.discs[5].level = max(0, baseline.discs[5].level - 3)
    baseline.discs[6].locked = not baseline.discs[6].locked
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(baseline.model_dump_json(), encoding="utf-8")
    return truth, datamine, capture, baseline_path, snapshot


def test_infers_a_reshuffled_build_from_traffic_and_an_older_snapshot(tmp_path, synthetic_build):
    truth, datamine, capture, baseline_path, snapshot = synthetic_build
    out = tmp_path / "inferred"

    result = infer_profile([capture], baseline_path, out, version="9.9", seeds={"Asia": f"{SEED:016X}"})

    assert result.report["unresolved"] == []
    inferred = json.loads((out / "datamine.json").read_text(encoding="utf-8"))
    assert inferred == datamine
    truth_nap = {e["name"]: e for e in json.loads((truth / "nap.json").read_text(encoding="utf-8"))}
    inferred_nap = {e["name"]: e for e in json.loads((out / "nap.json").read_text(encoding="utf-8"))}
    for truth_name, inferred_name in [("Disc", "Inferred.Disc"), ("Stat", "Inferred.DiscStat"),
                                      ("Weapon", "Inferred.Weapon"), ("Agent", "Inferred.Agent"),
                                      ("Skill", "Inferred.AgentSkill"), ("Equip", "Inferred.AgentEquip"),
                                      ("Material", "Inferred.Material")]:
        expected = {f["number"]: f["xor_value"] for f in truth_nap[truth_name]["fields"] if f["is_native_type"]}
        for spec in inferred_nap[inferred_name]["fields"]:
            if spec["is_native_type"]:
                assert spec["xor_value"] == expected[spec["number"]], (truth_name, spec["name"])
    assert _comparable(_replay(out, capture)) == _comparable(snapshot)
    verification = result.report["verification"]
    assert verification["player_uid_matches_baseline"] and verification["discs_differing_from_baseline"] == 0
    assert not any(verification["consistency_problems"].values())


def test_cli_infers_and_replays_with_the_new_profile(tmp_path, synthetic_build, capsys):
    _, _, capture, baseline_path, snapshot = synthetic_build
    out = tmp_path / "cli-profile"
    assert main(["infer-profile", str(capture), "--baseline", str(baseline_path), "--out", str(out),
                 "--game-version", "9.9", "--seed", f"Asia={SEED:016X}", "--json", "--lang", "en"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["kind"] == "profile_inferred" and report["unresolved"] == []

    exports = tmp_path / "exports"
    assert main(["replay", str(capture), "--profile", str(out), "--out", str(exports), "--json"]) == 0
    final = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (final["protocol_version"], final["total_discs"], final["complete"]) == ("9.9", len(snapshot.discs), True)
    assert main(["infer-profile", str(capture), "--baseline", str(baseline_path), "--out", str(out),
                 "--game-version", "9.9", "--json"]) == 1


def test_inference_rejects_a_baseline_from_another_account(tmp_path, synthetic_build):
    _, _, capture, _, snapshot = synthetic_build
    stranger = snapshot.model_copy(deep=True)
    for i, disc in enumerate(stranger.discs):
        disc.uid = str(900_000 + i * 131)
    stranger.weapons, stranger.agents, stranger.materials = [], [], {}
    path = tmp_path / "stranger.json"
    path.write_text(stranger.model_dump_json(), encoding="utf-8")
    with pytest.raises(InferenceError):
        infer_profile([capture], path, tmp_path / "out", version="9.9", seeds={"Asia": f"{SEED:016X}"})
