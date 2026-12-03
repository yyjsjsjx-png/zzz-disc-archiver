"""New-build shapes that preserve inventory semantics but move fields on the wire."""

import json
import random

import test_infer as fixture
from zzz_disc_archiver.infer import infer_profile


def _field(nap, message, name):
    return next(field for field in nap[message]["fields"] if field["name"] == name)


def _wrapper(number, name, child_type):
    return {"number": number, "name": name, "type": child_type, "repeated": False,
            "is_native_type": False, "is_enum": False, "xor_value": 0}


def _roundtrip(tmp_path, nap, datamine, rng, extra_bodies=None, *, sync_delay=0):
    truth = tmp_path / "truth"
    truth.mkdir()
    (truth / "manifest.json").write_text('{"version": "9.9"}', encoding="utf-8")
    (truth / "datamine.json").write_text(json.dumps(datamine), encoding="utf-8")
    (truth / "nap.json").write_text(json.dumps(list(nap.values())), encoding="utf-8")
    capture = tmp_path / "reordered.pcapng"
    fixture._write_capture(capture, nap, rng, extra_bodies, sync_delay=sync_delay)
    snapshot = fixture._replay(truth, capture)
    assert snapshot.complete and len(snapshot.discs) == 48
    baseline = tmp_path / "snapshot.json"
    baseline.write_text(snapshot.model_dump_json(), encoding="utf-8")
    out = tmp_path / "inferred"
    result = infer_profile([capture], baseline, out, version="9.9", seeds={"Asia": f"{fixture.SEED:016X}"})
    assert result.report["unresolved"] == []
    assert result.datamine == datamine
    assert fixture._comparable(fixture._replay(out, capture)) == fixture._comparable(snapshot)
    return result


def test_separate_main_stat_high_tags_and_key_xor(tmp_path):
    rng = random.Random(20261204)
    nap, datamine = fixture._build_profile(rng)
    numbers = (22000, 1 << 22, (1 << 29) - 1)
    main = [{**field, "number": number, "xor_value": field["xor_value"] ^ (1 << 28)}
            for field, number in zip(nap["Stat"]["fields"], numbers)]
    nap["MainStat"] = {"name": "MainStat", "fields": main}
    _field(nap, "Disc", "mainStat")["type"] = "MainStat"
    datamine["discMainStat"] = {field["name"]: field["number"] for field in main}
    uid = _field(nap, "Disc", "uid")
    uid.update(number=9001, xor_value=(1 << 30) + 34579)
    datamine["discInfo"]["uid"] = uid["number"]
    result = _roundtrip(tmp_path, nap, datamine, rng)
    assert result.report["discs"]["fields"]["uid"]["xor"] == uid["xor_value"]


def test_wrapped_login_list_and_divergent_sync_paths(tmp_path, monkeypatch):
    rng = random.Random(20261204)
    nap, datamine = fixture._build_profile(rng)
    disc_list = _field(nap, "EquipRsp", "discs")
    nap["EquipRsp"]["fields"].remove(disc_list)
    nap["EquipRsp"]["fields"].append(_wrapper(21, "inventory", "EquipContainer"))
    nap["EquipContainer"] = {"name": "EquipContainer", "fields": [_wrapper(22, "body", "DiscList")]}
    nap["DiscList"] = {"name": "DiscList", "fields": [disc_list]}
    datamine["equipData"]["discs"] = [21, 22, disc_list["number"]]

    sync = datamine.pop("syncNotify")
    moved = {"weaponUpserts", "weaponDeletes", "materialUpserts"}
    leaves = [field for field in nap["ItemSync"]["fields"] if field["name"] in moved]
    nap["ItemSync"]["fields"] = [field for field in nap["ItemSync"]["fields"] if field["name"] not in moved]
    nap["Sync"]["fields"].append(_wrapper(23, "other", "OtherSync"))
    nap["OtherSync"] = {"name": "OtherSync", "fields": [_wrapper(24, "items", "OtherItems")]}
    nap["OtherItems"] = {"name": "OtherItems", "fields": leaves}
    datamine["syncPaths"] = {name: [23, 24, sync[name]] for name in moved} | {
        "discUpserts": [sync["itemSync"], sync["discUpserts"]],
        "discDeletes": [sync["itemSync"], sync["discDeletes"]],
        "avatarUpserts": [sync["avatarSync"], sync["avatarUpserts"]],
    }

    encode = fixture._encode

    def encode_moved(nap, name, values):
        if name == "EquipRsp":
            values = {**values, "inventory": {"body": {"discs": values["discs"]}}}
        elif name == "Sync" and "itemSync" in values:
            items = values["itemSync"]
            values = {**values, "other": {"items": {k: items[k] for k in moved}}}
        return encode(nap, name, values)

    monkeypatch.setattr(fixture, "_encode", encode_moved)
    _roundtrip(tmp_path, nap, datamine, rng)


def test_inventory_echoes_do_not_outrank_the_sync_notification(tmp_path):
    rng = random.Random(20261204)
    nap, datamine = fixture._build_profile(rng)
    nap["Preview"] = {"name": "Preview", "cmd_id": 311, "fields": [_wrapper(21, "preview", "Page")]}
    nap["Page"] = {"name": "Page", "fields": [_wrapper(22, "summary", "Items")]}
    discs = {**_field(nap, "EquipRsp", "discs"), "number": 23}
    nap["Items"] = {"name": "Items", "fields": [discs]}

    def previews(inventory, pad):
        items = {"preview": {"summary": {"discs": [dict(disc, locked=not disc["locked"]) for disc in inventory[:10]]}}}
        unseen = {"itemSync": {"discDeletes": [7654321]}}
        return [("Preview", items, pad)] * 5 + [("Sync", unseen, pad)]

    _roundtrip(tmp_path, nap, datamine, rng, previews, sync_delay=30)
