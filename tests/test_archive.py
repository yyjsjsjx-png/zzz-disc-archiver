"""Tests for inventory identity and durable local exports."""

import csv
import json
import os

import pytest

from zzz_disc_archiver import archive as archive_module
from zzz_disc_archiver.archive import LiveDiscArchive, atomic_write_text


def _session(uid, region="Asia", stream="first", kind="session_ready"):
    return {"kind": kind, "player_uid": uid, "region": region, "flow_id": f"adapter/{stream}"}


def _disc(uid):
    return {
        "uid": uid,
        "id": 31044,
        "locked": True,
        "main_stat": {"property_id": 20103, "base_value": 600},
        "sub_stats": [{"property_id": 12103, "base_value": 19, "add_value": 2}],
    }


@pytest.mark.parametrize(
    ("before_uid", "before_region", "after_uid", "after_region", "kind", "keeps_inventory"),
    [
        ("101", "Asia", "101", "Asia", "session_ready", True),
        ("101", "Asia", "101", "Asia", "session_resumed", True),
        ("101", "Asia", "101", "Europe", "session_ready", False),
        ("101", "Asia", "102", "Asia", "session_ready", False),
        ("101", "Asia", "", "Asia", "session_ready", False),
        ("", "Asia", "101", "Asia", "session_ready", False),
        ("", "Asia", "", "Asia", "session_resumed", False),
        ("101", "Asia", "101", "", "session_ready", False),
    ],
)
def test_inventory_reuse_requires_matching_account(
    tmp_path, before_uid, before_region, after_uid, after_region, kind, keeps_inventory,
):
    archive = LiveDiscArchive()
    archive.apply_event(_session(before_uid, before_region))
    archive.apply_event({"kind": "discs_full", "discs": [_disc(25)], "flow_id": "adapter/first"})

    reloaded = LiveDiscArchive()
    reloaded.load_snapshot_file(archive.export_all(tmp_path)["snapshot_json"])
    event = reloaded.apply_event(_session(after_uid, after_region, stream="second", kind=kind))
    snap = reloaded.snapshot()

    assert event["account_changed"] is not keeps_inventory
    assert snap.player_uid == after_uid
    assert snap.region == after_region
    assert snap.complete is keeps_inventory
    assert snap.total_discs == int(keeps_inventory)
    assert reloaded.apply_event({
        "kind": "discs_full", "discs": [], "flow_id": "adapter/first",
    }) == {"kind": "noop"}


def test_version_tracks_state_changes_and_get_disc_returns_a_copy(tmp_path):
    archive = LiveDiscArchive()
    start = archive.version
    archive.apply_event(_session("101"))
    archive.apply_event({"kind": "discs_full", "discs": [_disc(25)], "flow_id": "adapter/first"})
    after_events = archive.version
    assert after_events == start + 2

    assert archive.apply_event({"kind": "login_detected"}) == {"kind": "noop"}
    assert archive.version == after_events

    disc = archive.get_disc("25")
    assert disc is not None and disc.locked
    disc.locked = False
    assert archive.get_disc(25).locked
    assert archive.get_disc("26") is None

    path = archive.export_all(tmp_path)["snapshot_json"]
    reloaded = LiveDiscArchive()
    reloaded.load_snapshot_file(path)
    assert reloaded.version == 1
    reloaded.reset()
    assert reloaded.version == 2

    in_memory = LiveDiscArchive()
    in_memory.load_snapshot(archive.snapshot())
    assert in_memory.snapshot().model_dump(exclude={"updated_at"}) == archive.snapshot().model_dump(
        exclude={"updated_at"},
    )


def test_localized_csv_and_snapshot_round_trip(tmp_path):
    archive = LiveDiscArchive()
    archive.apply_event(_session("101"))
    archive.apply_event({
        "kind": "discs_delta", "upserts": [_disc(25), _disc(432)], "flow_id": "adapter/first",
    })
    snap = archive.snapshot()
    assert not snap.complete
    assert snap.total_discs == 2

    for language, set_header, stat_header in [("en", "Set", "CRIT Rate"), ("zh-CN", "套装", "暴击率")]:
        paths = archive.export_all(tmp_path, lang=language)
        assert set(paths) == {"snapshot_json", "csv"}
        assert paths["csv"].read_bytes().startswith(b"\xef\xbb\xbf")
        with paths["csv"].open(encoding="utf-8-sig", newline="") as file:
            header, *rows = csv.reader(file)
        assert header[1] == set_header
        assert len(rows) == 2 and rows[0][8] == stat_header
        assert rows[0][9] == "6%"

    snapshot_path = paths["snapshot_json"]
    snapshot_text = snapshot_path.read_text(encoding="utf-8")
    data = json.loads(snapshot_text)
    assert data["schema_version"] == "1"
    first_disc = data["discs"][0]
    assert (first_disc["set_id"], first_disc["set_key"]) == (31000, "woodpecker-electro")
    assert (first_disc["set_name_zh"], first_disc["set_name_en"]) == ("啄木鸟电音", "Woodpecker Electro")
    stat, = first_disc["sub_stats"]
    assert (stat["key"], stat["add_value"], stat["rolls"], stat["value"]) == ("atk", 2, 1, 38.0)
    snapshot_path.write_text(snapshot_text, encoding="utf-8-sig")
    restored = LiveDiscArchive()
    restored.load_snapshot_file(snapshot_path)
    assert restored.snapshot() == snap

    restored.apply_event({"kind": "discs_full", "discs": []})
    assert restored.snapshot().complete
    assert restored.snapshot().total_discs == 0


def test_native_exports_keep_new_set_keys_and_full_inventory(tmp_path):
    archive = LiveDiscArchive()
    archive.apply_event({
        "kind": "discs_full",
        "discs": [
            _disc(1),
            {**_disc(2), "id": 34344},
            {**_disc(3), "id": 34444},
        ],
    })

    paths = archive.export_all(tmp_path)
    snapshot = json.loads(paths["snapshot_json"].read_text(encoding="utf-8"))
    assert snapshot["complete"] is True
    assert snapshot["total_discs"] == len(snapshot["discs"]) == 3
    assert {disc["uid"]: (disc["template_id"], disc["set_id"], disc["set_key"]) for disc in snapshot["discs"]} == {
        "1": (31044, 31000, "woodpecker-electro"),
        "2": (34344, 34300, "monument-of-the-star"),
        "3": (34444, 34400, "bloodwing-nocturne"),
    }
    with paths["csv"].open(encoding="utf-8-sig", newline="") as handle:
        assert {row["uid"]: row["Set"] for row in csv.DictReader(handle)} == {
            "1": "Woodpecker Electro",
            "2": "Monument of the Star",
            "3": "Bloodwing Nocturne",
        }


def test_atomic_export_preserves_prior_file_if_replace_fails(tmp_path, monkeypatch):
    target = tmp_path / "snapshot.json"
    atomic_write_text(target, "existing data")

    def fail_replace(source, destination):
        assert source.parent == destination.parent == tmp_path
        assert source.read_text(encoding="utf-8") == "new data"
        raise PermissionError("replacement unavailable")

    monkeypatch.setattr(archive_module.os, "replace", fail_replace)
    with pytest.raises(PermissionError, match="replacement unavailable"):
        atomic_write_text(target, "new data")
    assert target.read_text(encoding="utf-8") == "existing data"
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(os.name != "nt", reason="Windows file sharing rules")
def test_atomic_export_retries_when_windows_reader_closes(tmp_path, monkeypatch):
    target = tmp_path / "snapshot.json"
    atomic_write_text(target, "prior")
    with target.open("rb") as reader:
        delays = []

        def release_reader(delay):
            delays.append(delay)
            assert reader.read() == b"prior"
            reader.close()

        monkeypatch.setattr(archive_module.time, "sleep", release_reader)
        atomic_write_text(target, "new")

    assert len(delays) == 1
    assert target.read_text(encoding="utf-8") == "new"


@pytest.mark.skipif(os.name != "nt", reason="Windows file sharing rules")
def test_atomic_export_bounds_windows_sharing_retries(tmp_path, monkeypatch):
    target = tmp_path / "snapshot.json"
    atomic_write_text(target, "prior")
    delays = []
    monkeypatch.setattr(archive_module.time, "sleep", delays.append)

    with target.open("rb"):
        with pytest.raises(PermissionError):
            atomic_write_text(target, "new")

    assert 0 < sum(delays) < 0.5
    assert target.read_text(encoding="utf-8") == "prior"
    assert list(tmp_path.iterdir()) == [target]
