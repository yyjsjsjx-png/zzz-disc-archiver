import json
import os
import signal
import sys
from argparse import Namespace

import pytest

from zzz_disc_archiver import cli
from zzz_disc_archiver.capture import PcapngWriter, UdpPacket, iter_pcapng_udp
from zzz_disc_archiver.models import Snapshot


def _rows(stdout):
    return [json.loads(line) for line in stdout.splitlines()]


def test_live_session_resume_and_json_privacy(tmp_path, monkeypatch, capsys):
    args = Namespace(out=tmp_path, seed=[], region="CN")
    reporter = cli._Reporter(machine=True)
    packet = UdpPacket(1.0, "192.0.2.1", 20501, "192.0.2.2", 60000, b"")
    flow = "192.0.2.1:20501-192.0.2.2:60000/kcp-00000002-00000003"
    inventory = {
        "kind": "discs_full",
        "flow_id": flow,
        "discs": [{"id": 31041, "uid": 789, "level": 5, "main_stat": {"property_id": 11103}}],
    }
    established = cli._ArchiveRun(args, reporter, live=True)
    monkeypatch.setattr(established.decoder, "feed_udp", lambda *_: [
        {"kind": "session_ready", "flow_id": flow, "conv": 2, "token": 3,
         "session_key": 12345, "region": "CN", "player_uid": "4291"},
        inventory,
    ])
    established.feed(packet)

    saved = json.loads((tmp_path / "last_session.json").read_text(encoding="utf-8"))
    assert saved["session_key"] == 12345
    assert saved["region"] == "CN"

    snapshot_path = tmp_path / "snapshot.json"
    stored = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert stored["schema_version"] == "1"

    resumed = cli._ArchiveRun(args, reporter, live=True)
    assert resumed.decoder.resume_sessions == {(2, 3): 12345}
    assert resumed.archive.snapshot().discs[0].set_key == "woodpecker-electro"
    monkeypatch.setattr(resumed.decoder, "feed_udp", lambda *_: [
        {"kind": "session_resumed", "flow_id": flow, "conv": 2, "token": 3},
        {"kind": "discs_delta", "flow_id": flow, "upserts": [], "deleted_uids": [789]},
    ])
    resumed.feed(packet)

    lines = _rows(capsys.readouterr().out)
    assert [obj["kind"] for obj in lines] == [
        "session_ready", "inventory_updated", "session_resumed", "inventory_updated",
    ]
    assert lines[1]["total_discs"] == 1
    assert lines[-1]["total_discs"] == 0
    assert all(not (obj.keys() & {"session_key", "token", "conv", "flow_id", "player_uid"}) for obj in lines)
    result = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert result["schema_version"] == "1" and not result["discs"]
    snapshot = Snapshot.model_validate(result)
    assert snapshot.complete and snapshot.region == "CN" and snapshot.player_uid == "4291"


def test_replay_without_inventory_preserves_existing_export(tmp_path, capsys):
    path = tmp_path / "empty.pcapng"
    PcapngWriter(path, overwrite=False).close()
    target = tmp_path / "snapshot.json"
    target.write_text("existing", encoding="utf-8")
    assert cli.main(["replay", str(path), "--out", str(tmp_path), "--json"]) == 1
    warning, = _rows(capsys.readouterr().out)
    assert (warning["kind"], warning["code"]) == ("warning", "no_inventory")
    assert target.read_text(encoding="utf-8") == "existing"


def test_schema_and_summary_subcommands(tmp_path, capsys):
    assert cli.main(["schema"]) == 0
    schema = json.loads(capsys.readouterr().out)
    assert schema["title"] == "Snapshot"
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "discs" in schema["properties"]
    assert schema["properties"]["schema_version"]["const"] == "1"
    assert schema["properties"]["schema_version"]["default"] == "1"
    path = tmp_path / "snapshot.json"
    snapshot = Snapshot(region="Asia", player_uid="42", total_discs=7)
    path.write_text(snapshot.model_dump_json(), encoding="utf-8")
    assert cli.main(["--lang", "en", "summary", str(path), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema_version"] == "1"
    assert result["total_discs"] == 7 and result["region"] == "Asia"
    assert "player_uid" not in result


@pytest.mark.parametrize("version", ["2", 1])
def test_summary_rejects_unsupported_snapshot_versions(tmp_path, capsys, version):
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps({"schema_version": version}), encoding="utf-8")

    assert cli.main(["--lang", "en", "summary", str(path), "--json"]) == 1
    error, = _rows(capsys.readouterr().out)
    assert (error["kind"], error["code"]) == ("error", "command_failed")


@pytest.mark.skipif(os.name != "nt", reason="Windows elevation")
def test_frozen_default_elevates_and_json_uses_caller_terminal(monkeypatch, capsys):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(cli, "is_admin", lambda: False)
    commands = []
    monkeypatch.setattr(cli, "_elevate", commands.append)
    assert cli.main([]) == 0
    assert commands == [["live"]]
    assert cli.main(["live", "--json"]) == 1
    error, = _rows(capsys.readouterr().out)
    assert error["kind"] == "error" and error["code"] == "command_failed"
    assert commands == [["live"]]


@pytest.mark.skipif(os.name != "nt", reason="Windows Packet Monitor CLI")
def test_graceful_live_stop_records_pending_packets(tmp_path, monkeypatch, capsys):
    packet = UdpPacket(1.0, "192.0.2.1", 20501, "192.0.2.2", 60000, b"game")
    lifecycle = []

    class DemoCapture:
        def __init__(self, on_packet, on_log):
            self.on_packet = on_packet

        def start(self):
            lifecycle.append("started")
            self.on_packet(packet)
            signal.raise_signal(signal.SIGINT)

        def stop(self):
            lifecycle.append("stopped")

    monkeypatch.setattr(cli, "is_admin", lambda: True)
    monkeypatch.setattr(cli, "PktMonRealtimeCapture", DemoCapture)
    record = tmp_path / "recording.pcapng"
    assert cli.main(["live", "--out", str(tmp_path), "--record", str(record), "--json"]) == 0
    assert lifecycle == ["started", "stopped"]
    assert list(iter_pcapng_udp(record)) == [packet]
    assert _rows(capsys.readouterr().out)[-1]["kind"] == "capture_stopped"
