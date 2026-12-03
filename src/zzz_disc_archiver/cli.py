"""Command-line entry points and local archive orchestration."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import signal
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event
from typing import Any, Iterator

from pydantic import ValidationError

from . import __version__
from .archive import LiveDiscArchive, atomic_write_text
from .capture import PcapngWriter, PktMonRealtimeCapture, UdpPacket, is_admin, iter_pcapng_udp
from .dispatch import resolve_seeds
from .i18n import language, set_language, t
from .models import SCHEMA_VERSION, Snapshot
from .paths import DEFAULT_PROFILE, PROFILES_DIR
from .protocol import ZzzProtocolDecoder

_PROFILE_DIR = PROFILES_DIR / DEFAULT_PROFILE
_SESSION_FILE = "last_session.json"
_ARCHIVE_FILES = {"snapshot.json", "discs.csv", _SESSION_FILE, ".archive.lock"}
_INVENTORY_EVENTS = {
    "discs_full", "discs_delta", "agents_full", "agents_delta",
    "weapons_full", "weapons_delta", "materials_full", "materials_delta", "team_panel",
}
_WARNING_TEXT = {
    "unknown_region": ("无法用已知种子解开登录响应。可更新协议资料，或传入 --seed REGION=HEX。",
                       "The known seeds could not decode the login response. Update the profile or pass --seed REGION=HEX."),
    "kcp_gap": ("抓包中有无法修复的丢包，数据可能不完整。重新登录可刷新库存。",
                "Some packets could not be recovered. Inventory may be incomplete. Log in again to refresh it."),
    "login_missed": ("未收到登录握手，请重新登录游戏。",
                          "The login handshake was missed. Log in again while capture is running."),
}


def _json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False), flush=True)


def _profile_dir(args: argparse.Namespace) -> Path:
    profile = getattr(args, "profile", None)
    if profile is None:
        return _PROFILE_DIR
    if not (profile / "datamine.json").is_file() or not (profile / "nap.json").is_file():
        raise ValueError(t("协议目录缺少 datamine.json 或 nap.json。", "The profile directory lacks datamine.json or nap.json."))
    return profile


class _Reporter:
    def __init__(self, machine: bool) -> None:
        self.machine = machine

    def emit(self, kind: str, text: str, **fields: Any) -> None:
        if self.machine:
            if kind in ("warning", "error"):
                fields.setdefault("message", text)
            _json({"kind": kind, **fields})
        else:
            stream = sys.stderr if kind in ("error", "warning") else sys.stdout
            print(text, file=stream, flush=True)


@dataclass(frozen=True)
class _SavedSession:
    protocol_version: str
    conv: int
    token: int
    session_key: int
    region: str
    player_uid: str

    @property
    def identity(self) -> tuple[int, int]:
        return self.conv, self.token

    @classmethod
    def load(cls, path: Path, protocol_version: str, region: str | None) -> _SavedSession | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except FileNotFoundError:
            return None
        session = cls(**data)
        for value, bits in ((session.conv, 32), (session.token, 32), (session.session_key, 64)):
            if type(value) is not int or not 0 <= value < 1 << bits:
                raise ValueError("invalid cached session identifier or key")
        if not isinstance(session.region, str) or not isinstance(session.player_uid, str):
            raise ValueError("invalid cached session identity")
        if session.protocol_version != protocol_version or (region and session.region != region):
            return None
        return session

    def save(self, path: Path) -> None:
        atomic_write_text(path, json.dumps(asdict(self), ensure_ascii=False, indent=2) + "\n")


@contextmanager
def _output_lock(out_dir: Path) -> Iterator[None]:
    """Keep two writers from updating the same export directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / ".archive.lock").open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError(t("导出目录正在被另一个进程使用。", "Another process is using the export directory.")) from exc
        yield


def _snapshot_summary(snap: Snapshot) -> dict[str, Any]:
    fields = (
        "schema_version", "generator", "protocol_version", "region", "updated_at",
        "last_full_sync", "complete", "total_discs", "s_rank_count", "lv15_count",
        "locked_count", "discarded_count", "agents_count", "weapons_count", "materials_count",
    )
    return snap.model_dump(mode="json", include=set(fields))


def _inventory_text(snap: Snapshot) -> str:
    region = snap.region or t("未知区域", "Unknown region")
    status = t("全量", "complete") if snap.complete else t("不完整", "partial")
    return t(
        f"{region}（{status}）· 驱动盘 {snap.total_discs} · 音擎 {snap.weapons_count} · 代理人 {snap.agents_count} · 材料种类 {snap.materials_count}",
        f"{region} ({status}) · {snap.total_discs} discs · {snap.weapons_count} W-Engines · {snap.agents_count} agents · {snap.materials_count} material types",
    )


def _read_snapshot(path: Path) -> Snapshot:
    try:
        snap = Snapshot.model_validate_json(path.read_text(encoding="utf-8-sig"))
    except ValidationError as exc:
        raise ValueError(t("无法读取快照，文件不符合快照 Schema。", "Cannot read the snapshot. It does not match the snapshot schema.")) from exc
    if "schema_version" not in snap.model_fields_set or snap.schema_version != SCHEMA_VERSION:
        raise ValueError(t("不支持此快照的 Schema 版本。", "Unsupported snapshot schema version."))
    return snap


class _ArchiveRun:
    """Decode one stream at a time so late packets cannot mix inventories."""

    def __init__(self, args: argparse.Namespace, reporter: _Reporter, *, live: bool) -> None:
        self.out = args.out
        self.reporter = reporter
        self.live = live
        self.decoder = ZzzProtocolDecoder(_profile_dir(args), seeds=dict(args.seed), region=args.region)
        self.archive = LiveDiscArchive(protocol_version=self.decoder.protocol_version)
        self.saved: _SavedSession | None = None
        self.active_stream: str | None = None
        self.retired_streams: set[str] = set()
        self.decoded_inventory = False
        if live:
            self._restore(args.region)

    def _restore(self, region: str | None) -> None:
        snapshot_path = self.out / "snapshot.json"
        snap = _read_snapshot(snapshot_path) if snapshot_path.exists() else None
        if snap and snap.protocol_version == self.decoder.protocol_version:
            self.archive.load_snapshot_file(snapshot_path)
        try:
            self.saved = _SavedSession.load(self.out / _SESSION_FILE, self.decoder.protocol_version, region)
        except (OSError, ValueError, TypeError):
            self.reporter.emit(
                "warning",
                t("无法读取上次会话。请在抓包运行时重新登录。", "Could not read the saved session. Log in again while capture is running."),
                code="invalid_session_cache",
            )
        if self.saved and snap and (
            snap.protocol_version != self.saved.protocol_version
            or snap.player_uid != self.saved.player_uid
            or snap.region != self.saved.region
        ):
            self.saved = None
        if self.saved:
            self.decoder.resume_sessions[self.saved.identity] = self.saved.session_key

    def feed(self, packet: UdpPacket) -> None:
        events = self.decoder.feed_udp(packet.payload, packet.timestamp, packet.direction, packet.flow_id)
        updates: list[str] = []
        session_events: list[str] = []
        for event in events:
            kind = event["kind"]
            stream = event.get("flow_id", "").rsplit("/kcp-", 1)[-1]
            if stream in self.retired_streams:
                continue
            if kind in ("session_ready", "session_resumed"):
                if self._activate(stream, event):
                    session_events.append(kind)
            elif kind in _INVENTORY_EVENTS and stream == self.active_stream:
                self.archive.apply_event(event)
                updates.append(kind)
                self.decoded_inventory = True
            elif kind == "warning":
                code = event.get("code", "decode_warning")
                zh, en = _WARNING_TEXT.get(code, ("解码期间遇到问题。", event["message"]))
                fields = {"cmd_id": event["cmd_id"]} if "cmd_id" in event else {}
                self.reporter.emit("warning", t(zh, en), code=code, **fields)
            elif kind == "login_detected":
                region = event["region"]
                self.reporter.emit("login_detected", t(f"检测到 {region} 登录。", f"Detected login in {region}."), region=region)

        if not (updates or session_events):
            return
        snap = self.archive.snapshot()
        if self.live:
            self.archive.export_all(self.out, lang=language(), snap=snap)
            if "session_ready" in session_events and self.saved:
                self.saved.save(self.out / _SESSION_FILE)
        for kind in session_events:
            message = (
                t("已恢复上次会话。", "Resumed the saved session.")
                if kind == "session_resumed"
                else t("会话已就绪。", "Session is ready.")
            )
            self.reporter.emit(kind, message, region=snap.region)
        if updates:
            if self.live or self.reporter.machine:
                self.reporter.emit("inventory_updated", _inventory_text(snap), events=updates, **_snapshot_summary(snap))

    def _activate(self, stream: str, event: dict[str, Any]) -> bool:
        if event["kind"] == "session_ready":
            self.saved = _SavedSession(
                self.decoder.protocol_version, event["conv"], event["token"],
                event["session_key"], event["region"], event["player_uid"],
            )
        elif self.saved and self.saved.identity == (event["conv"], event["token"]):
            event = {**event, "region": self.saved.region, "player_uid": self.saved.player_uid}
        else:
            return False
        if self.active_stream and self.active_stream != stream:
            self.retired_streams.add(self.active_stream)
        self.active_stream = stream
        result = self.archive.apply_event(event)
        if result["account_changed"]:
            self.decoded_inventory = False
        return True


def _replay(args: argparse.Namespace, reporter: _Reporter) -> int:
    if any(args.file.resolve() == (args.out / name).resolve() for name in _ARCHIVE_FILES):
        raise ValueError(t("抓包文件不能与导出文件使用相同路径。", "The capture path collides with an export file."))
    with _output_lock(args.out):
        run = _ArchiveRun(args, reporter, live=False)
        if args.session:
            saved = _SavedSession.load(args.session, run.decoder.protocol_version, args.region)
            if saved is None:
                raise ValueError(t("会话文件与当前协议版本或区域不符。", "The session file does not match the profile version or region."))
            run.saved = saved
            run.decoder.resume_sessions[saved.identity] = saved.session_key
        for pkt in iter_pcapng_udp(args.file):
            run.feed(pkt)
        if not run.decoded_inventory:
            reporter.emit(
                "warning",
                t("未解出任何库存数据。请使用包含登录握手的抓包。", "No inventory was decoded. Use a capture that includes the login handshake."),
                code="no_inventory",
            )
            return 1
        snap = run.archive.snapshot()
        run.archive.export_all(args.out, lang=language(), snap=snap)
        if not snap.complete:
            reporter.emit(
                "warning",
                t("回放缺少全量驱动盘同步。", "Replay did not contain a full drive disc sync."),
                code="partial_inventory",
            )
        reporter.emit("replay_finished", _inventory_text(snap), **_snapshot_summary(snap), udp_packets=run.decoder.stats["udp_packets"])
        return 0


def _live(args: argparse.Namespace, reporter: _Reporter) -> int:
    if os.name != "nt":
        raise RuntimeError(t("实时抓包需要 64 位 Windows。", "Live capture requires 64-bit Windows."))
    if not is_admin():
        raise PermissionError(t("请在管理员终端运行 live。", "Run live from an administrator terminal."))
    if args.record and any(args.record.resolve() == (args.out / name).resolve() for name in _ARCHIVE_FILES):
        raise ValueError(t("录制路径不能与导出文件相同。", "The recording path collides with an export file."))

    with _output_lock(args.out):
        run = _ArchiveRun(args, reporter, live=True)
        packets: Queue[UdpPacket] = Queue(maxsize=16384)
        overflow = Event()
        capture_failed = Event()

        def on_packet(packet: UdpPacket) -> None:
            try:
                packets.put_nowait(packet)
            except Full:
                overflow.set()

        def on_log(message: str) -> None:
            if message.startswith("warning:"):
                capture_failed.set()
            elif not reporter.machine:
                print(message, file=sys.stderr, flush=True)

        def process(packet: UdpPacket) -> None:
            if writer:
                writer.write_udp(packet)
            run.feed(packet)

        capture = PktMonRealtimeCapture(on_packet=on_packet, on_log=on_log)
        writer = None
        stop_requested = Event()
        previous_handler = signal.signal(signal.SIGINT, lambda *_: stop_requested.set())
        try:
            try:
                capture.start()
                if args.record:
                    writer = PcapngWriter(args.record, overwrite=False)
                reporter.emit(
                    "capture_started",
                    t("已开始监听。请启动或重新登录游戏，按 Ctrl+C 停止。",
                      "Capture started. Start the game or log in again. Press Ctrl+C to stop."),
                    resume_available=run.saved is not None,
                )
                while not (stop_requested.is_set() or overflow.is_set() or capture_failed.is_set()):
                    try:
                        packet = packets.get(timeout=0.25)
                    except Empty:
                        continue
                    process(packet)
            finally:
                capture.stop()

            if overflow.is_set():
                raise RuntimeError(t("抓包队列已满。请重新启动抓包并登录游戏。", "The capture queue filled. Restart capture and log in again."))
            if capture_failed.is_set():
                raise RuntimeError(t("Packet Monitor 已中止。请重新启动抓包。", "Packet Monitor stopped unexpectedly. Restart capture."))
            while not packets.empty():
                process(packets.get_nowait())
        finally:
            signal.signal(signal.SIGINT, previous_handler)
            if writer:
                writer.close()
        reporter.emit("capture_stopped", t("已停止监听。", "Capture stopped."))
        return 0


def _infer(args: argparse.Namespace, reporter: _Reporter) -> int:
    from .infer import infer_profile

    if args.out.exists() and any(args.out.iterdir()):
        raise ValueError(t("输出目录已存在且不为空。", "The output directory exists and is not empty."))
    profile = _profile_dir(args)
    seeds = json.loads((profile / "datamine.json").read_text(encoding="utf-8-sig")).get("xorSeeds", {})
    seeds.update(dict(args.seed))
    known: dict[tuple[int, int], tuple[int, str]] = {}
    for path in args.session:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        session = _SavedSession(**data)
        if not all(type(v) is int and v >= 0 for v in (session.conv, session.token, session.session_key)):
            raise ValueError(t("会话文件无效。", "Invalid session file."))
        known[session.identity] = (session.session_key, session.region)
    result = infer_profile(args.captures, args.baseline, args.out, version=args.game_version, seeds=seeds,
                           known_sessions=known)
    report = result.report
    verification = report["verification"]
    if reporter.machine:
        _json({"kind": "profile_inferred", "profile": str(args.out), **report})
        return 0
    counts = verification["counts"]
    print(t(
        f"已生成协议目录：{args.out}\n"
        f"回放核对：驱动盘 {counts['discs']} · 音擎 {counts['weapons']} · 代理人 {counts['agents']} · 材料 {counts['materials']}，"
        f"与基准一致的驱动盘 {verification['discs_matching_baseline']}，不一致 {verification['discs_differing_from_baseline']}",
        f"Wrote the profile to {args.out}\n"
        f"Replay check: {counts['discs']} discs · {counts['weapons']} W-Engines · {counts['agents']} agents · "
        f"{counts['materials']} materials; {verification['discs_matching_baseline']} discs match the baseline, "
        f"{verification['discs_differing_from_baseline']} differ",
    ))
    problems = {k: v for k, v in verification["consistency_problems"].items() if v}
    if problems:
        print(t(f"一致性问题：{problems}", f"Consistency problems: {problems}"), file=sys.stderr)
    for item in report["unresolved"]:
        print(t(f"未解出：{item}", f"Unresolved: {item}"), file=sys.stderr)
    print(t("证据明细见 inference.json。", "See inference.json for the evidence."))
    return 0


def _seed(args: argparse.Namespace, reporter: _Reporter) -> int:
    result = resolve_seeds(profile_dir=_profile_dir(args), online=args.online, game_dir=args.game_dir)
    if reporter.machine:
        _json({
            "source": result.source, "dispatch_version": result.dispatch_version,
            "seeds": result.seeds, "warnings": result.warnings,
        })
    else:
        for region, seed in result.seeds.items():
            print(f"{region}\t{seed}")
        for warning in result.warnings:
            print(warning, file=sys.stderr)
    return 0


def _summary(args: argparse.Namespace, reporter: _Reporter) -> int:
    snap = _read_snapshot(args.snapshot)
    if reporter.machine:
        _json(_snapshot_summary(snap))
    else:
        print(_inventory_text(snap))
    return 0


def _schema(_args: argparse.Namespace, _reporter: _Reporter) -> int:
    schema = Snapshot.model_json_schema(mode="serialization")
    _json({"$schema": "https://json-schema.org/draft/2020-12/schema", **schema})
    return 0


def _seed_arg(value: str) -> tuple[str, str]:
    region, sep, seed = value.partition("=")
    if not sep or not region.strip() or not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", seed):
        raise argparse.ArgumentTypeError(t("请输入 REGION=HEX，种子最多 16 个十六进制数位。", "Use REGION=HEX with at most 16 hexadecimal digits."))
    return region.strip(), seed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zzz-disc-archiver", description=t("本地归档《绝区零》驱动盘与库存。", "Archive your Zenless Zone Zero drive discs and inventory locally."),
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    lang_help = t("界面与 CSV 语言（默认跟随系统）", "UI and CSV language (defaults to the system language)")
    parser.add_argument("--lang", choices=("en", "zh"), help=lang_help)
    subs = parser.add_subparsers(dest="command", required=True)
    definitions = [
        ("live", _live, t("Windows 实时抓包与导出", "Capture and export live on Windows")),
        ("replay", _replay, t("离线回放 PCAPNG", "Replay a PCAPNG file offline")),
        ("seed", _seed, t("查看内置或在线推导的种子", "List bundled or online-derived seeds")),
        ("schema", _schema, t("输出快照的 JSON Schema", "Print the snapshot JSON Schema")),
        ("summary", _summary, t("查看快照统计", "Summarize a saved snapshot")),
        ("infer-profile", _infer, t("从新版本抓包和旧快照推断协议目录", "Infer a profile for a new game build from captures and an older snapshot")),
    ]
    sub = {}
    for name, handler, help_text in definitions:
        command = sub[name] = subs.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        command.set_defaults(handler=handler)
        command.add_argument("--lang", choices=("en", "zh"), default=argparse.SUPPRESS, help=lang_help)
        if name != "schema":
            command.add_argument("--json", action="store_true", help=t("输出可供程序读取的 JSON", "Emit machine-readable JSON"))
    for name in ("live", "replay", "seed", "infer-profile"):
        sub[name].add_argument("--profile", type=Path, metavar="DIR",
                               help=t("使用指定的协议目录（默认内置）", "Use this protocol profile directory (default: bundled)"))
    for name in ("live", "replay", "infer-profile"):
        sub[name].add_argument("--seed", action="append", type=_seed_arg, metavar="REGION=HEX", default=[],
                               help=t("添加或覆盖区域种子，可重复指定", "Add or override a region seed (repeatable)"))
    for name in ("live", "replay"):
        command = sub[name]
        command.add_argument("--out", "-o", type=Path, default=Path("outputs") / name,
                             help=t("导出目录（默认 %(default)s）", "Export directory (default: %(default)s)"))
        command.add_argument("--region", help=t("仅尝试指定的服务器区域", "Try only this server region"))
    infer = sub["infer-profile"]
    infer.add_argument("captures", type=Path, nargs="+", metavar="CAPTURE",
                       help=t("新版本的 PCAPNG 抓包，可多个", "PCAPNG captures from the new game build (one or more)"))
    infer.add_argument("--baseline", type=Path, required=True, metavar="SNAPSHOT",
                       help=t("更新前导出的同一账号 snapshot.json", "snapshot.json of the same account exported before the update"))
    infer.add_argument("--out", "-o", type=Path, required=True, metavar="DIR",
                       help=t("新协议目录（须不存在或为空）", "New profile directory (must be absent or empty)"))
    infer.add_argument("--game-version", required=True, metavar="VERSION",
                       help=t("写入 manifest 的游戏协议版本，如 3.5", "Game protocol version for the manifest, such as 3.5"))
    sub["live"].add_argument("--record", type=Path, metavar="FILE", help=t("录制到新的 PCAPNG 文件", "Record to a new PCAPNG file"))
    infer.add_argument("--session", type=Path, action="append", default=[], metavar="FILE",
                       help=t("续接会话的 last_session.json，可重复指定；与登录抓包同一会话时不需要",
                              "last_session.json for recordings that start after login (repeatable); "
                              "not needed when a login capture of the same session is included"))
    sub["replay"].add_argument("file", type=Path, metavar="FILE")
    sub["replay"].add_argument("--session", type=Path, metavar="FILE",
                               help=t("回放登录后才开始的录制时，使用这个 last_session.json 的会话密钥",
                                      "Session key from last_session.json for a recording that starts after login"))
    sub["seed"].add_argument("--online", action="store_true", help=t("从官方网关推导种子", "Derive seeds from official gateways"))
    sub["seed"].add_argument("--game-dir", type=Path, metavar="DIR",
                             help=t("在线推导用的游戏安装目录，可自动探测", "Game directory for online derivation (auto-detected if omitted)"))
    sub["summary"].add_argument("snapshot", type=Path, metavar="SNAPSHOT")
    return parser


def _elevate(argv: list[str]) -> None:
    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    shell_execute.restype = ctypes.c_void_p
    # The elevated process must unpack its own files after the current one exits.
    reset_var = "PYINSTALLER_RESET_ENVIRONMENT"
    previous = os.environ.get(reset_var)
    try:
        os.environ[reset_var] = "1"
        result = shell_execute(None, "runas", sys.executable, subprocess.list2cmdline(argv), str(Path.cwd()), 1)
    finally:
        if previous is None:
            os.environ.pop(reset_var, None)
        else:
            os.environ[reset_var] = previous
    if (result or 0) <= 32:
        raise PermissionError(t("未能启动管理员进程，请允许 UAC 提权。", "Could not start an administrator process. Accept the UAC prompt."))


def _language_arg(argv: list[str]) -> str | None:
    selected = None
    for index, arg in enumerate(argv):
        if arg == "--":
            break
        value = arg.partition("=")[2] if arg.startswith("--lang=") else None
        if arg == "--lang" and index + 1 < len(argv):
            value = argv[index + 1]
        if value in ("en", "zh"):
            selected = value
    return selected


def main(argv: list[str] | None = None) -> int:
    actual = list(sys.argv[1:] if argv is None else argv)
    frozen = bool(getattr(sys, "frozen", False))
    if argv is None:
        for stream in (sys.stdout, sys.stderr):
            if not stream.isatty() and hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    set_language(_language_arg(actual))
    parser = _parser()
    if not actual:
        if not frozen:
            parser.print_help()
            return 0
        actual = ["live"]
    args = parser.parse_args(actual)
    reporter = _Reporter(getattr(args, "json", False))
    try:
        if args.command == "live" and frozen and os.name == "nt" and not reporter.machine and not is_admin():
            _elevate(actual)
            return 0
        return args.handler(args, reporter)
    except (OSError, ValueError, RuntimeError) as exc:
        message = str(exc)
        reporter.emit("error", message, code="command_failed")
        return 1
