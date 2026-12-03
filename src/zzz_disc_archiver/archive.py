"""Maintain a per-account inventory from decoder events and export it locally."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import struct
import threading
import time
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal

from .models import (
    SCHEMA_VERSION, AgentItem, AgentPotential, DiscItem, DiscSetInfo, Snapshot, StatDetail, TeamPanelMember, WeaponItem,
)
from .paths import ASSETS_DIR

_Rarity = Literal["S", "A", "B", "UNKNOWN"]
_RARITIES: dict[int, _Rarity] = {4: "S", 3: "A", 2: "B"}
_FULL_SYNC_KEYS = {
    "discs_full": "discs",
    "agents_full": "agents",
    "weapons_full": "weapons",
    "materials_full": "materials",
    "team_panel": "team_panel",
}
_DELTA_KINDS = {"discs_delta", "agents_delta", "weapons_delta", "materials_delta"}
# Server skill type -> stable snapshot key.
SKILL_NAMES: dict[int, str] = {0: "basic", 1: "special", 2: "dodge", 3: "chain", 5: "core", 6: "assist"}
SKILL_TYPES: dict[str, int] = {name: skill_type for skill_type, name in SKILL_NAMES.items()}


def skill_name(skill_type: int) -> str:
    return SKILL_NAMES.get(skill_type, f"type_{skill_type}")


def skill_type(name: str) -> int | None:
    if name in SKILL_TYPES:
        return SKILL_TYPES[name]
    prefix, _, number = name.partition("_")
    return int(number) if prefix == "type" and number.isdecimal() else None
_CSV_HEADERS = {
    "en": (
        "uid", "Set", "Slot", "Rarity", "Level", "Locked", "Discarded", "NEW",
        "Main stat", "Main value", "Substat 1", "Substat 2", "Substat 3",
        "Substat 4", "Equipped agent ID",
    ),
    "zh": (
        "uid", "套装", "盘位", "品质", "等级", "锁定", "弃置", "NEW",
        "主词条", "主数值", "副词条1", "副词条2", "副词条3", "副词条4", "穿戴角色ID",
    ),
}


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Write and flush a sibling temporary file before replacing the destination."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding=encoding, newline="", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        _replace_export(tmp_path, path)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _replace_export(source: Path, destination: Path) -> None:
    # Windows readers can briefly block replacement if they opened the export without delete sharing.
    retries = (0.01, 0.02, 0.04, 0.08, 0.16) if os.name == "nt" else ()
    for delay in retries:
        try:
            os.replace(source, destination)
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in (5, 32, 33):
                raise
            time.sleep(delay)
        else:
            return
    os.replace(source, destination)


def _f32(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _calc_main_raw(base: int, rate: int) -> int:
    # Match the game's single-precision arithmetic and integer truncation.
    bf = _f32(float(base))
    rf = _f32(float(rate))
    extra = _f32(_f32(bf * rf) / _f32(10000.0))
    return math.trunc(_f32(bf + extra))


class GameCatalog:
    """Resolve template IDs and calculate disc stats from bundled game data."""

    def __init__(self, assets_dir: Path = ASSETS_DIR) -> None:
        raw_sets = json.loads((assets_dir / "disc_sets.json").read_text(encoding="utf-8"))
        self.sets = [DiscSetInfo.model_validate(entry) for entry in raw_sets]
        self.sets_by_id = {entry.id: entry for entry in self.sets}
        self.stat_map = {
            int(pid): meta for pid, meta in json.loads(
                (assets_dir / "stat_map.json").read_text(encoding="utf-8")
            ).items()
        }
        raw_catalog = json.loads((assets_dir / "catalog.json").read_text(encoding="utf-8"))
        self.equipment = {
            int(template_id): meta for template_id, meta in raw_catalog["equipment"].items()
        }
        self.level_rates = {
            (int(rarity), int(level)): int(rate)
            for rarity, levels in raw_catalog["level_rates"].items()
            for level, rate in levels.items()
        }

    def decode_template(self, template_id: int) -> tuple[int, str, str, str, int, int, _Rarity]:
        """Return set ID, key, both names, slot, rarity code and rarity."""
        entry = self.equipment.get(template_id)
        if entry is None:
            set_id = (template_id // 100) * 100
            slot = template_id % 10
            rarity_code = (template_id // 10) % 10
        else:
            set_id = int(entry["set_id"])
            slot = int(entry["slot"])
            rarity_code = int(entry["rarity"])

        set_info = self.sets_by_id.get(set_id)
        if set_info is None:
            key, name_zh, name_en = f"set-{set_id}", f"未知套装（{set_id}）", f"Unknown set ({set_id})"
        else:
            key, name_zh, name_en = set_info.slug, set_info.name, set_info.name_en
        return set_id, key, name_zh, name_en, slot, rarity_code, _RARITIES.get(rarity_code, "UNKNOWN")

    def decode_stat(
        self, raw: dict[str, int], *, is_main: bool, rarity_code: int, level: int,
    ) -> StatDetail:
        pid = int(raw.get("property_id", 0))
        base = int(raw.get("base_value", 0))
        add = int(raw.get("add_value", 1))
        meta = self.stat_map.get(pid)
        if meta is None:
            key, name_zh, name_en = "unknown", f"属性（{pid}）", f"Stat ({pid})"
            is_percent = False
        else:
            key, name_zh, name_en = meta["key"], meta["name"], meta["name_en"]
            is_percent = bool(meta["is_percent"])

        if is_main:
            rate = self.level_rates.get((rarity_code, level))
            raw_value = (
                _calc_main_raw(base, rate) if rate is not None
                else round(base * (1.0 + 3.0 * level / 15.0))
            )
            rolls = 0
        else:
            raw_value = base * max(1, add)
            rolls = max(0, add - 1)

        return StatDetail(
            property_id=pid,
            key=key,
            name_zh=name_zh,
            name_en=name_en,
            value=round(raw_value / 100, 2) if is_percent else float(raw_value),
            is_percent=is_percent,
            base_value=base,
            add_value=add,
            rolls=rolls,
        )


class LiveDiscArchive:
    """Track the active account and apply full and incremental inventory events."""

    def __init__(
        self, catalog: GameCatalog | None = None, protocol_version: str = "3.4",
    ) -> None:
        self.catalog = catalog or GameCatalog()
        self.protocol_version = protocol_version
        self._lock = threading.RLock()
        self._session_stream = ""
        self.player_uid = ""
        self.region = ""
        self.discs: dict[str, DiscItem] = {}
        self.weapons: dict[str, WeaponItem] = {}
        self.agents: dict[int, AgentItem] = {}
        self.materials: dict[str, int] = {}
        self.team_panels: list[TeamPanelMember] = []
        self.last_full_sync: dict[str, str] = {}
        self.complete = False
        self.updated_at = datetime.now().astimezone()
        # Bumped on every state change; lets callers cache derived views. Not persisted.
        self.version = 0

    @property
    def lock(self) -> threading.RLock:
        """Hold this to read several attributes consistently while events are being applied."""
        return self._lock

    def get_disc(self, uid: str) -> DiscItem | None:
        """Thread-safe copy of one disc, or ``None`` if it is not (or no longer) in the inventory."""
        with self._lock:
            disc = self.discs.get(str(uid))
            return disc.model_copy(deep=True) if disc is not None else None

    def reset(self, player_uid: str = "", region: str = "") -> None:
        """Clear inventory and full-sync history when the account changes."""
        with self._lock:
            self.version += 1
            self._session_stream = ""
            self.player_uid = player_uid
            self.region = region
            self.discs.clear()
            self.weapons.clear()
            self.agents.clear()
            self.materials.clear()
            self.team_panels = []
            self.last_full_sync.clear()
            self.complete = False
            self.updated_at = datetime.now().astimezone()

    def load_snapshot_file(self, path: Path) -> Snapshot:
        """Restore an archive, including whether a full disc list was ever observed."""
        snap = Snapshot.model_validate_json(path.read_text(encoding="utf-8-sig"))
        if "schema_version" not in snap.model_fields_set or snap.schema_version != SCHEMA_VERSION:
            raise ValueError(f"unsupported snapshot schema version {snap.schema_version!r}")
        return self.load_snapshot(snap)

    def load_snapshot(self, snap: Snapshot) -> Snapshot:
        """Restore an archive from an in-memory snapshot (for example one converted from another format)."""
        with self._lock:
            self._session_stream = ""
            self.player_uid = snap.player_uid
            self.region = snap.region
            self.discs = {disc.uid: disc.model_copy(deep=True) for disc in snap.discs}
            self.weapons = {weapon.uid: weapon.model_copy() for weapon in snap.weapons}
            self.agents = {agent.id: agent.model_copy(deep=True) for agent in snap.agents}
            self.materials = dict(snap.materials)
            self.team_panels = [member.model_copy(deep=True) for member in snap.team_panels]
            self.last_full_sync = dict(snap.last_full_sync)
            self.complete = snap.complete
            self.updated_at = snap.updated_at
            self.version += 1
        return snap

    def apply_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Apply a decoder event and return a summary of the resulting state change."""
        kind = event.get("kind")
        stream = str(event.get("flow_id") or "").rsplit("/", 1)[-1]
        with self._lock:
            if kind in ("session_ready", "session_resumed"):
                self.version += 1
                return self._activate_session(event, stream)
            if kind not in _FULL_SYNC_KEYS and kind not in _DELTA_KINDS:
                return {"kind": "noop"}
            if stream and self._session_stream and stream != self._session_stream:
                return {"kind": "noop"}

            self.version += 1
            now = datetime.now().astimezone()
            now_iso = now.isoformat(timespec="seconds")
            result = self._apply_inventory_event(kind, event, now_iso)
            self.updated_at = now
            if kind in _FULL_SYNC_KEYS:
                self.last_full_sync[_FULL_SYNC_KEYS[kind]] = now_iso
            return result

    def _activate_session(self, event: dict[str, Any], stream: str) -> dict[str, Any]:
        uid = str(event.get("player_uid") or "")
        region = str(event.get("region") or "")
        same_account = bool(uid and region and uid == self.player_uid and region == self.region)
        identity_conflicts = bool(
            (uid and self.player_uid and uid != self.player_uid)
            or (region and self.region and region != self.region)
        )
        same_stream = bool(stream and stream == self._session_stream and not identity_conflicts)
        has_archive = any((
            self._session_stream, self.player_uid, self.region, self.complete, self.last_full_sync,
            self.discs, self.weapons, self.agents, self.materials,
        ))
        # The saved identity and the incoming identity must agree across connections.
        account_changed = has_archive and not (same_account or same_stream)
        if account_changed:
            self.reset(uid, region)
        self._session_stream = stream
        self.player_uid = uid or self.player_uid
        self.region = region or self.region
        self.updated_at = datetime.now().astimezone()
        return {"kind": event["kind"], "account_changed": account_changed}

    def _apply_inventory_event(self, kind: str, event: dict[str, Any], now_iso: str) -> dict[str, Any]:
        if kind == "team_panel":
            self.team_panels = [
                TeamPanelMember(agent_id=int(m["agent_id"]), stats={str(k): int(v) for k, v in m["stats"].items()})
                for m in event.get("members", [])
            ]
            return {"kind": kind, "members": [m.agent_id for m in self.team_panels]}

        if kind == "discs_full":
            items = {}
            for raw in event.get("discs", []):
                disc = self._build_disc(raw, now_iso)
                if disc is not None:
                    previous = self.discs.get(disc.uid)
                    if previous is not None:
                        disc.first_seen_at = previous.first_seen_at
                    items[disc.uid] = disc
            self.discs = items
            self._apply_equip_index()
            self.complete = True
            return {"kind": "full", "total": len(self.discs), "added": [], "upgraded": [],
                    "deleted": [], "status_changed": []}

        if kind == "discs_delta":
            return self._apply_disc_delta(event, now_iso)

        if kind in ("agents_full", "agents_delta"):
            agents = {}
            for raw in event.get("agents", []):
                agent = self._build_agent(raw)
                if agent is not None:
                    agents[agent.id] = agent
            if kind == "agents_full":
                self.agents = agents
                result = {"kind": "agents", "agents": len(self.agents)}
            else:
                self.agents.update(agents)
                result = {"kind": kind, "agent_ids": list(agents)}
            self._apply_equip_index()
            return result

        if kind in ("weapons_full", "weapons_delta"):
            raw_weapons = event.get("weapons" if kind == "weapons_full" else "upserts", [])
            weapons = {}
            for raw in raw_weapons:
                weapon = self._build_weapon(raw)
                if weapon is not None:
                    weapons[weapon.uid] = weapon
            if kind == "weapons_full":
                self.weapons = weapons
                result = {"kind": kind, "weapons": len(self.weapons)}
            else:
                self.weapons.update(weapons)
                deleted = sum(
                    self.weapons.pop(str(uid), None) is not None
                    for uid in event.get("deleted_uids", [])
                )
                result = {"kind": kind, "upserted": len(weapons), "deleted": deleted}
            self._apply_equip_index()
            return result

        materials = {str(key): int(count) for key, count in event.get("materials", {}).items()}
        if kind == "materials_full":
            self.materials = materials
            return {"kind": kind, "materials": len(materials)}
        changed = {key: count for key, count in materials.items() if self.materials.get(key) != count}
        self.materials.update(changed)
        return {"kind": kind, "changed": changed}

    def _apply_disc_delta(self, event: dict[str, Any], now_iso: str) -> dict[str, Any]:
        items = [self._build_disc(raw, now_iso) for raw in event.get("upserts", [])]
        added = []
        upgraded = []
        status_changed = []
        for disc in items:
            if disc is None:
                continue
            previous = self.discs.get(disc.uid)
            if previous is None:
                disc.first_seen_at = now_iso
                added.append(disc)
            else:
                disc.first_seen_at = previous.first_seen_at
                if disc.level != previous.level or disc.sub_stats != previous.sub_stats:
                    upgraded.append(disc)
                elif (disc.locked != previous.locked or disc.discarded != previous.discarded
                      or disc.is_new != previous.is_new):
                    status_changed.append(disc)
            self.discs[disc.uid] = disc

        deleted = []
        for uid in map(str, event.get("deleted_uids", [])):
            if self.discs.pop(uid, None) is not None:
                deleted.append(uid)

        self._apply_equip_index()
        return {
            "kind": "delta",
            "total": len(self.discs),
            "added": added,
            "upgraded": upgraded,
            "status_changed": status_changed,
            "deleted": deleted,
        }

    @staticmethod
    def _build_agent(raw: dict[str, Any]) -> AgentItem | None:
        agent_id = int(raw["id"])
        if agent_id <= 0:
            return None
        weapon_uid = raw.get("weapon_uid")
        return AgentItem(
            id=agent_id,
            level=int(raw.get("level", 1)),
            promotion=int(raw.get("promotion", 0)),
            mindscape=int(raw.get("mindscape", 0)),
            weapon_uid=str(weapon_uid) if weapon_uid else None,
            equips={str(eq["slot"]): str(eq["uid"]) for eq in raw.get("equips", [])},
            skills={skill_name(int(sk["type"])): int(sk["level"]) for sk in raw.get("skills", [])},
            potential=_potential(agent_id, raw),
        )

    def _build_disc(self, raw: dict[str, Any], now_iso: str) -> DiscItem | None:
        template_id = int(raw["id"])
        level = int(raw.get("level", 0))
        set_id, set_key, name_zh, name_en, slot, rarity_code, rarity = self.catalog.decode_template(template_id)
        if not 1 <= slot <= 6 or not 0 <= level <= 15:
            return None
        main_stat = self.catalog.decode_stat(
            raw["main_stat"], is_main=True, rarity_code=rarity_code, level=level,
        )
        sub_stats = [
            self.catalog.decode_stat(stat, is_main=False, rarity_code=rarity_code, level=level)
            for stat in raw.get("sub_stats", [])
        ]
        return DiscItem(
            uid=str(raw["uid"]),
            template_id=template_id,
            set_id=set_id,
            set_key=set_key,
            set_name_zh=name_zh,
            set_name_en=name_en,
            slot=slot,
            rarity=rarity,
            rarity_code=rarity_code,
            level=level,
            exp=int(raw.get("exp", 0)),
            break_level=int(raw.get("break_level", 0)),
            main_stat=main_stat,
            sub_stats=sub_stats,
            locked=bool(raw.get("locked", False)),
            discarded=bool(raw.get("discarded", False)),
            is_new=bool(raw.get("is_new", False)),
            updated_at=now_iso,
        )

    @staticmethod
    def _build_weapon(raw: dict[str, Any]) -> WeaponItem | None:
        uid = str(raw.get("uid", ""))
        template_id = int(raw.get("id", 0))
        if not uid or template_id <= 0:
            return None
        return WeaponItem(
            uid=uid,
            template_id=template_id,
            level=int(raw.get("level", 0)),
            phase=int(raw.get("phase", 1)),
            modification=int(raw.get("modification", 0)),
            exp=int(raw.get("exp", 0)),
            locked=bool(raw.get("locked", False)),
            is_new=bool(raw.get("is_new", False)),
        )

    def _apply_equip_index(self) -> None:
        disc_to_agent = {uid: agent.id for agent in self.agents.values() for uid in agent.equips.values()}
        weapon_to_agent = {agent.weapon_uid: agent.id for agent in self.agents.values() if agent.weapon_uid}
        for uid, disc in self.discs.items():
            disc.equipped_agent_id = disc_to_agent.get(uid)
        for uid, weapon in self.weapons.items():
            weapon.equipped_agent_id = weapon_to_agent.get(uid)

    def snapshot(self) -> Snapshot:
        with self._lock:
            discs = sorted(
                self.discs.values(),
                key=lambda disc: (-disc.level, -disc.rarity_code, _uid_sort_key(disc.uid)),
            )
            weapons = sorted(
                self.weapons.values(),
                key=lambda weapon: (-weapon.level, _uid_sort_key(weapon.uid)),
            )
            agents = sorted(self.agents.values(), key=lambda agent: (-agent.level, agent.id))
            return Snapshot(
                protocol_version=self.protocol_version,
                region=self.region,
                player_uid=self.player_uid,
                updated_at=self.updated_at,
                last_full_sync=dict(self.last_full_sync),
                complete=self.complete,
                total_discs=len(discs),
                s_rank_count=sum(disc.rarity == "S" for disc in discs),
                lv15_count=sum(disc.rarity == "S" and disc.level == 15 for disc in discs),
                locked_count=sum(disc.locked for disc in discs),
                discarded_count=sum(disc.discarded for disc in discs),
                agents_count=len(agents),
                weapons_count=len(weapons),
                materials_count=len(self.materials),
                discs=[disc.model_copy(deep=True) for disc in discs],
                weapons=[weapon.model_copy() for weapon in weapons],
                agents=[agent.model_copy(deep=True) for agent in agents],
                materials=dict(self.materials),
                team_panels=[member.model_copy(deep=True) for member in self.team_panels],
            )

    def export_all(
        self, out_dir: Path, *, lang: str = "en", snap: Snapshot | None = None,
    ) -> dict[str, Path]:
        """Export the snapshot and a localized drive disc CSV."""
        with self._lock:
            if snap is None:
                snap = self.snapshot()
            paths = {
                "snapshot_json": out_dir / "snapshot.json",
                "csv": out_dir / "discs.csv",
            }
            csv_text = _csv_text(snap, lang)
            snapshot_text = snap.model_dump_json(indent=2) + "\n"
            atomic_write_text(paths["csv"], csv_text, encoding="utf-8-sig")
            atomic_write_text(paths["snapshot_json"], snapshot_text)
            return paths


def _potential(agent_id: int, raw: dict[str, Any]) -> AgentPotential | None:
    potential_id = int(raw.get("potential_id") or 0)
    if potential_id <= 0:
        return None
    stage = potential_id - agent_id * 100
    return AgentPotential(
        id=potential_id,
        level=stage + 1 if 0 <= stage < 100 else None,
        active=bool(raw.get("potential_active")),
    )


def _uid_sort_key(uid: str) -> int:
    return -int(uid) if uid.isascii() and uid.isdecimal() else 0


def _csv_text(snap: Snapshot, lang: str) -> str:
    locale = lang.lower().split("-", 1)[0]
    if locale not in _CSV_HEADERS:
        raise ValueError(f"unsupported CSV language {lang!r}")
    chinese = locale == "zh"
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(_CSV_HEADERS[locale])
    for disc in snap.discs:
        main = disc.main_stat
        subs = []
        for stat in disc.sub_stats[:4]:
            name = stat.name_zh if chinese else stat.name_en
            upgrades = f"+{stat.rolls}" if stat.rolls else ""
            subs.append(f"{name}{upgrades}:{_stat_value_text(stat)}")
        subs.extend([""] * (4 - len(subs)))
        writer.writerow([
            disc.uid, disc.set_name_zh if chinese else disc.set_name_en,
            disc.slot, disc.rarity, disc.level, int(disc.locked),
            int(disc.discarded), int(disc.is_new), main.name_zh if chinese else main.name_en,
            _stat_value_text(main), *subs, disc.equipped_agent_id or "",
        ])
    return buffer.getvalue()


def _stat_value_text(stat: StatDetail) -> str:
    value = f"{stat.value:.2f}".rstrip("0").rstrip(".")
    return f"{value}%" if stat.is_percent else value
