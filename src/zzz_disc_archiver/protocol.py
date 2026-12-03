"""KCP reassembly, session-key recovery and message decoding.

Pipeline per UDP datagram (port 20501):

1. KCP segments are reassembled per ``(conv, token)`` and direction. Duplicates from
   several adapters (e.g. physical NIC + VPN TUN) are merged, which also fills gaps.
2. The login response (``PlayerGetTokenScRsp``) is XOR'd with the *initial* key stream
   of each known region seed. The region whose stream yields an RSA-decryptable
   ``server_key`` is the player's region.
3. Session key = ``server_key XOR client_random_key(t)`` for a client timestamp ``t``
   near the login time; candidates are validated against the protobuf schema.
4. Relevant messages (full disc/agent/W-Engine/material lists and the
   ``PlayerSyncNotify`` deltas) are decoded into plain dict events.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import struct
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import client_random_key, load_rsa_private_key, rsa_decrypt_block, xor_bytes, xor_pad
from .paths import ASSETS_DIR, DEFAULT_PROFILE, PROFILES_DIR
from .wire import Field, decode_schema, field_bool, field_int, field_ints, field_messages, parse_fields

_ZZZ_MAGIC = b"\x01\x23\x45\x67"

# KCP gap recovery. During the login burst the server's retransmissions can arrive after
# 150-200+ later segments (< 0.4 s). "Stalled for N seconds" is the main criterion; the
# sequence distance is only a fallback far beyond the KCP send window.
_KCP_GAP_MAX_LEAD = 2048
_KCP_GAP_STALL_S = 2.5


class ProtocolError(ValueError):
    pass


@dataclass
class _Segment:
    frag: int
    data: bytes


@dataclass
class _KcpStream:
    next_sn: int | None = 0
    pending: dict[int, _Segment] = field(default_factory=dict)
    ready: deque[_Segment] = field(default_factory=deque)
    stall_since: float | None = None
    gaps_recovered: int = 0
    segments_skipped: int = 0
    # cmd ids of incomplete messages dropped by gap recovery (when the plaintext header survived)
    skipped_cmds: list[int] = field(default_factory=list)

    def push(self, sn: int, frag: int, data: bytes, timestamp: float = 0.0) -> list[bytes]:
        # Resume at the first message boundary, including fragmented messages.
        if self.next_sn is None:
            if not data.startswith(_ZZZ_MAGIC):
                return []
            self.next_sn = sn

        distance = (sn - self.next_sn) & 0xFFFFFFFF
        if distance >= 0x80000000:
            return []  # duplicate / copy from another adapter / stale retransmission
        if distance > 65535:
            return []
        if sn not in self.pending:
            self.pending[sn] = _Segment(frag, data)

        # if a segment is lost for good, skip to the next message boundary
        if self.next_sn not in self.pending and self.pending:
            if self.stall_since is None:
                self.stall_since = timestamp
            max_dist = max((k - self.next_sn) & 0xFFFFFFFF for k in self.pending)
            stalled_s = (timestamp - self.stall_since) if (timestamp and self.stall_since) else 0.0
            if max_dist >= _KCP_GAP_MAX_LEAD or (stalled_s >= _KCP_GAP_STALL_S and len(self.pending) >= 2):
                self._recover_gap()

        result: list[bytes] = []
        while self.next_sn in self.pending:
            self.stall_since = None
            self.ready.append(self.pending.pop(self.next_sn))
            self.next_sn = (self.next_sn + 1) & 0xFFFFFFFF
            result.extend(self._drain_ready())
        return result

    def _recover_gap(self) -> None:
        assert self.next_sn is not None
        ordered = sorted(self.pending.keys(), key=lambda k: (k - self.next_sn) & 0xFFFFFFFF)
        target_sn: int | None = None
        for k in ordered:
            if self.pending[k].data[:4] == _ZZZ_MAGIC:
                target_sn = k
                break
        if target_sn is None:
            if len(self.pending) > 1024:
                self.pending.clear()
                self.ready.clear()
                self.next_sn = None
                self.stall_since = None
            return
        head = self.ready[0].data if self.ready else None
        if head is not None and len(head) >= 6 and head[:4] == _ZZZ_MAGIC:
            self.skipped_cmds.append(struct.unpack_from(">H", head, 4)[0])
        t_dist = (target_sn - self.next_sn) & 0xFFFFFFFF
        dropped = len(self.ready)
        for k in ordered:
            if ((k - self.next_sn) & 0xFFFFFFFF) < t_dist:
                self.pending.pop(k, None)
                dropped += 1
        self.ready.clear()
        self.next_sn = target_sn
        self.stall_since = None
        self.gaps_recovered += 1
        self.segments_skipped += dropped

    def _drain_ready(self) -> list[bytes]:
        result: list[bytes] = []
        while self.ready:
            count = self.ready[0].frag + 1
            if len(self.ready) < count:
                break
            parts = list(self.ready)[:count]
            if any(part.frag != count - 1 - i for i, part in enumerate(parts)):
                self.ready.popleft()
                continue
            result.append(b"".join(self.ready.popleft().data for _ in range(count)))
        return result


@dataclass
class _Candidate:
    key: int
    pad: bytes
    pending: list[tuple[int, bytes]]


@dataclass
class _Session:
    streams: dict[str, _KcpStream] = field(
        default_factory=lambda: {"incoming": _KcpStream(), "outgoing": _KcpStream()}
    )
    server_key: int | None = None
    login_timestamp: int | None = None
    pad: bytes | None = None
    candidates: list[_Candidate] = field(default_factory=list)
    buffered_relevant: list[tuple[int, bytes]] = field(default_factory=list)
    warned_missing: bool = False
    player_uid: str = ""
    region: str = ""


def extract_server_key(data: bytes, rsa_key: tuple[int, int, int]) -> int:
    """Find the RSA-encrypted server key in a login response without a message schema."""
    for item in parse_fields(data):
        if item.wire != 2 or not isinstance(item.value, bytes):
            continue
        try:
            cipher = base64.b64decode(item.value, validate=True)
            if len(cipher) != rsa_key[2]:
                continue
            plain = rsa_decrypt_block(cipher, rsa_key)
            if len(plain) == 8:
                return int.from_bytes(plain, "little")
        except (ValueError, binascii.Error):
            continue
    raise ProtocolError("no decryptable server key in login response")


def parse_seed(value: str | int) -> int:
    if isinstance(value, int):
        return value
    v = value.strip().lower()
    return int(v[2:] if v.startswith("0x") else v, 16)


class ZzzProtocolDecoder:
    """Streaming decoder. Feed UDP payloads with :meth:`feed_udp`; returns event dicts.

    Event kinds: ``login_detected``, ``session_ready``, ``session_resumed``, ``warning``,
    ``discs_full``, ``discs_delta``, ``agents_full``, ``agents_delta``, ``weapons_full``,
    ``weapons_delta``, ``materials_full``, ``materials_delta``.
    """

    def __init__(
        self,
        profile_dir: Path = PROFILES_DIR / DEFAULT_PROFILE,
        seeds: dict[str, int | str] | None = None,
        region: str | None = None,
        seed_window: int = 12,
        resume_sessions: dict[tuple[int, int], int] | None = None,
        on_message: Callable[[float, int, int, bool], None] | None = None,
    ) -> None:
        """
        seeds: extra or overriding ``{region: seed}``; merged over the profile's ``xorSeeds``.
        region: restrict detection to one region name (default: try every known seed).
        resume_sessions: ``{(conv, token): session_key}`` from a previous run, so a restarted
            capture can continue an existing game session without re-login.
        on_message: optional diagnostics hook called for every message of an established
            session as ``(timestamp, cmd_id, body_len, relevant)``; exceptions are ignored.
        """
        self.on_message = on_message
        self.profile_dir = Path(profile_dir)
        self.datamine = json.loads((self.profile_dir / "datamine.json").read_text(encoding="utf-8-sig"))
        entries = json.loads((self.profile_dir / "nap.json").read_text(encoding="utf-8-sig"))
        manifest = json.loads((self.profile_dir / "manifest.json").read_text(encoding="utf-8-sig"))
        self.protocol_version: str = str(manifest.get("version", "unknown"))

        self.cmd_token = int(self.datamine["cmdPlayerGetTokenScRsp"])
        self.cmd_discs = int(self.datamine["cmdGetEquipDataScRsp"])
        self.cmd_weapons = int(self.datamine.get("cmdGetWeaponDataScRsp", 0))
        self.cmd_agents = int(self.datamine.get("cmdGetAvatarDataScRsp", 0))
        self.cmd_items = int(self.datamine.get("cmdGetItemDataScRsp", 0))
        self.cmd_sync = int(self.datamine.get("cmdPlayerSyncNotify", 0))
        self.cmd_team = int(self.datamine.get("cmdTeamPanelScRsp", 0))

        self.schemas_by_name: dict[str, dict] = {
            e["name"]: e for e in entries if isinstance(e, dict) and e.get("name")
        }
        self.schemas_by_cmd: dict[int, dict] = {
            int(e["cmd_id"]): e for e in entries if isinstance(e, dict) and e.get("cmd_id") is not None
        }

        # Older profiles without PlayerSyncNotify: discover every message that embeds disc info.
        # Disabled when cmd_sync is known, so temporary trial/support discs never leak in.
        self.incremental_disc_paths: dict[int, list[list[int]]] = {}
        if self.cmd_sync <= 0:
            self._discover_disc_sync_topology()

        all_seeds: dict[str, int] = {
            str(k): parse_seed(v) for k, v in (self.datamine.get("xorSeeds") or {}).items()
        }
        for k, v in (seeds or {}).items():
            all_seeds[str(k)] = parse_seed(v)
        if region:
            if region not in all_seeds:
                raise ProtocolError(f"no initial seed for region {region!r}; known: {sorted(all_seeds)}")
            all_seeds = {region: all_seeds[region]}
        if not all_seeds:
            raise ProtocolError("no initial XOR seeds configured")
        self.seeds = all_seeds
        self._initial_pads: list[tuple[str, bytes]] = [
            (name, xor_pad(seed, session=False)) for name, seed in all_seeds.items()
        ]

        self.seed_window = seed_window
        self.resume_sessions: dict[tuple[int, int], int] = dict(resume_sessions or {})
        self._rsa_key = load_rsa_private_key(ASSETS_DIR / "client_key.xml")

        # sessions keyed by (conv, token): copies seen on several adapters merge into one stream
        self.sessions: dict[tuple[int, int], _Session] = {}

        self.stats: dict[str, int] = {
            "udp_packets": 0,
            "kcp_messages": 0,
            "full_disc_snapshots": 0,
            "full_weapon_snapshots": 0,
            "full_material_snapshots": 0,
            "agent_snapshots": 0,
            "incremental_sync_events": 0,
            "kcp_gaps_skipped": 0,
        }

    # ------------------------------------------------------------------ setup helpers

    def _discover_disc_sync_topology(self) -> None:
        equip_schema = self.schemas_by_cmd.get(self.cmd_discs)
        if not equip_schema:
            return
        path = self.datamine["equipData"]["discs"]
        path = path if isinstance(path, list) else [path]
        disc_type_name = ""
        for number in path:
            field = next((f for f in equip_schema.get("fields", []) or [] if f.get("number") == int(number)), None)
            if field is None:
                return
            disc_type_name = str(field.get("type", ""))
            equip_schema = self.schemas_by_name.get(disc_type_name, {})
        if not disc_type_name:
            return

        paths_by_type: dict[str, list[list[int]]] = {disc_type_name: [[]]}
        for _ in range(3):
            changed = False
            for name, schema in self.schemas_by_name.items():
                for f in schema.get("fields", []) or []:
                    ft = f.get("type")
                    fnum = int(f["number"])
                    if ft in paths_by_type:
                        for sub_p in paths_by_type[ft]:
                            new_p = [fnum] + sub_p
                            cur = paths_by_type.setdefault(name, [])
                            if new_p not in cur:
                                cur.append(new_p)
                                changed = True
            if not changed:
                break

        for cmd_id, schema in self.schemas_by_cmd.items():
            if cmd_id in (self.cmd_discs, self.cmd_sync):
                continue
            if schema["name"] in paths_by_type:
                self.incremental_disc_paths[cmd_id] = paths_by_type[schema["name"]]

    def _is_relevant_cmd(self, cmd: int) -> bool:
        return (
            cmd in (self.cmd_discs, self.cmd_agents)
            or (self.cmd_weapons > 0 and cmd == self.cmd_weapons)
            or (self.cmd_items > 0 and cmd == self.cmd_items)
            or (self.cmd_sync > 0 and cmd == self.cmd_sync)
            or (self.cmd_team > 0 and cmd == self.cmd_team)
            or cmd in self.incremental_disc_paths
        )

    def _relevant_cmd_label(self, cmd: int) -> str:
        labels = {
            self.cmd_discs: "full disc list",
            self.cmd_agents: "full agent list",
            self.cmd_weapons: "full W-Engine list",
            self.cmd_items: "full item list",
            self.cmd_sync: "live sync notify",
            self.cmd_team: "team stat panel",
        }
        labels.pop(0, None)
        return labels.get(cmd, "")

    # ------------------------------------------------------------------ input

    def feed_udp(self, payload: bytes, timestamp: float, direction: str, flow_id: str) -> list[dict[str, Any]]:
        """Feed one UDP payload. ``direction`` is ``"incoming"`` (from server) or ``"outgoing"``."""
        self.stats["udp_packets"] += 1
        if len(payload) < 28 or not math.isfinite(timestamp):
            return []

        offset = 0
        events: list[dict[str, Any]] = []
        while offset + 28 <= len(payload):
            conv, token, cmd, frag, _wnd, _ts, sn, _una, size = struct.unpack_from("<IIBBHIIII", payload, offset)
            if cmd not in (81, 82, 83, 84):
                break
            offset += 28
            if size > len(payload) - offset:
                break
            chunk = payload[offset : offset + size]
            offset += size
            if cmd != 81 or not size:
                continue

            identity = (conv, token)
            event_flow = f"{flow_id}/kcp-{conv:08x}-{token:08x}"
            session = self.sessions.get(identity)
            if session is None:
                resumed_key = self.resume_sessions.get(identity)
                if resumed_key is not None:
                    session = _Session(
                        streams={"incoming": _KcpStream(next_sn=None), "outgoing": _KcpStream(next_sn=None)},
                        pad=xor_pad(resumed_key, session=True),
                    )
                    events.append({"kind": "session_resumed", "flow_id": event_flow, "conv": conv, "token": token})
                else:
                    session = _Session()
                self.sessions[identity] = session
            stream = session.streams[direction]
            for msg in stream.push(sn, frag, chunk, timestamp):
                self.stats["kcp_messages"] += 1
                events.extend(self._process_message(session, msg, int(timestamp), event_flow, conv, token))
            if stream.skipped_cmds:
                skipped, stream.skipped_cmds = stream.skipped_cmds, []
                self.stats["kcp_gaps_skipped"] += len(skipped)
                for scmd in skipped:
                    label = self._relevant_cmd_label(scmd)
                    if label:
                        events.append({
                            "kind": "warning",
                            "code": "kcp_gap",
                            "flow_id": event_flow,
                            "cmd_id": scmd,
                            "message": f"packet loss could not be repaired; skipped cmd={scmd} ({label}). "
                                       "Data may be incomplete - log in again to refresh.",
                        })
        return events

    # ------------------------------------------------------------------ handshake

    def _extract_server_key(self, data: bytes) -> int:
        return extract_server_key(data, self._rsa_key)

    def _try_regions(self, body: bytes) -> tuple[str, int, bytes] | None:
        """Return ``(region, server_key, plaintext)`` for the first seed that decrypts the login response."""
        for name, pad in self._initial_pads:
            plain = xor_bytes(body, pad)
            try:
                return name, self._extract_server_key(plain), plain
            except (ValueError, ProtocolError):
                continue
        return None

    def _extract_player_uid(self, plain: bytes) -> str:
        uid_f = self.datamine.get("tokenRsp", {}).get("uid")
        if not uid_f:
            return ""
        decoded = self._schema_decode(self.cmd_token, plain)
        if decoded is None:
            return ""
        uid = field_int(decoded[0], int(uid_f))
        return str(uid) if uid > 0 else ""

    def _schema_decode(self, cmd: int, plain: bytes) -> tuple[list[Field], int, int] | None:
        schema = self.schemas_by_cmd.get(cmd)
        if schema is None:
            return None
        try:
            return decode_schema(plain, schema, self.schemas_by_name)
        except Exception:
            return None

    def _candidate_valid(self, cmd: int, plain: bytes) -> bool:
        res = self._schema_decode(cmd, plain)
        if res is None:
            return False
        _, matches, total = res
        return matches >= 1 and total >= 1 and matches * 2 >= total

    def _process_message(
        self, session: _Session, message: bytes, timestamp: int, flow: str, conv: int = 0, token: int = 0
    ) -> list[dict[str, Any]]:
        if len(message) < 12:
            return []
        magic, cmd, head_size, body_size = struct.unpack_from(">IHHI", message)
        if magic != 0x01234567:
            return []
        start = 12 + head_size
        if start > len(message) or body_size > len(message) - start:
            return []
        body = message[start : start + body_size]
        events: list[dict[str, Any]] = []

        # 1. login response: detect region, recover server_key and the player's UID
        if session.pad is None and cmd == self.cmd_token and session.server_key is None:
            hit = self._try_regions(body)
            if hit is None:
                events.append({
                    "kind": "warning",
                    "code": "unknown_region",
                    "flow_id": flow,
                    "message": "login response seen but no known region seed decrypts it "
                               f"(tried {', '.join(self.seeds)}). Pass --seed REGION=HEX or update the profile.",
                })
                return events
            session.region, session.server_key, token_plain = hit
            session.login_timestamp = timestamp
            session.player_uid = self._extract_player_uid(token_plain)
            events.append({
                "kind": "login_detected",
                "flow_id": flow,
                "region": session.region,
                "player_uid": session.player_uid,
                "message": f"login handshake captured (region {session.region}); deriving session key...",
            })
            return events

        # 2. before the session key is known: buffer relevant messages and test key candidates
        if session.pad is None:
            if session.server_key is None:
                if not session.warned_missing and cmd in (self.cmd_discs, self.cmd_agents):
                    session.warned_missing = True
                    events.append({
                        "kind": "warning",
                        "code": "login_missed",
                        "flow_id": flow,
                        "message": "game traffic seen but the login was not captured; "
                                   "start capturing first, then log in again.",
                    })
                return events

            if self._is_relevant_cmd(cmd):
                session.buffered_relevant.append((cmd, body))
                if len(session.buffered_relevant) > 256:
                    session.buffered_relevant.pop(0)

            if cmd not in self.schemas_by_cmd or (not session.candidates and len(body) < 32):
                return events

            if session.candidates:
                retained: list[_Candidate] = []
                for cand in session.candidates:
                    plain = xor_bytes(body, cand.pad)
                    if self._candidate_valid(cmd, plain):
                        cand.pending.append((cmd, plain))
                        retained.append(cand)
                session.candidates = retained
                if len(retained) == 1 and len(retained[0].pending) >= 2:
                    cand = retained[0]
                    session.pad = cand.pad
                    session.candidates = []
                    events.append({
                        "kind": "session_ready",
                        "flow_id": flow,
                        "conv": conv,
                        "token": token,
                        "session_key": cand.key,
                        "region": session.region,
                        "player_uid": session.player_uid,
                    })
                    for prior_cmd, enc in session.buffered_relevant:
                        events.extend(self._emit_decoded(prior_cmd, xor_bytes(enc, cand.pad), flow))
                    session.buffered_relevant.clear()
                    return events
                if retained:
                    return events

            cands: list[_Candidate] = []
            anchors = {timestamp}
            if session.login_timestamp is not None:
                anchors.add(session.login_timestamp)
            seconds = {anchor + delta for anchor in anchors for delta in range(-self.seed_window, self.seed_window + 1)}
            for ckey in {session.server_key ^ client_random_key(second) for second in seconds}:
                pad = xor_pad(ckey, session=True)
                plain = xor_bytes(body, pad)
                if self._candidate_valid(cmd, plain):
                    cands.append(_Candidate(ckey, pad, [(cmd, plain)]))
            session.candidates = cands
            return events

        # 3. session established
        if self.on_message is not None:
            try:
                self.on_message(timestamp, cmd, len(body), self._is_relevant_cmd(cmd))
            except Exception:  # a diagnostics hook must never break decoding
                pass
        if not self._is_relevant_cmd(cmd):
            return events
        return self._emit_decoded(cmd, xor_bytes(body, session.pad), flow)

    # ------------------------------------------------------------------ decoding

    def _emit_decoded(self, cmd: int, plain: bytes, flow: str) -> list[dict[str, Any]]:
        decoded = self._schema_decode(cmd, plain)
        if decoded is None:
            return []
        fields, _, _ = decoded

        if cmd == self.cmd_discs:
            discs = [self._parse_disc(m) for m in self._walk_messages(fields, self.datamine["equipData"]["discs"])]
            discs = [d for d in discs if d["uid"] > 0 and d["id"] > 0]
            self.stats["full_disc_snapshots"] += 1
            return [{"kind": "discs_full", "flow_id": flow, "cmd_id": cmd, "discs": discs}]

        if cmd == self.cmd_agents:
            agents = [self._parse_agent(am) for am in self._walk_messages(fields, self.datamine["agentData"]["agents"])]
            agents = [a for a in agents if a["id"] > 0]
            self.stats["agent_snapshots"] += 1
            return [{"kind": "agents_full", "flow_id": flow, "cmd_id": cmd, "agents": agents}]

        if self.cmd_weapons > 0 and cmd == self.cmd_weapons:
            weapons = [self._parse_weapon(wm) for wm in self._walk_messages(fields, self.datamine["weaponData"]["weapons"])]
            weapons = [w for w in weapons if w["uid"] > 0 and w["id"] > 0]
            self.stats["full_weapon_snapshots"] += 1
            return [{"kind": "weapons_full", "flow_id": flow, "cmd_id": cmd, "weapons": weapons}]

        if self.cmd_items > 0 and cmd == self.cmd_items:
            id_cfg = self.datamine.get("itemData", {})
            mi = self.datamine.get("materialInfo", {})
            mat_path = id_cfg.get("materials", 5)
            id_f = int(mi.get("id", 10))
            cnt_f = int(mi.get("count", 9))
            materials: dict[int, int] = {}
            for mm in self._walk_messages(fields, mat_path):
                iid = field_int(mm, id_f)
                if iid > 0:
                    materials[iid] = field_int(mm, cnt_f)
            self.stats["full_material_snapshots"] += 1
            return [{"kind": "materials_full", "flow_id": flow, "cmd_id": cmd, "materials": materials}]

        if self.cmd_sync > 0 and cmd == self.cmd_sync:
            return self._emit_player_sync(fields, cmd, flow)

        if self.cmd_team > 0 and cmd == self.cmd_team:
            members = self._parse_team(fields, self.datamine["teamPanel"]["members"])
            return [{"kind": "team_panel", "flow_id": flow, "cmd_id": cmd, "members": members}] if members else []

        if cmd in self.incremental_disc_paths:
            upserts: list[dict[str, Any]] = []
            for path in self.incremental_disc_paths[cmd]:
                for dm in self._walk_messages(fields, path):
                    d = self._parse_disc(dm)
                    if d["uid"] > 0 and d["id"] > 0 and d["main_stat"]["property_id"] > 0:
                        upserts.append(d)
            if upserts:
                self.stats["incremental_sync_events"] += 1
                return [{"kind": "discs_delta", "flow_id": flow, "cmd_id": cmd, "upserts": upserts, "deleted_uids": []}]
        return []

    def _emit_player_sync(self, fields: list[Field], cmd: int, flow: str) -> list[dict[str, Any]]:
        """PlayerSyncNotify: disc add/upgrade/lock/trash/delete, W-Engines, equipment, item counts."""
        paths = self.datamine.get("syncPaths")
        if paths is None:
            sc = self.datamine.get("syncNotify", {})
            item = int(sc.get("itemSync", 2))
            avatar = int(sc.get("avatarSync", 10))
            paths = {
                "discUpserts": [item, int(sc.get("discUpserts", 10))],
                "discDeletes": [item, int(sc.get("discDeletes", 8))],
                "weaponUpserts": [item, int(sc.get("weaponUpserts", 4))],
                "weaponDeletes": [item, int(sc.get("weaponDeletes", 14))],
                "materialUpserts": [item, int(sc.get("materialUpserts", 15))],
                "avatarUpserts": [avatar, int(sc.get("avatarUpserts", 11))],
            }

        def children(name: str) -> list[list[Field]]:
            path = paths.get(name)
            return self._walk_messages(fields, path) if path and all(path) else []

        def deleted(name: str) -> list[int]:
            path = paths.get(name)
            if not path or not all(path):
                return []
            return [uid for msg in self._walk_messages(fields, path[:-1]) for uid in field_ints(msg, path[-1]) if uid > 0]

        disc_upserts = [self._parse_disc(msg) for msg in children("discUpserts")]
        disc_upserts = [d for d in disc_upserts if d["uid"] > 0 and d["id"] > 0 and d["main_stat"]["property_id"] > 0]
        disc_deletes = deleted("discDeletes")
        weapon_upserts = [self._parse_weapon(msg) for msg in children("weaponUpserts")]
        weapon_upserts = [w for w in weapon_upserts if w["uid"] > 0 and w["id"] > 0]
        weapon_deletes = deleted("weaponDeletes")
        agents_delta = [self._parse_agent(msg) for msg in children("avatarUpserts")]
        agents_delta = [a for a in agents_delta if a["id"] > 0]

        mi = self.datamine.get("materialInfo", {})
        id_f = int(mi.get("id", 10))
        cnt_f = int(mi.get("count", 9))
        materials_delta = {iid: field_int(msg, cnt_f) for msg in children("materialUpserts")
                           if (iid := field_int(msg, id_f)) > 0}

        out: list[dict[str, Any]] = []
        if disc_upserts or disc_deletes:
            out.append({"kind": "discs_delta", "flow_id": flow, "cmd_id": cmd,
                        "upserts": disc_upserts, "deleted_uids": disc_deletes})
        if weapon_upserts or weapon_deletes:
            out.append({"kind": "weapons_delta", "flow_id": flow, "cmd_id": cmd,
                        "upserts": weapon_upserts, "deleted_uids": weapon_deletes})
        if materials_delta:
            out.append({"kind": "materials_delta", "flow_id": flow, "cmd_id": cmd, "materials": materials_delta})
        if agents_delta:
            out.append({"kind": "agents_delta", "flow_id": flow, "cmd_id": cmd, "agents": agents_delta})
        team_path = self.datamine.get("teamPanelSync")
        if team_path and all(team_path) and self.datamine.get("teamPanel"):
            members = self._parse_team(fields, team_path)
            if members:
                out.append({"kind": "team_panel", "flow_id": flow, "cmd_id": cmd, "members": members})
        if out:
            self.stats["incremental_sync_events"] += 1
        return out

    def _parse_team(self, fields: list[Field], members_path: int | list[int]) -> list[dict[str, Any]]:
        """Current team members with the server-computed stat panel (``property_id -> value``)."""
        tp = self.datamine["teamPanel"]
        stats_path = list(tp["stats"])
        members = []
        for member in self._walk_messages(fields, members_path):
            agent_id = field_int(member, int(tp["agentId"]))
            stats: dict[int, int] = {}
            for holder in self._walk_messages(member, stats_path[:-1]) if len(stats_path) > 1 else [member]:
                for entry in holder:
                    if entry.number != int(stats_path[-1]):
                        continue
                    if isinstance(entry.value, list):  # a schema that declares the map entry type
                        pair = entry.value
                    elif isinstance(entry.value, (bytes, bytearray)):
                        try:
                            pair = parse_fields(entry.value)
                        except ValueError:
                            continue
                    else:
                        continue
                    key = next((f.value for f in pair if f.number == 1 and f.wire == 0), 0)
                    value = next((f.value for f in pair if f.number == 2 and f.wire == 0), 0)
                    stats[key] = value - (1 << 64) if value >= 1 << 63 else value
            if agent_id > 0 and stats:
                members.append({"agent_id": agent_id, "stats": stats})
        return members

    @staticmethod
    def _walk_messages(fields: list[Field], path: int | list[int]) -> list[list[Field]]:
        current = [fields]
        for fnum in path if isinstance(path, list) else [path]:
            nxt: list[list[Field]] = []
            for msg in current:
                nxt.extend(field_messages(msg, int(fnum)))
            current = nxt
            if not current:
                break
        return current

    def _parse_stat(self, msg: list[Field], *, main: bool = False) -> dict[str, int]:
        ds = self.datamine["discStat"]
        if main:
            ds = self.datamine.get("discMainStat", ds)
        return {
            "property_id": field_int(msg, int(ds["key"])),
            "base_value": field_int(msg, int(ds["base_value"])),
            "add_value": field_int(msg, int(ds["add_value"]), 1),
        }

    def _parse_disc(self, msg: list[Field]) -> dict[str, Any]:
        di = self.datamine["discInfo"]
        mains = field_messages(msg, int(di["mainStat"]))
        main_stat = self._parse_stat(mains[0], main=True) if mains else {"property_id": 0, "base_value": 0, "add_value": 1}
        sub_stats = [self._parse_stat(s) for s in field_messages(msg, int(di["subStats"]))]
        return {
            "uid": field_int(msg, int(di["uid"])),
            "id": field_int(msg, int(di["id"])),
            "level": field_int(msg, int(di["level"])),
            "exp": field_int(msg, int(di["exp"])) if "exp" in di else 0,
            "break_level": field_int(msg, int(di["break_level"])) if "break_level" in di else 0,
            "locked": field_bool(msg, int(di["locked"])) if "locked" in di else False,
            "discarded": field_bool(msg, int(di["discarded"])) if "discarded" in di else False,
            "is_new": field_bool(msg, int(di["is_new"])) if "is_new" in di else False,
            "main_stat": main_stat,
            "sub_stats": [s for s in sub_stats if s["property_id"] > 0],
        }

    def _parse_weapon(self, msg: list[Field]) -> dict[str, Any]:
        wi = self.datamine["weaponInfo"]
        return {
            "uid": field_int(msg, int(wi["uid"])),
            "id": field_int(msg, int(wi["id"])),
            "level": field_int(msg, int(wi["level"])),
            "phase": field_int(msg, int(wi["phase"]), 1),
            "modification": field_int(msg, int(wi["modification"])),
            "exp": field_int(msg, int(wi["exp"])) if "exp" in wi else 0,
            "locked": field_bool(msg, int(wi["locked"])) if "locked" in wi else False,
            "is_new": field_bool(msg, int(wi["is_new"])) if "is_new" in wi else False,
        }

    def _parse_agent(self, msg: list[Field]) -> dict[str, Any]:
        ai = self.datamine["agentInfo"]
        ae = self.datamine["agentEquip"]
        equips = []
        for em in field_messages(msg, int(ai["dressed_equips"])):
            uid = field_int(em, int(ae["uid"]))
            slot = field_int(em, int(ae["slot"]))
            if uid > 0 and 1 <= slot <= 6:
                equips.append({"uid": uid, "slot": slot})
        skills = []
        sk = self.datamine.get("agentSkill")
        if sk and ai.get("skills"):
            for skm in field_messages(msg, int(ai["skills"])):
                skills.append({
                    "type": field_int(skm, int(sk["skill_type"])),
                    "level": field_int(skm, int(sk["level"])),
                })
        wp_uid = field_int(msg, int(ai["weaponUid"]))
        potential = field_int(msg, int(ai["potentialId"])) if ai.get("potentialId") else 0
        return {
            "id": field_int(msg, int(ai["id"])),
            "level": field_int(msg, int(ai["level"]), 1),
            "promotion": field_int(msg, int(ai["promotion"])),
            "mindscape": field_int(msg, int(ai["mindscape"])),
            "weapon_uid": wp_uid if wp_uid > 0 else None,
            "equips": equips,
            "skills": skills,
            "potential_id": potential,
            "potential_active": field_bool(msg, int(ai["potentialActive"])) if ai.get("potentialActive") else False,
        }
