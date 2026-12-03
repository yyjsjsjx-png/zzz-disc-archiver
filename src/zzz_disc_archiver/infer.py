"""Infer a protocol profile for a new game build from traffic and a previous snapshot.

Each game update renumbers commands and protobuf fields, renames every message and
re-rolls the per-field XOR values. The initial seeds, the session-key scheme and the
inventory itself carry over: a disc keeps its instance ID, template, level and stats.
A ``snapshot.json`` exported before the update is therefore known plaintext for the
new traffic. Matching entities by instance ID reveals each field's number and XOR
value, which is all the decoder needs.

The output is a minimal profile directory (``manifest.json``, ``datamine.json`` and a
``nap.json`` that describes only the messages the archiver reads) plus an
``inference.json`` evidence report.
"""

from __future__ import annotations

import heapq
import json
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .archive import GameCatalog, LiveDiscArchive, skill_type
from .capture import iter_pcapng_udp
from .crypto import client_random_key, load_rsa_private_key, xor_bytes, xor_pad
from .infer_numeric import NumberField, number_fields
from .models import AgentItem, DiscItem, Snapshot, WeaponItem
from .protocol import ProtocolError, ZzzProtocolDecoder, _KcpStream, extract_server_key, parse_seed
from .wire import Field, decode_packed_varints, parse_fields

_SEED_WINDOW = 12
_CONFIRMATIONS = 3
_MIN_SHARE = 0.6
# A single value (the player UID) can only be matched with a bound on the XOR value.
# Observed XOR values are below 2**14; the bound leaves a margin.
_SINGLE_VALUE_XOR_LIMIT = 1 << 16
# KCP sequence numbers below this start a recording at login; higher ones join a running session.
_RESUME_SN = 1024
_MAX_ORPHANS = 200_000

Record = list[Field]


class InferenceError(RuntimeError):
    """The captures do not contain enough evidence to build a usable profile."""


# --------------------------------------------------------------------------- traffic


@dataclass
class _Session:
    region: str = ""
    server_key: int | None = None
    token_cmd: int = 0
    token_plain: bytes = b""
    session_key: int | None = None
    pad: bytes | None = None
    candidates: list[list[Any]] = field(default_factory=list)
    candidate_bodies: set[bytes] = field(default_factory=set)
    login_timestamp: float | None = None
    pending: list[tuple[int, bytes]] = field(default_factory=list)
    messages: list[tuple[int, bytes]] = field(default_factory=list)
    # Messages of a recording that started after login; decrypted later with a known session key.
    orphans: list[tuple[int, bytes]] = field(default_factory=list)
    resumed: bool = False
    conv: int = 0
    token: int = 0
    source: str = ""


def _split_message(message: bytes) -> tuple[int, bytes] | None:
    if len(message) < 12:
        return None
    magic, cmd, head_size, body_size = struct.unpack_from(">IHHI", message)
    start = 12 + head_size
    if magic != 0x01234567 or start > len(message) or body_size > len(message) - start:
        return None
    return cmd, message[start : start + body_size]


def _iter_messages(paths: Iterable[Path]) -> Iterator[tuple[tuple[str, int, int], str, float, bytes]]:
    streams: dict[tuple[str, int, int, str], _KcpStream] = {}
    for path in paths:
        for packet in iter_pcapng_udp(Path(path)):
            payload = packet.payload
            offset = 0
            while offset + 28 <= len(payload):
                conv, token, kcp_cmd, frag, _wnd, _ts, sn, _una, size = struct.unpack_from("<IIBBHIIII", payload, offset)
                if kcp_cmd not in (81, 82, 83, 84):
                    break
                offset += 28
                if size > len(payload) - offset:
                    break
                chunk = payload[offset : offset + size]
                offset += size
                if kcp_cmd != 81 or not size:
                    continue
                session_id = (str(path), conv, token)
                stream = streams.get((*session_id, packet.direction))
                if stream is None:
                    # A recording that joins an established session resumes at the next message boundary.
                    stream = streams[(*session_id, packet.direction)] = _KcpStream(next_sn=0 if sn < _RESUME_SN else None)
                for message in stream.push(sn, frag, chunk, packet.timestamp):
                    yield session_id, packet.direction, packet.timestamp, message


def _plausible(body: bytes, pad: bytes) -> bool:
    """Require the entire top-level message to parse, including bytes beyond large blobs."""
    return _message_or_none(xor_bytes(body, pad)) is not None


def _advance_session(session: _Session, cmd: int, timestamp: float, body: bytes) -> None:
    if session.pad is not None:
        session.messages.append((cmd, xor_bytes(body, session.pad)))
        return
    session.pending.append((cmd, body))
    if len(body) < 32 or body in session.candidate_bodies:
        return
    session.candidate_bodies.add(body)
    if session.candidates:
        kept = []
        for candidate in session.candidates:
            if not _plausible(body, candidate[1]):
                continue
            candidate[2] += 1
            kept.append(candidate)
        session.candidates = kept
        if len(kept) == 1 and kept[0][2] >= _CONFIRMATIONS:
            session.session_key, session.pad = kept[0][0], kept[0][1]
            session.messages = [(c, xor_bytes(b, session.pad)) for c, b in session.pending]
            session.pending = []
            session.candidate_bodies.clear()
            return
        if kept:
            return
    assert session.server_key is not None
    anchors = {int(timestamp)}
    if session.login_timestamp is not None:
        anchors.add(int(session.login_timestamp))
    seconds = {anchor + delta for anchor in anchors for delta in range(-_SEED_WINDOW, _SEED_WINDOW + 1)}
    keys = {session.server_key ^ client_random_key(second) for second in seconds}
    candidates = []
    for key in keys:
        pad = xor_pad(key, session=True)
        if _plausible(body, pad):
            candidates.append([key, pad, 1])
    session.candidates = candidates


def decrypt_captures(
    paths: Iterable[Path],
    seeds: dict[str, int],
    known_sessions: dict[tuple[int, int], tuple[int, str]] | None = None,
) -> list[_Session]:
    """Recover login, region and session key without any message schema.

    A recording that starts after login reuses the key of the same ``(conv, token)``
    session recovered from another capture, or one passed in ``known_sessions``
    as ``{(conv, token): (session_key, region)}``.
    """
    rsa_key = load_rsa_private_key()
    pads = [(region, xor_pad(seed, session=False)) for region, seed in seeds.items()]
    sessions: dict[tuple[str, int, int], _Session] = {}
    for session_id, direction, timestamp, message in _iter_messages(paths):
        if direction != "incoming":
            continue
        split = _split_message(message)
        if split is None:
            continue
        cmd, body = split
        session = sessions.get(session_id)
        if session is None:
            session = sessions[session_id] = _Session(conv=session_id[1], token=session_id[2], source=session_id[0])
        if session.server_key is None:
            for region, pad in pads:
                plain = xor_bytes(body, pad)
                try:
                    server_key = extract_server_key(plain, rsa_key)
                except (ValueError, ProtocolError):
                    continue
                session.region, session.server_key = region, server_key
                session.token_cmd, session.token_plain = cmd, plain
                session.login_timestamp = timestamp
                session.orphans.clear()
                break
            else:
                if len(session.orphans) < _MAX_ORPHANS:
                    session.orphans.append((cmd, body))
            continue
        _advance_session(session, cmd, timestamp, body)

    keys = dict(known_sessions or {})
    for (_, conv, token), session in sessions.items():
        if session.session_key is not None:
            keys.setdefault((conv, token), (session.session_key, session.region))
    for (_, conv, token), session in sessions.items():
        if session.server_key is None and session.orphans and (conv, token) in keys:
            session.session_key, session.region = keys[(conv, token)]
            session.pad = xor_pad(session.session_key, session=True)
            session.messages = [(c, xor_bytes(b, session.pad)) for c, b in session.orphans]
            session.orphans = []
            session.resumed = True
    return [session for session in sessions.values() if session.pad is not None]


# --------------------------------------------------------------------------- corpus


def _message_or_none(data: bytes) -> Record | None:
    try:
        fields = parse_fields(data)
    except ValueError:
        return None
    return fields or None


def _children(record: Record, number: int) -> list[Record]:
    out = []
    for f in record:
        if f.number == number and f.wire == 2:
            sub = _message_or_none(f.value)
            if sub is not None:
                out.append(sub)
    return out


def _blob_numbers(records: Iterable[Record]) -> set[int]:
    return {f.number for r in records for f in r if f.wire == 2}


class _Corpus:
    """Group decrypted messages and their nested submessages by ``(cmd, field path)``."""

    def __init__(self, messages: Iterable[tuple[int, bytes]]) -> None:
        self.groups: dict[tuple[int, tuple[int, ...]], list[Record]] = defaultdict(list)
        # Index of the message each grouped record came from, parallel to ``groups``.
        self.owners: dict[tuple[int, tuple[int, ...]], list[int]] = defaultdict(list)
        self.roots: dict[int, Counter[tuple[int, int]]] = defaultdict(Counter)
        for index, (cmd, plain) in enumerate(messages):
            record = _message_or_none(plain)
            if record is None:
                continue
            self.roots[cmd].update({(f.number, f.wire) for f in record})
            self._add(index, cmd, (), record, 0)

    def _add(self, index: int, cmd: int, path: tuple[int, ...], record: Record, depth: int) -> None:
        self.groups[(cmd, path)].append(record)
        self.owners[(cmd, path)].append(index)
        if depth >= 3:
            return
        for f in record:
            if f.wire == 2 and f.value:
                sub = _message_or_none(f.value)
                if sub is not None:
                    self._add(index, cmd, path + (f.number,), sub, depth + 1)

    def unique_ratio(self, group: tuple[int, tuple[int, ...]], candidate: NumberField) -> float:
        """Share of values that are distinct within their own message."""
        per_message: dict[int, list[int]] = defaultdict(list)
        for owner, record in zip(self.owners[group], self.groups[group]):
            value = candidate.read(record)
            if value is not None:
                per_message[owner].append(value)
        total = sum(len(v) for v in per_message.values())
        return sum(len(set(v)) for v in per_message.values()) / total if total else 0.0


# --------------------------------------------------------------------------- solving


@dataclass
class Mapping:
    number: int
    xor: int = 0
    share: float = 1.0
    support: int = 0
    scalar_type: str = "uint32"
    encoding_ambiguous: bool = False

    def decode(self, record: Record) -> int:
        # The server omits zero values instead of sending ``0 ^ xor``.
        value = NumberField(self.number, self.scalar_type).read(record)
        return 0 if value is None else value ^ self.xor

    def evidence(self) -> dict[str, Any]:
        info: dict[str, Any] = {"field": self.number, "xor": self.xor, "share": round(self.share, 4),
                                "support": self.support, "type": self.scalar_type}
        if self.encoding_ambiguous:
            info["encoding_ambiguous"] = True
        return info


def _spread(items: list[int], count: int) -> list[int]:
    step = max(1, len(items) // count)
    return items[::step][:count]


def _match_keys(values: list[int], known: set[int]) -> list[tuple[int, int]]:
    """Return heavily sampled XOR candidates with their actual overlap.

    Candidates come from both sides, so a small baseline still finds a large list and
    a small list still finds its place in a large baseline.
    """
    distinct = list(dict.fromkeys(values))
    if not distinct or not known:
        return []
    value_set = set(distinct)
    votes: Counter[int] = Counter()
    for value in _spread(distinct, 12):
        votes.update(value ^ k for k in known if (value ^ k) >= 0)
    for k in _spread(sorted(known), 12):
        votes.update(v ^ k for v in value_set if (v ^ k) >= 0)
    found = []
    for xor, count in heapq.nsmallest(24, votes.items(), key=lambda item: (-item[1], item[0])):
        if count < 2:
            break
        matches = sum((v ^ xor) in known for v in distinct)
        found.append((xor, matches))
    return found


def _solve_attr(
    pairs: list[tuple[Record, Any]],
    truth: Callable[[Any], int],
    candidates: Iterable[NumberField],
    *,
    min_support: int = 2,
    records: list[Record] | None = None,
    bounds: tuple[int, int] | None = None,
) -> Mapping | None:
    """Vote for the field and XOR that reproduce ``truth`` across paired records.

    Returns ``None`` when the evidence is too thin or when two fields explain the known
    values equally well; guessing between them could silently mislabel a field.
    """
    ranked: list[tuple[int, Mapping]] = []
    expected_values = [truth(entity) for _, entity in pairs]
    valid_fields = number_fields(records) if records is not None else None
    for candidate in candidates:
        if valid_fields is not None and candidate not in valid_fields:
            continue
        votes: Counter[int] = Counter()
        observed = [(candidate.read(record), expected) for (record, _), expected in zip(pairs, expected_values)]
        absent_zero = sum(value is None and expected == 0 for value, expected in observed)
        for value, expected in observed:
            if value is not None and expected and (value ^ expected) >= 0:
                votes[value ^ expected] += 1
        for xor, support in votes.items():
            agree = absent_zero + support
            share = agree / len(pairs)
            # A rare boolean can have only one true instance in a complete baseline.
            # Keep such a match only if every paired record agrees with its presence.
            sparse_flag = bounds == (0, 1) and support == 1 and agree == len(pairs) and absent_zero > 0
            if share < _MIN_SHARE or (support < min_support and not sparse_flag):
                continue
            mapping = Mapping(candidate.number, xor, share, support, candidate.scalar_type)
            if bounds and records:
                low, high = bounds
                if sum(low <= mapping.decode(r) <= high for r in records) < 0.99 * len(records):
                    continue
            ranked.append((agree, mapping))
    if not ranked:
        return None
    top = max(agree for agree, _ in ranked)
    winners = [mapping for agree, mapping in ranked if agree == top]
    if len(winners) == 1:
        return winners[0]
    # One constant can fit both integer encodings. Keep the historical encoding only
    # if every observed value agrees, and disclose that the data did not identify it.
    if len(winners) == 2:
        first, other = sorted(winners, key=lambda mapping: mapping.scalar_type != "uint32")
        sample = records if records is not None else [record for record, _ in pairs]
        if (first.number == other.number and {first.scalar_type, other.scalar_type} == {"uint32", "sint64"}
                and all(first.decode(r) == other.decode(r) for r in sample)):
            first.encoding_ambiguous = True
            return first
    return None


def _solve_set(
    groups: list[tuple[list[Record], set[int]]],
    candidates: Iterable[NumberField],
) -> list[Mapping]:
    """Solve an unordered child field: each parent's decoded values should equal its known set.

    Returns every candidate within 5% of the best. Some XOR differences permute a small
    set onto itself (for skill types, ``^3`` swaps 0/3, 1/2 and 5/6), so callers settle
    ties with a dependent field.
    """
    found: list[Mapping] = []
    total = sum(len(items) for items, _ in groups)
    for candidate in candidates:
        votes: Counter[int] = Counter()
        for items, known in groups:
            for item in items:
                value = candidate.read(item)
                if value is not None:
                    votes.update(value ^ k for k in known if (value ^ k) >= 0)
        for xor, _ in votes.most_common(8):
            mapping = Mapping(candidate.number, xor, scalar_type=candidate.scalar_type)
            hits = sum(mapping.decode(i) in known for items, known in groups for i in items)
            mapping.share, mapping.support = hits / max(1, total), hits
            found.append(mapping)
    if not found:
        return []
    top = max(m.support for m in found)
    return [m for m in found if m.support >= 0.95 * top and m.share >= _MIN_SHARE]


@dataclass
class _ListMatch:
    cmd: int
    path: tuple[int, ...]
    key: Mapping
    pairs: list[tuple[Record, Any]]
    records: list[Record]


def _find_lists(
    corpus: _Corpus,
    known: dict[int, Any],
    exclude_cmds: set[int],
    limit: int = 24,
) -> list[_ListMatch]:
    """Rank repeated fields whose items carry the known entity keys."""
    keys = set(known)
    found: list[tuple[int, _ListMatch]] = []
    for (cmd, path), records in corpus.groups.items():
        if not path or cmd in exclude_cmds or len(records) < min(3, len(keys)):
            continue
        # One-entity deltas over many messages cannot stand in for a login list.
        if max(Counter(corpus.owners[(cmd, path)]).values()) < min(3, len(keys)):
            continue
        for candidate in number_fields(records):
            values = [v for r in records if (v := candidate.read(r)) is not None and v >= 0]
            distinct = set(values)
            # Keys are unique within one list message; low-cardinality fields are not keys.
            if len(distinct) < min(3, len(keys)) or corpus.unique_ratio((cmd, path), candidate) < 0.9:
                continue
            for xor, matches in _match_keys(sorted(distinct), keys):
                if matches < max(2, min(len(keys), len(distinct)) * 0.3):
                    continue
                key = Mapping(candidate.number, xor, matches / len(records), matches, candidate.scalar_type)
                pairs = [(r, known[v ^ xor]) for r in records if (v := candidate.read(r)) is not None and (v ^ xor) in known]
                found.append((matches, _ListMatch(cmd, path, key, pairs, records)))
    found.sort(key=lambda item: (-item[0], item[1].cmd, item[1].path, item[1].key.number, item[1].key.xor,
                                 item[1].key.scalar_type))
    return [match for _, match in found[:limit]]


def _best_list(
    corpus: _Corpus,
    known: dict[int, Any],
    specs: list[tuple[str, Callable[[Any], int]]],
    key_name: str,
    label: str,
    exclude_cmds: set[int],
    missing: list[str],
) -> tuple[_ListMatch, dict[str, Mapping]] | None:
    """Pick the candidate list whose items also reproduce the most known attributes."""
    ranked: list[tuple[float, _ListMatch, dict[str, Mapping], list[str]]] = []
    for match in _find_lists(corpus, known, exclude_cmds):
        fields = {key_name: match.key}
        local_missing: list[str] = []
        _solve_attrs(match.pairs, specs, {match.key.number}, fields, local_missing, label, match.records)
        score = match.key.support + sum(m.share * len(match.pairs) for k, m in fields.items() if k != key_name)
        ranked.append((score, match, fields, local_missing))
    if not ranked:
        return None
    ranked.sort(key=lambda item: item[0], reverse=True)
    best = ranked[0]
    if len(ranked) > 1 and ranked[1][0] == best[0]:
        missing.append(f"{label} list has multiple equally supported interpretations")
        return None
    missing.extend(best[3])
    return best[1], best[2]


def _solve_attrs(
    pairs: list[tuple[Record, Any]],
    specs: list[tuple[str, Callable[[Any], int]]],
    used: set[int],
    out: dict[str, Mapping],
    missing: list[str],
    label: str,
    records: list[Record] | None = None,
) -> None:
    candidates = number_fields(r for r, _ in pairs)
    for name, truth in specs:
        mapping = _solve_attr(pairs, truth, (c for c in candidates if c.number not in used),
                              records=records, bounds=_BOUNDS.get(f"{label}.{name}"))
        if mapping is None:
            missing.append(f"{label}.{name}")
            continue
        out[name] = mapping
        used.add(mapping.number)


# --------------------------------------------------------------------------- entity solvers


_DISC_ATTRS: list[tuple[str, Callable[[DiscItem], int]]] = [
    ("id", lambda d: d.template_id),
    ("level", lambda d: d.level),
    ("exp", lambda d: d.exp),
    ("break_level", lambda d: d.break_level),
    ("locked", lambda d: int(d.locked)),
    ("discarded", lambda d: int(d.discarded)),
    ("is_new", lambda d: int(d.is_new)),
]
_WEAPON_ATTRS: list[tuple[str, Callable[[WeaponItem], int]]] = [
    ("id", lambda w: w.template_id),
    ("level", lambda w: w.level),
    ("phase", lambda w: w.phase),
    ("modification", lambda w: w.modification),
    ("exp", lambda w: w.exp),
    ("locked", lambda w: int(w.locked)),
    ("is_new", lambda w: int(w.is_new)),
]
_AGENT_ATTRS: list[tuple[str, Callable[[AgentItem], int]]] = [
    ("level", lambda a: a.level),
    ("promotion", lambda a: a.promotion),
    ("mindscape", lambda a: a.mindscape),
    ("weaponUid", lambda a: int(a.weapon_uid or 0)),
]
_STAT_ATTRS = [("base_value", lambda s: s.base_value), ("add_value", lambda s: s.add_value)]
# Value ranges the game allows. They only reject candidates that would decode the whole
# list into impossible values; they never pick a field on their own.
_BOUNDS: dict[str, tuple[int, int]] = {
    "disc.id": (30000, 39999), "disc.level": (0, 15), "disc.break_level": (0, 15),
    "disc.locked": (0, 1), "disc.discarded": (0, 1), "disc.is_new": (0, 1),
    "weapon.id": (10000, 19999), "weapon.level": (0, 60), "weapon.phase": (1, 5),
    "weapon.modification": (0, 6), "weapon.locked": (0, 1), "weapon.is_new": (0, 1),
    "agent.level": (1, 60), "agent.promotion": (0, 6), "agent.mindscape": (0, 6),
    "stat.add_value": (0, 6), "skill.level": (1, 16), "equip.slot": (1, 6),
}
_REQUIRED = {
    "disc": {"uid", "id", "level", "mainStat", "subStats"},
    "stat": {"key", "base_value", "add_value"},
    "weapon": {"uid", "id", "level", "phase", "modification"},
    "agent": {"id", "level", "promotion", "mindscape", "weaponUid", "dressed_equips"},
    "agentEquip": {"uid", "slot"},
    "material": {"id", "count"},
}


@dataclass
class _Stats:
    main_field: int
    sub_field: int
    main: dict[str, Mapping]
    sub: dict[str, Mapping]


def _solve_stats(pairs: list[tuple[Record, DiscItem]], used: set[int], missing: list[str]) -> _Stats | None:
    ranked: dict[str, list[tuple[tuple[int, float], int, dict[str, Mapping], list[tuple[Record, Any]]]]] = {
        "main": [], "sub": [],
    }
    blobs = _blob_numbers(r for r, _ in pairs) - used
    for number in blobs:
        sub_pairs: list[tuple[Record, Any]] = []
        main_pairs: list[tuple[Record, Any]] = []
        for record, disc in pairs:
            items = _children(record, number)
            if disc.sub_stats and len(items) == len(disc.sub_stats):
                sub_pairs.extend(zip(items, disc.sub_stats))
            if len(items) == 1:
                main_pairs.append((items[0], disc.main_stat))
        for kind, item_pairs in (("sub", sub_pairs), ("main", main_pairs)):
            if len(item_pairs) < 3:
                continue
            candidates = number_fields(r for r, _ in item_pairs)
            key = _solve_attr(item_pairs, lambda s: s.property_id, candidates)
            if key is None:
                continue
            fields = {"key": key}
            used_numbers = {key.number}
            items = [r for r, _ in item_pairs]
            for name, truth in _STAT_ATTRS:
                mapping = _solve_attr(item_pairs, truth, (c for c in candidates if c.number not in used_numbers),
                                      records=items, bounds=_BOUNDS.get(f"stat.{name}"))
                if mapping is not None:
                    fields[name] = mapping
                    used_numbers.add(mapping.number)
            rank = (len(fields), sum(mapping.share for mapping in fields.values()) * len(item_pairs))
            ranked[kind].append((rank, number, fields, item_pairs))
    for choices in ranked.values():
        choices.sort(key=lambda item: item[0], reverse=True)
        if not choices or (len(choices) > 1 and choices[0][0] == choices[1][0]):
            missing.append("disc.mainStat/subStats (missing or ambiguous paths)")
            return None
    _, main_number, main_fields, main_pairs = ranked["main"][0]
    _, sub_number, sub_fields, _ = ranked["sub"][0]
    if main_number == sub_number:
        missing.append("disc.mainStat/subStats")
        return None
    shared_add = sub_fields.get("add_value")
    if (shared_add is not None and "add_value" not in main_fields
            and shared_add.number not in {m.number for m in main_fields.values()}
            and all(shared_add.decode(record) == stat.add_value for record, stat in main_pairs)):
        main_fields["add_value"] = shared_add
    for kind, fields in (("subStat", sub_fields), ("mainStat", main_fields)):
        for name in _REQUIRED["stat"] - set(fields):
            missing.append(f"{kind}.{name}")
    return _Stats(main_number, sub_number, main_fields, sub_fields)


@dataclass
class _EntityResult:
    cmd: int
    path: tuple[int, ...]
    fields: dict[str, Mapping]
    pairs: list[tuple[Record, Any]]
    records: list[Record]
    extra: dict[str, Any] = field(default_factory=dict)


def _solve_discs(corpus: _Corpus, baseline: Snapshot, missing: list[str]) -> _EntityResult | None:
    known = {int(d.uid): d for d in baseline.discs if d.uid.isdecimal()}
    found = _best_list(corpus, known, _DISC_ATTRS, "uid", "disc", set(), missing)
    if found is None:
        missing.append("disc list")
        return None
    match, fields = found
    used = {m.number for m in fields.values()}
    stats = _solve_stats(match.pairs, used, missing)
    result = _EntityResult(match.cmd, match.path, fields, match.pairs, match.records)
    if stats is not None:
        fields["mainStat"] = Mapping(stats.main_field)
        fields["subStats"] = Mapping(stats.sub_field)
        result.extra["stats"] = stats
    return result


def _solve_weapons(corpus: _Corpus, baseline: Snapshot, missing: list[str], exclude: set[int]) -> _EntityResult | None:
    known = {int(w.uid): w for w in baseline.weapons if w.uid.isdecimal()}
    found = _best_list(corpus, known, _WEAPON_ATTRS, "uid", "weapon", exclude, missing)
    if found is None:
        missing.append("W-Engine list")
        return None
    match, fields = found
    return _EntityResult(match.cmd, match.path, fields, match.pairs, match.records)


def _solve_agents(corpus: _Corpus, baseline: Snapshot, missing: list[str], exclude: set[int]) -> _EntityResult | None:
    known = {a.id: a for a in baseline.agents}
    found = _best_list(corpus, known, _AGENT_ATTRS, "id", "agent", exclude, missing)
    if found is None:
        missing.append("agent list")
        return None
    match, fields = found
    used = {m.number for m in fields.values()}
    result = _EntityResult(match.cmd, match.path, fields, match.pairs, match.records)
    blobs = _blob_numbers(r for r, _ in match.pairs) - used

    # Equipped discs: each agent's child uids equal its known disc uids; slots follow from them.
    equip = _solve_keyed_children(
        match.pairs, blobs,
        keys=lambda agent: {int(u): int(s) for s, u in agent.equips.items()},
        bounds=_BOUNDS["equip.slot"],
    )
    if equip is None:
        missing.append("agent.dressed_equips")
    else:
        number, uid_map, slot_map = equip
        fields["dressed_equips"] = Mapping(number)
        result.extra["equip"] = {"uid": uid_map, "slot": slot_map}
        blobs.discard(number)

    # Skills: each agent's child skill types equal its known types; levels follow from them.
    with_skills = [(record, agent) for record, agent in match.pairs if agent.skills]
    skill = _solve_keyed_children(
        with_skills, blobs,
        keys=lambda agent: {t: level for name, level in agent.skills.items() if (t := skill_type(name)) is not None},
        bounds=_BOUNDS["skill.level"],
    ) if with_skills else None
    if skill is None:
        missing.append("agent.skills" + ("" if with_skills else " (baseline has no skill levels)"))
    else:
        number, type_map, level_map = skill
        fields["skills"] = Mapping(number)
        result.extra["skill"] = {"skill_type": type_map, "level": level_map}

    # Potential awakening: stage id and the activation toggle, present for a few agents only.
    if any(agent.potential for _, agent in match.pairs):
        for name, truth, bounds in (
            ("potentialId", lambda a: a.potential.id if a.potential else 0, None),
            ("potentialActive", lambda a: int(a.potential.active) if a.potential else 0, (0, 1)),
        ):
            used = {m.number for m in fields.values()}
            candidates = [c for c in number_fields(r for r, _ in match.pairs) if c.number not in used]
            mapping = _solve_attr(match.pairs, truth, candidates, records=match.records, bounds=bounds)
            if mapping is None:
                missing.append(f"agent.{name}")
            else:
                fields[name] = mapping
    else:
        missing.append("agent.potential (baseline has no potential data)")
    return result


# --------------------------------------------------------------------------- team stat panel

_PANEL_MIN_KNOWN_KEYS = 5


@dataclass
class _TeamLayout:
    cmd: int
    members: tuple[int, ...]
    agent_id: Mapping
    stats: tuple[int, ...]
    member_count: int
    agreement: int = 0
    records: list[tuple[Record, dict[int, int]]] = field(default_factory=list)


def _map_entry(value: bytes) -> tuple[int, int] | None:
    record = _message_or_none(value) if value else []
    if record is None or any(f.number not in (1, 2) or f.wire != 0 for f in record):
        return None
    key = next((f.value for f in record if f.number == 1), 0)
    raw = next((f.value for f in record if f.number == 2), 0)
    return key, raw - (1 << 64) if raw >= 1 << 63 else raw


def _stat_maps(record: Record, path: tuple[int, ...], depth: int, out: list[tuple[tuple[int, ...], int]]) -> None:
    """Collect ``(holder path, field)`` of map fields whose entries look like ``property id -> value``."""
    by_number: dict[int, list[bytes]] = defaultdict(list)
    for f in record:
        if f.wire == 2:
            by_number[f.number].append(f.value)
    for number, values in by_number.items():
        entries = [_map_entry(v) for v in values]
        if len(values) >= _PANEL_MIN_KNOWN_KEYS and all(e is not None for e in entries):
            out.append((path, number))
            continue
        if depth < 5:
            for value in values:
                sub = _message_or_none(value)
                if sub is not None:
                    _stat_maps(sub, path + (number,), depth + 1, out)


def _walk(record: Record, path: tuple[int, ...]) -> list[Record]:
    current = [record]
    for number in path:
        current = [sub for rec in current for sub in _children(rec, number)]
    return current


def _member_stats(member: Record, stats: tuple[int, ...]) -> dict[int, int]:
    out: dict[int, int] = {}
    for holder in _walk(member, stats[:-1]):
        for f in holder:
            if f.number == stats[-1] and f.wire == 2 and (entry := _map_entry(f.value)) is not None:
                out[entry[0]] = entry[1]
    return out


def _solve_team_panel(
    messages: list[tuple[int, bytes]],
    baseline: Snapshot,
    sync_cmd: int,
    exclude_cmds: set[int],
    missing: list[str],
) -> tuple[_TeamLayout, tuple[int, ...] | None] | None:
    """Find the current team's stat panels: members carrying an agent id and a property map."""
    agent_ids = {a.id for a in baseline.agents}
    known_keys = set(GameCatalog().stat_map) | {int(k) for m in baseline.team_panels for k in m.stats}
    panels = {m.agent_id: {int(k): v for k, v in m.stats.items()} for m in baseline.team_panels}

    holders: dict[int, set[tuple[tuple[int, ...], int]]] = defaultdict(set)
    roots: dict[int, list[Record]] = defaultdict(list)
    for cmd, plain in messages:
        if cmd in exclude_cmds - {sync_cmd}:
            continue
        record = _message_or_none(plain)
        if record is None:
            continue
        found: list[tuple[tuple[int, ...], int]] = []
        _stat_maps(record, (), 0, found)
        if found:
            holders[cmd].update(found)
            roots[cmd].append(record)

    layouts: list[_TeamLayout] = []
    for cmd, candidates in holders.items():
        for holder, map_field in candidates:
            for split in range(1, len(holder) + 1):
                members_path, stats = holder[:split], holder[split:] + (map_field,)
                members = [m for root in roots[cmd] for m in _walk(root, members_path)]
                members = [(m, s) for m in members if len(set(s := _member_stats(m, stats)) & known_keys) >= _PANEL_MIN_KNOWN_KEYS]
                if not members:
                    continue
                agent = _team_agent_field([m for m, _ in members], agent_ids, members_path + stats[:-1])
                if agent is None:
                    continue
                layouts.append(_TeamLayout(cmd, members_path, agent, stats, len(members),
                                           _panel_agreement(members, agent, panels), members))

    def agrees(mapping: Mapping, members: list[tuple[Record, dict[int, int]]]) -> bool:
        decoded = [mapping.decode(m) for m, _ in members]
        return all(v in agent_ids for v in decoded) and len(set(decoded)) == len(decoded)

    # Score each login layout together with the team-change push read through the same mapping:
    # a coincidental agent-id mapping rarely survives a second, independent team.
    scored: list[tuple[tuple[int, int, int, int], _TeamLayout, _TeamLayout | None]] = []
    for login in (l for l in layouts if l.cmd != sync_cmd):
        sync = next((s for s in layouts if s.cmd == sync_cmd and s.stats == login.stats
                     and s.agent_id.number == login.agent_id.number and agrees(login.agent_id, s.records)), None)
        agreement = login.agreement + (_panel_agreement(sync.records, login.agent_id, panels) if sync else 0)
        scored.append(((agreement, int(sync is not None), login.member_count, -len(login.stats)), login, sync))
    if not scored:
        missing.append("teamPanel (no current-team stat panel found)")
        return None
    scored.sort(key=lambda item: item[0], reverse=True)
    rank, best, sync = scored[0]
    if any(other.cmd != best.cmd and score[:3] == rank[:3] for score, other, _ in scored[1:]):
        missing.append("teamPanel (several messages carry equally supported stat panels)")
        return None
    if sync is None:
        missing.append("teamPanelSync (switch the active team while capturing)")
    return best, (sync.members if sync else None)


def _panel_agreement(
    members: list[tuple[Record, dict[int, int]]], agent: Mapping, panels: dict[int, dict[int, int]],
) -> int:
    """Count panel values that match the baseline's panel for the decoded agent."""
    return sum(sum(1 for k, v in stats.items() if panels.get(agent.decode(m), {}).get(k) == v) for m, stats in members)


def _team_agent_field(members: list[Record], agent_ids: set[int], _path: tuple[int, ...]) -> Mapping | None:
    """The member field that names an owned agent; an unobfuscated match is preferred."""
    best: Mapping | None = None
    for candidate in sorted(number_fields(members), key=lambda c: c.number):
        values = [v for m in members if (v := candidate.read(m)) is not None]
        if len(values) != len(members):
            continue
        if all(v in agent_ids for v in values):
            return Mapping(candidate.number, 0, 1.0, len(values), candidate.scalar_type)
        if len(set(values)) >= 3:
            for xor, matches in _match_keys(sorted(set(values)), agent_ids):
                if matches == len(set(values)) and best is None:
                    best = Mapping(candidate.number, xor, 1.0, matches, candidate.scalar_type)
    return best


def _solve_keyed_children(
    pairs: list[tuple[Record, Any]],
    blobs: set[int],
    keys: Callable[[Any], dict[int, int]],
    bounds: tuple[int, int] | None = None,
) -> tuple[int, Mapping, Mapping] | None:
    """Solve a repeated child of ``(key, value)`` items, such as equipped slots or skill levels.

    The key field must reproduce each parent's known key set; candidate keys are then
    judged by how well the paired values line up.
    """
    ranked: list[tuple[float, int, Mapping, Mapping]] = []
    for number in blobs:
        groups = [(_children(record, number), set(keys(entity))) for record, entity in pairs if keys(entity)]
        groups = [g for g in groups if g[0]]
        if not groups:
            continue
        for key_map in _solve_set(groups, number_fields(i for items, _ in groups for i in items)):
            value_pairs = []
            for record, entity in pairs:
                known = keys(entity)
                for item in _children(record, number):
                    value = known.get(key_map.decode(item))
                    if value is not None:
                        value_pairs.append((item, value))
            if not value_pairs:
                continue
            all_items = [i for record, _ in pairs for i in _children(record, number)]
            candidates = number_fields(i for i, _ in value_pairs)
            value_map = _solve_attr(value_pairs, lambda v: v, (c for c in candidates if c.number != key_map.number),
                                    records=all_items, bounds=bounds)
            if value_map is None:
                continue
            score = key_map.support + value_map.share * len(value_pairs)
            ranked.append((score, number, key_map, value_map))
    ranked.sort(key=lambda item: item[0], reverse=True)
    if not ranked or (len(ranked) > 1 and ranked[0][0] == ranked[1][0]):
        return None
    return ranked[0][1:]


def _solve_materials(corpus: _Corpus, baseline: Snapshot, missing: list[str], exclude: set[int]) -> _EntityResult | None:
    known = {int(k): v for k, v in baseline.materials.items() if k.isdecimal()}
    found = _best_list(corpus, known, [("count", lambda c: c)], "id", "material", exclude, missing)
    if found is None:
        missing.append("material list")
        return None
    match, fields = found
    return _EntityResult(match.cmd, match.path, fields, match.pairs, match.records)


def _solve_token_uid(sessions: list[_Session], player_uid: str) -> Mapping | None:
    if not player_uid.isdecimal():
        return None
    target = int(player_uid)
    found: Counter[tuple[NumberField, int]] = Counter()
    for session in sessions:
        record = _message_or_none(session.token_plain) or []
        for candidate in number_fields([record]):
            value = candidate.read(record)
            if value is not None and 0 <= (xor := value ^ target) < _SINGLE_VALUE_XOR_LIMIT:
                found[(candidate, xor)] += 1
    if not found:
        return None
    candidates = found.most_common()
    (candidate, xor), count = candidates[0]
    if len(candidates) > 1 and candidates[1][1] == count:
        options = [field for field, votes in candidates if votes == count]
        if len(options) == 2 and options[0][0].number == options[1][0].number:
            conventional = next((option for option in options if option[0].scalar_type == "uint32"), None)
            if conventional:
                candidate, xor = conventional
                return Mapping(candidate.number, xor, 1.0, count, candidate.scalar_type, encoding_ambiguous=True)
        return None
    return Mapping(candidate.number, xor, 1.0, count, candidate.scalar_type)


# --------------------------------------------------------------------------- incremental sync


def _valid_disc_template(template_id: int, catalog: GameCatalog) -> bool:
    if template_id in catalog.equipment:
        return True
    return 30000 <= template_id < 40000 and 1 <= template_id % 10 <= 6 and 2 <= (template_id // 10) % 10 <= 4


_SYNC_NAMES = ("discUpserts", "discDeletes", "weaponUpserts", "weaponDeletes", "materialUpserts", "avatarUpserts")


def _solve_sync(
    corpus: _Corpus,
    discs: _EntityResult,
    weapons: _EntityResult | None,
    agents: _EntityResult | None,
    materials: _EntityResult | None,
    full_cmds: set[int],
    catalog: GameCatalog,
    missing: list[str],
) -> tuple[int, dict[str, tuple[int, ...]], dict[str, int]]:
    """Pick a notification corroborated by independent inventory operations."""
    stats: _Stats | None = discs.extra.get("stats")
    disc_templates = {d.uid: d.template_id for _, d in discs.pairs}
    weapon_templates = {w.uid: w.template_id for _, w in weapons.pairs} if weapons else {}

    def known_ids(entity: _EntityResult, name: str) -> set[int]:
        key = entity.fields.get(name)
        return {key.decode(record) for record in entity.records} - {0} if key else set()

    def disc_score(records: list[Record]) -> int:
        if stats is None or not {"id", "level"} <= discs.fields.keys():
            return 0
        hits = 0
        for record in records:
            mains = _children(record, stats.main_field)
            uid = discs.fields["uid"].decode(record)
            template = discs.fields["id"].decode(record)
            if not (uid > 0 and _valid_disc_template(template, catalog) and len(mains) == 1
                    and template == disc_templates.get(str(uid), template)
                    and stats.main["key"].decode(mains[0]) in catalog.stat_map):
                return 0
            hits += 1
        return hits

    def entity_score(entity: _EntityResult, known: set[int], records: list[Record]) -> int:
        key = entity.fields["id"]
        instance = entity.fields.get("uid")
        for record in records:
            template = key.decode(record)
            if template not in known:
                return 0
            if instance is not None:
                uid = instance.decode(record)
                if uid <= 0 or template != weapon_templates.get(str(uid), template):
                    return 0
        return len(records)

    def overlaps(path: tuple[int, ...], paths: dict[str, tuple[int, ...]]) -> bool:
        return any(path[:len(other)] == other or other[:len(path)] == path for other in paths.values())

    def unique_best(scores: dict[tuple[int, ...], int]) -> tuple[tuple[int, ...], int] | None:
        ordered = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        if not ordered or (len(ordered) > 1 and ordered[0][1] == ordered[1][1]):
            return None
        return ordered[0]

    candidates = []
    for (cmd, disc_path), discs_delta in corpus.groups.items():
        if not disc_path or cmd in full_cmds or not (hits := disc_score(discs_delta)):
            continue
        paths, evidence = {"discUpserts": disc_path}, {"discUpserts": hits}
        groups = {p: records for (c, p), records in corpus.groups.items() if c == cmd}
        for name, entity in (("weaponUpserts", weapons), ("materialUpserts", materials), ("avatarUpserts", agents)):
            if entity is None or "id" not in entity.fields:
                continue
            known = known_ids(entity, "id")
            scores = {p: hits for p, records in groups.items() if p and not overlaps(p, paths)
                      and (hits := entity_score(entity, known, records))}
            if found := unique_best(scores):
                paths[name], evidence[name] = found

        for name, entity in (("discDeletes", discs), ("weaponDeletes", weapons)):
            upsert = paths.get(name.replace("Deletes", "Upserts"))
            if upsert is None or entity is None:
                continue
            known = known_ids(entity, "uid")
            uid = entity.fields["uid"]
            known.update(uid.decode(record) for record in groups[upsert])
            scores: Counter[tuple[int, ...]] = Counter()
            rejected: set[tuple[int, ...]] = set()
            # A packed list of known UIDs alone could be equipment or another reference.
            # Look for it beside the corresponding upsert, where the operation is anchored.
            parent = upsert[:-1]
            records = groups.get(parent, [])
            for record in records:
                for f in record:
                    path = parent + (f.number,)
                    if overlaps(path, paths):
                        continue
                    try:
                        values = decode_packed_varints(f.value) if f.wire == 2 else []
                    except ValueError:
                        rejected.add(path)
                        continue
                    if f.wire != 2 or any(value <= 0 for value in values):
                        rejected.add(path)
                    else:
                        # An instance can be created and removed after the login snapshot.
                        scores[path] += sum(value in known for value in values)
            if found := unique_best({path: count for path, count in scores.items() if count and path not in rejected}):
                paths[name], evidence[name] = found
        # Corroboration from different operations outranks repeated echoes of one object.
        # A different command can carry the same disc message (e.g. temporary equipment).
        deletions = sum(name.endswith("Deletes") for name in paths)
        disc_messages = len(set(corpus.owners[(cmd, disc_path)]))
        candidates.append(((len(paths), deletions, disc_messages), cmd, paths, evidence))

    candidates.sort(key=lambda item: item[0], reverse=True)
    if not candidates or (len(candidates) > 1 and candidates[0][0] == candidates[1][0]):
        cmd, paths, evidence = 0, {}, {}
    else:
        _, cmd, paths, evidence = candidates[0]
    for name, action in (
        ("discUpserts", "lock, upgrade or equip a disc"),
        ("weaponUpserts", "level up or refine a W-Engine; equipping one only updates the agent"),
        ("materialUpserts", "spend or gain a material"),
        ("avatarUpserts", "equip or unequip a disc on an agent"),
        ("discDeletes", "dismantle a disc"),
        ("weaponDeletes", "dismantle a W-Engine"),
    ):
        if name not in paths:
            missing.append(f"sync.{name} ({action} while capturing; layout may have changed)")
    return cmd, paths, evidence


# --------------------------------------------------------------------------- output


def _scalar(name: str, mapping: Mapping, *, repeated: bool = False) -> dict[str, Any]:
    return {
        "number": mapping.number, "name": name, "type": mapping.scalar_type, "repeated": repeated,
        "is_native_type": True, "is_enum": False, "xor_value": mapping.xor,
    }


def _message_field(name: str, number: int, type_name: str, *, repeated: bool) -> dict[str, Any]:
    return {
        "number": number, "name": name, "type": type_name, "repeated": repeated,
        "is_native_type": False, "is_enum": False, "xor_value": 0,
    }


_OPAQUE_TYPES = {0: "uint64", 1: "fixed64", 2: "bytes", 5: "fixed32"}


def _with_opaque(entry: dict[str, Any], observed: Counter[tuple[int, int]]) -> dict[str, Any]:
    """Describe observed top-level fields so session-key validation sees a complete message."""
    known = {f["number"] for f in entry["fields"]}
    wires: dict[int, Counter[int]] = defaultdict(Counter)
    for (number, wire), count in observed.items():
        wires[number][wire] += count
    for number, counts in sorted(wires.items()):
        if number in known or len(counts) != 1:
            continue
        wire = next(iter(counts))
        entry["fields"].append({
            "number": number, "name": f"unknown_{number}", "type": _OPAQUE_TYPES[wire], "repeated": False,
            "is_native_type": True, "is_enum": False, "xor_value": 0,
        })
    return entry


@dataclass
class InferenceResult:
    profile_dir: Path
    datamine: dict[str, Any]
    report: dict[str, Any]


def infer_profile(
    captures: list[Path],
    baseline_path: Path,
    out_dir: Path,
    *,
    version: str,
    seeds: dict[str, str],
    known_sessions: dict[tuple[int, int], tuple[int, str]] | None = None,
) -> InferenceResult:
    """Infer a profile from new-build captures, using a previous snapshot as known plaintext."""
    baseline = Snapshot.model_validate_json(Path(baseline_path).read_text(encoding="utf-8-sig"))
    seed_values = {region: parse_seed(value) for region, value in seeds.items()}
    sessions = decrypt_captures(captures, seed_values, known_sessions)
    if not any(not s.resumed for s in sessions):
        raise InferenceError(
            "No login could be decrypted. Capture from before login, and derive current seeds with "
            "`seed --online` if the initial seeds changed."
        )
    token_cmds = {s.token_cmd for s in sessions if not s.resumed}
    if len(token_cmds) != 1:
        raise InferenceError(f"Captures disagree on the login command: {sorted(token_cmds)}")
    token_cmd = token_cmds.pop()
    corpus = _Corpus(m for s in sessions for m in s.messages)
    catalog = GameCatalog()
    missing: list[str] = []
    if not baseline.complete:
        missing.append("baseline is partial (complete: false); fields may stay unresolved")

    discs = _solve_discs(corpus, baseline, missing)
    if discs is None:
        raise InferenceError(
            "No full drive disc list matched the baseline snapshot. Capture a complete login of the same "
            "account and pass a snapshot exported before the update."
        )
    weapons = _solve_weapons(corpus, baseline, missing, {discs.cmd})
    taken = {discs.cmd} | ({weapons.cmd} if weapons else set())
    agents = _solve_agents(corpus, baseline, missing, taken)
    taken |= {agents.cmd} if agents else set()
    materials = _solve_materials(corpus, baseline, missing, taken)
    full_cmds = taken | ({materials.cmd} if materials else set())
    sync_cmd, sync_paths, sync_evidence = _solve_sync(corpus, discs, weapons, agents, materials,
                                                     full_cmds | {token_cmd}, catalog, missing)
    token_uid = _solve_token_uid(sessions, baseline.player_uid)
    if token_uid is None:
        missing.append("tokenRsp.uid")
    team = _solve_team_panel([m for s in sessions for m in s.messages], baseline, sync_cmd,
                             full_cmds | {token_cmd}, missing)

    for label, entity, required in (
        ("disc", discs, _REQUIRED["disc"]),
        ("weapon", weapons, _REQUIRED["weapon"]),
        ("agent", agents, _REQUIRED["agent"]),
        ("material", materials, _REQUIRED["material"]),
    ):
        if entity is not None and not required <= set(entity.fields):
            absent = sorted(required - set(entity.fields))
            raise InferenceError(
                f"Could not resolve required {label} fields: {', '.join(absent)}. The evidence is missing or "
                "ambiguous. Use a complete baseline snapshot of the same account and a capture that includes "
                "the full inventory sync at login."
            )
    stats: _Stats = discs.extra["stats"]
    if not _REQUIRED["stat"] <= set(stats.main) or not _REQUIRED["stat"] <= set(stats.sub):
        raise InferenceError("Could not resolve the drive disc stat fields.")

    nap: list[dict[str, Any]] = []
    datamine: dict[str, Any] = {"xorSeeds": {region: f"{value:016X}" for region, value in seed_values.items()}}

    def entry(name: str, fields: list[dict[str, Any]], cmd: int | None = None) -> dict[str, Any]:
        item: dict[str, Any] = {"name": name, "fields": fields}
        if cmd is not None:
            item["cmd_id"] = cmd
        return item

    def command(name: str, cmd: int, leaves: dict[tuple[int, ...], dict[str, Any]]) -> None:
        wrappers: dict[tuple[int, ...], list[dict[str, Any]]] = defaultdict(list)
        for path, spec in leaves.items():
            wrappers[path[:-1]].append(spec)
            for end in range(1, len(path)):
                wrappers.setdefault(path[:end], [])
        for path in sorted(wrappers, key=lambda path: (-len(path), path)):
            if not path:
                continue
            type_name = name + "." + "_".join(map(str, path))
            nap.append(entry(type_name, wrappers[path]))
            wrappers[path[:-1]].append(_message_field(f"wrapper_{path[-1]}", path[-1], type_name, repeated=True))
        nap.append(_with_opaque(entry(name, wrappers[()], cmd), corpus.roots[cmd]))

    def full_list(name: str, entity: _EntityResult, list_name: str, item_type: str) -> dict[str, int | list[int]]:
        path = entity.path
        command(name, entity.cmd, {path: _message_field(list_name, path[-1], item_type, repeated=True)})
        return {list_name: path[0] if len(path) == 1 else list(path)}

    # Login
    token_fields = [_scalar("uid", token_uid)] if token_uid else []
    nap.append(_with_opaque(entry("Inferred.PlayerGetTokenScRsp", token_fields, token_cmd), corpus.roots[token_cmd]))
    datamine["cmdPlayerGetTokenScRsp"] = token_cmd
    if token_uid:
        datamine["tokenRsp"] = {"uid": token_uid.number}

    # Drive discs and stats
    stat_type_main = "Inferred.DiscStat"
    stat_type_sub = "Inferred.DiscStat"
    same_stat = all(_scalar(k, stats.main[k]) == _scalar(k, stats.sub[k]) for k in _REQUIRED["stat"])
    nap.append(entry(stat_type_sub, [_scalar(k, stats.sub[k]) for k in ("key", "base_value", "add_value")]))
    if not same_stat:
        stat_type_main = "Inferred.DiscMainStat"
        nap.append(entry(stat_type_main, [_scalar(k, stats.main[k]) for k in ("key", "base_value", "add_value")]))
    disc_scalars = [k for k in ("uid", "id", "level", "exp", "break_level", "locked", "discarded", "is_new") if k in discs.fields]
    nap.append(entry("Inferred.Disc", [_scalar(k, discs.fields[k]) for k in disc_scalars] + [
        _message_field("mainStat", stats.main_field, stat_type_main, repeated=True),
        _message_field("subStats", stats.sub_field, stat_type_sub, repeated=True),
    ]))
    datamine["equipData"] = full_list("Inferred.GetEquipDataScRsp", discs, "discs", "Inferred.Disc")
    datamine["cmdGetEquipDataScRsp"] = discs.cmd
    datamine["discInfo"] = {k: discs.fields[k].number for k in disc_scalars} | {
        "mainStat": stats.main_field, "subStats": stats.sub_field,
    }
    datamine["discStat"] = {k: stats.sub[k].number for k in ("key", "base_value", "add_value")}
    if not same_stat:
        datamine["discMainStat"] = {k: stats.main[k].number for k in ("key", "base_value", "add_value")}

    if weapons is not None:
        weapon_scalars = [k for k in ("uid", "id", "level", "phase", "modification", "exp", "locked", "is_new") if k in weapons.fields]
        nap.append(entry("Inferred.Weapon", [_scalar(k, weapons.fields[k]) for k in weapon_scalars]))
        datamine["weaponData"] = full_list("Inferred.GetWeaponDataScRsp", weapons, "weapons", "Inferred.Weapon")
        datamine["cmdGetWeaponDataScRsp"] = weapons.cmd
        datamine["weaponInfo"] = {k: weapons.fields[k].number for k in weapon_scalars}

    if agents is not None:
        equip = agents.extra["equip"]
        nap.append(entry("Inferred.AgentEquip", [_scalar("uid", equip["uid"]), _scalar("slot", equip["slot"])]))
        agent_fields = [_scalar(k, agents.fields[k]) for k in ("id", "level", "promotion", "mindscape", "weaponUid")]
        agent_fields.append(_message_field("dressed_equips", agents.fields["dressed_equips"].number, "Inferred.AgentEquip", repeated=True))
        agent_info = {k: agents.fields[k].number for k in ("id", "level", "promotion", "mindscape", "weaponUid", "dressed_equips")}
        if "skill" in agents.extra:
            skill = agents.extra["skill"]
            nap.append(entry("Inferred.AgentSkill", [_scalar("skill_type", skill["skill_type"]), _scalar("level", skill["level"])]))
            agent_fields.append(_message_field("skills", agents.fields["skills"].number, "Inferred.AgentSkill", repeated=True))
            agent_info["skills"] = agents.fields["skills"].number
            datamine["agentSkill"] = {"skill_type": skill["skill_type"].number, "level": skill["level"].number}
        for name in ("potentialId", "potentialActive"):
            if name in agents.fields:
                agent_fields.append(_scalar(name, agents.fields[name]))
                agent_info[name] = agents.fields[name].number
        nap.append(entry("Inferred.Agent", agent_fields))
        datamine["agentData"] = full_list("Inferred.GetAvatarDataScRsp", agents, "agents", "Inferred.Agent")
        datamine["cmdGetAvatarDataScRsp"] = agents.cmd
        datamine["agentInfo"] = agent_info
        datamine["agentEquip"] = {"uid": equip["uid"].number, "slot": equip["slot"].number}

    if materials is not None:
        nap.append(entry("Inferred.Material", [_scalar("id", materials.fields["id"]), _scalar("count", materials.fields["count"])]))
        datamine["itemData"] = full_list("Inferred.GetItemDataScRsp", materials, "materials", "Inferred.Material")
        datamine["cmdGetItemDataScRsp"] = materials.cmd
        datamine["materialInfo"] = {"id": materials.fields["id"].number, "count": materials.fields["count"].number}

    team_sync_path: tuple[int, ...] | None = None
    if team is not None:
        layout, team_sync_path = team
        # Member type, with any wrapper messages between the member and its property map.
        member_fields = [_scalar("agentId", layout.agent_id)]
        inner = {"number": layout.stats[-1], "name": "stats", "type": "bytes", "repeated": True,
                 "is_native_type": True, "is_enum": False, "xor_value": 0}
        for depth in range(len(layout.stats) - 1, 0, -1):
            wrapper = f"Inferred.TeamMember_{'_'.join(map(str, layout.stats[:depth]))}"
            nap.append(entry(wrapper, [inner]))
            inner = _message_field(f"wrapper_{layout.stats[depth - 1]}", layout.stats[depth - 1], wrapper, repeated=True)
        member_fields.append(inner)
        nap.append(entry("Inferred.TeamMember", member_fields))
        command("Inferred.TeamPanelScRsp", layout.cmd, {
            layout.members: _message_field("members", layout.members[-1], "Inferred.TeamMember", repeated=True),
        })
        datamine["cmdTeamPanelScRsp"] = layout.cmd
        datamine["teamPanel"] = {"members": list(layout.members), "agentId": layout.agent_id.number,
                                 "stats": list(layout.stats)}
        if team_sync_path:
            datamine["teamPanelSync"] = list(team_sync_path)

    datamine["cmdPlayerSyncNotify"] = sync_cmd
    if sync_cmd:
        item_types = {"discUpserts": "Inferred.Disc", "weaponUpserts": "Inferred.Weapon",
                      "avatarUpserts": "Inferred.Agent", "materialUpserts": "Inferred.Material"}
        leaves = {
            path: _message_field(name, path[-1], item_types[name], repeated=True) if name in item_types
            else _scalar(name, Mapping(path[-1]), repeated=True)
            for name, path in sync_paths.items()
        }
        if team_sync_path:
            leaves[team_sync_path] = _message_field("teamMembers", team_sync_path[-1], "Inferred.TeamMember", repeated=True)
        command("Inferred.PlayerSyncNotify", sync_cmd, leaves)
        item_root = sync_paths["discUpserts"][0]
        agent_path = sync_paths.get("avatarUpserts")
        legacy = all(len(path) == 2 and (path[0] != item_root if name == "avatarUpserts" else path[0] == item_root)
                     for name, path in sync_paths.items())
        if legacy:
            datamine["syncNotify"] = {"itemSync": item_root, "avatarSync": agent_path[0] if agent_path else 0} | {
                name: sync_paths.get(name, (0,))[-1] for name in _SYNC_NAMES
            }
        else:
            datamine["syncPaths"] = {name: list(path) for name, path in sync_paths.items()}

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(json.dumps({"version": version}, indent=4) + "\n", encoding="utf-8")
    (out_dir / "datamine.json").write_text(json.dumps(datamine, indent=4) + "\n", encoding="utf-8")
    (out_dir / "nap.json").write_text(json.dumps(nap, indent=1) + "\n", encoding="utf-8")

    def evidence(entity: _EntityResult | None) -> dict[str, Any] | None:
        if entity is None:
            return None
        info: dict[str, Any] = {
            "cmd": entity.cmd, "list_field": entity.path[-1], "list_path": list(entity.path), "records": len(entity.records),
            "paired": len(entity.pairs), "fields": {k: v.evidence() for k, v in entity.fields.items() if v.support or v.share < 1 or k in ("uid", "id")},
        }
        for key, value in entity.extra.items():
            if isinstance(value, _Stats):
                info["mainStat"] = {k: v.evidence() for k, v in value.main.items()}
                info["subStat"] = {k: v.evidence() for k, v in value.sub.items()}
            else:
                info[key] = {k: v.evidence() for k, v in value.items()}
        return info

    uid_evidence = token_uid.evidence() if token_uid else None
    if uid_evidence is not None:
        uid_evidence.pop("xor")
    report: dict[str, Any] = {
        "version": version,
        "capture_count": len(captures),
        "sessions": [{"region": s.region, "messages": len(s.messages), "resumed": s.resumed} for s in sessions],
        "baseline": {
            "protocol_version": baseline.protocol_version, "discs": len(baseline.discs),
            "weapons": len(baseline.weapons), "agents": len(baseline.agents), "materials": len(baseline.materials),
        },
        "login": {"cmd": token_cmd, "uid": uid_evidence},
        "discs": evidence(discs),
        "weapons": evidence(weapons),
        "agents": evidence(agents),
        "materials": evidence(materials),
        "sync": {"cmd": sync_cmd, "paths": sync_paths, "evidence": sync_evidence} if sync_cmd else None,
        "unresolved": missing,
    }
    # Only recordings that joined a running session get its key; a login recording derives its own.
    resume_keys: dict[str, dict[tuple[int, int], int]] = defaultdict(dict)
    for s in sessions:
        if s.resumed and s.session_key is not None:
            resume_keys[s.source][(s.conv, s.token)] = s.session_key
    report["verification"] = verify_profile(out_dir, captures, baseline, dict(resume_keys))
    (out_dir / "inference.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return InferenceResult(out_dir, datamine, report)


# --------------------------------------------------------------------------- verification


def verify_profile(
    profile_dir: Path,
    captures: list[Path],
    baseline: Snapshot,
    resume_sessions: dict[str, dict[tuple[int, int], int]] | None = None,
) -> dict[str, Any]:
    """Decode the captures with ``profile_dir`` and compare the result with the baseline.

    ``resume_sessions`` maps a capture path to the session keys of recordings that
    started after login.
    """
    archive: LiveDiscArchive | None = None
    kinds: Counter[str] = Counter()
    for path in captures:
        # Each recording has its own KCP position, so each gets a fresh decoder.
        decoder = ZzzProtocolDecoder(profile_dir, resume_sessions=(resume_sessions or {}).get(str(path)))
        archive = archive or LiveDiscArchive(protocol_version=decoder.protocol_version)
        for packet in iter_pcapng_udp(Path(path)):
            for event in decoder.feed_udp(packet.payload, packet.timestamp, packet.direction, packet.flow_id):
                kinds[event["kind"]] += 1
                archive.apply_event(event)
    assert archive is not None
    snap = archive.snapshot()
    catalog = GameCatalog()
    stat_ids = set(catalog.stat_map)
    old = {d.uid: d for d in baseline.discs}
    same = changed = 0
    for disc in snap.discs:
        before = old.get(disc.uid)
        if before is None:
            continue
        signature = lambda d: (d.template_id, d.main_stat.property_id, tuple((s.property_id, s.base_value) for s in d.sub_stats))
        if signature(disc) == signature(before):
            same += 1
        else:
            changed += 1
    caps = {"S": 15, "A": 12, "B": 9}
    problems = {
        "unknown_stat": sum(1 for d in snap.discs for s in [d.main_stat, *d.sub_stats] if s.property_id not in stat_ids),
        "level_above_rarity_cap": sum(1 for d in snap.discs if d.level > caps.get(d.rarity, 15)),
        "unknown_set": sum(1 for d in snap.discs if d.set_key.startswith("set-")),
        "equip_without_disc": sum(1 for a in snap.agents for u in a.equips.values() if u not in {d.uid for d in snap.discs}),
    }
    return {
        "events": dict(kinds),
        "region": snap.region,
        "player_uid_matches_baseline": bool(snap.player_uid) and snap.player_uid == baseline.player_uid,
        "complete": snap.complete,
        "counts": {"discs": len(snap.discs), "weapons": len(snap.weapons), "agents": len(snap.agents),
                   "materials": len(snap.materials)},
        "discs_matching_baseline": same,
        "discs_differing_from_baseline": changed,
        "agents_with_skills": sum(1 for a in snap.agents if a.skills),
        "agents_with_potential": sum(1 for a in snap.agents if a.potential),
        "team_panel_members": len(snap.team_panels),
        "consistency_problems": problems,
    }
