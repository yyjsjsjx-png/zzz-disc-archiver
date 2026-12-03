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

import json
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .archive import GameCatalog, LiveDiscArchive, skill_type
from .capture import iter_pcapng_udp
from .crypto import client_random_key, load_rsa_private_key, xor_bytes, xor_pad
from .models import AgentItem, DiscItem, Snapshot, WeaponItem
from .protocol import ProtocolError, ZzzProtocolDecoder, _KcpStream, extract_server_key, parse_seed
from .wire import Field, decode_packed_varints, parse_fields

_MAX_FIELD_NUMBER = 8191
_SEED_WINDOW = 12
_CONFIRMATIONS = 3
_PREFIX = 1024
_MIN_SHARE = 0.6
# A single value (the player UID) can only be matched with a bound on the XOR value.
# Observed XOR values are below 2**14; the bound leaves a margin.
_SINGLE_VALUE_XOR_LIMIT = 1 << 16
# Sanity bound for key fields matched against many values; 64x the observed range.
_KEY_XOR_LIMIT = 1 << 20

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
    pending: list[tuple[int, bytes]] = field(default_factory=list)
    messages: list[tuple[int, bytes]] = field(default_factory=list)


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
                stream = streams.setdefault((*session_id, packet.direction), _KcpStream())
                for message in stream.push(sn, frag, chunk, packet.timestamp):
                    yield session_id, packet.direction, packet.timestamp, message


def _structure_score(data: bytes, total: int, depth: int = 0) -> int:
    """Count well-formed protobuf fields in ``data`` (a prefix of ``total`` bytes); -1 if malformed."""
    complete = len(data) >= total
    offset = 0
    count = 0
    end = len(data)
    while offset < end:
        try:
            tag, offset = _read_varint(data, offset)
            number, wire = tag >> 3, tag & 7
            if number <= 0 or number > _MAX_FIELD_NUMBER or wire not in (0, 1, 2, 5):
                return -1
            if wire == 0:
                _, offset = _read_varint(data, offset)
            elif wire in (1, 5):
                offset += 8 if wire == 1 else 4
                if offset > end:
                    raise IndexError
            else:
                size, offset = _read_varint(data, offset)
                if offset + size > total:
                    return -1
                if offset + size > end:
                    # The prefix cut this field: look inside it if it is a nested message.
                    nested = _structure_score(data[offset:], size, depth + 1) if depth < 3 else 0
                    return count + max(0, nested)
                offset += size
        except IndexError:
            return -1 if complete else count
        count += 1
    return count


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
        if shift >= 70:
            raise IndexError


def _plausible(body: bytes, pad: bytes) -> bool | None:
    """True if the decrypted prefix is protobuf, False if malformed, None if inconclusive."""
    prefix = xor_bytes(body[:_PREFIX], pad)
    score = _structure_score(prefix, len(body))
    if score < 0:
        return False
    if score >= 3 or (len(body) <= _PREFIX and score >= 1):
        return True
    return None


def _advance_session(session: _Session, cmd: int, timestamp: float, body: bytes) -> None:
    if session.pad is not None:
        session.messages.append((cmd, xor_bytes(body, session.pad)))
        return
    session.pending.append((cmd, body))
    if len(body) < 32:
        return
    if session.candidates:
        kept = []
        for candidate in session.candidates:
            verdict = _plausible(body, candidate[1])
            if verdict is False:
                continue
            if verdict:
                candidate[2] += 1
            kept.append(candidate)
        session.candidates = kept
        if len(kept) == 1 and kept[0][2] >= _CONFIRMATIONS:
            session.session_key, session.pad = kept[0][0], kept[0][1]
            session.messages = [(c, xor_bytes(b, session.pad)) for c, b in session.pending]
            session.pending = []
            return
        if kept:
            return
    assert session.server_key is not None
    candidates = []
    for delta in range(-_SEED_WINDOW, _SEED_WINDOW + 1):
        key = session.server_key ^ client_random_key(int(timestamp) + delta)
        pad = xor_pad(key, session=True)
        if _plausible(body, pad):
            candidates.append([key, pad, 1])
    session.candidates = candidates


def decrypt_captures(paths: Iterable[Path], seeds: dict[str, int]) -> list[_Session]:
    """Recover login, region and session key without any message schema."""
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
        session = sessions.setdefault(session_id, _Session())
        if session.server_key is None:
            for region, pad in pads:
                plain = xor_bytes(body, pad)
                try:
                    server_key = extract_server_key(plain, rsa_key)
                except (ValueError, ProtocolError):
                    continue
                session.region, session.server_key = region, server_key
                session.token_cmd, session.token_plain = cmd, plain
                break
            continue
        _advance_session(session, cmd, timestamp, body)
    return [session for session in sessions.values() if session.pad is not None]


# --------------------------------------------------------------------------- corpus


def _message_or_none(data: bytes) -> Record | None:
    try:
        fields = parse_fields(data)
    except ValueError:
        return None
    if not fields or any(f.number > _MAX_FIELD_NUMBER for f in fields):
        return None
    return fields


def _int(record: Record, number: int) -> int | None:
    for f in record:
        if f.number == number and f.wire == 0:
            return f.value
    return None


def _children(record: Record, number: int) -> list[Record]:
    out = []
    for f in record:
        if f.number == number and f.wire == 2:
            sub = _message_or_none(f.value)
            if sub is not None:
                out.append(sub)
    return out


def _varint_numbers(records: Iterable[Record]) -> set[int]:
    return {f.number for r in records for f in r if f.wire == 0}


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

    def unique_ratio(self, group: tuple[int, tuple[int, ...]], number: int) -> float:
        """Share of values that are distinct within their own message."""
        per_message: dict[int, list[int]] = defaultdict(list)
        for owner, record in zip(self.owners[group], self.groups[group]):
            value = _int(record, number)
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

    def decode(self, record: Record) -> int:
        # The server omits zero values instead of sending ``0 ^ xor``.
        value = _int(record, self.number)
        return 0 if value is None else value ^ self.xor

    def evidence(self) -> dict[str, Any]:
        return {"field": self.number, "xor": self.xor, "share": round(self.share, 4), "support": self.support}


def _spread(items: list[int], count: int) -> list[int]:
    step = max(1, len(items) // count)
    return items[::step][:count]


def _match_keys(values: list[int], known: set[int]) -> tuple[int, int]:
    """Find the XOR that maps the most ``values`` into ``known``; returns ``(xor, matches)``.

    Candidates come from both sides, so a small baseline still finds a large list and
    a small list still finds its place in a large baseline.
    """
    distinct = list(dict.fromkeys(values))
    if not distinct or not known:
        return 0, 0
    value_set = set(distinct)
    votes: Counter[int] = Counter()
    for value in _spread(distinct, 12):
        votes.update({x for k in known if (x := value ^ k) < _KEY_XOR_LIMIT})
    for k in _spread(sorted(known), 12):
        votes.update({x for v in value_set if (x := v ^ k) < _KEY_XOR_LIMIT})
    best = (0, 0)
    for xor, count in votes.most_common(12):
        if count < 2:
            break
        matches = sum((v ^ xor) in known for v in distinct)
        if matches > best[1]:
            best = (xor, matches)
    return best


def _solve_attr(
    pairs: list[tuple[Record, Any]],
    truth: Callable[[Any], int],
    candidates: Iterable[int],
    *,
    min_support: int = 1,
    records: list[Record] | None = None,
    bounds: tuple[int, int] | None = None,
) -> Mapping | None:
    """Vote for the field and XOR that reproduce ``truth`` across paired records.

    Returns ``None`` when the evidence is too thin or when two fields explain the known
    values equally well; guessing between them could silently mislabel a field.
    """
    ranked: list[tuple[tuple[float, int, int, int], Mapping]] = []
    for number in candidates:
        votes: Counter[int] = Counter()
        observed = [(_int(record, number), truth(entity)) for record, entity in pairs]
        for value, expected in observed:
            if value is not None:
                votes[value ^ expected] += 1
        if not votes:
            continue
        xor = votes.most_common(1)[0][0]
        if bounds and records:
            # Every item in the list, paired or not, must decode to a value the game allows.
            mapping = Mapping(number, xor)
            low, high = bounds
            if sum(low <= mapping.decode(r) <= high for r in records) < 0.99 * len(records):
                continue
        # Absent fields mean zero, so they agree exactly when the known value is zero.
        agree = sum(1 for value, expected in observed if (0 if value is None else value ^ xor) == expected)
        support = sum(1 for value, expected in observed if expected != 0 and value is not None and value ^ xor == expected)
        present = sum(1 for value, _ in observed if value is not None)
        explained = len({expected for value, expected in observed if (0 if value is None else value ^ xor) == expected})
        share = agree / len(pairs)
        ranked.append(((share, explained, support, present), Mapping(number, xor, share, support)))
    if not ranked:
        return None
    ranked.sort(key=lambda item: item[0], reverse=True)
    best = ranked[0]
    if best[1].share < _MIN_SHARE or best[1].support < min_support:
        return None
    if len(ranked) > 1 and ranked[1][0][:3] == best[0][:3]:
        return None
    return best[1]


def _solve_set(
    groups: list[tuple[list[Record], set[int]]],
    candidates: Iterable[int],
) -> list[Mapping]:
    """Solve an unordered child field: each parent's decoded values should equal its known set.

    Returns every candidate within 5% of the best. Some XOR differences permute a small
    set onto itself (for skill types, ``^3`` swaps 0/3, 1/2 and 5/6), so callers settle
    ties with a dependent field.
    """
    found: list[Mapping] = []
    total = sum(len(items) for items, _ in groups)
    for number in candidates:
        votes: Counter[int] = Counter()
        for items, known in groups:
            for item in items:
                value = _int(item, number)
                if value is not None:
                    votes.update({value ^ k for k in known})
        for xor, _ in votes.most_common(8):
            mapping = Mapping(number, xor)
            hits = sum(mapping.decode(i) in known for items, known in groups for i in items)
            found.append(Mapping(number, xor, hits / max(1, total), hits))
    if not found:
        return []
    top = max(m.support for m in found)
    return [m for m in found if m.support >= 0.95 * top and m.share >= _MIN_SHARE]


@dataclass
class _ListMatch:
    cmd: int
    list_field: int
    key: Mapping
    pairs: list[tuple[Record, Any]]
    records: list[Record]


def _find_lists(
    corpus: _Corpus,
    known: dict[int, Any],
    exclude_cmds: set[int],
    limit: int = 10,
) -> list[_ListMatch]:
    """Rank top-level repeated fields whose items carry the known entity keys."""
    keys = set(known)
    found: list[tuple[int, _ListMatch]] = []
    for (cmd, path), records in corpus.groups.items():
        if len(path) != 1 or cmd in exclude_cmds or len(records) < min(3, len(keys)):
            continue
        for number in _varint_numbers(records):
            values = [v for r in records if (v := _int(r, number)) is not None]
            distinct = set(values)
            # Keys are unique within one list message; low-cardinality fields are not keys.
            if len(distinct) < min(3, len(keys)) or corpus.unique_ratio((cmd, path), number) < 0.9:
                continue
            xor, _ = _match_keys(list(distinct), keys)
            matches = sum((v ^ xor) in keys for v in distinct)
            if matches < max(2, min(len(keys), len(distinct)) * 0.3):
                continue
            key = Mapping(number, xor, matches / len(records), matches)
            pairs = [(r, known[v ^ xor]) for r in records if (v := _int(r, number)) is not None and (v ^ xor) in known]
            found.append((matches, _ListMatch(cmd, path[0], key, pairs, records)))
    found.sort(key=lambda item: -item[0])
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
    best: tuple[float, _ListMatch, dict[str, Mapping], list[str]] | None = None
    for match in _find_lists(corpus, known, exclude_cmds):
        fields = {key_name: match.key}
        local_missing: list[str] = []
        _solve_attrs(match.pairs, specs, {match.key.number}, fields, local_missing, label, match.records)
        score = match.key.support + sum(m.share * len(match.pairs) for k, m in fields.items() if k != key_name)
        if best is None or score > best[0]:
            best = (score, match, fields, local_missing)
    if best is None:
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
    candidates = _varint_numbers(r for r, _ in pairs)
    for name, truth in specs:
        mapping = _solve_attr(pairs, truth, candidates - used, records=records, bounds=_BOUNDS.get(f"{label}.{name}"))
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
    best: tuple[float, int, dict[str, Mapping]] | None = None
    main: tuple[float, int, dict[str, Mapping]] | None = None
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
            key = _solve_attr(item_pairs, lambda s: s.property_id, _varint_numbers(r for r, _ in item_pairs))
            if key is None:
                continue
            fields = {"key": key}
            rest = _varint_numbers(r for r, _ in item_pairs) - {key.number}
            items = [r for r, _ in item_pairs]
            for name, truth in _STAT_ATTRS:
                mapping = _solve_attr(item_pairs, truth, rest, records=items, bounds=_BOUNDS.get(f"stat.{name}"))
                if mapping is not None:
                    fields[name] = mapping
                    rest.discard(mapping.number)
            rank = (key.share, len(item_pairs), fields)
            if kind == "sub" and (best is None or rank[:2] > best[:2]):
                best = (key.share, number, fields)
            if kind == "main" and (main is None or rank[:2] > main[:2]):
                main = (key.share, number, fields)
    if best is None or main is None or best[1] == main[1]:
        missing.append("disc.mainStat/subStats")
        return None
    sub_fields, main_fields = best[2], main[2]
    # Main stats always carry add_value 1, so prefer the substat solution when it fits.
    if "add_value" in sub_fields and main_fields.get("add_value") != sub_fields["add_value"]:
        main_fields["add_value"] = sub_fields["add_value"]
    for kind, fields in (("subStat", sub_fields), ("mainStat", main_fields)):
        for name in _REQUIRED["stat"] - set(fields):
            missing.append(f"{kind}.{name}")
    return _Stats(main[1], best[1], main_fields, sub_fields)


@dataclass
class _EntityResult:
    cmd: int
    list_field: int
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
    result = _EntityResult(match.cmd, match.list_field, fields, match.pairs, match.records)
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
    return _EntityResult(match.cmd, match.list_field, fields, match.pairs, match.records)


def _solve_agents(corpus: _Corpus, baseline: Snapshot, missing: list[str], exclude: set[int]) -> _EntityResult | None:
    known = {a.id: a for a in baseline.agents}
    found = _best_list(corpus, known, _AGENT_ATTRS, "id", "agent", exclude, missing)
    if found is None:
        missing.append("agent list")
        return None
    match, fields = found
    used = {m.number for m in fields.values()}
    result = _EntityResult(match.cmd, match.list_field, fields, match.pairs, match.records)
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
    return result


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
    best: tuple[float, int, Mapping, Mapping] | None = None
    for number in blobs:
        groups = [(_children(record, number), set(keys(entity))) for record, entity in pairs if keys(entity)]
        groups = [g for g in groups if g[0]]
        if not groups:
            continue
        for key_map in _solve_set(groups, _varint_numbers(i for items, _ in groups for i in items)):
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
            value_map = _solve_attr(value_pairs, lambda v: v, _varint_numbers(i for i, _ in value_pairs) - {key_map.number},
                                    records=all_items, bounds=bounds)
            if value_map is None:
                continue
            score = key_map.support + value_map.share * len(value_pairs)
            if best is None or score > best[0]:
                best = (score, number, key_map, value_map)
    return None if best is None else best[1:]


def _solve_materials(corpus: _Corpus, baseline: Snapshot, missing: list[str], exclude: set[int]) -> _EntityResult | None:
    known = {int(k): v for k, v in baseline.materials.items() if k.isdecimal()}
    found = _best_list(corpus, known, [("count", lambda c: c)], "id", "material", exclude, missing)
    if found is None:
        missing.append("material list")
        return None
    match, fields = found
    return _EntityResult(match.cmd, match.list_field, fields, match.pairs, match.records)


def _solve_token_uid(sessions: list[_Session], player_uid: str) -> Mapping | None:
    if not player_uid.isdecimal():
        return None
    target = int(player_uid)
    found: Counter[tuple[int, int]] = Counter()
    for session in sessions:
        record = _message_or_none(session.token_plain) or []
        for f in record:
            if f.wire == 0 and (f.value ^ target) < _SINGLE_VALUE_XOR_LIMIT:
                found[(f.number, f.value ^ target)] += 1
    if not found:
        return None
    (number, xor), count = min(found.items(), key=lambda item: (-item[1], item[0][1]))
    return Mapping(number, xor, 1.0, count)


# --------------------------------------------------------------------------- incremental sync


def _decode_disc(record: Record, fields: dict[str, Mapping]) -> tuple[int, int]:
    return fields["uid"].decode(record), fields["id"].decode(record)


def _valid_disc_template(template_id: int, catalog: GameCatalog) -> bool:
    if template_id in catalog.equipment:
        return True
    return 30000 <= template_id < 40000 and 1 <= template_id % 10 <= 6 and 2 <= (template_id // 10) % 10 <= 4


def _solve_sync(
    corpus: _Corpus,
    discs: _EntityResult,
    weapons: _EntityResult | None,
    agents: _EntityResult | None,
    materials: _EntityResult | None,
    full_cmds: set[int],
    catalog: GameCatalog,
    missing: list[str],
) -> dict[str, Any]:
    disc_uids = {discs.fields["uid"].decode(r) for r in discs.records}
    disc_uids |= {int(d.uid) for _, d in discs.pairs}

    def best_path(score: Callable[[list[Record]], int], *, cmd: int | None = None, parent: int | None = None,
                  not_parent: int | None = None,
                  avoid: set[tuple[int, int]] = frozenset()) -> tuple[int, int, int, int] | None:  # type: ignore[assignment]
        best = None
        for (group_cmd, path), records in corpus.groups.items():
            if len(path) != 2 or group_cmd in full_cmds or (path[0], path[1]) in avoid:
                continue
            if cmd is not None and group_cmd != cmd:
                continue
            if (parent is not None and path[0] != parent) or (not_parent is not None and path[0] == not_parent):
                continue
            value = score(records)
            if value > 0 and (best is None or value > best[3]):
                best = (group_cmd, path[0], path[1], value)
        return best

    def disc_score(records: list[Record]) -> int:
        if "id" not in discs.fields:
            return 0
        return sum(
            1 for r in records
            if _valid_disc_template(discs.fields["id"].decode(r), catalog)
            and 0 <= discs.fields["level"].decode(r) <= 15
        ) if "level" in discs.fields else 0

    result: dict[str, Any] = {}
    found = best_path(disc_score)
    if found is None:
        missing.append("sync.discUpserts (lock, upgrade or equip a disc while capturing)")
        return result
    cmd, item_sync, disc_upserts, hits = found
    result.update(cmd=cmd, itemSync=item_sync, discUpserts=disc_upserts, evidence={"discUpserts": hits})
    taken = {(item_sync, disc_upserts)}

    if weapons is not None and {"id", "level"} <= set(weapons.fields):
        weapon_ids = {w.template_id for _, w in weapons.pairs}

        def weapon_score(records: list[Record]) -> int:
            return sum(1 for r in records if weapons.fields["id"].decode(r) in weapon_ids
                       and 0 <= weapons.fields["level"].decode(r) <= 60)

        found = best_path(weapon_score, cmd=cmd, parent=item_sync, avoid=taken)
        if found:
            result["weaponUpserts"] = found[2]
            result["evidence"]["weaponUpserts"] = found[3]
            taken.add((item_sync, found[2]))
    if materials is not None and "id" in materials.fields:
        material_ids = {materials.fields["id"].decode(r) for r in materials.records}

        def material_score(records: list[Record]) -> int:
            return sum(1 for r in records if materials.fields["id"].decode(r) in material_ids)

        found = best_path(material_score, cmd=cmd, parent=item_sync, avoid=taken)
        if found:
            result["materialUpserts"] = found[2]
            result["evidence"]["materialUpserts"] = found[3]
            taken.add((item_sync, found[2]))
    if agents is not None and "id" in agents.fields:
        agent_ids = {a.id for _, a in agents.pairs}

        def agent_score(records: list[Record]) -> int:
            return sum(1 for r in records if agents.fields["id"].decode(r) in agent_ids)

        found = best_path(agent_score, cmd=cmd, not_parent=item_sync, avoid=taken)
        if found:
            result["avatarSync"], result["avatarUpserts"] = found[1], found[2]
            result["evidence"]["avatarUpserts"] = found[3]

    # Deletions are packed uid lists inside the item sync message.
    weapon_uids = {int(w.uid) for _, w in weapons.pairs} if weapons else set()
    if weapons is not None:
        weapon_uids |= {weapons.fields["uid"].decode(r) for r in weapons.records}
    containers = corpus.groups.get((cmd, (item_sync,)), [])
    upsert_fields = {result.get(k) for k in ("discUpserts", "weaponUpserts", "materialUpserts")}
    for name, known in (("discDeletes", disc_uids), ("weaponDeletes", weapon_uids)):
        scores: Counter[int] = Counter()
        for record in containers:
            for f in record:
                if f.wire != 2 or f.number in upsert_fields:
                    continue
                try:
                    values = decode_packed_varints(f.value)
                except ValueError:
                    continue
                if values and all(v in known for v in values):
                    scores[f.number] += len(values)
        for number in (result.get("discDeletes"),):
            scores.pop(number, None)
        if scores:
            number, hits = scores.most_common(1)[0]
            result[name] = number
            result["evidence"][name] = hits
    for name, action in (
        ("weaponUpserts", "level up or equip a W-Engine"),
        ("materialUpserts", "spend or gain a material"),
        ("avatarUpserts", "equip or unequip a disc on an agent"),
        ("discDeletes", "dismantle a disc"),
        ("weaponDeletes", "dismantle a W-Engine"),
    ):
        if name not in result:
            missing.append(f"sync.{name} ({action} while capturing)")
    return result


# --------------------------------------------------------------------------- output


def _scalar(name: str, mapping: Mapping, *, repeated: bool = False) -> dict[str, Any]:
    return {
        "number": mapping.number, "name": name, "type": "uint32", "repeated": repeated,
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
) -> InferenceResult:
    """Infer a profile from new-build captures, using a previous snapshot as known plaintext."""
    baseline = Snapshot.model_validate_json(Path(baseline_path).read_text(encoding="utf-8-sig"))
    seed_values = {region: parse_seed(value) for region, value in seeds.items()}
    sessions = decrypt_captures(captures, seed_values)
    if not sessions:
        raise InferenceError(
            "No login could be decrypted. Capture from before login, and derive current seeds with "
            "`seed --online` if the initial seeds changed."
        )
    token_cmds = {s.token_cmd for s in sessions}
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
    sync = _solve_sync(corpus, discs, weapons, agents, materials, full_cmds, catalog, missing)
    token_uid = _solve_token_uid(sessions, baseline.player_uid)
    if token_uid is None:
        missing.append("tokenRsp.uid")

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

    # Login
    token_fields = [_scalar("uid", token_uid)] if token_uid else []
    nap.append(_with_opaque(entry("Inferred.PlayerGetTokenScRsp", token_fields, token_cmd), corpus.roots[token_cmd]))
    datamine["cmdPlayerGetTokenScRsp"] = token_cmd
    if token_uid:
        datamine["tokenRsp"] = {"uid": token_uid.number}

    # Drive discs and stats
    stat_type_main = "Inferred.DiscStat"
    stat_type_sub = "Inferred.DiscStat"
    same_stat = all(stats.main[k].number == stats.sub[k].number and stats.main[k].xor == stats.sub[k].xor
                    for k in _REQUIRED["stat"])
    nap.append(entry(stat_type_sub, [_scalar(k, stats.sub[k]) for k in ("key", "base_value", "add_value")]))
    if not same_stat:
        stat_type_main = "Inferred.DiscMainStat"
        nap.append(entry(stat_type_main, [_scalar(k, stats.main[k]) for k in ("key", "base_value", "add_value")]))
    disc_scalars = [k for k in ("uid", "id", "level", "exp", "break_level", "locked", "discarded", "is_new") if k in discs.fields]
    nap.append(entry("Inferred.Disc", [_scalar(k, discs.fields[k]) for k in disc_scalars] + [
        _message_field("mainStat", stats.main_field, stat_type_main, repeated=True),
        _message_field("subStats", stats.sub_field, stat_type_sub, repeated=True),
    ]))
    nap.append(_with_opaque(entry("Inferred.GetEquipDataScRsp", [
        _message_field("discs", discs.list_field, "Inferred.Disc", repeated=True),
    ], discs.cmd), corpus.roots[discs.cmd]))
    datamine["cmdGetEquipDataScRsp"] = discs.cmd
    datamine["equipData"] = {"discs": discs.list_field}
    datamine["discInfo"] = {k: discs.fields[k].number for k in disc_scalars} | {
        "mainStat": stats.main_field, "subStats": stats.sub_field,
    }
    datamine["discStat"] = {k: stats.sub[k].number for k in ("key", "base_value", "add_value")}
    if not same_stat:
        raise InferenceError("Main stats and substats use different field layouts; the datamine format needs one.")

    if weapons is not None:
        weapon_scalars = [k for k in ("uid", "id", "level", "phase", "modification", "exp", "locked", "is_new") if k in weapons.fields]
        nap.append(entry("Inferred.Weapon", [_scalar(k, weapons.fields[k]) for k in weapon_scalars]))
        nap.append(_with_opaque(entry("Inferred.GetWeaponDataScRsp", [
            _message_field("weapons", weapons.list_field, "Inferred.Weapon", repeated=True),
        ], weapons.cmd), corpus.roots[weapons.cmd]))
        datamine["cmdGetWeaponDataScRsp"] = weapons.cmd
        datamine["weaponData"] = {"weapons": weapons.list_field}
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
        nap.append(entry("Inferred.Agent", agent_fields))
        nap.append(_with_opaque(entry("Inferred.GetAvatarDataScRsp", [
            _message_field("agents", agents.list_field, "Inferred.Agent", repeated=True),
        ], agents.cmd), corpus.roots[agents.cmd]))
        datamine["cmdGetAvatarDataScRsp"] = agents.cmd
        datamine["agentData"] = {"agents": agents.list_field}
        datamine["agentInfo"] = agent_info
        datamine["agentEquip"] = {"uid": equip["uid"].number, "slot": equip["slot"].number}

    if materials is not None:
        nap.append(entry("Inferred.Material", [_scalar("id", materials.fields["id"]), _scalar("count", materials.fields["count"])]))
        nap.append(_with_opaque(entry("Inferred.GetItemDataScRsp", [
            _message_field("materials", materials.list_field, "Inferred.Material", repeated=True),
        ], materials.cmd), corpus.roots[materials.cmd]))
        datamine["cmdGetItemDataScRsp"] = materials.cmd
        datamine["itemData"] = {"materials": materials.list_field}
        datamine["materialInfo"] = {"id": materials.fields["id"].number, "count": materials.fields["count"].number}

    if sync:
        item_fields = [_message_field("discUpserts", sync["discUpserts"], "Inferred.Disc", repeated=True)]
        if "weaponUpserts" in sync:
            item_fields.append(_message_field("weaponUpserts", sync["weaponUpserts"], "Inferred.Weapon", repeated=True))
        if "materialUpserts" in sync:
            item_fields.append(_message_field("materialUpserts", sync["materialUpserts"], "Inferred.Material", repeated=True))
        for name in ("discDeletes", "weaponDeletes"):
            if name in sync:
                item_fields.append(_scalar(name, Mapping(sync[name]), repeated=True))
        nap.append(entry("Inferred.ItemSync", item_fields))
        sync_fields = [_message_field("itemSync", sync["itemSync"], "Inferred.ItemSync", repeated=False)]
        if "avatarSync" in sync:
            nap.append(entry("Inferred.AvatarSync", [
                _message_field("avatarUpserts", sync["avatarUpserts"], "Inferred.Agent", repeated=True),
            ]))
            sync_fields.append(_message_field("avatarSync", sync["avatarSync"], "Inferred.AvatarSync", repeated=False))
        nap.append(_with_opaque(entry("Inferred.PlayerSyncNotify", sync_fields, sync["cmd"]), corpus.roots[sync["cmd"]]))
        datamine["cmdPlayerSyncNotify"] = sync["cmd"]
        # Unobserved sync paths are disabled explicitly (field 0) instead of falling back to old numbers.
        datamine["syncNotify"] = {
            name: int(sync.get(name, 0))
            for name in ("itemSync", "avatarSync", "discUpserts", "discDeletes", "weaponUpserts",
                         "weaponDeletes", "materialUpserts", "avatarUpserts")
        }
    else:
        datamine["cmdPlayerSyncNotify"] = 0

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(json.dumps({"version": version}, indent=4) + "\n", encoding="utf-8")
    (out_dir / "datamine.json").write_text(json.dumps(datamine, indent=4) + "\n", encoding="utf-8")
    (out_dir / "nap.json").write_text(json.dumps(nap, indent=1) + "\n", encoding="utf-8")

    def evidence(entity: _EntityResult | None) -> dict[str, Any] | None:
        if entity is None:
            return None
        info: dict[str, Any] = {
            "cmd": entity.cmd, "list_field": entity.list_field, "records": len(entity.records),
            "paired": len(entity.pairs), "fields": {k: v.evidence() for k, v in entity.fields.items() if v.support or v.share < 1 or k in ("uid", "id")},
        }
        for key, value in entity.extra.items():
            if isinstance(value, _Stats):
                info["mainStat"] = {k: v.evidence() for k, v in value.main.items()}
                info["subStat"] = {k: v.evidence() for k, v in value.sub.items()}
            else:
                info[key] = {k: v.evidence() for k, v in value.items()}
        return info

    report: dict[str, Any] = {
        "version": version,
        "captures": [Path(p).name for p in captures],
        "sessions": [{"region": s.region, "messages": len(s.messages)} for s in sessions],
        "baseline": {
            "protocol_version": baseline.protocol_version, "discs": len(baseline.discs),
            "weapons": len(baseline.weapons), "agents": len(baseline.agents), "materials": len(baseline.materials),
        },
        "login": {"cmd": token_cmd, "uid": token_uid.evidence() if token_uid else None},
        "discs": evidence(discs),
        "weapons": evidence(weapons),
        "agents": evidence(agents),
        "materials": evidence(materials),
        "sync": sync or None,
        "unresolved": missing,
    }
    report["verification"] = verify_profile(out_dir, captures, baseline)
    (out_dir / "inference.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return InferenceResult(out_dir, datamine, report)


# --------------------------------------------------------------------------- verification


def verify_profile(profile_dir: Path, captures: list[Path], baseline: Snapshot) -> dict[str, Any]:
    """Decode the captures with ``profile_dir`` and compare the result with the baseline."""
    decoder = ZzzProtocolDecoder(profile_dir)
    archive = LiveDiscArchive(protocol_version=decoder.protocol_version)
    kinds: Counter[str] = Counter()
    for path in captures:
        for packet in iter_pcapng_udp(Path(path)):
            for event in decoder.feed_udp(packet.payload, packet.timestamp, packet.direction, packet.flow_id):
                kinds[event["kind"]] += 1
                archive.apply_event(event)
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
        "consistency_problems": problems,
    }
