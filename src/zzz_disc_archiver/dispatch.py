"""Read bundled initial XOR seeds or resolve them from the official dispatch service."""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import RsaKey, derive_ec2b_seed, load_rsa_private_key, rsa_decrypt_multi
from .paths import DEFAULT_PROFILE, PROFILES_DIR

_CLIENT_ASSETS = Path("ZenlessZoneZero_Data") / "resources.assets"
_DISPATCH_URLS = {
    "CNPRODWin": (
        "https://globaldp-prod-cn02.juequling.com/query_dispatch",
        "https://globaldp-prod-cn01.juequling.com/query_dispatch",
    ),
    "OSPRODWin": ("https://globaldp-prod-os01.zenlesszonezero.com/query_dispatch",),
}
_OFFICIAL_SUFFIXES = (".juequling.com", ".zenlesszonezero.com")
_CLIENT_VERSION = re.compile(r"(CNPRODWin|OSPRODWin)\d+(?:\.\d+){2}", re.IGNORECASE)
_HEX_SEED = re.compile(r"[0-9a-fA-F]{16}")
_OS_REGIONS = {"asia": "Asia", "america": "America", "europe": "Europe", "tw,hk,mo": "TW,HK,MO"}
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class DispatchError(RuntimeError):
    """Dispatch discovery or gateway resolution failed."""


@dataclass(frozen=True)
class ClientDispatchParams:
    channel: str
    dispatch_version: str
    dispatch_seed: str = field(repr=False)
    token: str = field(repr=False)


@dataclass(frozen=True)
class SeedResult:
    seeds: dict[str, str]
    source: str
    dispatch_version: str | None = None
    warnings: tuple[str, ...] = ()


def _candidate_game_dirs() -> list[Path]:
    candidates = [Path.cwd()]
    if os.name == "nt":
        roots = [Path(f"{drive}:/") for drive in "CDE"]
        program_dirs = [
            Path(value)
            for name in ("ProgramFiles", "ProgramFiles(x86)")
            if (value := os.environ.get(name))
        ]
        for root in roots:
            program_dirs.extend((root / "Program Files", root / "Program Files (x86)"))
        for parent in program_dirs:
            candidates.extend(
                (parent / "HoYoPlay" / "games", parent / "HoYoPlay", parent)
            )
        candidates.extend(roots)
    return [
        directory
        for parent in dict.fromkeys(candidates)
        for directory in (parent, parent / "ZenlessZoneZero Game", parent / "ZenlessZoneZero Game CN")
    ]


def find_game_dir(preferred: Path | None = None) -> Path | None:
    """Look for the installed game in an explicit or common Windows location."""
    candidates = [Path(preferred)] if preferred is not None else _candidate_game_dirs()
    return next((path for path in candidates if (path / _CLIENT_ASSETS).is_file()), None)


def extract_dispatch_params(game_dir: Path) -> ClientDispatchParams:
    """Read the game client's embedded AppVersion JSON without loading the game."""
    raw = (game_dir / _CLIENT_ASSETS).read_bytes()
    marker = b'"DispatchVersion"'
    start = 0
    while (position := raw.find(marker, start)) >= 0:
        start = position + len(marker)
        opening = raw.rfind(b"{", max(0, position - 8192), position)
        if opening < 0:
            continue
        try:
            candidate, _ = json.JSONDecoder().raw_decode(
                raw[opening : opening + 16384].decode("utf-8", errors="replace")
            )
        except ValueError:
            continue
        if not isinstance(candidate, dict):
            continue
        version, seed, token = (candidate.get(key) for key in ("DispatchVersion", "DispatchSeed", "Token"))
        if not all(isinstance(value, str) for value in (version, seed, token)):
            continue
        if not _HEX_SEED.fullmatch(seed) or not _HEX_SEED.fullmatch(token):
            continue
        match = _CLIENT_VERSION.fullmatch(version)
        if match is None:
            raise DispatchError("The installed client is not a supported CN or international PC build.")
        channel = next(name for name in _DISPATCH_URLS if name.casefold() == match[1].casefold())
        declared_channel = candidate.get("ChannelName", channel)
        if not isinstance(declared_channel, str) or declared_channel.casefold() != channel.casefold():
            raise DispatchError("The installed client's channel does not match its dispatch version.")
        return ClientDispatchParams(channel, version, seed, token)
    raise DispatchError("resources.assets has no readable dispatch configuration.")


def _official_host(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        valid = (
            parts.scheme == "https"
            and host.endswith(_OFFICIAL_SUFFIXES)
            and parts.username is None
            and parts.password is None
            and parts.port in (None, 443)
        )
    except ValueError:
        valid = False
    if not valid:
        raise DispatchError("Dispatch returned a URL outside the official HTTPS domains.")
    return host


class _OfficialRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _official_host(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get_json(url: str, *, direct_first: bool) -> dict[str, Any]:
    host = _official_host(url)
    proxy_settings = ({}, None) if direct_first else (None, {})
    for settings in proxy_settings:
        handler = urllib.request.ProxyHandler(settings)
        opener = urllib.request.build_opener(handler, _OfficialRedirects())
        request = urllib.request.Request(url, headers={"User-Agent": "zzz-disc-archiver"})
        try:
            with opener.open(request, timeout=10) as response:
                data = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(data) > _MAX_RESPONSE_BYTES:
                raise DispatchError("The dispatch response exceeded the size limit.")
            value = json.loads(data)
            if isinstance(value, dict):
                return value
        except (OSError, ValueError, http.client.HTTPException):
            # urllib exceptions can contain the full URL and query parameters.
            continue
    raise DispatchError(f"Could not read a JSON response from {host}.")


def _with_query(url: str, params: dict[str, str]) -> str:
    _official_host(url)
    parts = urllib.parse.urlsplit(url)
    query = [
        (key, value)
        for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if key not in params
    ]
    query.extend(params.items())
    return parts._replace(query=urllib.parse.urlencode(query), fragment="").geturl()


def _discover_regions(
    client: ClientDispatchParams,
    query: dict[str, str],
    *,
    direct_first: bool,
) -> list[Any]:
    errors: list[str] = []
    for endpoint in _DISPATCH_URLS[client.channel]:
        try:
            response = _get_json(_with_query(endpoint, query), direct_first=direct_first)
        except DispatchError as exc:
            errors.append(str(exc))
            continue
        regions = response.get("region_list")
        if isinstance(regions, list) and regions:
            return regions
        retcode = response.get("retcode")
        if type(retcode) is int and retcode:
            errors.append(f"Dispatch response code: {retcode}.")
    detail = " ".join(dict.fromkeys(errors))
    raise DispatchError(f"No region list was returned for {client.channel}. {detail}".rstrip())


def _gateway_seed(content: Any, key: RsaKey) -> str:
    if not isinstance(content, str) or not content:
        raise DispatchError("The gateway returned no encrypted configuration.")
    try:
        decrypted = rsa_decrypt_multi(base64.b64decode(content, validate=True), key)
        info = json.loads(decrypted.split(b"\0", 1)[0])
    except ValueError:
        raise DispatchError("The gateway returned an unreadable encrypted configuration.") from None

    if not isinstance(info, dict):
        raise DispatchError("The gateway returned an invalid configuration.")
    retcode = info.get("retcode", 0)
    if retcode not in (0, "0"):
        if retcode in (75, "75"):
            raise DispatchError("The gateway rejected the installed client's version or dispatch parameters (75).")
        raise DispatchError("The gateway rejected the client's dispatch request.")
    secret = info.get("client_secret_key")
    if not isinstance(secret, str):
        raise DispatchError("The gateway returned no Ec2b configuration.")
    try:
        return f"{derive_ec2b_seed(base64.b64decode(secret, validate=True)):016X}"
    except ValueError:
        raise DispatchError("The gateway returned an invalid Ec2b configuration.") from None


def fetch_live_seeds(client: ClientDispatchParams) -> SeedResult:
    """Derive seeds returned by the installed client's official dispatch family."""
    is_cn = client.channel == "CNPRODWin"
    base_query = {
        "version": client.dispatch_version,
        "language": "2" if is_cn else "1",
        "platform": "3",
        "channel_id": "1",
        "sub_channel_id": "1",
    }
    gateway_query = dict(base_query, rsa_ver="3", seed=client.dispatch_seed, token=client.token)
    discovery_query = base_query if is_cn else gateway_query
    entries = _discover_regions(client, discovery_query, direct_first=is_cn)
    rsa_key = load_rsa_private_key()
    seeds: dict[str, str] = {}
    warnings: list[str] = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            warnings.append(f"Dispatch entry {index} is malformed.")
            continue
        title = str(entry.get("title", ""))
        region = "CN" if is_cn else _OS_REGIONS.get("".join(title.split()).casefold())
        if region is None:
            warnings.append(f"Dispatch entry {index} has an unrecognized region title.")
            continue
        if region in seeds:
            continue
        gateway = entry.get("dispatch_url")
        if not isinstance(gateway, str):
            warnings.append(f"{region}: the gateway URL is missing.")
            continue
        try:
            response = _get_json(_with_query(gateway, gateway_query), direct_first=is_cn)
            seeds[region] = _gateway_seed(response.get("content"), rsa_key)
        except DispatchError as exc:
            warnings.append(f"{region}: {exc}")

    if not seeds:
        detail = " ".join(warnings)
        raise DispatchError(f"No seeds could be derived. {detail}".rstrip())
    expected_regions = ("CN",) if is_cn else tuple(_OS_REGIONS.values())
    missing = [region for region in expected_regions if region not in seeds]
    if missing:
        warnings.append(f"Live seeds unavailable for {', '.join(missing)}.")
    return SeedResult(seeds, "live_gateway", client.dispatch_version, tuple(warnings))


def resolve_seeds(
    *,
    profile_dir: Path = PROFILES_DIR / DEFAULT_PROFILE,
    online: bool = False,
    game_dir: Path | None = None,
) -> SeedResult:
    """Use the bundled profile offline or query the current installed game online."""
    if online:
        directory = find_game_dir(game_dir)
        if directory is None:
            raise DispatchError("Game resources.assets was not found. Pass the installed game directory with --game-dir.")
        return fetch_live_seeds(extract_dispatch_params(directory))

    datamine = json.loads((Path(profile_dir) / "datamine.json").read_text(encoding="utf-8-sig"))
    seeds = datamine["xorSeeds"]
    if not isinstance(seeds, dict) or not seeds or any(
        not isinstance(value, str) or not _HEX_SEED.fullmatch(value) for value in seeds.values()
    ):
        raise DispatchError("The bundled profile has an invalid initial seed table.")
    return SeedResult({region: value.upper() for region, value in seeds.items()}, "bundled")
