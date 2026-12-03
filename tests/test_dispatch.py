import json
import urllib.parse

import pytest

from zzz_disc_archiver import dispatch


def _write_client(directory, channel):
    path = directory / "ZenlessZoneZero_Data" / "resources.assets"
    path.parent.mkdir()
    params = {
        "Token": "fedcba0987654321",
        "DispatchSeed": "1234567890abcdef",
        "ChannelName": channel,
        "DispatchVersion": f"{channel}3.4.0",
    }
    path.write_bytes(b"\0Unity data \xff" + json.dumps(params).encode() + b"\x99\0")


def test_offline_seed_resolution_touches_only_profile(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("an offline lookup accessed client installation or network")

    monkeypatch.setattr(dispatch, "find_game_dir", unexpected)
    monkeypatch.setattr(dispatch, "_get_json", unexpected)
    result = dispatch.resolve_seeds()
    assert result.source == "bundled"
    assert set(result.seeds) == {"CN", "Asia", "America", "Europe", "TW,HK,MO"}
    assert all(len(seed) == 16 for seed in result.seeds.values())


def test_international_lookup_recognizes_regions_and_reports_partial_failure(tmp_path, monkeypatch):
    _write_client(tmp_path, "OSPRODWin")
    titles = ("America", "asia", "Europe", "TW, HK, MO")
    gateway_codes = dict(zip(titles, ("us", "as", "eu", "hmt")))
    gateway_hosts = {f"{code}.zenlesszonezero.com" for code in gateway_codes.values()}
    seen_gateways = set()

    def get_json(url, *, direct_first):
        assert direct_first is False
        parts = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parts.query)
        assert query["version"] == ["OSPRODWin3.4.0"]
        assert query["language"] == ["1"]
        assert query["token"] == ["fedcba0987654321"]
        if parts.path == "/query_dispatch":
            return {
                "region_list": [
                    {"title": title, "dispatch_url": f"https://{code}.zenlesszonezero.com/query_gateway"}
                    for title, code in gateway_codes.items()
                ]
            }
        assert parts.path == "/query_gateway"
        assert parts.hostname in gateway_hosts
        seen_gateways.add(parts.hostname)
        if parts.hostname == "eu.zenlesszonezero.com":
            raise dispatch.DispatchError("temporary gateway failure")
        return {"content": "gateway test data"}

    monkeypatch.setattr(dispatch, "_get_json", get_json)
    monkeypatch.setattr(dispatch, "_gateway_seed", lambda content, key: "1234567890ABCDEF")
    result = dispatch.resolve_seeds(online=True, game_dir=tmp_path)
    assert seen_gateways == gateway_hosts
    assert result.source == "live_gateway"
    assert result.dispatch_version == "OSPRODWin3.4.0"
    assert set(result.seeds) == {"America", "Asia", "TW,HK,MO"}
    assert "Europe: temporary gateway failure" in result.warnings


def test_mainland_lookup_can_use_second_dispatch_host(tmp_path, monkeypatch):
    _write_client(tmp_path, "CNPRODWin")
    hosts = []

    def get_json(url, *, direct_first):
        assert direct_first is True
        parts = urllib.parse.urlsplit(url)
        hosts.append(parts.hostname)
        query = urllib.parse.parse_qs(parts.query)
        assert query["language"] == ["2"]
        if parts.path == "/query_dispatch":
            assert "seed" not in query and "token" not in query
            if "cn02" in parts.hostname:
                return {"region_list": []}
            return {
                "region_list": [
                    {"title": "Mainland region", "dispatch_url": "https://prod-gf-cn.juequling.com/query_gateway"}
                ]
            }
        assert query["token"] == ["fedcba0987654321"]
        return {"content": "gateway test data"}

    monkeypatch.setattr(dispatch, "_get_json", get_json)
    monkeypatch.setattr(dispatch, "_gateway_seed", lambda content, key: "1234567890ABCDEF")
    result = dispatch.resolve_seeds(online=True, game_dir=tmp_path)
    assert result.seeds == {"CN": "1234567890ABCDEF"}
    assert hosts == [
        "globaldp-prod-cn02.juequling.com",
        "globaldp-prod-cn01.juequling.com",
        "prod-gf-cn.juequling.com",
    ]


def test_unavailable_live_region_list_reports_response_code_without_request_parameters(tmp_path, monkeypatch):
    _write_client(tmp_path, "OSPRODWin")
    monkeypatch.setattr(
        dispatch, "_get_json", lambda url, *, direct_first: {"retcode": 72, "msg": "fedcba0987654321"}
    )
    with pytest.raises(dispatch.DispatchError, match="72") as exc:
        dispatch.resolve_seeds(online=True, game_dir=tmp_path)
    assert "fedcba0987654321" not in str(exc.value)


@pytest.mark.parametrize(
    "url",
    [
        "http://prod.juequling.com/query_gateway",
        "https://prod.juequling.com.invalid/query_gateway",
        "https://user@prod.juequling.com/query_gateway",
        "https://prod.zenlesszonezero.com:444/query_gateway",
    ],
)
def test_gateway_and_redirect_reject_unofficial_urls(url):
    redirects = dispatch._OfficialRedirects()
    with pytest.raises(dispatch.DispatchError, match="official HTTPS"):
        dispatch._with_query(url, {"token": "test parameter"})
    with pytest.raises(dispatch.DispatchError, match="official HTTPS"):
        redirects.redirect_request(None, None, 302, None, None, url)
