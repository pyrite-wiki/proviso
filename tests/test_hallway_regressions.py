"""Regression suite for the 2026-12-01 hallway usability pass (all 8 reported findings)."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

import proviso
from proviso import cli
from proviso.core import doctor
from proviso.core import http as http_mod
from proviso.core import limits as limits_mod
from proviso.core import registry
from proviso.core import store as store_mod
from proviso.core.results import Hit, RateLimited
from proviso.sources import arcgis, docs, socrata


LAYER_URL = "https://rtamaps2.soundtransit.org/arcgis/rest/services/PierceParcels/MapServer/0"


# ---------------------------------------------------------------------------
# Friction 1: Projection / order flags (`--out-fields`, `--select`, `--fetch-top`)
# must participate in cache keys rather than replaying stale `*` output.
# ---------------------------------------------------------------------------


def test_arcgis_out_fields_participates_in_cache_key(monkeypatch, kit):
    store, lim = kit
    seen_out_fields: list[str] = []

    def _fake_fetch(url, **kw):
        qs = parse_qs(urlparse(url).query)
        out_f = qs.get("outFields", [""])[0]
        seen_out_fields.append(out_f)
        if out_f == "*":
            attrs = {"OBJECTID": 101, "SHAPE_Area": -108460.4, "Business_Name": "DETENTION"}
        else:
            attrs = {
                "TaxParcelNumber": "0320251001",
                "Business_Name": "DETENTION",
                "Site_Address": "1623 E J ST",
            }
        return json.dumps({"features": [{"attributes": attrs}]}), None

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)

    r_star = arcgis.query(
        LAYER_URL,
        "DETENTION",
        field="Business_Name",
        out_fields="*",
        limit=3,
        store=store,
        limiter=lim,
        use_cache=True,
    )
    assert isinstance(r_star, Hit)
    assert "Site_Address" not in r_star.results[0].meta["attributes"]

    r_proj = arcgis.query(
        LAYER_URL,
        "DETENTION",
        field="Business_Name",
        out_fields="TaxParcelNumber,Business_Name,Site_Address",
        limit=3,
        store=store,
        limiter=lim,
        use_cache=True,
    )
    assert isinstance(r_proj, Hit)
    assert r_proj.coverage.cache_hits == 0
    assert r_proj.results[0].meta["attributes"]["Site_Address"] == "1623 E J ST"
    assert seen_out_fields == ["*", "TaxParcelNumber,Business_Name,Site_Address"]


def test_socrata_select_and_order_participate_in_cache_key(monkeypatch, kit):
    store, lim = kit
    seen_urls: list[str] = []

    def _fake_fetch(url, **kw):
        seen_urls.append(url)
        qs = parse_qs(urlparse(url).query)
        if "$select" in qs:
            return json.dumps([{"vendor_name": "ACME", "amount": "500"}]), None
        return json.dumps([{"vendor_name": "ACME"}]), None

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(socrata, "fetch", _fake_fetch)

    r1 = socrata.query("data.cityofnewyork.us", "abcd-1234", "ACME", store=store, limiter=lim, use_cache=True)
    r2 = socrata.query(
        "data.cityofnewyork.us",
        "abcd-1234",
        "ACME",
        select="vendor_name,amount",
        order="amount DESC",
        store=store,
        limiter=lim,
        use_cache=True,
    )
    assert isinstance(r1, Hit) and isinstance(r2, Hit)
    assert r2.coverage.cache_hits == 0
    assert r2.results[0].meta["row"]["amount"] == "500"
    assert len(seen_urls) == 2


def test_docs_fetch_top_participates_in_cache_key(monkeypatch, kit):
    store, lim = kit
    calls: list[str] = []

    def _fake_fetch(url, **kw):
        calls.append(url)
        if url.endswith("llms.txt"):
            return "- [Hooks Guide](https://code.claude.com/docs/en/hooks): Configure hooks\n", None
        return "<html><body>Full hooks reference body text for verification.</body></html>", None

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(docs, "_http_fetch", _fake_fetch)

    r0 = docs.search("Hooks", site="claude-code", fetch_top=0, store=store, limiter=lim, use_cache=True)
    r1 = docs.search("Hooks", site="claude-code", fetch_top=1, store=store, limiter=lim, use_cache=True)
    assert isinstance(r0, Hit) and isinstance(r1, Hit)
    assert r1.coverage.cache_hits == 0
    assert len(calls) == 3  # 1 index fetch for r0 + 1 index fetch + 1 page body fetch for r1


# ---------------------------------------------------------------------------
# Friction 2: Truncated `--limit` pages on ArcGIS and Socrata must query true
# corpus count rather than reporting `--limit` as `total_matches`.
# ---------------------------------------------------------------------------


def test_arcgis_reports_true_total_matches_not_limit(monkeypatch, kit, capsys):
    store, lim = kit
    calls: list[str] = []

    def _fake_fetch(url, **kw):
        calls.append(url)
        qs = parse_qs(urlparse(url).query)
        if qs.get("returnCountOnly") == ["true"]:
            return json.dumps({"count": 11}), None
        return (
            json.dumps({
                "exceededTransferLimit": True,
                "features": [
                    {"attributes": {"OBJECTID": i, "Business_Name": f"DETENTION {i}"}}
                    for i in (1, 2, 3)
                ],
            }),
            None,
        )

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(arcgis, "fetch", _fake_fetch)

    out = arcgis.query(
        LAYER_URL,
        "DETENTION",
        field="Business_Name",
        limit=3,
        store=store,
        limiter=lim,
        use_cache=False,
    )
    assert isinstance(out, Hit)
    assert len(out.results) == 3
    assert out.results[0].meta["total_matches"] == 11

    cli._emit(out, as_json=False)
    printed = capsys.readouterr().out
    assert "3 of 11 total_matches" in printed
    assert "cite 11, not 3" in printed


def test_arcgis_below_limit_skips_extra_count_request(monkeypatch, kit):
    store, lim = kit
    calls: list[str] = []

    def _fake_fetch(url, **kw):
        calls.append(url)
        return (
            json.dumps({
                "features": [
                    {"attributes": {"OBJECTID": 1, "Business_Name": "DETENTION 1"}},
                    {"attributes": {"OBJECTID": 2, "Business_Name": "DETENTION 2"}},
                ],
            }),
            None,
        )

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(arcgis, "fetch", _fake_fetch)

    out = arcgis.query(LAYER_URL, "DETENTION", field="Business_Name", limit=20, store=store, limiter=lim)
    assert isinstance(out, Hit)
    assert len(calls) == 1  # No extra returnCountOnly needed!
    assert out.results[0].meta["total_matches"] == 2


def test_socrata_reports_true_total_matches_when_truncated_by_limit(monkeypatch, kit):
    store, lim = kit

    def _fake_fetch(url, **kw):
        if "count" in url:
            return json.dumps([{"count": "14"}]), None
        return json.dumps([{"id": "1", "v": "A"}, {"id": "2", "v": "B"}, {"id": "3", "v": "C"}]), None

    monkeypatch.setattr(http_mod, "fetch", _fake_fetch)
    monkeypatch.setattr(socrata, "fetch", _fake_fetch)

    out = socrata.query("data.cityofnewyork.us", "abcd-1234", "A", limit=3, store=store, limiter=lim)
    assert isinstance(out, Hit)
    assert len(out.results) == 3
    assert out.results[0].meta["total_matches"] == 14


# ---------------------------------------------------------------------------
# Friction 3: Default ArcGIS title drops geometry/internal noise and links
# individual features rather than repeating bare layer URL.
# ---------------------------------------------------------------------------


def test_arcgis_default_title_drops_geometry_noise_and_prioritizes_parcel_fields(monkeypatch, kit):
    store, lim = kit
    raw_payload = json.dumps({
        "objectIdFieldName": "OBJECTID",
        "features": [
            {
                "attributes": {
                    "MapLegend": "Base Parcel",
                    "SHAPE_Length": 1402.55,
                    "SHAPE_Area": -108460.4,
                    "OBJECTID": 9912,
                    "TaxParcelNumber": "0320251001",
                    "Business_Name": "NORTHWEST DETENTION CENTER",
                    "Site_Address": "1623 E J ST",
                }
            }
        ],
    })
    monkeypatch.setattr(http_mod, "fetch", lambda *a, **kw: (raw_payload, None))

    out = arcgis.query(LAYER_URL, "DETENTION", field="Business_Name", store=store, limiter=lim)
    assert isinstance(out, Hit)
    r = out.results[0]
    assert r.title.startswith("Business_Name=NORTHWEST DETENTION CENTER")
    assert "TaxParcelNumber=0320251001" in r.title
    assert "Site_Address=1623 E J ST" in r.title
    assert "SHAPE_Area" not in r.title
    assert "SHAPE_Length" not in r.title
    assert "MapLegend" not in r.title
    assert "OBJECTID" not in r.title
    assert "objectIds=9912" in r.url


# ---------------------------------------------------------------------------
# Friction 4: `plugin init --dir X` warns about discovery path and `plugin run`
# accepts `.json` file paths directly + names `PROVISO_PLUGINS_DIR` on miss.
# ---------------------------------------------------------------------------


def test_plugin_init_custom_dir_warns_and_plugin_run_accepts_manifest_path(tmp_path, monkeypatch, capsys):
    custom_dir = tmp_path / "plug"
    rc_init = cli.main([
        "plugin", "init", "pierce_tmp_test",
        "--driver", "arcgis",
        "--layer-url", LAYER_URL,
        "--search-field", "Business_Name",
        "--dir", str(custom_dir),
    ])
    assert rc_init == 0
    init_out = capsys.readouterr().out
    assert "not on the default plugin search path" in init_out
    assert "PROVISO_PLUGINS_DIR" in init_out
    assert "plugin run" in init_out

    # Simulate fresh process where `pierce_tmp_test` was not registered in memory
    registry.REGISTRY.pop("pierce_tmp_test", None)

    # Unknown bare name explains searched directory and PROVISO_PLUGINS_DIR
    rc_miss = cli.main(["plugin", "run", "pierce_tmp_test", "DETENTION"])
    assert rc_miss == cli.EXIT_USAGE
    miss_err = capsys.readouterr().err
    assert "PROVISO_PLUGINS_DIR" in miss_err
    assert "manifest.json" in miss_err

    # Passing the `.json` path directly works without setting PROVISO_PLUGINS_DIR!
    monkeypatch.setattr(
        http_mod,
        "fetch",
        lambda *a, **kw: (
            json.dumps({"features": [{"attributes": {"OBJECTID": 7, "Business_Name": "DETENTION FACILITY"}}]}),
            None,
        ),
    )
    manifest_file = custom_dir / "pierce_tmp_test.json"
    rc_run = cli.main(["plugin", "run", str(manifest_file), "DETENTION"])
    assert rc_run == cli.EXIT_HIT
    run_out = capsys.readouterr().out
    assert "DETENTION FACILITY" in run_out
    registry.REGISTRY.pop("pierce_tmp_test", None)


# ---------------------------------------------------------------------------
# Friction 5 & 6: SEC EDGAR `extract` uses declared SEC `User-Agent` + `"sec"`
# rate-limit bucket, and `sec --help` shows shell-safe `'"exact phrase"'`.
# ---------------------------------------------------------------------------


def test_extract_sec_gov_uses_declared_sec_user_agent_and_sec_bucket(monkeypatch, capsys):
    sec_filing_url = "https://www.sec.gov/Archives/edgar/data/0000999999/000099999926000001/acme-20260331.htm"
    assert limits_mod.bucket_for_url(sec_filing_url) == "sec"

    seen_uas: list[str] = []

    class _FakeSecResp:
        def __init__(self, code: int, text: str):
            self.status_code = code
            self.text = text
            self.content = text.encode("utf-8")
            self.headers = {"content-type": "text/html"}
            self.url = sec_filing_url
            self.history = []

    def _fake_httpx_get(url, headers=None, **kw):
        ua = (headers or {}).get("User-Agent", "")
        seen_uas.append(ua)
        # Reproduce SEC EDGAR's Akamai rule: generic Mozilla UA without contact -> 403!
        if "mailto:" not in ua and "@" not in ua:
            return _FakeSecResp(403, "<html><body>403 Forbidden - Undeclared Automated Tool</body></html>")
        return _FakeSecResp(
            200,
            "<html><body><p>In Q1 2026, the Company acquired the remaining 89.3% interest in Fusus LLC for $240,000,000.</p></body></html>",
        )

    monkeypatch.setattr(http_mod.httpx, "get", _fake_httpx_get)

    rc = cli.main(["extract", sec_filing_url, "--grep", "remaining 89.3% interest"])
    assert rc == cli.EXIT_HIT
    out = capsys.readouterr().out
    assert "remaining 89.3% interest in Fusus LLC" in out
    assert seen_uas and seen_uas[0] == http_mod.sec_user_agent()
    assert store_mod.Store().count_calls("sec", 60) == 1


def test_sec_help_shows_shell_safe_phrase_quoting(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["sec", "--help"])
    assert exc.value.code == 0
    help_txt = capsys.readouterr().out
    assert "'\"exact phrase\"'" in help_txt


# ---------------------------------------------------------------------------
# Friction 7 & 8: Sub-second `RateLimited` spacing wait never prints
# `unspecified by the source` + `--version` / `doctor` include commit & path.
# ---------------------------------------------------------------------------


def test_subsecond_spacing_ratelimited_reports_1s_and_wait_hint(capsys):
    rl = RateLimited(
        query="DETENTION",
        source="arcgis",
        retry_after_s=0.32,  # type: ignore[arg-type]
        detail="arcgis: min interval 0.5s between calls (0.3s remaining)",
    )
    assert rl.retry_after_s == 1
    cli._emit(rl, as_json=False)
    out = capsys.readouterr().out
    assert "retry after: 1s" in out
    assert "unspecified by the source" not in out
    assert "--wait" in out


def test_version_banner_and_doctor_include_commit_and_package_dir(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    ver_out = capsys.readouterr().out.strip()
    assert proviso.__version__ in ver_out
    assert str(Path(proviso.__file__).resolve().parent) in ver_out

    sha = proviso.build_commit()
    assert sha and len(sha) == 7
    assert sha in ver_out

    rep = doctor.collect_diagnostics()
    assert rep["commit"] == sha
    assert Path(rep["package_dir"]).is_dir()
