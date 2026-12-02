"""Tests for the injectable `Transport` protocol and thread-safe conformance harness (#14)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import zipfile

from proviso import plugin_api
from proviso.core import conformance
from proviso.core import http as core_http
from proviso.core import registry
from proviso.core.http import DEFAULT_TRANSPORT, HttpTransport, Transport, use_transport
from proviso.core.limits import Limiter
from proviso.core.results import Hit, Result
from proviso.core.source import RecognizedEmpty, run_source
from proviso.core.store import Store
from proviso.sources import fec, icij, sanctions, usaspending


def test_transport_protocol_and_plugin_api_exports():
    assert isinstance(DEFAULT_TRANSPORT, Transport)
    assert isinstance(HttpTransport(), Transport)
    for sym in ("Transport", "HttpTransport", "DEFAULT_TRANSPORT", "use_transport"):
        assert hasattr(plugin_api, sym)
        assert sym in plugin_api.__all__


def test_conformance_does_not_mutate_module_globals_and_runs_concurrently():
    """`check_all_sources` never patches `sys.modules` / `os.environ` and is safe across worker threads."""
    orig_refs = {
        "http_fetch": core_http.fetch,
        "http_post": core_http.post_json,
        "usa_post": usaspending._post,
        "fec_dl": fec._download,
        "sanc_dl": sanctions.download_bulk_file,
    }
    saw_mismatch: list[str] = []
    stop_watch = threading.Event()

    def _watcher():
        while not stop_watch.is_set():
            if core_http.fetch is not orig_refs["http_fetch"]:
                saw_mismatch.append("http_fetch")
            if core_http.post_json is not orig_refs["http_post"]:
                saw_mismatch.append("http_post")
            if usaspending._post is not orig_refs["usa_post"]:
                saw_mismatch.append("usa_post")
            if fec._download is not orig_refs["fec_dl"]:
                saw_mismatch.append("fec_dl")
            if sanctions.download_bulk_file is not orig_refs["sanc_dl"]:
                saw_mismatch.append("sanc_dl")
            stop_watch.wait(0.001)

    wt = threading.Thread(target=_watcher, daemon=True)
    wt.start()
    try:
        reports = conformance.check_all_sources(include_optional=True)
        assert len(reports) >= 27
        assert all(r["passed"] for r in reports), [r for r in reports if not r["passed"]]

        names = [s.name for s in registry.all_specs(include_optional=True)]
        with ThreadPoolExecutor(max_workers=6) as pool:
            par_reports = list(
                pool.map(lambda n: conformance.check_source(n, include_optional=True), names)
            )
        assert all(r["passed"] for r in par_reports), [r for r in par_reports if not r["passed"]]
    finally:
        stop_watch.set()
        wt.join(timeout=2.0)

    assert not saw_mismatch, f"Detected module monkeypatching during conformance: {set(saw_mismatch)}"


def test_explicit_transport_injection_across_bespoke_sources(tmp_path):
    """Explicit `transport=` works end-to-end on `run_source`, `usaspending`, `fec`, `sanctions`, and `icij`."""
    calls: list[tuple[str, str]] = []

    class _RecordingTransport:
        def get(self, url: str, *, source: str, query: str = "", **kw):
            calls.append(("get", url))
            return json.dumps({"items": [{"title": "Row One", "url": "https://example.org/r1"}]}), None

        def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
            calls.append(("post_json", url))
            return json.dumps({
                "results": {
                    g: (2 if g == "contracts" else 0)
                    for g in usaspending.AWARD_GROUPS
                },
                "page_metadata": {"hasNext": False},
            }), None

        def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
            calls.append(("download_file", url))
            dest.parent.mkdir(parents=True, exist_ok=True)
            if "fec.gov" in url:
                with zipfile.ZipFile(dest, "w") as zf:
                    if "pas2" in url:
                        zf.writestr(
                            "itpas2.txt",
                            "C00000001|N|YE|P2008|28930167488|24K|CCM|ACME PAC|WASHINGTON|DC|20001|||12032007|5000|C00000002|H0MI08042|SB23.4889|318083|||4022020081084957002\n",
                        )
                    else:
                        zf.writestr("itoth.txt", "")
                return dest, None
            if "offshoreleaks" in url:
                with zipfile.ZipFile(dest, "w") as zf:
                    zf.writestr(
                        "nodes-entities.csv",
                        "node_id,name,jurisdiction_description,country_codes,sourceID,incorporation_date,status\n"
                        "1,Acme Offshore Ltd,Panama,PAN,Panama Papers,2012-01-01,Active\n",
                    )
                    zf.writestr("relationships.csv", "node_id_start,rel_type,node_id_end\n")
                return dest, None
            if "SDN.CSV" in url:
                dest.write_text('36,"ACME SANCTIONED",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n')
                return dest, None
            dest.write_text("Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n1001;UNRELATED;UKRAINE\n")
            return dest, None

    tx = _RecordingTransport()
    assert isinstance(tx, Transport)

    with Store(tmp_path / "s.db") as st:
        lim = Limiter(st)
        def _parse_items(raw: str):
            items = json.loads(raw).get("items") or []
            if not items:
                return RecognizedEmpty("items: []")
            return [
                Result(title=it["title"], url=it["url"], source="sec")
                for it in items
            ]

        out_rs = run_source(
            "acme",
            source="sec",
            url="https://example.org/items",
            searched="test",
            parse=_parse_items,
            store=st,
            limiter=lim,
            use_cache=False,
            corpus="test",
            not_searched=["other"],
            transport=tx,
        )
        assert isinstance(out_rs, Hit) and out_rs.results[0].title == "Row One"

        out_usa = usaspending.counts("Acme", store=st, limiter=lim, use_cache=False, transport=tx)
        assert isinstance(out_usa, Hit) and out_usa.results[0].meta["total_awards"] == 2

        out_fec = fec.between(
            "C00000001", "C00000002", 2008, 2008,
            store=st, limiter=lim, cache_dir=tmp_path / "fec", use_cache=False, transport=tx,
        )
        assert isinstance(out_fec, Hit) and out_fec.results

        out_sanc = sanctions.search(
            "ACME SANCTIONED",
            store=st, limiter=lim, cache_dir=tmp_path / "sanc", use_cache=False, transport=tx,
        )
        assert isinstance(out_sanc, Hit) and out_sanc.results

        out_icij = icij.search(
            "Acme Offshore",
            store=st, limiter=lim, cache_dir=tmp_path / "icij", use_cache=False, transport=tx,
        )
        assert isinstance(out_icij, Hit) and out_icij.results

    kinds = {k for k, _u in calls}
    assert kinds == {"get", "post_json", "download_file"}
