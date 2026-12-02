"""Every source entry point, swept for the one invariant, generically.

The per-source absence tests in this suite are hand-written spot checks. They
are good, and they are only as complete as the list someone thought to write --
which is how `usaspending.dollar_sum` shipped a false absence with 209 tests
green: nobody spot-checked the one function that re-implements the shell by
hand, so nothing enforced the invariant there at all.

This file is the enforcement that does not depend on remembering. It walks
EVERY registered entry point and asserts the rule the package is named for:

    a failed retrieval may never be reported as a VerifiedAbsence.

The point is the next source. A contributor who adds one and forgets to write
its absence test still gets this sweep; a contributor who adds one and builds
its own coverage by hand -- the thing that caused both live bugs -- fails here.

Adding a source means adding a row to ENTRY_POINTS. That is deliberate: it is
one line, and it is the line that makes the guarantee cover you.
"""
from __future__ import annotations

import pathlib
import tempfile
import zipfile

import pytest

from proviso.core.results import AccessBlocker, Blocker, RateLimited, VerifiedAbsence


def _crossref_search(**kw):
    from proviso.sources import crossref
    return crossref.search("anything", **kw)


def _crossref_by_doi(**kw):
    from proviso.sources import crossref
    return crossref.by_doi("10.1000/xyz", **kw)


def _fedreg(**kw):
    from proviso.sources import federal_register
    return federal_register.search("anything", **kw)


def _courtlistener(**kw):
    from proviso.sources import courtlistener
    return courtlistener.search("anything", **kw)


def _courtlistener_docket(**kw):
    from proviso.sources import courtlistener
    return courtlistener.docket("dcd:1:26-cv-01352", **kw)


def _propublica(**kw):
    from proviso.sources import propublica_disclosures
    return propublica_disclosures.search("anything", **kw)


def _oscn(**kw):
    from proviso.sources import oscn
    return oscn.search("caddo", lname="mercer", **kw)


def _docs(**kw):
    from proviso.sources import docs
    return docs.search("anything", **kw)


def _lda(**kw):
    from proviso.sources import lda
    return lda.search(client_name="anything", **kw)


def _fec(**kw):
    from proviso.sources import fec
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "fec_cache"
    return fec.between("C0AAAAAAAA", "C0BBBBBBBB", 2008, 2008, cache_dir=cache_dir, **kw)


def _samgov(**kw):
    from proviso.sources import samgov
    return samgov.search("anything", **kw)


def _exclusions(**kw):
    from proviso.sources import exclusions
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "exclusions_cache"
    return exclusions.search("anything", cache_dir=cache_dir, **kw)


def _nonprofit(**kw):
    from proviso.sources import nonprofit
    return nonprofit.search("anything", **kw)


def _sec_fulltext(**kw):
    from proviso.sources import sec
    return sec.fulltext("anything", **kw)


def _sec_submissions(**kw):
    from proviso.sources import sec
    return sec.submissions("0001070985", **kw)


def _gleif_search(**kw):
    from proviso.sources import gleif
    return gleif.search("anything", **kw)


def _gleif_hierarchy(**kw):
    from proviso.sources import gleif
    return gleif.hierarchy("549300PROBESUB000139", **kw)


def _sanctions(**kw):
    from proviso.sources import sanctions
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "sanctions_cache"
    return sanctions.search("anything", cache_dir=cache_dir, **kw)


def _fara(**kw):
    from proviso.sources import fara
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "fara_cache"
    return fara.search("anything", cache_dir=cache_dir, **kw)


def _wayback(**kw):
    from proviso.sources import wayback
    return wayback.search("https://example.gov/contract", **kw)


def _openalex(**kw):
    from proviso.sources import openalex
    return openalex.search("anything", **kw)


def _socrata(**kw):
    from proviso.sources import socrata
    return socrata.query("data.cityofnewyork.us", "abcd-1234", "anything", **kw)


def _arcgis(**kw):
    from proviso.sources import arcgis
    return arcgis.query("https://gis.example.gov/arcgis/rest/services/Parcels/FeatureServer/0",
                        "anything", field="OWNER", **kw)


def _rest_manifest(**kw):
    from proviso.sources import rest_manifest
    return rest_manifest.query(
        "anything",
        endpoint="https://api.example.gov/v1/search",
        not_searched=["records outside the example API"],
        **kw,
    )


def _kev(**kw):
    from proviso.sources import kev
    return kev.search("anything", **kw)


def _crtsh(**kw):
    from proviso.sources import crtsh
    return crtsh.search("anything.example.gov", **kw)


def _epa(**kw):
    from proviso.sources import epa
    return epa.search("anything", **kw)


def _openfda(**kw):
    from proviso.sources import openfda
    return openfda.search("anything", **kw)


def _cfpb(**kw):
    from proviso.sources import cfpb
    return cfpb.search("anything", **kw)


def _icij(**kw):
    from proviso.sources import icij
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "icij_cache"
    return icij.search("anything", cache_dir=cache_dir, **kw)


def _brokers(**kw):
    from proviso.sources import brokers
    cache_dir = pathlib.Path(tempfile.mkdtemp()) / "brokers_cache"
    return brokers.search("anything", state="CA", cache_dir=cache_dir, **kw)


def _gdelt(**kw):
    from proviso.sources import gdelt
    return gdelt.search("anything", **kw)


def _packages(**kw):
    from proviso.sources import packages
    return packages.search("anything", registry="pypi", **kw)


def _osv_search(**kw):
    from proviso.sources import osv
    return osv.search("anything", ecosystem="PyPI", version="1.0.0", epss=False, **kw)


def _osv_by_id(**kw):
    from proviso.sources import osv
    return osv.by_id("GHSA-jfh8-c2jp-5v3q", epss=False, **kw)


def _montana_cadastral(**kw):
    from proviso.core.registry import get_spec, include_optional_plugins
    with include_optional_plugins():
        return get_spec("montana_cadastral").run("anything", **kw)


def _nyc_contracts(**kw):
    from proviso.core.registry import get_spec, include_optional_plugins
    with include_optional_plugins():
        return get_spec("nyc_contracts").run("anything", **kw)


def _chicago_contracts(**kw):
    from proviso.core.registry import get_spec, include_optional_plugins
    with include_optional_plugins():
        return get_spec("chicago_contracts").run("anything", **kw)


def _usa_search(**kw):
    from proviso.sources import usaspending
    return usaspending.search("anything", **kw)


def _usa_counts(**kw):
    from proviso.sources import usaspending
    return usaspending.counts("anything", **kw)


def _usa_dollar_sum(**kw):
    from proviso.sources import usaspending
    kw.pop("use_cache", None)
    return usaspending.dollar_sum("anything", **kw)


def _usa_idv_orders(**kw):
    from proviso.sources import usaspending
    return usaspending.idv_orders("70CMSW26D00000016", **kw)


def _usa_transactions(**kw):
    from proviso.sources import usaspending
    return usaspending.transactions("70CDCR26FR0000001", **kw)


def _datagov_catalog(**kw):
    from proviso.core.registry import get_spec, include_optional_plugins
    with include_optional_plugins():
        return get_spec("datagov_catalog").run("anything", **kw)


def _web(**kw):
    import os
    from proviso.engines import web

    prev = os.environ.get("BRAVE_API_KEY")
    os.environ["BRAVE_API_KEY"] = "absence-test-key"
    try:
        return web.search("anything", provider="brave", **kw)
    finally:
        if prev is None:
            os.environ.pop("BRAVE_API_KEY", None)
        else:
            os.environ["BRAVE_API_KEY"] = prev


def _web_mwmbl(**kw):
    from proviso.engines import web
    return web.search("anything", provider="mwmbl", **kw)


def _searxng(**kw):
    from proviso.engines import searxng
    return searxng.search("anything", base="http://searxng.invalid", **kw)


def _news_rss(**kw):
    from proviso.engines import news_rss
    return news_rss.search("anything", **kw)


def _patch_fetch(monkeypatch, fn):
    """Replace the GET transport by every door a source reaches it through."""
    from proviso.core.conformance import iter_fetch_modules
    for mod in iter_fetch_modules():
        if hasattr(mod, "fetch"):
            monkeypatch.setattr(mod, "fetch", fn)


#: (label, callable). Every public entry point that can return an Outcome.
ENTRY_POINTS = [
    ("web.search", _web),
    ("web.mwmbl", _web_mwmbl),
    ("searxng.search", _searxng),
    ("news_rss.search", _news_rss),
    ("crossref.search", _crossref_search),
    ("crossref.by_doi", _crossref_by_doi),
    ("federal_register.search", _fedreg),
    ("courtlistener.search", _courtlistener),
    ("courtlistener.docket", _courtlistener_docket),
    ("propublica_disclosures.search", _propublica),
    ("oscn.search", _oscn),
    ("docs.search", _docs),
    ("lda.search", _lda),
    ("fec.between", _fec),
    ("samgov.search", _samgov),
    ("exclusions.search", _exclusions),
    ("nonprofit.search", _nonprofit),
    ("sec.fulltext", _sec_fulltext),
    ("sec.submissions", _sec_submissions),
    ("gleif.search", _gleif_search),
    ("gleif.hierarchy", _gleif_hierarchy),
    ("sanctions.search", _sanctions),
    ("fara.search", _fara),
    ("wayback.search", _wayback),
    ("openalex.search", _openalex),
    ("socrata.query", _socrata),
    ("arcgis.query", _arcgis),
    ("rest_manifest.query", _rest_manifest),
    ("kev.search", _kev),
    ("crtsh.search", _crtsh),
    ("epa.search", _epa),
    ("openfda.search", _openfda),
    ("cfpb.search", _cfpb),
    ("icij.search", _icij),
    ("brokers.search", _brokers),
    ("gdelt.search", _gdelt),
    ("packages.search", _packages),
    ("osv.search", _osv_search),
    ("osv.by_id", _osv_by_id),
    ("montana_cadastral.run", _montana_cadastral),
    ("nyc_contracts.run", _nyc_contracts),
    ("chicago_contracts.run", _chicago_contracts),
    ("datagov_catalog.run", _datagov_catalog),
    ("usaspending.search", _usa_search),
    ("usaspending.counts", _usa_counts),
    ("usaspending.dollar_sum", _usa_dollar_sum),
    ("usaspending.idv_orders", _usa_idv_orders),
    ("usaspending.transactions", _usa_transactions),
]


# Entry-point labels that are explicitly permitted to raise ValueError /
# KeyError / TypeError / AttributeError on malformed or non-answer payloads.
# Raising exits non-zero (never VerifiedAbsence), so it does not violate the
# core invariant, but allowing crashes silently would let a new source "pass"
# the sweep by accident. Empty today because every current entry point turns
# malformed/non-answer payloads into a structured outcome rather than raising;
# any new entry point that starts raising will fail until added deliberately.
RAISES_ON_GARBAGE: set[str] = set()

# Declarative manifest plugins (JSON manifests with no Python module of their
# own) execute through one of these three shared drivers. Coverage by the
# driver's entry point is accepted for any manifest spec, though shipped
# manifests may also have direct `.run` rows in ENTRY_POINTS.
_MANIFEST_DRIVER_ENTRY_POINTS = {
    "socrata": "socrata.query",
    "arcgis": "arcgis.query",
    "rest": "rest_manifest.query",
}

# Sources or entry-point labels explicitly excluded from the absence sweep,
# with a reason for each entry. Empty today: every registered built-in and
# optional source is swept.
NOT_SWEPT: set[str] = set()


def test_every_registered_source_is_in_entry_points():
    """The registry (including optional packs) and ENTRY_POINTS must never drift apart."""
    from proviso.core.registry import all_specs

    labels = [label for label, _ in ENTRY_POINTS]
    covered_labels = set(labels)
    assert len(labels) == len(covered_labels), "Duplicate labels in ENTRY_POINTS"
    assert RAISES_ON_GARBAGE <= covered_labels, (
        f"Unknown labels in RAISES_ON_GARBAGE: {sorted(RAISES_ON_GARBAGE - covered_labels)}"
    )
    covered_prefixes = {label.split(".")[0] for label in covered_labels}
    alias_map = {
        "news": "news_rss",
        "propublica": "propublica_disclosures",
        "fedreg": "federal_register",
    }
    known_names: set[str] = set()
    known_probe_labels: set[str] = set()
    for spec in all_specs(include_optional=True):
        known_names.add(spec.name)
        if spec.name in NOT_SWEPT:
            continue
        # Declarative manifest plugins (REST, Socrata, ArcGIS) have no Python
        # module of their own; accept coverage by their own entry point OR by
        # their driver's entry point in ENTRY_POINTS.
        if spec.manifest is not None:
            driver_ep = _MANIFEST_DRIVER_ENTRY_POINTS.get(spec.driver)
            assert (
                spec.name in covered_prefixes
                or (driver_ep is not None and driver_ep in covered_labels)
            ), (
                f"Manifest source {spec.name!r} (driver={spec.driver!r}) has no "
                f"direct entry and driver entry {driver_ep!r} is missing from ENTRY_POINTS"
            )
            continue

        # Built-in and optional Python sources: check every declared entry point
        # (conformance_probes) individually, or fall back to module prefix when
        # a spec declares no probes so a new source still fails the check.
        if spec.conformance_probes:
            for probe in spec.conformance_probes:
                known_probe_labels.add(probe.label)
                assert probe.label in covered_labels or probe.label in NOT_SWEPT, (
                    f"Registered entry point {probe.label!r} on source {spec.name!r} "
                    f"has no entry in ENTRY_POINTS"
                )
        else:
            mod_name = alias_map.get(spec.name, spec.name)
            assert mod_name in covered_prefixes, (
                f"Registered source {spec.name!r} ({mod_name}) has no entry in ENTRY_POINTS"
            )

    stale_not_swept = NOT_SWEPT - (known_names | known_probe_labels)
    assert not stale_not_swept, f"Stale entries in NOT_SWEPT: {sorted(stale_not_swept)}"


@pytest.fixture
def no_network(monkeypatch):
    """Make every outbound path fail, by whichever door the source uses."""
    def _boom(*a, **kw):
        raise AssertionError("test attempted a real network call")
    _patch_fetch(monkeypatch, _boom)
    return monkeypatch


@pytest.mark.parametrize("label,call", ENTRY_POINTS, ids=[e[0] for e in ENTRY_POINTS])
def test_transport_failure_is_never_an_absence(label, call, monkeypatch):
    """A source that could not reach its endpoint knows nothing about the world."""
    def _blocked(url, *, source, query="", **kw):
        return None, AccessBlocker(query=query, mechanism=Blocker.SERVER_ERROR,
                                   url=url, detail="simulated transport failure")

    _patch_fetch(monkeypatch, _blocked)
    import proviso.sources.usaspending as us
    monkeypatch.setattr(us, "_post", lambda p, pl: (None, ("http", "simulated failure")))
    import proviso.sources.osv as osv_src
    monkeypatch.setattr(
        osv_src,
        "post_json",
        lambda url, pl, *, source, query="", **kw: _blocked(url, source=source, query=query),
    )
    import proviso.sources.fec as fec_src
    monkeypatch.setattr(fec_src, "_download", lambda base, cycle, cache_dir, timeout=180.0: (
        None, AccessBlocker(query=f"{base}{cycle}", mechanism=Blocker.SERVER_ERROR,
                            url="u", detail="simulated transport failure")))
    import proviso.sources.sanctions as sn_src
    monkeypatch.setattr(sn_src, "download_bulk_file", lambda url, dest, **kw: (
        None, AccessBlocker(query="q", mechanism=Blocker.SERVER_ERROR,
                            url=url, detail="simulated transport failure")))
    import proviso.sources.exclusions as excl_src
    monkeypatch.setattr(excl_src, "download_bulk_file", lambda url, dest, **kw: (
        None, AccessBlocker(query="q", mechanism=Blocker.SERVER_ERROR,
                            url=url, detail="simulated transport failure")))

    out = call(use_cache=False)
    assert not isinstance(out, VerifiedAbsence), (
        f"{label} certified an absence over a failed retrieval: {out}")


@pytest.mark.parametrize("label,call", ENTRY_POINTS, ids=[e[0] for e in ENTRY_POINTS])
def test_rate_limited_is_never_an_absence(label, call, monkeypatch):
    """A throttled source is tooling-limited, never content-exhausted."""
    class _Exhausted:
        def reserve(self, source, **kw):
            return False, 60, "simulated budget exhaustion"

        def note_outcome(self, *a, **kw):
            pass

    out = call(use_cache=False, limiter=_Exhausted())
    assert not isinstance(out, VerifiedAbsence), (
        f"{label} certified an absence while rate-limited: {out}")
    assert isinstance(out, RateLimited), (
        f"{label} should downgrade to RateLimited, got {type(out).__name__}")


@pytest.mark.parametrize("label,call", ENTRY_POINTS, ids=[e[0] for e in ENTRY_POINTS])
def test_malformed_success_payload_is_never_an_absence(label, call, monkeypatch):
    """A 200 whose body we cannot read is a parse failure, not an empty corpus."""
    def _garbage(url, *, source, query="", **kw):
        return "<!doctype html><html><body>\x00\x01 not the expected shape", None

    _patch_fetch(monkeypatch, _garbage)
    import proviso.sources.usaspending as us
    monkeypatch.setattr(us, "_post", lambda p, pl: (
        {"results": [{"Award ID": "W1", "Recipient Name": "ACME",
                      "Award Amount": "5,000,000"}],
         "page_metadata": {"hasNext": False}}, None))
    import proviso.sources.osv as osv_src
    monkeypatch.setattr(
        osv_src,
        "post_json",
        lambda url, pl, *, source, query="", **kw: _garbage(url, source=source, query=query),
    )

    import proviso.sources.fec as fec_src
    _gz = pathlib.Path(tempfile.mkdtemp()) / "garbage.zip"
    with zipfile.ZipFile(_gz, "w") as _z:
        _z.writestr("itpas2.txt", "not|the|right|shape\n" * 5)
    monkeypatch.setattr(fec_src, "_download",
                        lambda base, cycle, cache_dir, timeout=180.0: (_gz, None))

    import proviso.sources.sanctions as sn_src
    _gcsv = pathlib.Path(tempfile.mkdtemp()) / "garbage.csv"
    _gcsv.write_text("<!doctype html><html>not a sanctions csv</html>")
    monkeypatch.setattr(sn_src, "download_bulk_file",
                        lambda url, dest, **kw: (_gcsv, None))
    import proviso.sources.exclusions as excl_src
    monkeypatch.setattr(excl_src, "download_bulk_file",
                        lambda url, dest, **kw: (_gcsv, None))

    try:
        out = call(use_cache=False)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        assert label in RAISES_ON_GARBAGE, (
            f"{label} raised {type(exc).__name__}({exc!r}) on malformed payload "
            f"but is not in RAISES_ON_GARBAGE"
        )
        return
    assert not isinstance(out, VerifiedAbsence), (
        f"{label} certified an absence over an unreadable payload: {out}")


_WELL_FORMED_NON_ANSWERS = {
    "json-error-detail": '{"detail": "Invalid cursor"}',
    "json-errors": '{"errors": {"term": "is invalid"}}',
    "json-empty-object": "{}",
    "json-bare-list": "[]",
    "json-null": "null",
    "json-message-only": '{"message": {"status": "error"}}',
    "sveltekit-no-result": ('{"nodes": [{"type": "data", "data": '
                            '[{"q": 1}, "anything"]}]}'),
    "html-challenge": ("<html><head><title>Just a moment...</title></head><body>"
                       + "<p>Verifying you are human. This may take a few seconds.</p>" * 40
                       + "</body></html>"),
    "html-maintenance": ("<html><body>" + "<p>We are down for maintenance.</p>" * 40
                         + "</body></html>"),
    "xml-not-a-feed": '<?xml version="1.0"?><error><message>bad</message></error>',
    "empty-body": "",
}


@pytest.mark.filterwarnings("ignore:It looks like you're using an HTML parser")
@pytest.mark.parametrize("body", list(_WELL_FORMED_NON_ANSWERS.values()),
                         ids=list(_WELL_FORMED_NON_ANSWERS))
@pytest.mark.parametrize("label,call", ENTRY_POINTS, ids=[e[0] for e in ENTRY_POINTS])
def test_wellformed_non_answer_is_never_an_absence(label, call, body, monkeypatch):
    """A 200 that parses and is not the zero-results shape is not an absence."""
    import json as _json

    _patch_fetch(monkeypatch, lambda url, *, source, query="", **kw: (body, None))
    import proviso.sources.usaspending as us
    try:
        decoded = _json.loads(body)
    except ValueError:
        decoded = {"unexpected": body[:40]}
    monkeypatch.setattr(us, "_post", lambda p, pl: (decoded, None))
    import proviso.sources.osv as osv_src
    monkeypatch.setattr(
        osv_src,
        "post_json",
        lambda url, pl, *, source, query="", **kw: (body, None),
    )

    import proviso.sources.fec as fec_src
    _gz = pathlib.Path(tempfile.mkdtemp()) / "nonanswer.zip"
    with zipfile.ZipFile(_gz, "w") as _z:
        _z.writestr("itpas2.txt", (body or "bad|row") + "\n")
    monkeypatch.setattr(fec_src, "_download",
                        lambda base, cycle, cache_dir, timeout=180.0: (_gz, None))

    import proviso.sources.sanctions as sn_src
    _gcsv = pathlib.Path(tempfile.mkdtemp()) / "nonanswer.csv"
    _gcsv.write_text(body)
    monkeypatch.setattr(sn_src, "download_bulk_file",
                        lambda url, dest, **kw: (_gcsv, None))
    import proviso.sources.exclusions as excl_src
    monkeypatch.setattr(excl_src, "download_bulk_file",
                        lambda url, dest, **kw: (_gcsv, None))

    try:
        out = call(use_cache=False)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        assert label in RAISES_ON_GARBAGE, (
            f"{label} raised {type(exc).__name__}({exc!r}) on non-answer payload "
            f"but is not in RAISES_ON_GARBAGE"
        )
        return
    assert not isinstance(out, VerifiedAbsence), (
        f"{label} certified an absence over a non-answer: {out.claim()}")


@pytest.mark.parametrize("label,call", ENTRY_POINTS, ids=[e[0] for e in ENTRY_POINTS])
def test_every_absence_states_its_scope(label, call, monkeypatch):
    """Where a source CAN certify an absence, the claim is never a bare 'Not found'."""
    empties = {
        "web.search": '{"type": "search", "query": {"original": "anything"}, "web": {"results": []}}',
        "web.mwmbl": '[]',
        "searxng.search": '{"results": [], "unresponsive_engines": []}',
        "news_rss.search": "<rss><channel><title>x</title></channel></rss>",
        "crossref.search": '{"message": {"total-results": 0, "items": []}}',
        "federal_register.search": '{"count": 0, "results": []}',
        "courtlistener.search": '{"count": 0, "results": []}',
        "courtlistener.docket": '{"count": 0, "results": []}',
        "propublica_disclosures.search": ('{"nodes": [{"type": "data", "data": '
                                          '[{"q": 1, "result": 2}, "anything", []]}]}'),
        "oscn.search": "<html><body>Found No Records</body></html>",
        "docs.search": "- [Hooks](https://code.claude.com/docs/hooks)\n",
        "lda.search": '{"count": 0, "next": null, "previous": null, "results": []}',
        "samgov.search": '{"_embedded": {"results": []}, "page": {"totalElements": 0}}',
        "exclusions.search": '{"_embedded": {"customS3ObjectSummaryList": [{"key": "Exclusions/Public V2/SAM_Exclusions_Public_Extract_V2_26336.ZIP"}]}}',
        "nonprofit.search": '{"total_results": 0, "organizations": []}',
        "sec.fulltext": '{"hits": {"total": {"value": 0}, "hits": []}}',
        "sec.submissions": '{"name": "ACME CORP", "filings": {"recent": {"accessionNumber": []}}}',
        "gleif.search": '{"data": [], "meta": {"pagination": {"total": 0}}}',
        "fara.search": '{"FOREIGN_PRINCIPALS": {"ROW": []}}',
        "wayback.search": '[["timestamp","original","mimetype","statuscode","digest","length"]]',
        "openalex.search": '{"meta": {"count": 0}, "results": []}',
        "socrata.query": '[{"count": "0"}]',
        "arcgis.query": '{"features": []}',
        "rest_manifest.query": '{"results": []}',
        "kev.search": '{"title": "CISA KEV", "vulnerabilities": []}',
        "crtsh.search": '[]',
        "epa.search": '{"Results": {"QueryRows": "0", "Facilities": []}}',
        "openfda.search": '{"error": {"code": "NOT_FOUND"}}',
        "cfpb.search": '{"hits": {"total": {"value": 0}, "hits": []}}',
        "icij.search": '{"nodes": [{"node_id": "1", "node_type": "entity", "name": "Unrelated Offshore Ltd"}], "relationships": []}',
        "brokers.search": '{"brokers": [{"state": "CA", "broker_name": "Unrelated Aggregator LLC"}]}',
        "gdelt.search": '{"articles": []}',
        "montana_cadastral.run": '{"features": []}',
        "nyc_contracts.run": '[{"count": "0"}]',
        "chicago_contracts.run": '[{"count": "0"}]',
        "datagov_catalog.run": '{"result": {"count": 0, "results": []}, "count": 0, "results": []}',
    }

    def _fetch(url, *, source, query="", **kw):
        if source in ("packages", "osv"):
            return None, AccessBlocker(
                query=query,
                mechanism=Blocker.NOT_FOUND,
                url=url,
                detail="HTTP 404: record not found",
            )
        if url.endswith("/lei-records/549300PROBESUB000139"):
            return None, AccessBlocker(
                query=query,
                mechanism=Blocker.NOT_FOUND,
                url=url,
                detail="HTTP 404: LEI record not found",
            )
        if url.endswith("/config"):
            return '{"engines": [{"name": "google", "enabled": true, "categories": ["general"]}]}', None
        if "crt.sh" in url and "id=1" in url:
            return '[{"id": 1, "common_name": "crt.sh"}]', None
        if "api.mwmbl.org" in url and "s=wikipedia" in url:
            return ('[{"url": "https://en.wikipedia.org/", '
                    '"title": [{"value": "Wikipedia", "is_bold": false}], '
                    '"extract": [{"value": "Free encyclopedia", "is_bold": false}]}]'), None
        return empties.get(label, "{}"), None

    _patch_fetch(monkeypatch, _fetch)
    import proviso.sources.osv as osv_src
    monkeypatch.setattr(
        osv_src,
        "post_json",
        lambda url, pl, *, source, query="", **kw: ('{"results": [{}]}', None),
    )
    import proviso.sources.usaspending as us
    monkeypatch.setattr(us, "_post", lambda p, pl: (
        {"results": ({g: 0 for g in us.AWARD_GROUPS} if "count" in p else []),
         "page_metadata": {"hasNext": False}}, None))

    import proviso.sources.fec as fec_src
    _ez_pas = pathlib.Path(tempfile.mkdtemp()) / "empty_pas2.zip"
    _ez_oth = pathlib.Path(tempfile.mkdtemp()) / "empty_oth.zip"
    with zipfile.ZipFile(_ez_pas, "w") as _z:
        _z.writestr("itpas2.txt", "")
    with zipfile.ZipFile(_ez_oth, "w") as _z:
        _z.writestr("itoth.txt", "")
    monkeypatch.setattr(
        fec_src, "_download",
        lambda base, cycle, cache_dir, timeout=180.0: ((_ez_pas if base == "pas2" else _ez_oth), None))

    import proviso.sources.sanctions as sn_src
    _sanc_dir = pathlib.Path(tempfile.mkdtemp())
    _ofac_csv = _sanc_dir / "ofac.csv"
    _ofac_csv.write_text('36,"AEROCARIBBEAN AIRLINES",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n')
    _eu_csv = _sanc_dir / "eu.csv"
    _eu_csv.write_text("Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n1001;IVANOV IVAN;UKRAINE\n")
    _uk_csv = _sanc_dir / "uk.csv"
    _uk_csv.write_text(
        "Report Date: 2026-11-30\n"
        "Unique ID,Designation Type,Regime Name,Name 6,Name 1,Name 2\n"
        "UK0001,Entity,Russia,UNRELATED UK CORP,,\n"
    )
    _un_xml = _sanc_dir / "un.xml"
    _un_xml.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<CONSOLIDATED_LIST dateGenerated="2026-11-30">'
        "<INDIVIDUALS/><ENTITIES><ENTITY><DATAID>1</DATAID>"
        "<FIRST_NAME>UNRELATED UN ORG</FIRST_NAME></ENTITY></ENTITIES>"
        "</CONSOLIDATED_LIST>"
    )

    _sanc_by_list = {
        "ofac": _ofac_csv,
        "eu": _eu_csv,
        "uk": _uk_csv,
        "un": _un_xml,
    }

    def _sanc_dl(url, dest, **kw):
        # Match on the destination filename stem rather than `str(dest)`:
        # `tempfile.mkdtemp()` parent directories randomly contain "uk" or "un"
        # (~1% of runs), which previously misrouted EU/UN downloads to the
        # wrong stub file and caused parse errors.
        stem = pathlib.Path(dest).stem.lower()
        if stem in _sanc_by_list:
            return _sanc_by_list[stem], None
        if "SDN.CSV" in url:
            return _ofac_csv, None
        if "UK-Sanctions-List" in url:
            return _uk_csv, None
        if "consolidated.xml" in url:
            return _un_xml, None
        return _eu_csv, None

    monkeypatch.setattr(sn_src, "download_bulk_file", _sanc_dl)

    import proviso.sources.exclusions as excl_src
    _excl_zip = pathlib.Path(tempfile.mkdtemp()) / "SAM_Exclusions_Public_Extract_V2_26336.ZIP"
    with zipfile.ZipFile(_excl_zip, "w") as _z:
        _z.writestr(
            "SAM_Exclusions_Public_Extract_V2.CSV",
            "Classification,Name,First,Middle,Last,Unique Entity ID,CAGE,SAM Number,"
            "Excluding Agency,Active Date,Termination Date,Record Status\n"
            "Firm,UNRELATED DEBARRED LLC,,,,ZZ99AA88BB77,9ABC1,S4MR3Q999,GSA,01/15/2025,Indefinite,Active\n",
        )
    monkeypatch.setattr(excl_src, "download_bulk_file", lambda url, dest, **kw: (_excl_zip, None))

    out = call(use_cache=False)
    if label == "crossref.by_doi":
        return
    if label == "web.mwmbl":
        assert not isinstance(out, VerifiedAbsence)
        assert isinstance(out, RateLimited)
        return
    assert isinstance(out, VerifiedAbsence), (
        f"{label} did not recognise its own zero-results shape: "
        f"{type(out).__name__} {getattr(out, 'detail', '')}")
    assert out.probes, f"{label}: an absence with no record of what was asked"
    assert out.not_searched or out.caveats, f"{label}: an absence with no stated limit"
    assert out.claim() != "Not found"


# --- Issue #17: an award ID must be counted in the group it belongs to ------

def _count_post(monkeypatch, hits_by_group: dict[str, int]):
    import proviso.sources.usaspending as us
    posted: list[dict] = []

    def _post(path, body):
        posted.append(body)
        asked = set(body["filters"]["award_type_codes"])
        res = {g: (hits_by_group.get(g, 0) if asked & set(codes) else 0)
               for g, codes in us.AWARD_GROUPS.items()}
        return {"results": res}, None

    monkeypatch.setattr(us, "_post", _post)
    return posted


def test_idv_piid_count_is_not_an_absence(monkeypatch):
    import proviso.sources.usaspending as us
    _count_post(monkeypatch, {"idvs": 1})

    out = us.counts("70CMSW26D00000016", by_recipient=False,
                    award_types=us.CONTRACT_TYPES, use_cache=False)
    assert not isinstance(out, VerifiedAbsence), (
        f"an IDV PIID was certified absent from a contracts-only count: {out}")
    assert out.results[0].meta["total_awards"] == 1


def test_count_names_the_award_groups_it_did_not_search(monkeypatch):
    import proviso.sources.usaspending as us
    _count_post(monkeypatch, {})

    out = us.counts("NO SUCH VENDOR", award_types=us.CONTRACT_TYPES,
                    use_cache=False)
    assert isinstance(out, VerifiedAbsence), type(out)
    excluded = " ".join(out.not_searched)
    for group in ("idvs", "grants", "loans", "direct_payments", "other_assistance"):
        assert group in excluded, f"{group} not named in not_searched: {out.not_searched}"
    assert "contracts" not in excluded.replace("--all-types", "")

    full = us.counts("NO SUCH VENDOR", award_types=us.ALL_AWARD_TYPES,
                     use_cache=False)
    assert isinstance(full, VerifiedAbsence), type(full)
    assert not any("award-type groups" in s for s in full.not_searched), (
        "a count over every group must not claim to have skipped one")


@pytest.mark.parametrize("piid", ["70CMSW26R00000016", "70CMSW26Q00000016"])
@pytest.mark.parametrize("entry", ["counts", "search", "dollar_sum"])
def test_solicitation_number_is_never_an_absence(monkeypatch, piid, entry):
    import proviso.sources.usaspending as us
    posted = _count_post(monkeypatch, {})

    kw = {} if entry == "dollar_sum" else {"use_cache": False}
    out = getattr(us, entry)(piid, by_recipient=False, **kw)
    assert isinstance(out, AccessBlocker), type(out)
    assert out.mechanism is Blocker.WRONG_ID_TYPE
    assert "SAM.gov" in out.detail and "solicitation" in out.detail.lower()
    assert not posted, "a solicitation number should not reach the API"


@pytest.mark.parametrize("query", ["70CDCR26FR0000001", "ACME DEFENSE LLC",
                                   "70CMSW26DO", "LOCKHEEDMARTIN"])
def test_non_solicitation_queries_still_reach_the_api(monkeypatch, query):
    import proviso.sources.usaspending as us
    posted = _count_post(monkeypatch, {"contracts": 2})

    out = us.counts(query, by_recipient=False, award_types=us.CONTRACT_TYPES,
                    use_cache=False)
    assert posted, f"{query!r} never reached the API"
    assert not isinstance(out, VerifiedAbsence)


# --- Issue #44: renamed upstream row fields must never become VerifiedAbsence -

def _prefix_keys(row: dict, prefix: str = "x_") -> dict:
    return {f"{prefix}{k}": v for k, v in row.items()}


def _guarded_kev(**kw):
    from proviso.sources import kev
    return kev.search("Ivanti", **kw)


def _guarded_lda_bill(**kw):
    from proviso.sources import lda
    return lda.search(client_name="Purdue", bill="H.R. 2994", **kw)


def _guarded_nonprofit_by_ein_year(**kw):
    from proviso.sources import nonprofit
    return nonprofit.by_ein("52-2166327", year=2024, **kw)


def _guarded_samgov_attachments(**kw):
    from proviso.sources import samgov
    return samgov.attachments("opp123", **kw)


def _guarded_osv_search(**kw):
    from proviso.sources import osv
    return osv.search("jinja2", ecosystem="PyPI", version="2.4.1", epss=False, **kw)


def _guarded_osv_lockfile(**kw):
    from proviso.sources import osv
    req = pathlib.Path(tempfile.mkdtemp()) / "requirements.txt"
    req.write_text("jinja2==2.4.1\n", encoding="utf-8")
    return osv.query_lockfile(req, epss=False, **kw)


def _guarded_sec_roster(**kw):
    from proviso.sources import sec
    return sec.submissions("CoreCivic", **kw)


def _guarded_sec_forms(**kw):
    from proviso.sources import sec
    return sec.submissions("0001070985", forms="10-K", **kw)


def _guarded_courtlistener_docket_grep(**kw):
    from proviso.sources import courtlistener
    return courtlistener.docket("dcd:1:26-cv-01352", grep_pattern="INJUNCTION", **kw)


_GUARDED_RENAMED_PAYLOADS = [
    (
        "kev.search",
        _guarded_kev,
        lambda: {
            "title": "CISA KEV",
            "vulnerabilities": [
                _prefix_keys({
                    "cveID": f"CVE-2024-{i:04d}",
                    "vendorProject": "Ivanti",
                    "product": "Connect Secure",
                    "vulnerabilityName": "Command Injection",
                    "shortDescription": "Critical bug",
                    "knownRansomwareCampaignUse": "Known",
                })
                for i in range(50)
            ],
        },
    ),
    (
        "lda.search[bill]",
        _guarded_lda_bill,
        lambda: {
            "count": 50,
            "next": None,
            "previous": None,
            "results": [
                _prefix_keys({
                    "filing_uuid": f"uuid-{i}",
                    "lobbying_activities": [{"description": "H.R. 2994"}],
                })
                for i in range(50)
            ],
        },
    ),
    (
        "nonprofit.by_ein[year]",
        _guarded_nonprofit_by_ein_year,
        lambda: {
            "organization": {"ein": 522166327, "name": "DONORS TRUST INC"},
            "filings_with_data": [
                _prefix_keys({"tax_prd_yr": 2024, "formtype": 0, "totrevenue": 1000})
                for _ in range(50)
            ],
            "filings_without_data": [],
        },
    ),
    (
        "samgov.attachments",
        _guarded_samgov_attachments,
        lambda: {
            "_embedded": {
                "opportunityAttachmentList": [
                    _prefix_keys({
                        "attachments": [{"resourceId": f"res-{i}", "name": "sow.pdf"}],
                    })
                    for i in range(50)
                ]
            }
        },
    ),
    (
        "osv.search",
        _guarded_osv_search,
        lambda: {
            "results": [{
                "vulns": [
                    _prefix_keys({"id": f"GHSA-0000-0000-{i:04d}", "modified": "2026-01-01T00:00:00Z"})
                    for i in range(50)
                ]
            }]
        },
    ),
    (
        "osv.query_lockfile",
        _guarded_osv_lockfile,
        lambda: {
            "results": [{
                "vulns": [
                    _prefix_keys({"id": f"GHSA-0000-0000-{i:04d}", "modified": "2026-01-01T00:00:00Z"})
                    for i in range(50)
                ]
            }]
        },
    ),
    (
        "sec.submissions[roster]",
        _guarded_sec_roster,
        lambda: {
            str(i): {"cik_str": 100000 + i, "x_ticker": f"T{i:04d}", "x_title": "CORECIVIC, INC."}
            for i in range(1050)
        },
    ),
    (
        "sec.submissions[forms]",
        _guarded_sec_forms,
        lambda: {
            "name": "CORECIVIC, INC.",
            "filings": {
                "recent": {
                    "accessionNumber": [f"0001070985-26-{i:06d}" for i in range(50)],
                    "x_form": ["10-K"] * 50,
                }
            },
        },
    ),
    (
        "courtlistener.docket[grep]",
        _guarded_courtlistener_docket_grep,
        lambda: {
            "count": 1,
            "results": [{
                "docket_id": 73218916,
                "caseName": "Common Cause v. DOJ",
                "docketNumber": "1:26-cv-01352",
                "dateModified": "2026-09-18",
                "recap_documents": [
                    _prefix_keys({
                        "entry_number": i,
                        "date_filed": "2026-09-16",
                        "description": "MOTION FOR PRELIMINARY INJUNCTION",
                    })
                    for i in range(50)
                ],
            }],
        },
    ),
]


@pytest.mark.parametrize(
    "label,call,make_payload",
    _GUARDED_RENAMED_PAYLOADS,
    ids=[row[0] for row in _GUARDED_RENAMED_PAYLOADS],
)
def test_renamed_row_fields_are_never_an_absence(label, call, make_payload, no_network):
    """Guarded sources that filter rows client-side must never turn 50 renamed-key rows into VerifiedAbsence.

    Before issue #44, client-side filters read row keys with `.get()`, silently
    dropped every row when upstream renamed the schema, and certified a clean
    `VerifiedAbsence` over rows proviso never actually searched.
    """
    import json as _json

    body = _json.dumps(make_payload())
    _patch_fetch(
        no_network,
        lambda url, *, source, query="", **kw: (
            ("<html><body></body></html>", None)
            if (label == "courtlistener.docket[grep]" and "/api/rest/v4/search/" not in url)
            else (body, None)
        ),
    )
    import proviso.sources.osv as osv_src
    no_network.setattr(
        osv_src,
        "post_json",
        lambda url, pl, *, source, query="", **kw: (body, None),
    )

    out = call(use_cache=False)
    assert not isinstance(out, VerifiedAbsence), (
        f"{label} certified VerifiedAbsence over 50 rows whose keys were all renamed: {out}"
    )
    assert isinstance(out, AccessBlocker), (
        f"{label} expected AccessBlocker on renamed row schema, got {type(out).__name__}: {out}"
    )
