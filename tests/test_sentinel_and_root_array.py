"""Tests for issue #50: sentinel evaluation order, OSCN sentinel anchoring, and REST root-array []."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from proviso.cli import main
from proviso.core import investigate, registry
from proviso.core.http import use_transport
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Hit, Result, VerifiedAbsence
from proviso.core.source import Unanswerable, ingest_captured_body, run_source
from proviso.core.store import Store
from proviso.sources import oscn, rest_manifest


class _StubTransport:
    def __init__(self, body: str):
        self._body = body

    def get(self, url: str, *, source: str, query: str = "", **kw):
        return self._body, None

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        return self._body, None

    def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
        return dest, None


def _run_stub(tmp_path: Path, body: str, parse, *, absent_when=None):
    with Store(tmp_path / "sentinel.db") as store, use_transport(_StubTransport(body)):
        limiter = Limiter(store)
        return run_source(
            "test-query",
            source="news_rss",
            url="https://example.invalid/search",
            searched="test probe",
            parse=parse,
            absent_when=absent_when,
            store=store,
            limiter=limiter,
            use_cache=False,
        )


def test_run_source_parsed_rows_beat_matching_sentinel(tmp_path):
    """Checking absent_when before parsing skipped the parser whenever a stray
    sentinel phrase appeared on a real results page, turning valid records into
    a false VerifiedAbsence.
    """
    rows = [
        Result(url="https://example.invalid/1", title="Record 1"),
        Result(url="https://example.invalid/2", title="Record 2"),
    ]
    out = _run_stub(
        tmp_path,
        "<html><body>Found No Records banner + 2 real rows</body></html>",
        lambda b: rows,
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(out, Hit)
    assert len(out.results) == 2
    assert [r.title for r in out.results] == ["Record 1", "Record 2"]


def test_run_source_empty_list_with_matching_sentinel_is_verified_absence(tmp_path):
    """When parsing genuinely yields zero rows and the source's sentinel matches,
    the absence must still be certified; reversing the check order must not
    regress real zero-result pages into false negatives or blockers.
    """
    out = _run_stub(
        tmp_path,
        "<html><body>Found No Records</body></html>",
        lambda b: [],
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(out, VerifiedAbsence)
    assert out.coverage.is_clean


def test_run_source_parse_value_error_with_matching_sentinel_is_verified_absence(tmp_path):
    """Some zero-results HTML pages omit the results table so the parser raises
    ValueError; consulting absent_when after a ValueError preserves legitimate
    absences instead of falsely treating the sentinel check as unreachable.
    """
    def _no_table(body: str):
        raise ValueError("results table missing")

    out = _run_stub(
        tmp_path,
        "<html><body>Found No Records</body></html>",
        _no_table,
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(out, VerifiedAbsence)
    assert out.coverage.is_clean


def test_run_source_parse_unanswerable_with_matching_sentinel_is_verified_absence(tmp_path):
    """A parser may raise Unanswerable on an empty page lacking expected
    structure; consulting absent_when on Unanswerable keeps genuine sentinel
    absences working while still blocking non-matching pages.
    """
    def _unanswerable(body: str):
        raise Unanswerable("missing table header")

    out = _run_stub(
        tmp_path,
        "<html><body>Found No Records</body></html>",
        _unanswerable,
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(out, VerifiedAbsence)

    blocked = _run_stub(
        tmp_path,
        "<html><body>Unexpected page</body></html>",
        _unanswerable,
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(blocked, AccessBlocker)
    assert blocked.coverage.errored == {"news_rss": "not-an-answer"}


def test_run_source_empty_list_without_sentinel_match_is_access_blocker(tmp_path):
    """A plain [] with no matching sentinel could be an error page or redesign;
    certifying it would produce a false VerifiedAbsence, so it must remain an
    AccessBlocker.
    """
    out = _run_stub(
        tmp_path,
        "<html><body>Unexpected maintenance notice</body></html>",
        lambda b: [],
        absent_when=lambda b: "Found No Records" in b,
    )
    assert isinstance(out, AccessBlocker)
    assert "NOT an absence" in out.detail


def test_ingest_captured_body_parsed_rows_beat_matching_sentinel(tmp_path):
    """Human-captured gate HTML goes through ingest_captured_body; checking
    absent_when before parsing previously discarded real rows on a captured
    page that also contained the sentinel phrase, creating a false absence.
    """
    with Store(tmp_path / "gate.db") as store:
        out = ingest_captured_body(
            "<html><body>Found No Records in related box</body></html>",
            store=store,
            source_context={"source": "oscn", "query": "Mercer caddo", "url": "https://www.oscn.net/dockets/Results.aspx?db=caddo"},
            parse=lambda b: [Result(url="https://www.oscn.net/dockets/GetCaseInformation.aspx?db=caddo&number=CF-2024-00001", title="CF-2024-00001")],
            absent_when=lambda b: "Found No Records" in b,
            gate_token="tok-1",
        )
    assert isinstance(out, Hit)
    assert len(out.results) == 1


def test_oscn_results_with_banner_hit_and_genuine_no_records_absence(monkeypatch, tmp_path, capsys):
    """OSCN's old bare substring check ('Found No Records' in html) matched any
    results page that also carried that phrase in a banner or footer and
    suppressed every case row into a false VerifiedAbsence.
    """
    store_path = tmp_path / "oscn.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path))

    assert main(["plugin", "enable", "us-state-local"]) == 0
    capsys.readouterr()

    results_with_banner = (
        "<html><body>"
        "<div class='banner'>Related appellate search: Found No Records</div>"
        "<table><tr>"
        "<td><a href='GetCaseInformation.aspx?db=caddo&amp;number=CF-2025-00001'>CF-2025-00001</a></td>"
        "<td>01/15/2025</td>"
        "<td>STATE OF OKLAHOMA vs. MERCER, JANE</td>"
        "</tr></table>"
        "</body></html>"
    )
    genuine_empty = "<html><body><p>Found No Records</p></body></html>"

    # Anchored sentinel itself must reject pages containing case links
    assert oscn._no_records(results_with_banner) is False
    assert oscn._no_records(genuine_empty) is True

    with Store(store_path) as store, use_transport(_StubTransport(results_with_banner)):
        hit = investigate.run_single_source(
            "oscn",
            "",
            extra={"county": "caddo", "lname": "Mercer"},
            store=store,
            use_cache=False,
        )
        assert isinstance(hit, Hit)
        assert len(hit.results) == 1
        assert hit.results[0].meta["case_number"] == "CF-2025-00001"

    with Store(store_path) as store, use_transport(_StubTransport(genuine_empty)):
        absence = investigate.run_single_source(
            "oscn",
            "",
            extra={"county": "caddo", "lname": "Mercer"},
            store=store,
            use_cache=False,
        )
        assert isinstance(absence, VerifiedAbsence)


def test_rest_root_array_bare_empty_requires_explicit_opt_in(tmp_path):
    """In root-array mode (rows_path='$' or ''), a bare [] has no schema
    envelope to separate zero matches from an API error; previously rest_manifest
    certified it as VerifiedAbsence unconditionally, creating false negatives
    whenever an upstream returned [] on failure.
    """
    base_manifest = {
        "name": "root_array_probe",
        "driver": "rest",
        "endpoint": "https://api.example.invalid/records",
        "rows_path": "$",
        "title_fields": ["name"],
    }

    # 1. Bare [] without empty_array_is_absence -> AccessBlocker (NOT VerifiedAbsence)
    with Store(tmp_path / "r1.db") as store, use_transport(_StubTransport("[]")):
        out = rest_manifest.run_manifest(
            base_manifest, "acme", store=store, limiter=Limiter(store), use_cache=False
        )
        assert isinstance(out, AccessBlocker)
        assert "empty_array_is_absence: true" in out.detail
        assert "NOT an absence" in out.detail

    # Same for rows_path=""
    with Store(tmp_path / "r1b.db") as store, use_transport(_StubTransport("[]")):
        out_empty_path = rest_manifest.run_manifest(
            {**base_manifest, "rows_path": ""},
            "acme",
            store=store,
            limiter=Limiter(store),
            use_cache=False,
        )
        assert isinstance(out_empty_path, AccessBlocker)
        assert "empty_array_is_absence: true" in out_empty_path.detail

    # 2. Bare [] with empty_array_is_absence: true -> VerifiedAbsence
    opt_in_manifest = {**base_manifest, "empty_array_is_absence": True}
    with Store(tmp_path / "r2.db") as store, use_transport(_StubTransport("[]")):
        out_abs = rest_manifest.run_manifest(
            opt_in_manifest, "acme", store=store, limiter=Limiter(store), use_cache=False
        )
        assert isinstance(out_abs, VerifiedAbsence)
        assert out_abs.coverage.is_clean

    # 3. Non-empty root array still yields Hit even without the flag
    body_hit = json.dumps([{"id": "1", "name": "Acme Corp", "url": "https://api.example.invalid/1"}])
    with Store(tmp_path / "r3.db") as store, use_transport(_StubTransport(body_hit)):
        out_hit = rest_manifest.run_manifest(
            base_manifest, "acme", store=store, limiter=Limiter(store), use_cache=False
        )
        assert isinstance(out_hit, Hit)
        assert len(out_hit.results) == 1
        assert out_hit.results[0].title == "Acme Corp"


def test_rest_manifest_validates_empty_array_is_absence_boolean():
    """Accepting non-boolean truthy strings like 'false' for
    empty_array_is_absence would silently opt a root-array plugin into treating
    bare [] as VerifiedAbsence, causing false negatives on upstream errors.
    """
    bad_manifest = {
        "name": "bad_flag_rest",
        "driver": "rest",
        "endpoint": "https://api.example.invalid/records",
        "rows_path": "$",
        "empty_array_is_absence": "false",
        "summary": "Bad flag test",
        "corpus": "Test corpus.",
        "not_searched": ["Everything else"],
    }
    with pytest.raises(ValueError, match="empty_array_is_absence"):
        registry.spec_from_manifest(bad_manifest)

    good_manifest = {**bad_manifest, "empty_array_is_absence": True}
    spec = registry.spec_from_manifest(good_manifest)
    assert registry.validate_spec(spec) == []
