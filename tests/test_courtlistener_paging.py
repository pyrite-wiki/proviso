"""Regression tests for CourtListener sub-page slicing and top-level `next` paging (#51).

Previously, `courtlistener.search()` returned all 20 rows from one upstream v4
page with each row's `meta.next_cursor` pinned to the NEXT upstream page
(starting at row 21), and front ends (`cli._emit`, `mcp_server._tool_search`)
sliced `[:limit]` afterwards. A caller passing `--limit 3` saw rows 1-3 and was
given a cursor starting at row 21, making rows 4-20 unreachable.
"""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from proviso import cli, mcp_server
from proviso.core.limits import Limiter
from proviso.core.results import (
    AccessBlocker,
    Blocker,
    Coverage,
    Hit,
    Result,
    VerifiedAbsence,
)
from proviso.core.store import Store
from proviso.sources import courtlistener as cl


class _Resp:
    def __init__(self, code: int, text: str, headers: dict | None = None):
        self.status_code = code
        self.text = text
        self.headers = headers or {}
        self.content = text.encode()


def _make_row(n: int) -> dict:
    return {
        "docket_id": 1000 + n,
        "caseName": f"Case {n} v. GEO Group",
        "docketNumber": f"1:26-cv-{n:05d}",
        "court": "D.D.C.",
        "dateFiled": "2026-01-15",
        "docket_absolute_url": f"/docket/{1000 + n}/case-{n}/",
    }


def _page_payload(start: int, count_on_page: int, total: int, next_cursor: str | None) -> str:
    nxt = (
        f"https://www.courtlistener.com/api/rest/v4/search/?q=%22GEO+Group%22&type=r&cursor={next_cursor}"
        if next_cursor
        else None
    )
    return json.dumps({
        "count": total,
        "next": nxt,
        "previous": None,
        "results": [_make_row(i) for i in range(start, start + count_on_page)],
    })


@pytest.fixture
def kit(tmp_path):
    with Store(tmp_path / "cl_paging.db") as s:
        yield s, Limiter(s)


@pytest.fixture
def two_page_stub(monkeypatch):
    """Stub httpx.get with two 20-row CourtListener pages (rows 1-20 -> cursor=ABC -> rows 21-40)."""
    calls: list[str] = []
    page1 = _page_payload(start=1, count_on_page=20, total=40, next_cursor="ABC")
    page2 = _page_payload(start=21, count_on_page=20, total=40, next_cursor=None)

    def _fake_get(url, *args, **kwargs):
        calls.append(url)
        qs = parse_qs(urlsplit(url).query)
        cur = (qs.get("cursor") or [""])[0]
        if cur == "":
            return _Resp(200, page1)
        if cur == "ABC":
            return _Resp(200, page2)
        return _Resp(400, json.dumps({"detail": f"Unexpected cursor {cur!r}"}))

    monkeypatch.setattr(httpx, "get", _fake_get)
    return calls


def _docket_ids(hit: Hit) -> list[int]:
    return [r.meta["docket_id"] for r in hit.results]


def test_limit_3_returns_first_three_and_points_to_offset_3(kit, two_page_stub):
    """Old behaviour trimmed rows 4-20 in the CLI/MCP while keeping upstream
    next_cursor (row 21), so rows 4-20 were silently skipped and unreachable."""
    s, lim = kit
    out = cl.search('"GEO Group"', store=s, limiter=lim, limit=3)
    assert isinstance(out, Hit)
    assert _docket_ids(out) == [1001, 1002, 1003]
    for r in out.results:
        assert r.meta["total_matches"] == 40
        assert r.meta["returned_this_page"] == 20
        assert r.meta["shown"] == 3
        assert r.meta["more_available"] is True
        assert r.meta["next_cursor"] == ""
        assert r.meta["next_offset"] == 3
    d = out.to_dict()
    assert d["next"] == {"cursor": "", "offset": 3}
    assert d["total_matches"] == 40


def test_following_offset_3_returns_rows_4_to_6_and_advances_to_6(kit, two_page_stub):
    """Old behaviour had no offset parameter at all; callers could never request
    rows 4-6 after seeing rows 1-3 with --limit 3."""
    s, lim = kit
    first = cl.search('"GEO Group"', store=s, limiter=lim, limit=3)
    nxt = first.to_dict()["next"]
    assert nxt == {"cursor": "", "offset": 3}

    second = cl.search(
        '"GEO Group"', store=s, limiter=lim, cursor=nxt["cursor"], offset=nxt["offset"], limit=3
    )
    assert isinstance(second, Hit)
    assert _docket_ids(second) == [1004, 1005, 1006]
    assert second.to_dict()["next"] == {"cursor": "", "offset": 6}
    assert second.results[0].meta["returned_this_page"] == 20
    assert second.results[0].meta["shown"] == 3
    # Page 1 was cached once and replayed for the second slice without a second HTTP fetch.
    assert len(two_page_stub) == 1
    assert second.coverage.cache_hits == 1


def test_tail_slice_at_offset_18_returns_rows_19_20_and_crosses_to_upstream_cursor(kit, two_page_stub):
    """Old behaviour handed out the upstream cursor immediately on rows 1-3,
    skipping rows 4-20; the upstream cursor must only be emitted once the tail
    of the current page (rows 19-20) has been served."""
    s, lim = kit
    out = cl.search('"GEO Group"', store=s, limiter=lim, offset=18, limit=3)
    assert isinstance(out, Hit)
    assert _docket_ids(out) == [1019, 1020]
    assert out.results[0].meta["returned_this_page"] == 20
    assert out.results[0].meta["shown"] == 2
    assert out.results[0].meta["more_available"] is True
    assert out.results[0].meta["next_cursor"] == "ABC"
    assert out.results[0].meta["next_offset"] == 0
    assert out.to_dict()["next"] == {"cursor": "ABC", "offset": 0}


def test_walking_both_pages_with_limit_3_visits_every_row_once(kit, two_page_stub):
    """Old behaviour skipped rows 4-20 on page 1 and rows 24-40 on page 2 when
    walking with --limit 3, losing 34 of 40 records without warning."""
    s, lim = kit
    visited: list[int] = []
    cursor: str | None = None
    offset = 0
    steps = 0

    while True:
        steps += 1
        assert steps <= 20, "pagination loop did not terminate"
        out = cl.search(
            '"GEO Group"', store=s, limiter=lim, cursor=cursor, offset=offset, limit=3
        )
        assert isinstance(out, Hit)
        assert 1 <= len(out.results) <= 3
        visited.extend(_docket_ids(out))
        nxt = out.to_dict().get("next")
        if nxt is None:
            break
        cursor = nxt["cursor"]
        offset = nxt["offset"]

    assert visited == list(range(1001, 1041))
    assert len(visited) == len(set(visited)) == 40
    # Walking 40 rows in 14 slices must only make 2 upstream page fetches (respecting 5/min quota).
    assert len(two_page_stub) == 2


def test_offset_past_end_of_page_returns_non_absence_blocker(kit, two_page_stub):
    """An offset past the end of a page yields zero sliced rows; returning
    VerifiedAbsence would falsely claim no dockets exist when 40 do."""
    s, lim = kit
    for bad_offset in (20, 25, 100):
        out = cl.search('"GEO Group"', store=s, limiter=lim, offset=bad_offset, limit=3)
        assert not isinstance(out, VerifiedAbsence)
        assert isinstance(out, AccessBlocker)
        assert out.mechanism is Blocker.WRONG_ID_TYPE
        assert "exceeds" in out.detail.lower()

    neg = cl.search('"GEO Group"', store=s, limiter=lim, offset=-1, limit=3)
    assert isinstance(neg, AccessBlocker)
    assert neg.mechanism is Blocker.WRONG_ID_TYPE


def test_offset_past_end_of_empty_page_is_not_an_absence(kit, monkeypatch):
    """Even when the corpus has 0 rows, requesting offset > 0 asks past the
    end of the page and must return WRONG_ID_TYPE rather than an absence,
    while offset=0 still returns VerifiedAbsence."""
    s, lim = kit
    empty = json.dumps({"count": 0, "next": None, "previous": None, "results": []})
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _Resp(200, empty))

    out_bad = cl.search('"No Such Matter"', store=s, limiter=lim, offset=5, limit=3)
    assert isinstance(out_bad, AccessBlocker)
    assert out_bad.mechanism is Blocker.WRONG_ID_TYPE

    out_ok = cl.search('"No Such Matter"', store=s, limiter=lim, offset=0, limit=3)
    assert isinstance(out_ok, VerifiedAbsence)


def test_hit_to_dict_lifts_next_generically_and_omits_on_last_page(kit, two_page_stub):
    """Old behaviour buried the cursor inside per-result meta with no top-level
    `next`, forcing callers to inspect results[0].meta and never showing when
    more rows remained on the same page."""
    s, lim = kit

    # Mid-page 1 -> top-level next present
    p1 = cl.search('"GEO Group"', store=s, limiter=lim, limit=3)
    assert p1.to_dict()["next"] == {"cursor": "", "offset": 3}

    # Mid-page 2 -> top-level next keeps cursor "ABC" and advances offset
    p2_mid = cl.search('"GEO Group"', store=s, limiter=lim, cursor="ABC", offset=0, limit=3)
    assert p2_mid.to_dict()["next"] == {"cursor": "ABC", "offset": 3}

    # End of last page -> top-level next omitted
    p2_end = cl.search('"GEO Group"', store=s, limiter=lim, cursor="ABC", offset=18, limit=3)
    d_end = p2_end.to_dict()
    assert "next" not in d_end
    assert p2_end.results[0].meta["more_available"] is False
    assert p2_end.results[0].meta["next_cursor"] == ""
    assert p2_end.results[0].meta["next_offset"] is None

    # Generic check on a non-courtlistener Hit (no source special-casing in results.py)
    generic = Hit(
        query="q",
        coverage=Coverage(queried=["other"], responsive=["other"]),
        results=[Result(url="https://example.org/1", title="Row 1", source="other",
                        meta={"next_cursor": "TOK", "next_offset": 5})],
    )
    assert generic.to_dict()["next"] == {"cursor": "TOK", "offset": 5}

    generic_done = Hit(
        query="q",
        coverage=Coverage(queried=["other"], responsive=["other"]),
        results=[Result(url="https://example.org/1", title="Row 1", source="other",
                        meta={"next_cursor": "", "next_offset": None})],
    )
    assert "next" not in generic_done.to_dict()


def test_cli_text_and_json_output_show_next_line_and_follow_offset(tmp_path, monkeypatch, capsys, two_page_stub):
    """Old CLI text output never printed any paging pointer and JSON had no
    top-level `next`, so CLI callers with `--limit 3` had no way to reach rows 4-20."""
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "cli_paging.db"))

    # First page, --limit 3: text output omits --cursor when empty and shows --offset 3
    rc1 = cli.main(["courtlistener", '"GEO Group"', "--type", "r", "--limit", "3"])
    assert rc1 == cli.EXIT_HIT
    txt1 = capsys.readouterr().out
    assert "next:" in txt1
    assert "--offset 3" in txt1
    assert "--cursor" not in txt1
    assert "(more results on this page)" in txt1

    # Tail of page 1 (--offset 18 --limit 3): text output shows --cursor 'ABC' without --offset 0
    rc2 = cli.main(["courtlistener", '"GEO Group"', "--type", "r", "--offset", "18", "--limit", "3"])
    assert rc2 == cli.EXIT_HIT
    txt2 = capsys.readouterr().out
    assert "next:" in txt2
    assert "--cursor 'ABC'" in txt2
    assert "--offset" not in txt2
    assert "(next page)" in txt2

    # Mid-page 2 (--cursor ABC --limit 3): text prints both flags and JSON carries top-level next
    rc3_txt = cli.main(["courtlistener", '"GEO Group"', "--type", "r", "--cursor", "ABC", "--limit", "3"])
    assert rc3_txt == cli.EXIT_HIT
    txt3 = capsys.readouterr().out
    assert "--cursor 'ABC' --offset 3" in txt3
    assert "(more results on this page)" in txt3

    rc3 = cli.main(["--json", "courtlistener", '"GEO Group"', "--type", "r", "--cursor", "ABC", "--limit", "3"])
    assert rc3 == cli.EXIT_HIT
    j3 = json.loads(capsys.readouterr().out)
    assert j3["next"] == {"cursor": "ABC", "offset": 3}
    assert [r["meta"]["docket_id"] for r in j3["results"]] == [1021, 1022, 1023]

    # End of last page: text output has NO next: line
    rc4 = cli.main([
        "courtlistener", '"GEO Group"', "--type", "r", "--cursor", "ABC", "--offset", "18", "--limit", "3",
    ])
    assert rc4 == cli.EXIT_HIT
    txt4 = capsys.readouterr().out
    assert "next:" not in txt4


def test_limit_larger_than_page_returns_full_page_with_upstream_cursor(kit, two_page_stub):
    """When limit >= page size (e.g. default --limit 25 on a 20-row page), all
    20 rows must be returned unchanged with next pointing at the upstream cursor
    at offset 0 so nothing is dropped or re-read."""
    s, lim = kit
    out = cl.search('"GEO Group"', store=s, limiter=lim, limit=25)
    assert isinstance(out, Hit)
    assert _docket_ids(out) == list(range(1001, 1021))
    assert out.results[0].meta["returned_this_page"] == 20
    assert out.results[0].meta["shown"] == 20
    assert out.to_dict()["next"] == {"cursor": "ABC", "offset": 0}


def test_slice_cache_does_not_poison_full_page_or_other_offsets(kit, two_page_stub):
    """If a --limit 3 slice were cached under the page key, a later --limit 25
    or --offset 3 call would silently lose rows 4-20."""
    s, lim = kit
    small = cl.search('"GEO Group"', store=s, limiter=lim, limit=3, offset=0)
    assert _docket_ids(small) == [1001, 1002, 1003]

    full = cl.search('"GEO Group"', store=s, limiter=lim, limit=25, offset=0)
    assert _docket_ids(full) == list(range(1001, 1021))
    assert full.to_dict()["next"] == {"cursor": "ABC", "offset": 0}
    assert len(two_page_stub) == 1


def test_mcp_proviso_search_exposes_offset_and_top_level_next(kit, two_page_stub):
    """Old MCP search trimmed `out.results[:limit]` after fetching 20 rows,
    leaving rows 4-20 unreachable and exposing no `offset` option."""
    s, lim = kit
    r1 = mcp_server.call_mcp_tool(
        "proviso_search",
        {"source": "courtlistener", "query": '"GEO Group"', "limit": 3},
        store=s, limiter=lim,
    )
    assert r1["isError"] is False
    d1 = json.loads(r1["content"][0]["text"])
    assert [r["meta"]["docket_id"] for r in d1["results"]] == [1001, 1002, 1003]
    assert d1["next"] == {"cursor": "", "offset": 3}

    r2 = mcp_server.call_mcp_tool(
        "proviso_search",
        {
            "source": "courtlistener",
            "query": '"GEO Group"',
            "limit": 3,
            "options": {"cursor": d1["next"]["cursor"], "offset": d1["next"]["offset"]},
        },
        store=s, limiter=lim,
    )
    assert r2["isError"] is False
    d2 = json.loads(r2["content"][0]["text"])
    assert [r["meta"]["docket_id"] for r in d2["results"]] == [1004, 1005, 1006]
    assert d2["next"] == {"cursor": "", "offset": 6}
