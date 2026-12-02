"""Tests for `proviso record` / MCP `proviso_record` field matching and listing (issue #64)."""
from __future__ import annotations

import json

import pytest

from proviso import mcp_server
from proviso.cli import EXIT_USAGE, main
from proviso.core.store import Store


@pytest.fixture
def isolated_store(tmp_path, monkeypatch):
    """Isolated SQLite store wired into CLI/MCP via PROVISO_DB."""
    db_path = tmp_path / "records.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    with Store(db_path) as s:
        yield s


def test_fields_normalised_and_substring_match_prints_field_map(isolated_store, capsys):
    """Previously `--fields description,amount` silently printed an empty body with exit 0
    because upstream keys were `"Description"` and `"Award Amount"`, misleading users into
    thinking the record lacked a description or dollar amount."""
    isolated_store.put_record(
        "usaspending:291191091",
        "usaspending",
        "Acme Corp",
        {
            "Description": "Widget supply contract",
            "Award Amount": 1250000,
            "Recipient Name": "Acme Corp",
        },
    )

    rc = main(["record", "usaspending:291191091", "--fields", "description,amount"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Description" in captured.out
    assert "Widget supply contract" in captured.out
    assert "Award Amount" in captured.out
    assert "1250000" in captured.out
    assert 'field map: description -> "Description", amount -> "Award Amount"' in captured.err

    rc_json = main(["--json", "record", "usaspending:291191091", "--fields", "description,amount"])
    captured_json = capsys.readouterr()
    assert rc_json == 0
    data = json.loads(captured_json.out)
    assert data["payload"] == {
        "Description": "Widget supply contract",
        "Award Amount": 1250000,
    }
    assert data["field_map"] == {
        "description": "Description",
        "amount": "Award Amount",
    }
    assert data["unmatched_fields"] == {}
    assert "field map:" in captured_json.err


def test_fields_exact_key_works_unchanged(isolated_store, capsys):
    """Exact upstream key names must continue to match directly without noisy remapping
    or accidentally pulling in unrelated keys that contain the exact name as a substring."""
    isolated_store.put_record(
        "usaspending:exact",
        "usaspending",
        "Acme",
        {
            "Description": "Exact description",
            "date": "2024-05-01",
            "Start Date": "2024-01-01",
            "End Date": "2025-01-01",
        },
    )

    rc = main(["record", "usaspending:exact", "--fields", "Description,date"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Exact description" in captured.out
    assert "2024-05-01" in captured.out
    assert "Start Date" not in captured.out
    assert captured.err == ""

    rc_json = main(["--json", "record", "usaspending:exact", "--fields", "Description,date"])
    captured_json = capsys.readouterr()
    assert rc_json == 0
    data = json.loads(captured_json.out)
    assert data["payload"] == {"Description": "Exact description", "date": "2024-05-01"}
    assert data["field_map"] == {}
    assert data["unmatched_fields"] == {}
    assert captured_json.err == ""


def test_fields_ambiguous_substring_returns_all_and_explains(isolated_store, capsys):
    """Previously `--fields date` returned nothing on records with `"Start Date"` and
    `"End Date"`; silently picking only one would hide the other date, so both must be
    returned and the multi-key mapping must be reported."""
    isolated_store.put_record(
        "usaspending:dates",
        "usaspending",
        "Acme",
        {
            "Start Date": "2024-01-01",
            "End Date": "2025-01-01",
            "Award Amount": 500,
        },
    )

    rc = main(["record", "usaspending:dates", "--fields", "date"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Start Date" in captured.out
    assert "End Date" in captured.out
    assert "Award Amount" not in captured.out
    assert "field map:" in captured.err
    assert '"Start Date"' in captured.err and '"End Date"' in captured.err
    assert "ambiguous" in captured.err

    rc_json = main(["--json", "record", "usaspending:dates", "--fields", "date"])
    captured_json = capsys.readouterr()
    assert rc_json == 0
    data = json.loads(captured_json.out)
    assert data["payload"] == {"Start Date": "2024-01-01", "End Date": "2025-01-01"}
    assert data["field_map"] == {"date": ["Start Date", "End Date"]}
    assert data["unmatched_fields"] == {}


def test_fields_partial_unknown_exits_zero_with_warning_and_suggestion(isolated_store, capsys):
    """Previously a typo alongside a valid field silently dropped the misspelled field,
    leaving the user unaware it was missing rather than empty in the upstream record."""
    isolated_store.put_record(
        "usaspending:partial",
        "usaspending",
        "Acme",
        {
            "Description": "Radar maintenance",
            "Award Amount": 99000,
            "Recipient Name": "Acme Corp",
        },
    )

    rc = main(["record", "usaspending:partial", "--fields", "description,amout"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Radar maintenance" in captured.out
    assert 'field map: description -> "Description"' in captured.err
    assert "unknown field(s): amout (did you mean: Award Amount?)" in captured.err

    rc_json = main(["--json", "record", "usaspending:partial", "--fields", "description,amout"])
    captured_json = capsys.readouterr()
    assert rc_json == 0
    data = json.loads(captured_json.out)
    assert data["payload"] == {"Description": "Radar maintenance"}
    assert data["field_map"] == {"description": "Description"}
    assert data["unmatched_fields"] == {"amout": ["Award Amount"]}


def test_fields_all_unknown_exits_usage_and_lists_available_keys(isolated_store, capsys):
    """Previously requesting only unknown fields printed an empty record with exit 0,
    falsely implying the record had no data instead of failing with available keys."""
    many_keys = {f"Key_{i:02d}": i for i in range(45)}
    many_keys["Award Amount"] = 42
    isolated_store.put_record("usaspending:unknowns", "usaspending", "Acme", many_keys)

    rc = main(["record", "usaspending:unknowns", "--fields", "amout,totally_bogus"])
    captured = capsys.readouterr()
    assert rc == EXIT_USAGE
    assert captured.out == ""
    assert "unknown field(s):" in captured.err
    assert "amout (did you mean: Award Amount?)" in captured.err
    assert "totally_bogus" in captured.err
    assert "available keys (46):" in captured.err
    assert "Award Amount" in captured.err
    assert "(+6 more)" in captured.err
    # Key_44 is past the first 40 sorted keys and should not be printed inline.
    assert "Key_44" not in captured.err

    # Punctuation-only input normalises to empty string and must NOT substring-match all keys.
    rc_punct = main(["record", "usaspending:unknowns", "--fields", "???"])
    captured_punct = capsys.readouterr()
    assert rc_punct == EXIT_USAGE
    assert captured_punct.out == ""
    assert "unknown field(s): ???" in captured_punct.err


def test_fields_explicit_empty_value_is_not_silently_omitted(isolated_store, capsys):
    """Previously empty field values were skipped even when explicitly requested via
    `--fields`, making a genuinely blank upstream field indistinguishable from a miss."""
    isolated_store.put_record(
        "usaspending:blank",
        "usaspending",
        "Acme",
        {"Description": "", "Award Amount": 10},
    )

    rc = main(["record", "usaspending:blank", "--fields", "description"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Description" in captured.out
    assert 'field map: description -> "Description"' in captured.err


def test_listing_truncates_with_notice_and_limit_raises_cap(isolated_store, capsys):
    """Previously `record --list` silently stopped at 50 rows and printed `50 record(s):`
    even when more records existed, with no `--limit` flag to inspect the rest."""
    for i in range(60):
        src = "usaspending" if i < 40 else "courtlistener"
        isolated_store.put_record(
            f"{src}:{i:03d}",
            src,
            f"query {i}",
            {"title": f"Record {i}", "url": f"https://example.gov/rec/{i}"},
        )

    assert isolated_store.count_records() == 60
    assert isolated_store.count_records(source="usaspending") == 40
    assert isolated_store.count_records(source="courtlistener") == 20
    assert isolated_store.count_records(query="query 1") > 0

    # Default text listing (limit=50) reports 50 of 60 and how to narrow or raise limit.
    rc = main(["record", "--list"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "50 of 60 record(s), newest first (narrow with --source/--query, or --limit N):" in captured.out

    # Default JSON listing stays a JSON list (backward compatible) and warns on stderr.
    rc_j = main(["--json", "record", "--list"])
    captured_j = capsys.readouterr()
    assert rc_j == 0
    rows_j = json.loads(captured_j.out)
    assert isinstance(rows_j, list) and len(rows_j) == 50
    assert "50 of 60 record(s)" in captured_j.err

    # Raising `--limit 100` shows all 60 with no truncation notice.
    rc_all = main(["record", "--list", "--limit", "100"])
    captured_all = capsys.readouterr()
    assert rc_all == 0
    assert "60 record(s):" in captured_all.out
    assert "newest first" not in captured_all.out

    rc_all_j = main(["--json", "record", "--list", "--limit", "100"])
    captured_all_j = capsys.readouterr()
    assert rc_all_j == 0
    assert len(json.loads(captured_all_j.out)) == 60
    assert captured_all_j.err == ""

    # Filtered listing uses the filtered total (40 <= 50, so not truncated).
    rc_src = main(["record", "--list", "--source", "usaspending"])
    captured_src = capsys.readouterr()
    assert rc_src == 0
    assert "40 record(s):" in captured_src.out
    assert "newest first" not in captured_src.out

    # Non-positive --limit must fail with EXIT_USAGE instead of claiming no records exist.
    rc_bad = main(["record", "--list", "--limit", "0"])
    captured_bad = capsys.readouterr()
    assert rc_bad == EXIT_USAGE
    assert "--limit" in captured_bad.err


def test_listing_includes_title_and_url_while_preserving_json_keys(isolated_store, capsys):
    """Previously `record --list` only showed record_id, source, and query, forcing users
    to inspect records blindly to identify which case, recipient, or URL each row referred to."""
    long_desc = "A" * 80
    isolated_store.put_record(
        "courtlistener:101",
        "courtlistener",
        "acme",
        {
            "caseName": "United States v. Acme Corp",
            "absolute_url": "/opinion/101/us-v-acme/",
        },
    )
    isolated_store.put_record(
        "usaspending:202",
        "usaspending",
        "acme",
        {
            "Recipient Name": "Acme Defense LLC",
            "html_url": "https://www.usaspending.gov/award/202",
        },
    )
    isolated_store.put_record(
        "sec:303",
        "sec",
        "acme",
        {
            "description": long_desc,
            "uri": "https://www.sec.gov/Archives/edgar/303",
        },
    )

    rc = main(["record", "--list"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "United States v. Acme Corp" in captured.out
    assert "/opinion/101/us-v-acme/" in captured.out
    assert "Acme Defense LLC" in captured.out
    assert "https://www.usaspending.gov/award/202" in captured.out
    assert ("A" * 60) in captured.out
    assert ("A" * 61) not in captured.out

    rc_j = main(["--json", "record", "--list"])
    captured_j = capsys.readouterr()
    assert rc_j == 0
    rows = {r["record_id"]: r for r in json.loads(captured_j.out)}
    assert set(rows) == {"courtlistener:101", "usaspending:202", "sec:303"}
    for row in rows.values():
        assert {"record_id", "source", "query", "fetched_at", "title", "url"} <= set(row.keys())
    assert rows["courtlistener:101"]["title"] == "United States v. Acme Corp"
    assert rows["courtlistener:101"]["url"] == "/opinion/101/us-v-acme/"
    assert rows["usaspending:202"]["title"] == "Acme Defense LLC"
    assert rows["usaspending:202"]["url"] == "https://www.usaspending.gov/award/202"
    assert rows["sec:303"]["title"] == "A" * 60
    assert rows["sec:303"]["url"] == "https://www.sec.gov/Archives/edgar/303"


def test_mcp_record_fields_and_listing_parity(isolated_store):
    """Previously MCP `proviso_record` had the exact same silent exact-key filter and
    unreported 50-row cap as the CLI, misleading agents into treating misses as empty data
    and truncated lists as complete."""
    for i in range(60):
        isolated_store.put_record(
            f"usaspending:{i:03d}",
            "usaspending",
            "widgets",
            {
                "Recipient Name": f"Vendor {i}",
                "Award Amount": 1000 + i,
                "Description": f"Contract {i}",
                "url": f"https://www.usaspending.gov/award/{i}",
            },
        )

    # 1. MCP tool schema advertises `limit` and updated description.
    listed_tools = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    rec_tool = next(t for t in listed_tools["result"]["tools"] if t["name"] == "proviso_record")
    assert "limit" in rec_tool["inputSchema"]["properties"]
    assert rec_tool["inputSchema"]["properties"]["limit"]["default"] == 50
    assert "truncated" in rec_tool["description"]

    # 2. Field selection with `fields="amount"` returns mapped payload + field_map + unmatched_fields.
    res = mcp_server.call_mcp_tool(
        "proviso_record",
        {"record_id": "usaspending:001", "fields": "amount"},
        store=isolated_store,
    )
    assert res["isError"] is False
    data = json.loads(res["content"][0]["text"])
    assert data["payload"] == {"Award Amount": 1001}
    assert data["field_map"] == {"amount": "Award Amount"}
    assert data["unmatched_fields"] == {}

    # 3. All-unknown fields return an error result listing available keys.
    err_res = mcp_server.call_mcp_tool(
        "proviso_record",
        {"record_id": "usaspending:001", "fields": "amout,nope"},
        store=isolated_store,
    )
    assert err_res["isError"] is True
    err_data = json.loads(err_res["content"][0]["text"])
    assert "available_keys" in err_data
    assert "Award Amount" in err_data["available_keys"]
    assert err_data["unmatched_fields"] == {"amout": ["Award Amount"], "nope": []}

    # 4. Default MCP listing reports count=50, total=60, truncated=True, with title & url on rows.
    list_res = mcp_server.call_mcp_tool("proviso_record", {}, store=isolated_store)
    assert list_res["isError"] is False
    list_data = json.loads(list_res["content"][0]["text"])
    assert list_data["count"] == 50
    assert list_data["total"] == 60
    assert list_data["truncated"] is True
    assert len(list_data["records"]) == 50
    first_row = list_data["records"][0]
    assert {"record_id", "source", "query", "fetched_at", "title", "url"} <= set(first_row.keys())
    assert first_row["title"].startswith("Vendor ")
    assert first_row["url"].startswith("https://www.usaspending.gov/award/")

    # 5. Raising limit returns all 60 with truncated=False.
    full_res = mcp_server.call_mcp_tool("proviso_record", {"limit": 100}, store=isolated_store)
    assert full_res["isError"] is False
    full_data = json.loads(full_res["content"][0]["text"])
    assert full_data["count"] == 60
    assert full_data["total"] == 60
    assert full_data["truncated"] is False

    # 6. Invalid limit returns an error result.
    bad_lim = mcp_server.call_mcp_tool("proviso_record", {"limit": 0}, store=isolated_store)
    assert bad_lim["isError"] is True


def test_short_fragments_do_not_substring_match_everything():
    """A 1-2 char fragment like `id` would sweep in most keys and look like an answer."""
    from proviso.core.records import select_fields
    sel, fmap, unmatched = select_fields({"Award ID": 1, "piid": 2, "Recipient Name": 3}, ["id"])
    assert sel == {} and "id" in unmatched
