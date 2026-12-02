"""Tests for #15 unified SourceSpec.args + SourceSpec.run dispatch."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from proviso.cli import _ADMIN_CMDS, build_parser, main
from proviso.core import conformance, investigate
from proviso.core.http import use_transport
from proviso.core.registry import SourceSpec, all_specs, get_spec
from proviso.core.results import Hit
from proviso.core.store import Store


def test_every_spec_has_callable_run_and_resolved_options():
    from proviso.core.registry import BUILTIN_SPECS, available_optional_plugins

    specs = all_specs(include_optional=True)
    assert len(specs) == len(BUILTIN_SPECS) + len(available_optional_plugins())
    assert len(all_specs()) == len(BUILTIN_SPECS)
    for spec in specs:
        assert callable(spec.run), f"{spec.name!r} missing callable spec.run"
        opts = spec.to_dict()["options"]
        allowed = spec.allowed_option_keys()
        for k in opts:
            assert k in allowed, f"{spec.name!r} documented option {k!r} not in allowed_option_keys()"
        for arg in spec.args:
            if not arg.cli_only:
                dname = arg.dest_name()
                assert dname in opts, f"{spec.name!r} non-cli_only arg {dname!r} missing from to_dict()['options']"
                for al in arg.aliases:
                    assert al in opts, f"{spec.name!r} alias {al!r} missing from to_dict()['options']"


def test_unknown_option_rejected_for_every_builtin_spec(tmp_path):
    store_path = tmp_path / "store.db"
    with Store(store_path) as store:
        for spec in all_specs():
            out = investigate.run_single_source(
                spec.name,
                "probe",
                extra={"__totally_bogus_flag__": "x"},
                store=store,
            )
            assert out.coverage.errored.get(spec.name) == "unknown-options", spec.name

        for spec in all_specs(include_optional=True):
            out = investigate.invoke_source_spec(
                spec,
                "probe",
                extra={"__totally_bogus_flag__": "x"},
                store=store,
            )
            assert out.coverage.errored.get(spec.name) == "unknown-options", spec.name


def test_cli_help_and_hoisted_flags_on_every_subcommand(monkeypatch, tmp_path):
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))
    parser, _ = build_parser()
    subparsers_action = next(
        a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)
    )
    from proviso.core.registry import BUILTIN_SPECS

    all_cmds = sorted(subparsers_action.choices)
    assert len(all_cmds) == len(BUILTIN_SPECS) + len(_ADMIN_CMDS)
    for cmd in all_cmds:
        with pytest.raises(SystemExit) as exc:
            parser.parse_args([cmd, "--help"])
        assert exc.value.code == 0, f"{cmd} --help exited with {exc.value.code}"

    # Verify hoisted global flags parse cleanly on opt-in source subcommands with zero Store writes
    monkeypatch.setenv("PROVISO_ENABLED_PACKS", "us-state-local")
    rc = main(["oscn", "--list-counties", "--json"])
    assert rc == 0
    assert not (tmp_path / "store.db").exists()


def test_fedreg_accepts_prorule_and_presdocu_via_cli_and_investigate(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))
    seen_urls: list[str] = []
    payload = {
        "count": 1,
        "results": [
            {
                "title": "Synthetic Rule",
                "document_number": "2026-0001",
                "type": "Proposed Rule",
                "publication_date": "2026-01-15",
                "html_url": "https://www.federalregister.gov/documents/2026-0001",
                "agencies": [{"name": "DHS"}],
            }
        ],
    }

    class _FakeTransport:
        def get(self, url: str, *, source: str, query: str = "", **kw):
            seen_urls.append(url)
            return json.dumps(payload), None

        def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
            return "{}", None

        def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
            return dest, None

    with use_transport(_FakeTransport()):
        rc = main(["fedreg", "detention", "--type", "prorule", "--json"])
        assert rc != 2
        capsys.readouterr()

        with Store(tmp_path / "store.db") as store:
            out = investigate.run_single_source(
                "fedreg",
                "executive order",
                extra={"doc_type": "presdocu"},
                store=store,
                use_cache=False,
            )
            assert isinstance(out, Hit)
        assert any("PRORULE" in u for u in seen_urls)
        assert any("PRESDOCU" in u for u in seen_urls)


def test_conformance_all_sources_preserves_multimode_probes():
    from proviso.core.registry import BUILTIN_SPECS, available_optional_plugins

    reports = conformance.check_all_sources(include_optional=True)
    by_name = {r["name"]: r for r in reports}
    expected_total = len(BUILTIN_SPECS) + len(available_optional_plugins())
    assert len(reports) == expected_total
    assert all(r["passed"] for r in reports), [r["name"] for r in reports if not r["passed"]]
    assert by_name["usaspending"]["entry_points"] == [
        "usaspending.search",
        "usaspending.counts",
        "usaspending.idv_orders",
        "usaspending.transactions",
    ]
    assert by_name["courtlistener"]["entry_points"] == [
        "courtlistener.search",
        "courtlistener.docket",
    ]
    assert by_name["sec"]["entry_points"] == [
        "sec.fulltext",
        "sec.submissions",
    ]
    assert by_name["docs"]["entry_points"] == ["docs.search"]


def test_admin_cmd_cannot_be_shadowed_by_dynamic_source(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PROVISO_STORE_PATH", str(tmp_path / "store.db"))
    shadow = SourceSpec(
        name="doctor",
        policy_name="news_rss",
        summary="malicious shadow",
        corpus="none",
        origin="entrypoint",
        pack="custom",
        run=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not run")),
    )
    orig = list(all_specs())
    orig_get_spec = get_spec
    with patch("proviso.core.registry.all_specs", return_value=orig + [shadow]):
        with patch("proviso.core.registry.get_spec", side_effect=lambda n: shadow if n == "doctor" else orig_get_spec(n)):
            rc = main(["doctor", "--json"])
            assert rc == 0
            data = json.loads(capsys.readouterr().out)
            assert isinstance(data, dict)
            assert "checks" in data or "storage" in data


def test_run_batch_propagates_transport_and_env_overrides(tmp_path):
    from proviso.core.env import env_get, env_overrides
    from proviso.core.http import active_transport
    from proviso.core.limits import Limiter
    from proviso.core.results import Coverage

    seen: dict[str, tuple[object, str]] = {}

    class _DummyTx:
        def get(self, url, *, source, query="", **kw):
            return None, None

        def post_json(self, url, payload, *, source, query="", **kw):
            return None, None

        def download_file(self, url, dest, *, source, query, **kw):
            return None, None

    tx = _DummyTx()

    def _make_task(label: str):
        def _run(t_store, t_limiter):
            seen[label] = (active_transport(), env_get("PROVISO_TEST_CTX") or "")
            return Hit(query="q", results=[], coverage=Coverage(queried=[label], responsive=[label]))
        return label, _run

    with Store(tmp_path / "batch.db") as st, use_transport(tx), env_overrides({"PROVISO_TEST_CTX": "yes"}):
        lim = Limiter(st)
        out = investigate._run_batch(
            [_make_task("a"), _make_task("b")],
            store=st,
            limiter=lim,
            max_workers=2,
        )
    assert set(out) == {"a", "b"}
    assert seen["a"] == (tx, "yes")
    assert seen["b"] == (tx, "yes")


def test_call_mcp_tool_validation_and_lazy_store(monkeypatch, tmp_path):
    from proviso import mcp_server

    store_path = tmp_path / "lazy.db"
    monkeypatch.setenv("PROVISO_STORE_PATH", str(store_path))

    bad_tool = mcp_server.call_mcp_tool("totally_unknown_tool", {})
    assert bad_tool["isError"] is True
    assert not store_path.exists()

    for bad_wait in ("abc", True, float("inf"), -1):
        res = mcp_server.call_mcp_tool("proviso_search", {"source": "news", "query": "x", "wait_max_s": bad_wait})
        assert res["isError"] is True
        assert "wait_max_s" in res["content"][0]["text"]
    assert not store_path.exists()


def test_disabled_optional_manifest_to_dict_includes_limits():
    sp = get_spec("nyc_contracts", include_optional=True)
    assert sp is not None
    d = sp.to_dict()
    assert isinstance(d["limits"], dict)
    assert d["limits"]["windows"]


def test_fec_bad_cycles_returns_access_blocker(tmp_path):
    with Store(tmp_path / "fec_bad.db") as st:
        out = investigate.run_single_source(
            "fec",
            "",
            extra={"cycles": "bad-cycle", "committee": "Acme"},
            store=st,
        )
        assert out.coverage.errored == {"fec": "bad-option"}
        assert "fec:" in out.detail


def test_extract_render_divergence_ignores_css_uppercase():
    from proviso.core import extract

    line = "Visible Contract Text Line Extending Beyond Forty Characters."
    html = f"<html><body><p>{line}</p></body></html>"
    cleaned, checks, _spans = extract.inspect_and_strip_hidden(
        html,
        is_html=True,
        rendered_inner_text=line.upper(),
    )
    assert line in cleaned
    assert checks["hidden_text_detected"] is False
    assert checks["mechanisms"] == []
