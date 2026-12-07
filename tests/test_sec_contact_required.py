"""Tests requiring a real SEC contact email and forbidding placeholder identities (#68).

Sending a fake shared identity (``bob@example.com``) breaches SEC EDGAR's
fair-access policy and risks a shared IP/UA block across all users. Conversely,
a missing local configuration is never an empirical absence — SEC paths must
fail closed with ``AccessBlocker(mechanism=Blocker.NOT_CONFIGURED)`` before any
network call or rate-limiter reservation, while Crossref/OpenAlex/packages drop
``mailto`` and use anonymous User-Agents.
"""
from __future__ import annotations

import json

from proviso import __version__
from proviso.cli import EXIT_USAGE, main
from proviso.core import doctor, env as core_env, http as core_http, investigate
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import crossref, openalex, packages, sec


def _unset_contact(tmp_path, monkeypatch) -> None:
    """Clear env contact vars and point config at an isolated non-existent path."""
    monkeypatch.delenv("PROVISO_CONTACT_EMAIL", raising=False)
    monkeypatch.delenv("PROVISO_SEC_UA", raising=False)
    monkeypatch.setenv("PROVISO_CONFIG_FILE", str(tmp_path / "isolated-config.json"))
    core_env._warned.clear()


class _FailTransport:
    """Transport that fails the test immediately if any request is dispatched."""

    def get(self, url: str, **kw):
        raise AssertionError(f"Transport.get must not be called when SEC contact is unset: {url}")

    def post_json(self, url: str, payload: dict, **kw):
        raise AssertionError(f"Transport.post_json must not be called when SEC contact is unset: {url}")

    def download_file(self, url: str, dest, **kw):
        raise AssertionError(f"Transport.download_file must not be called when SEC contact is unset: {url}")


def _install_fail_fetch(monkeypatch) -> None:
    """Install fetch/httpx stubs that fail the test immediately if called."""
    def _boom(*args, **kwargs):
        raise AssertionError(f"Network/fetch must not be called when SEC contact is unset: args={args!r}, kwargs={kwargs!r}")

    monkeypatch.setattr(sec, "fetch", _boom)
    monkeypatch.setattr(core_http.httpx, "get", _boom)
    monkeypatch.setattr(core_http.httpx, "post", _boom)


def test_sec_paths_return_usage_error_without_network_or_limiter(tmp_path, monkeypatch):
    """SEC fulltext, company submissions, ticker resolution, and CIK lookup all refuse requests without a real contact.

    A fake shared identity risks a shared block and breaches SEC's fair-access
    policy, and missing config is never a VerifiedAbsence.
    """
    _unset_contact(tmp_path, monkeypatch)
    _install_fail_fetch(monkeypatch)

    with Store(tmp_path / "sec_unset.db") as st, core_http.use_transport(_FailTransport()):
        lim = Limiter(st)

        out_ft = sec.fulltext("CoreCivic", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_ft, AccessBlocker)
        assert not isinstance(out_ft, VerifiedAbsence)
        assert out_ft.mechanism is Blocker.NOT_CONFIGURED
        assert out_ft.coverage.queried == ["sec"]
        assert out_ft.coverage.errored == {"sec": "contact-unset"}
        assert "proviso config set contact-email" in out_ft.detail
        assert "THIS IS NOT AN ABSENCE" in out_ft.detail

        out_sub = sec.submissions("CoreCivic", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_sub, AccessBlocker)
        assert out_sub.mechanism is Blocker.NOT_CONFIGURED
        assert out_sub.coverage.errored == {"sec": "contact-unset"}

        out_cik = sec.submissions("0001070985", store=st, limiter=lim, use_cache=False)
        assert isinstance(out_cik, AccessBlocker)
        assert out_cik.mechanism is Blocker.NOT_CONFIGURED
        assert out_cik.coverage.errored == {"sec": "contact-unset"}

        matches, resolve_err = sec._resolve_company_to_ciks("CoreCivic", st, lim)
        assert matches is None
        assert isinstance(resolve_err, AccessBlocker)
        assert resolve_err.mechanism is Blocker.NOT_CONFIGURED

        # No limiter slot may be consumed when failing closed on missing config.
        assert st.count_calls("sec", 60) == 0


def test_cli_sec_exits_2_and_prints_config_hint(tmp_path, monkeypatch, capsys):
    """CLI `proviso sec CoreCivic` exits 2 (EXIT_USAGE) with setup instructions and zero network calls.

    A fake shared identity risks a shared block and breaches SEC's policy;
    missing config is a caller-side usage error, never an absence.
    """
    _unset_contact(tmp_path, monkeypatch)
    _install_fail_fetch(monkeypatch)

    with core_http.use_transport(_FailTransport()):
        rc = main(["sec", "CoreCivic"])
    assert rc == EXIT_USAGE == 2
    cap = capsys.readouterr()
    assert "not-configured" in cap.out
    assert "proviso config set contact-email" in cap.out
    assert "PROVISO_CONTACT_EMAIL" in cap.out
    assert "THIS IS NOT AN ABSENCE" in cap.out


def test_fetch_and_extract_sec_gov_block_without_network(tmp_path, monkeypatch, capsys):
    """`fetch()` and `extract` targeting sec.gov return the NOT_CONFIGURED blocker without requesting.

    Direct EDGAR archive fetches fall under SEC's fair-access User-Agent policy;
    a fake shared identity risks a shared block and missing config is not an absence.
    """
    _unset_contact(tmp_path, monkeypatch)

    def _boom(*args, **kwargs):
        raise AssertionError(f"httpx must not be called for unconfigured sec.gov URL: {args!r}")

    monkeypatch.setattr(core_http.httpx, "get", _boom)
    monkeypatch.setattr(core_http.httpx, "post", _boom)

    url = "https://www.sec.gov/Archives/edgar/data/1070985/000107098524000001/cxw-10k.htm"
    with core_http.use_transport(_FailTransport()):
        body, blocked = core_http.fetch(url, source="extract")
    assert body is None
    assert isinstance(blocked, AccessBlocker)
    assert blocked.mechanism is Blocker.NOT_CONFIGURED
    assert blocked.url == url
    assert blocked.coverage.errored == {"sec": "contact-unset"}
    assert "THIS IS NOT AN ABSENCE" in blocked.detail

    with core_http.use_transport(_FailTransport()):
        rc = main(["extract", url])
    assert rc == EXIT_USAGE == 2
    out = capsys.readouterr().out
    assert "not-configured" in out
    assert "proviso config set contact-email" in out
    assert Store().count_calls("sec", 60) == 0


def test_explicit_placeholder_email_treated_as_unset_and_warns(tmp_path, monkeypatch, capsys):
    """Explicitly setting `bob@example.com` in env, config, or PROVISO_SEC_UA is rejected as unset with a warning.

    Sending a fake shared identity risks a shared SEC block and breaches SEC's
    policy; missing or placeholder config is not an absence.
    """
    _unset_contact(tmp_path, monkeypatch)
    _install_fail_fetch(monkeypatch)

    # 1. Placeholder in PROVISO_CONTACT_EMAIL
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "bob@example.com")
    assert core_http.contact_email_info() == ("", "unset")
    assert core_http.contact_email() == ""
    assert core_http.sec_contact_configured() is False
    assert core_http.sec_user_agent() == ""
    err_env = capsys.readouterr().err
    assert "bob@example.com" in err_env

    out = sec.fulltext("CoreCivic", use_cache=False)
    assert isinstance(out, AccessBlocker)
    assert out.mechanism is Blocker.NOT_CONFIGURED

    # 2. Placeholder written directly to config.json (bypassing CLI validator)
    monkeypatch.delenv("PROVISO_CONTACT_EMAIL", raising=False)
    core_env._warned.clear()
    cfg_path = tmp_path / "isolated-config.json"
    cfg_path.write_text(json.dumps({"contact_email": "bob@example.com"}), encoding="utf-8")
    assert core_http.contact_email_info() == ("", "unset")
    assert core_http.sec_contact_configured() is False
    err_cfg = capsys.readouterr().err
    assert "bob@example.com" in err_cfg

    # 3. Placeholder embedded inside PROVISO_SEC_UA
    cfg_path.unlink()
    core_env._warned.clear()
    monkeypatch.setenv("PROVISO_SEC_UA", "MyScript/1.0 (mailto:bob@example.com)")
    assert core_http.sec_contact_configured() is False
    assert core_http.sec_user_agent() == ""
    err_ua = capsys.readouterr().err
    assert "bob@example.com" in err_ua


def test_proviso_sec_ua_alone_counts_as_configured(tmp_path, monkeypatch):
    """Setting `PROVISO_SEC_UA="Acme Research admin@acme.org"` alone satisfies SEC contact config.

    A real organization/contact User-Agent complies with SEC fair-access policy
    without needing a separate PROVISO_CONTACT_EMAIL, while missing config stays blocked.
    """
    _unset_contact(tmp_path, monkeypatch)
    monkeypatch.setenv("PROVISO_SEC_UA", "Acme Research admin@acme.org")

    assert core_http.contact_email_info() == ("", "unset")
    assert core_http.sec_contact_configured() is True
    assert core_http.sec_user_agent() == "Acme Research admin@acme.org"

    seen_headers: list[dict] = []
    efts_ok = json.dumps({"hits": {"total": {"value": 0}, "hits": []}})

    class _CaptureTransport:
        def get(self, url: str, **kw):
            seen_headers.append(dict(kw.get("headers") or {}))
            return efts_ok, None

    with core_http.use_transport(_CaptureTransport()):
        out = sec.fulltext("Acme", use_cache=False)
    assert isinstance(out, VerifiedAbsence)
    assert seen_headers and seen_headers[0]["User-Agent"] == "Acme Research admin@acme.org"


def test_crossref_openalex_packages_drop_mailto_when_unset_and_include_when_set(tmp_path, monkeypatch):
    """Crossref, OpenAlex, and packages send no mailto or fake email when unset, and include the email when set.

    No fake shared identity should ever be sent to any upstream service; without
    a configured email Crossref and OpenAlex use the anonymous pool instead.
    """
    _unset_contact(tmp_path, monkeypatch)

    seen_calls: list[tuple[str, dict]] = []

    class _AcademicTransport:
        def get(self, url: str, **kw):
            seen_calls.append((url, dict(kw.get("headers") or {})))
            if "api.crossref.org" in url:
                return json.dumps({"message": {"total-results": 0, "items": []}}), None
            if "api.openalex.org" in url:
                return json.dumps({"meta": {"count": 0}, "results": []}), None
            raise AssertionError(f"unexpected URL: {url}")

    # Unset: plain proviso/<version> UA, no mailto parameter, no bob@example.com
    with core_http.use_transport(_AcademicTransport()):
        cr_unset = crossref.search("audit study", use_cache=False)
        oa_unset = openalex.search("audit study", use_cache=False)
    assert isinstance(cr_unset, VerifiedAbsence)
    assert isinstance(oa_unset, VerifiedAbsence)

    assert len(seen_calls) == 2
    cr_url, cr_hdrs = seen_calls[0]
    oa_url, oa_hdrs = seen_calls[1]
    assert cr_hdrs["User-Agent"] == f"proviso/{__version__}"
    assert "mailto" not in cr_url.lower()
    assert "mailto" not in cr_hdrs["User-Agent"].lower()
    assert "bob@example.com" not in cr_hdrs["User-Agent"].lower()

    assert "mailto=" not in oa_url.lower()
    assert "bob@example.com" not in oa_url.lower()
    assert oa_hdrs["User-Agent"] == f"proviso/{__version__}"
    assert "mailto" not in oa_hdrs["User-Agent"].lower()

    pkg_hdrs_unset = packages._headers()
    assert pkg_hdrs_unset["User-Agent"].startswith(f"proviso/{__version__}")
    assert "mailto:" not in pkg_hdrs_unset["User-Agent"]
    assert "bob@example.com" not in pkg_hdrs_unset["User-Agent"]

    # Configured: mailto included in Crossref UA, OpenAlex query+UA, and packages UA
    seen_calls.clear()
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "desk@newsroom.org")

    with core_http.use_transport(_AcademicTransport()):
        cr_set = crossref.search("audit study", use_cache=False)
        oa_set = openalex.search("audit study", use_cache=False)
    assert isinstance(cr_set, VerifiedAbsence)
    assert isinstance(oa_set, VerifiedAbsence)

    assert len(seen_calls) == 2
    _, cr_hdrs_set = seen_calls[0]
    oa_url_set, oa_hdrs_set = seen_calls[1]
    assert "mailto:desk@newsroom.org" in cr_hdrs_set["User-Agent"]
    assert "mailto=desk%40newsroom.org" in oa_url_set
    assert "mailto:desk@newsroom.org" in oa_hdrs_set["User-Agent"]

    pkg_hdrs_set = packages._headers()
    assert "mailto:desk@newsroom.org" in pkg_hdrs_set["User-Agent"]


def test_doctor_json_and_text_report_sec_contact_status(tmp_path, monkeypatch, capsys):
    """`doctor --json` and text output report `sec_contact` as unset or configured with an action item when unset.

    Surfacing unconfigured SEC contact avoids silent failures or reliance on a
    fake shared identity, and clarifies why SEC returns not-configured instead of absence.
    """
    _unset_contact(tmp_path, monkeypatch)

    assert main(["--json", "doctor"]) == 0
    rep_unset = json.loads(capsys.readouterr().out)
    assert rep_unset["sec_contact"] == "unset"
    assert rep_unset["contact_email"]["configured"] is False
    assert rep_unset["contact_email"]["source"] == "unset"
    assert any("proviso config set contact-email" in n for n in rep_unset["notes"])
    assert not any("bob@example.com" in n for n in rep_unset["notes"])

    txt_unset = doctor.format_doctor_report(rep_unset)
    assert "sec_contact: unset (sec disabled until set)" in txt_unset

    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "desk@newsroom.org")
    assert main(["--json", "doctor"]) == 0
    rep_set = json.loads(capsys.readouterr().out)
    assert rep_set["sec_contact"] == "configured"
    assert rep_set["contact_email"]["configured"] is True
    assert rep_set["contact_email"]["source"] == "env"
    assert "desk@newsroom.org" not in json.dumps(rep_set)
    assert not any("SEC EDGAR is disabled" in n for n in rep_set["notes"])

    txt_set = doctor.format_doctor_report(rep_set)
    assert "sec_contact: configured" in txt_set


def test_investigate_with_sec_unset_completes_and_records_usage_error(tmp_path, monkeypatch):
    """`investigate` with SEC unset completes other sources and records SEC + CIK pivots as not-configured without requesting sec.gov.

    A fake shared identity breaches SEC policy and missing config is not an
    absence; investigate must keep non-SEC legs working while surfacing SEC as incomplete.
    """
    _unset_contact(tmp_path, monkeypatch)

    class _InvestigateTransport:
        def get(self, url: str, **kw):
            if "sec.gov" in url:
                raise AssertionError(f"investigate must not fetch sec.gov when contact is unset: {url}")
            if "federalregister.gov" in url:
                return json.dumps({
                    "count": 1,
                    "results": [{
                        "document_number": "2026-01234",
                        "title": "CoreCivic Detention Contract Notice",
                        "type": "Notice",
                        "publication_date": "2026-03-01",
                        "html_url": "https://www.federalregister.gov/d/2026-01234?CIK=0001070985",
                        "agencies": [{"name": "Department of Homeland Security"}],
                    }],
                }), None
            raise AssertionError(f"unexpected URL in investigate test: {url}")

    with Store(tmp_path / "inv.db") as st, core_http.use_transport(_InvestigateTransport()):
        rep = investigate.run_investigation(
            "CoreCivic",
            sources=["fedreg", "sec"],
            store=st,
            use_cache=False,
            max_workers=1,
        )

    assert "fedreg" in rep["summary"]["hit_sources"]
    assert rep["outcomes"]["sec"]["outcome"] == "AccessBlocker"
    assert rep["outcomes"]["sec"]["mechanism"] == "not-configured"
    assert "sec" in rep["summary"]["incomplete_sources"]
    assert "sec" not in rep["summary"]["verified_absence_sources"]

    # The CIK pivot discovered from fedreg must also record not-configured without hitting sec.gov
    assert "0001070985" in rep["pivots"]["cik"]
    assert rep["pivot_outcomes"]["sec:cik:0001070985"]["outcome"] == "AccessBlocker"
    assert rep["pivot_outcomes"]["sec:cik:0001070985"]["mechanism"] == "not-configured"
    assert "sec:cik:0001070985" in rep["summary"]["incomplete_sources"]
