"""Tests for CourtListener API token requirement messaging and doctor reporting.

CourtListener's v4 REST API rejects anonymous requests with HTTP 401. A missing
token is a one-step setup issue, never an empirical absence, so both `search()`
and `docket()` must surface actionable fix instructions without pre-empting
requests (in case anonymous access is ever reopened), distinguish a configured-
but-rejected token, and let `proviso doctor` report token presence without
leaking secret values.
"""
from __future__ import annotations

import json
import pathlib

import httpx
import pytest

from proviso.cli import main
from proviso.core import doctor
from proviso.core.limits import Limiter
from proviso.core.results import AccessBlocker, Blocker, Hit, VerifiedAbsence
from proviso.core.store import Store
from proviso.sources import courtlistener as cl


class _Resp:
    def __init__(self, code: int, text: str, headers: dict | None = None):
        self.status_code = code
        self.text = text
        self.headers = headers or {}
        self.content = text.encode()


def _sample_search_body() -> str:
    return json.dumps({
        "count": 1,
        "next": None,
        "previous": None,
        "results": [{
            "docket_id": 291580,
            "caseName": "Acme Corp v. Beta LLC",
            "docketNumber": "1:26-cv-01352",
            "court": "D.D.C.",
            "dateFiled": "2026-01-15",
            "docket_absolute_url": "/docket/291580/acme-v-beta/",
            "recap_documents": [
                {
                    "entry_number": 1,
                    "date_filed": "2026-01-15",
                    "description": "COMPLAINT filed by Acme Corp.",
                }
            ],
        }],
    })


_SAMPLE_DOCKET_HTML = """
<html><body>
  <h1>Acme Corp v. Beta LLC</h1>
  <p>Last Updated: Sept. 18, 2026</p>
  <p>Date of Last Known Filing: Sept. 16, 2026</p>
  <table>
    <tr id="entry-1">
      <td>1</td><td>2026-01-15</td>
      <td>COMPLAINT filed by Acme Corp.</td>
    </tr>
  </table>
</body></html>
"""


@pytest.fixture
def isolated_cl_env(tmp_path, monkeypatch):
    """Clear CourtListener env vars and point token file at a nonexistent temp path."""
    monkeypatch.delenv("COURTLISTENER_TOKEN", raising=False)
    monkeypatch.setenv("COURTLISTENER_TOKEN_FILE", str(tmp_path / "missing-cl-token"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    return tmp_path


def test_search_without_token_401_explains_free_account_token(isolated_cl_env, monkeypatch):
    """A 401 with no token configured must explain how to get a free CourtListener
    token and explicitly state it is not an absence, rather than returning bare 'HTTP 401'."""
    seen_headers: list[dict] = []

    def _fake_get(url, *args, **kwargs):
        seen_headers.append(dict(kwargs.get("headers") or {}))
        return _Resp(401, json.dumps({"detail": "Authentication credentials were not provided."}))

    monkeypatch.setattr(httpx, "get", _fake_get)
    with Store(isolated_cl_env / "cl.db") as st:
        out = cl.search('"CoreCivic"', store=st, limiter=Limiter(st), use_cache=False)

    assert len(seen_headers) == 1
    assert "Authorization" not in seen_headers[0]
    assert isinstance(out, AccessBlocker)
    assert not isinstance(out, VerifiedAbsence)
    assert out.mechanism is Blocker.NOT_CONFIGURED
    assert out.mechanism.value == "not-configured"
    assert "free account token" in out.detail
    assert "courtlistener.com/sign-in" in out.detail
    assert "COURTLISTENER_TOKEN" in out.detail
    assert "~/.config/courtlistener/token" in out.detail
    assert "THIS IS NOT AN ABSENCE" in out.detail


def test_docket_without_token_401_explains_free_account_token(isolated_cl_env, monkeypatch):
    """`docket()` hits the same CourtListener v4 search API and must produce the
    same actionable token-setup blocker (never an absence) on an unauthenticated 401."""
    seen_headers: list[dict] = []

    def _fake_get(url, *args, **kwargs):
        seen_headers.append(dict(kwargs.get("headers") or {}))
        return _Resp(401, json.dumps({"detail": "Authentication credentials were not provided."}))

    monkeypatch.setattr(httpx, "get", _fake_get)
    with Store(isolated_cl_env / "cl.db") as st:
        out = cl.docket("dcd:1:26-cv-01352", store=st, limiter=Limiter(st), use_cache=False)

    assert len(seen_headers) == 1
    assert "Authorization" not in seen_headers[0]
    assert isinstance(out, AccessBlocker)
    assert not isinstance(out, VerifiedAbsence)
    assert out.mechanism is Blocker.NOT_CONFIGURED
    assert out.mechanism.value == "not-configured"
    assert "free account token" in out.detail
    assert "courtlistener.com/sign-in" in out.detail
    assert "THIS IS NOT AN ABSENCE" in out.detail


def test_search_and_docket_with_token_401_flags_configured_token(isolated_cl_env, monkeypatch):
    """When a token IS configured and CourtListener still returns 401, telling the
    user to configure a token would mislead them; the detail must note that a token
    is configured so they know to check its validity (without leaking the token)."""
    bad_token = "cl-test-rejected-token-xyz"
    monkeypatch.setenv("COURTLISTENER_TOKEN", bad_token)
    seen_headers: list[dict] = []

    def _fake_get(url, *args, **kwargs):
        seen_headers.append(dict(kwargs.get("headers") or {}))
        return _Resp(401, json.dumps({"detail": "Invalid token."}))

    monkeypatch.setattr(httpx, "get", _fake_get)
    with Store(isolated_cl_env / "cl.db") as st:
        lim = Limiter(st)
        out_search = cl.search('"CoreCivic"', store=st, limiter=lim, use_cache=False)
        out_docket = cl.docket("dcd:1:26-cv-01352", store=st, limiter=lim, use_cache=False)

    assert len(seen_headers) == 2
    for hdrs in seen_headers:
        assert hdrs.get("Authorization") == f"Token {bad_token}"

    for out in (out_search, out_docket):
        assert isinstance(out, AccessBlocker)
        assert not isinstance(out, VerifiedAbsence)
        assert out.mechanism is Blocker.AUTH_WALL
        assert "HTTP 401" in out.detail
        assert "a token is configured" in out.detail
        assert bad_token not in out.detail


def test_search_and_docket_with_token_success_returns_hit_and_sends_auth_header(
    isolated_cl_env, monkeypatch
):
    """With a valid token configured, search() and docket() must send the
    Authorization Token header and return normal Hit outcomes."""
    good_token = "cl-test-valid-token-abc"
    monkeypatch.setenv("COURTLISTENER_TOKEN", good_token)
    captured: list[tuple[str, dict]] = []

    def _fake_get(url, *args, **kwargs):
        captured.append((url, dict(kwargs.get("headers") or {})))
        if "/api/rest/v4/search/" in url:
            return _Resp(200, _sample_search_body())
        return _Resp(200, _SAMPLE_DOCKET_HTML)

    monkeypatch.setattr(httpx, "get", _fake_get)
    with Store(isolated_cl_env / "cl.db") as st:
        lim = Limiter(st)
        out_search = cl.search('"Acme Corp"', store=st, limiter=lim, use_cache=False)
        out_docket = cl.docket("dcd:1:26-cv-01352", store=st, limiter=lim, use_cache=False)

    assert isinstance(out_search, Hit)
    assert len(out_search.results) == 1
    assert isinstance(out_docket, Hit)
    assert len(out_docket.results) == 1

    api_calls = [(u, h) for u, h in captured if "/api/rest/v4/search/" in u]
    assert len(api_calls) == 2
    for _, hdrs in api_calls:
        assert hdrs.get("Authorization") == f"Token {good_token}"


def test_search_without_token_does_not_preempt_if_api_succeeds(isolated_cl_env, monkeypatch):
    """Requests must not be pre-empted locally when no token is set, so that if
    CourtListener reopens anonymous access queries work without code changes."""
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _Resp(200, _sample_search_body()))
    with Store(isolated_cl_env / "cl.db") as st:
        out = cl.search('"Acme Corp"', store=st, limiter=Limiter(st), use_cache=False)

    assert isinstance(out, Hit)
    assert len(out.results) == 1


def test_doctor_reports_courtlistener_token_status_without_leaking_value(
    isolated_cl_env, monkeypatch, capsys
):
    """`doctor --json` and text output must surface whether a CourtListener token
    is configured (via env var or token file) with a note when unset, and never
    include the secret token value anywhere in the output."""
    # 1. Unset
    assert main(["--json", "doctor"]) == 0
    rep_unset = json.loads(capsys.readouterr().out)
    assert rep_unset["courtlistener_token"] == "unset"
    assert any("COURTLISTENER_TOKEN" in n for n in rep_unset["notes"])
    txt_unset = doctor.format_doctor_report(rep_unset)
    assert "courtlistener_token: unset (courtlistener requests will be refused)" in txt_unset

    # 2. Configured via COURTLISTENER_TOKEN env var
    secret_env = "cl-super-secret-env-token-987654"
    monkeypatch.setenv("COURTLISTENER_TOKEN", secret_env)
    assert main(["--json", "doctor"]) == 0
    raw_env = capsys.readouterr().out
    assert secret_env not in raw_env
    rep_env = json.loads(raw_env)
    assert rep_env["courtlistener_token"] == "configured"
    assert not any("CourtListener's API now requires" in n for n in rep_env["notes"])
    txt_env = doctor.format_doctor_report(rep_env)
    assert "courtlistener_token: configured" in txt_env
    assert secret_env not in txt_env

    # 3. Configured via COURTLISTENER_TOKEN_FILE only (env var unset)
    monkeypatch.delenv("COURTLISTENER_TOKEN", raising=False)
    secret_file = "cl-super-secret-file-token-123456"
    token_path = isolated_cl_env / "cl-token-file"
    token_path.write_text(secret_file + "\n", encoding="utf-8")
    monkeypatch.setenv("COURTLISTENER_TOKEN_FILE", str(token_path))
    assert main(["--json", "doctor"]) == 0
    raw_file = capsys.readouterr().out
    assert secret_file not in raw_file
    rep_file = json.loads(raw_file)
    assert rep_file["courtlistener_token"] == "configured"
    assert not any("CourtListener's API now requires" in n for n in rep_file["notes"])
    txt_file = doctor.format_doctor_report(rep_file)
    assert "courtlistener_token: configured" in txt_file
    assert secret_file not in txt_file


def test_skill_sources_md_copies_are_byte_identical():
    """Bundled and repository skill copies of references/sources.md must stay
    byte-identical so packaged installs and repo docs never drift."""
    root = pathlib.Path(__file__).resolve().parent.parent
    a = (root / "skills" / "proviso-usage" / "references" / "sources.md").read_bytes()
    b = (root / "proviso" / "_skills" / "proviso-usage" / "references" / "sources.md").read_bytes()
    assert a == b
    assert b"COURTLISTENER_TOKEN" in a
