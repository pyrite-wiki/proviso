"""Placeholder contact identities are never sent upstream, from any source (env, config, SEC UA)."""
from __future__ import annotations

import json

import pytest

from proviso import __version__
from proviso.core import http
from proviso.core.config import is_placeholder_email


@pytest.mark.parametrize("email", [
    "you@example.org", "bob@example.com", "a@example.net", "x@sub.example.com",
    "me@foo.test", "me@host.invalid", "me@localhost", "YOU@EXAMPLE.ORG",
])
def test_is_placeholder(email):
    assert is_placeholder_email(email)


@pytest.mark.parametrize("email", ["me@corp.org", "me@myexample.org", "me@example.org.uk.co", ""])
def test_is_not_placeholder(email):
    assert not is_placeholder_email(email)


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    cfg = tmp_path / "config.json"
    monkeypatch.setenv("PROVISO_CONFIG_FILE", str(cfg))
    monkeypatch.delenv("PROVISO_CONTACT_EMAIL", raising=False)
    monkeypatch.delenv("PROVISO_SEC_UA", raising=False)
    return cfg


def test_readme_snippet_env_placeholder_is_unset(isolated, monkeypatch):
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "you@example.org")
    assert http.contact_email_info() == ("", "unset")
    assert http.sec_user_agent() == ""
    assert not http.sec_contact_configured()


def test_config_file_placeholder_is_unset(isolated):
    isolated.write_text(json.dumps({"contact_email": "someone@example.com"}))
    assert http.contact_email_info() == ("", "unset")


def test_sec_ua_with_placeholder_rejected(isolated, monkeypatch):
    monkeypatch.setenv("PROVISO_SEC_UA", "MyOrg research you@example.org")
    assert http.sec_user_agent() == ""


def test_real_email_used_with_current_version(isolated, monkeypatch):
    monkeypatch.setenv("PROVISO_CONTACT_EMAIL", "analyst@newsroom.org")
    assert http.contact_email_info() == ("analyst@newsroom.org", "env")
    assert http.sec_user_agent() == f"proviso/{__version__} (mailto:analyst@newsroom.org)"


def test_readme_has_no_wrong_distribution_extra():
    from pathlib import Path
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    assert "'proviso[" not in readme and '"proviso[' not in readme
    assert "you@example.org" not in readme
