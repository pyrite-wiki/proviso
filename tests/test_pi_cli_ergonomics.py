"""Offline tests for Pi CLI-first ergonomics (--target pi, --exit-zero, --out, package.json)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from proviso import cli
from proviso.core import investigate as core_investigate
from proviso.core.results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
    GateType,
    Held,
    Hit,
    Probe,
    RateLimited,
    Result,
    VerifiedAbsence,
)

ROOT = Path(__file__).resolve().parent.parent


def _setup_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PROVISO_DB", str(tmp_path / "store.db"))
    monkeypatch.setenv("PROVISO_ARCHIVE", str(tmp_path / "archive"))
    monkeypatch.setenv("PROVISO_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.delenv("PROVISO_EXIT_ZERO", raising=False)


def test_skill_install_target_pi_copies_to_pi_agent_skills_without_store_db(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "never_created.db"
    monkeypatch.setenv("PROVISO_DB", str(db_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    rc = cli.main(["--json", "skill", "install", "--target", "pi"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    expected = tmp_path / ".pi" / "agent" / "skills" / "proviso-usage"
    assert payload["target"] == "pi"
    assert Path(payload["destination"]) == expected
    assert (expected / "SKILL.md").is_file()
    assert (expected / "references" / "sources.md").is_file()
    assert not (expected / "references" / "feedback-protocol.md").exists()
    assert not db_path.exists()


def test_pi_package_json_manifest_is_zero_dependency():
    pkg_path = ROOT / "package.json"
    assert pkg_path.is_file()
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    assert "pi-package" in pkg["keywords"]
    assert "./skills" in pkg["pi"]["skills"]
    assert "dependencies" not in pkg
    assert "devDependencies" not in pkg


@pytest.mark.parametrize(
    ("outcome_factory", "expected_raw_rc"),
    [
        (
            lambda: Hit(
                query="Acme",
                coverage=Coverage(queried=["fedreg"], responsive=["fedreg"], indexes=["fedreg"]),
                results=[Result(url="https://example.gov/1", title="Notice", source="fedreg")],
                probes=[Probe(source="fedreg", query="Acme", result_count=1)],
            ),
            cli.EXIT_HIT,
        ),
        (
            lambda: VerifiedAbsence(
                query="NoSuch",
                coverage=Coverage(queried=["fedreg"], responsive=["fedreg"], indexes=["fedreg"]),
                searched="Federal Register",
                probes=[Probe(source="fedreg", query="NoSuch", result_count=0)],
            ),
            cli.EXIT_VERIFIED_ABSENCE,
        ),
        (
            lambda: AccessBlocker(
                query="Acme",
                coverage=Coverage(queried=["fedreg"], errored={"fedreg": "403"}),
                mechanism=Blocker.FORBIDDEN,
                url="https://example.gov/",
            ),
            cli.EXIT_ACCESS_BLOCKER,
        ),
        (
            lambda: RateLimited(
                query="Acme",
                coverage=Coverage(queried=["fedreg"], rate_limited=["fedreg"]),
                source="fedreg",
                retry_after_s=5,
            ),
            cli.EXIT_RATE_LIMITED,
        ),
        (
            lambda: AwaitingHuman(
                query="Acme",
                coverage=Coverage(queried=["oscn"], errored={"oscn": "captcha"}),
                gate_type=GateType.CAPTCHA,
                url="https://www.oscn.net/",
                resume_token="tok-human",
            ),
            cli.EXIT_AWAITING_HUMAN,
        ),
        (
            lambda: Held(
                query="https://example.gov/doc.html",
                coverage=Coverage(queried=["extract"], errored={"extract": "safety-quarantine"}),
                url="https://example.gov/doc.html",
                reason="Hidden text quarantined",
                resume_token="tok-held",
            ),
            cli.EXIT_HELD,
        ),
    ],
)
def test_exit_zero_flag_and_env_normalize_all_six_outcomes(
    tmp_path, monkeypatch, capsys, outcome_factory, expected_raw_rc
):
    _setup_env(tmp_path, monkeypatch)
    monkeypatch.setattr(
        core_investigate,
        "invoke_source_spec",
        lambda *a, **k: outcome_factory(),
    )

    # Default keeps strict 10-15 exit codes
    assert cli.main(["fedreg", "Acme"]) == expected_raw_rc
    _ = capsys.readouterr()

    # --exit-zero before and after subcommand returns 0
    assert cli.main(["--exit-zero", "fedreg", "Acme"]) == 0
    _ = capsys.readouterr()
    assert cli.main(["fedreg", "Acme", "--exit-zero"]) == 0
    _ = capsys.readouterr()

    # PROVISO_EXIT_ZERO=1 enables it via env; =0 keeps strict codes
    monkeypatch.setenv("PROVISO_EXIT_ZERO", "1")
    assert cli.main(["fedreg", "Acme"]) == 0
    _ = capsys.readouterr()

    monkeypatch.setenv("PROVISO_EXIT_ZERO", "0")
    assert cli.main(["fedreg", "Acme"]) == expected_raw_rc
    _ = capsys.readouterr()


def test_exit_zero_never_masks_usage_not_configured_or_no_local_data(tmp_path, monkeypatch, capsys):
    _setup_env(tmp_path, monkeypatch)
    monkeypatch.setenv("PROVISO_EXIT_ZERO", "1")

    # 1. AccessBlocker(NOT_CONFIGURED) / AccessBlocker(USAGE_ERROR) still exits EXIT_USAGE (2)
    monkeypatch.setattr(
        core_investigate,
        "invoke_source_spec",
        lambda *a, **k: AccessBlocker(
            query="Acme",
            coverage=Coverage(),
            mechanism=Blocker.NOT_CONFIGURED,
            detail="Run proviso setup",
        ),
    )
    assert cli.main(["--exit-zero", "sec", "Acme"]) == cli.EXIT_USAGE
    _ = capsys.readouterr()

    # 2. Missing local record still exits EXIT_NO_LOCAL_DATA (3)
    assert cli.main(["--exit-zero", "record", "missing-id"]) == cli.EXIT_NO_LOCAL_DATA
    _ = capsys.readouterr()

    # 3. Unknown flag still exits 2 in a real subprocess
    from _env import clean_subprocess_env

    env = clean_subprocess_env(tmp_path)
    env["PROVISO_EXIT_ZERO"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--exit-zero", "--definitely-invalid-flag"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == cli.EXIT_USAGE


def test_out_writes_json_envelope_and_keeps_compact_stdout_for_source_search(tmp_path, monkeypatch, capsys):
    _setup_env(tmp_path, monkeypatch)
    monkeypatch.setattr(
        core_investigate,
        "invoke_source_spec",
        lambda *a, **k: VerifiedAbsence(
            query="NoSuchEntity999",
            coverage=Coverage(queried=["fedreg"], responsive=["fedreg"], indexes=["fedreg"]),
            searched="Federal Register API v1",
            probes=[Probe(source="fedreg", query="NoSuchEntity999", result_count=0, exact_match_supported=False)],
            not_searched=["unpublished agency drafts"],
            caveats=["FUZZY"],
        ),
    )

    out_file = tmp_path / "nested" / "fedreg.json"
    rc = cli.main(["fedreg", "NoSuchEntity999", "--exit-zero", "--out", str(out_file)])
    assert rc == 0
    stdout_text = capsys.readouterr().out
    assert "== VerifiedAbsence ==" in stdout_text
    assert not stdout_text.lstrip().startswith("{")

    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["outcome"] == "VerifiedAbsence"
    assert saved["coverage"]["is_clean"] is True
    assert saved["probes"][0]["source"] == "fedreg"

    # Also verify --out=<path> before subcommand + --json keeps both file and JSON stdout identical
    out_file2 = tmp_path / "fedreg2.json"
    rc2 = cli.main([f"--out={out_file2}", "--json", "fedreg", "NoSuchEntity999"])
    assert rc2 == cli.EXIT_VERIFIED_ABSENCE
    stdout_json = json.loads(capsys.readouterr().out)
    assert json.loads(out_file2.read_text(encoding="utf-8")) == stdout_json


def test_out_and_exit_zero_for_extract_and_investigate(tmp_path, monkeypatch, capsys):
    _setup_env(tmp_path, monkeypatch)

    sample = tmp_path / "sample.txt"
    sample.write_text("Contract award W911NF-26-C-0001 for $42,000.\n", encoding="utf-8")

    # extract Hit
    out_hit = tmp_path / "extract_hit.json"
    rc_hit = cli.main(["extract", str(sample), "--grep", "W911NF", "--exit-zero", "--out", str(out_hit)])
    assert rc_hit == 0
    assert "== Extract ==" in capsys.readouterr().out
    hit_payload = json.loads(out_hit.read_text(encoding="utf-8"))
    assert hit_payload["outcome"] == "Hit"
    assert hit_payload["coverage"]["is_clean"] is True
    assert hit_payload["raw_sha256"]

    # extract VerifiedAbsence via --grep
    out_abs = tmp_path / "extract_abs.json"
    rc_abs = cli.main(["extract", str(sample), "--grep", "MissingTermXYZ", "--exit-zero", "--out", str(out_abs)])
    assert rc_abs == 0
    _ = capsys.readouterr()
    abs_payload = json.loads(out_abs.read_text(encoding="utf-8"))
    assert abs_payload["outcome"] == "VerifiedAbsence"
    assert abs_payload["coverage"]["is_clean"] is True

    # investigate compact vs --full
    monkeypatch.setattr(
        core_investigate,
        "run_investigation",
        lambda query, **kw: {
            "query": query,
            "domain": None,
            "sources_queried": ["sec"],
            "outcome": "VerifiedAbsence",
            "outcome_counts": {"VerifiedAbsence": 1},
            "summary": {
                "hit_sources": [],
                "weak_match_sources": [],
                "verified_absence_sources": ["sec"],
                "incomplete_sources": {},
                "is_complete": True,
            },
            "outcomes": {
                "sec": VerifiedAbsence(
                    query=query,
                    coverage=Coverage(queried=["sec"], responsive=["sec"], indexes=["sec"]),
                    searched="SEC EDGAR",
                    probes=[Probe(source="sec", query=query, result_count=0)],
                ).to_dict()
            },
            "pivots": {},
            "pivot_outcomes": {},
        },
    )

    out_inv_compact = tmp_path / "inv_compact.json"
    rc_inv = cli.main(["investigate", "Acme", "--exit-zero", "--out", str(out_inv_compact)])
    assert rc_inv == 0
    assert "investigate: 'Acme'" in capsys.readouterr().out
    inv_compact = json.loads(out_inv_compact.read_text(encoding="utf-8"))
    assert inv_compact["outcome"] == "VerifiedAbsence"
    assert "results_by_source" in inv_compact

    out_inv_full = tmp_path / "inv_full.json"
    rc_inv_full = cli.main(["investigate", "Acme", "--full", "--exit-zero", "--out", str(out_inv_full)])
    assert rc_inv_full == 0
    _ = capsys.readouterr()
    inv_full = json.loads(out_inv_full.read_text(encoding="utf-8"))
    assert inv_full["outcome"] == "VerifiedAbsence"
    assert "outcomes" in inv_full


def test_out_fields_on_arcgis_not_treated_as_global_out(tmp_path, monkeypatch, capsys):
    _setup_env(tmp_path, monkeypatch)
    seen: dict[str, object] = {}

    def _fake_invoke(sp, query, **kw):
        seen["extra"] = kw.get("extra")
        return VerifiedAbsence(
            query=query,
            coverage=Coverage(queried=["arcgis"], responsive=["arcgis"], indexes=["arcgis"]),
            searched="ArcGIS",
            probes=[Probe(source="arcgis", query=query, result_count=0)],
        )

    monkeypatch.setattr(core_investigate, "invoke_source_spec", _fake_invoke)
    rc = cli.main([
        "arcgis",
        "Holdings",
        "--layer-url",
        "https://gis.example.gov/arcgis/rest/services/Parcels/FeatureServer/0",
        "--out-fields",
        "OWNER,PARCELID",
        "--exit-zero",
    ])
    assert rc == 0
    _ = capsys.readouterr()
    assert seen["extra"]["out_fields"] == "OWNER,PARCELID"


def test_unwritable_out_path_exits_usage_even_with_exit_zero(tmp_path, monkeypatch, capsys):
    _setup_env(tmp_path, monkeypatch)
    monkeypatch.setattr(
        core_investigate,
        "invoke_source_spec",
        lambda *a, **k: Hit(
            query="Acme",
            coverage=Coverage(queried=["fedreg"], responsive=["fedreg"], indexes=["fedreg"]),
            results=[Result(url="https://example.gov/1", title="Notice", source="fedreg")],
            probes=[Probe(source="fedreg", query="Acme", result_count=1)],
        ),
    )

    # Point --out at an existing directory so os.replace raises OSError
    rc = cli.main(["fedreg", "Acme", "--exit-zero", "--out", str(tmp_path)])
    assert rc == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "--out" in err
