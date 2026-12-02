"""Exit codes must never let a tool failure impersonate a finding.

The bug these guard against: VerifiedAbsence was exit 1 -- which is also
Python's exit on an uncaught exception, argparse's on a bad flag, and the shell
convention for generic failure. The README branched on `$? -eq 1` and called
that branch "publishable." A crash in a fetch loop would have read as a
certified negative finding.
"""
import subprocess
import sys


from proviso.cli import (
    EXIT_ACCESS_BLOCKER,
    EXIT_AWAITING_HUMAN,
    EXIT_BY_OUTCOME,
    EXIT_HELD,
    EXIT_HIT,
    EXIT_INTERNAL_ERROR,
    EXIT_NO_LOCAL_DATA,
    EXIT_RATE_LIMITED,
    EXIT_USAGE,
    EXIT_VERIFIED_ABSENCE,
    _emit,
    cli,
)

OUTCOME_CODES = {
    EXIT_HIT,
    EXIT_VERIFIED_ABSENCE,
    EXIT_ACCESS_BLOCKER,
    EXIT_RATE_LIMITED,
    EXIT_AWAITING_HUMAN,
    EXIT_HELD,
}
# Every code a failing process can plausibly produce without our say-so.
FAILURE_CODES = {
    1,    # uncaught Python exception; generic shell failure
    2,    # argparse usage error
    126,  # not executable
    127,  # command not found
    130,  # SIGINT
    137,  # SIGKILL
    EXIT_USAGE,
    EXIT_NO_LOCAL_DATA,
    EXIT_INTERNAL_ERROR,
}


def test_no_outcome_code_collides_with_a_failure_code():
    """The core invariant. If these sets ever intersect, a crash can be read
    as a finding by any caller that branches on the exit code."""
    assert OUTCOME_CODES.isdisjoint(FAILURE_CODES)


def test_verified_absence_is_not_exit_one():
    """Named for the specific bug. Exit 1 is what a traceback produces."""
    assert EXIT_VERIFIED_ABSENCE != 1
    assert EXIT_VERIFIED_ABSENCE >= 10


def test_every_outcome_type_has_a_distinct_code():
    codes = list(EXIT_BY_OUTCOME.values())
    assert len(codes) == len(set(codes)), "two outcomes share an exit code"
    assert all(c >= 10 for c in codes), "an outcome code entered the failure range"


def test_uncaught_exception_exits_internal_error_not_an_outcome(monkeypatch):
    """A crash inside main() must surface as EX_SOFTWARE, never as an outcome."""
    def boom(*_a, **_k):
        raise RuntimeError("simulated fetch explosion")

    monkeypatch.setattr("proviso.cli.main", boom)
    assert cli() == EXIT_INTERNAL_ERROR
    assert EXIT_INTERNAL_ERROR not in OUTCOME_CODES


def test_keyboard_interrupt_is_not_an_outcome(monkeypatch):
    def interrupt(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr("proviso.cli.main", interrupt)
    assert cli() == 130
    assert 130 not in OUTCOME_CODES


def test_bad_flag_is_a_usage_error_not_an_absence(tmp_path):
    """argparse exits 2 on its own; assert that 2 is not a finding."""
    from _env import clean_subprocess_env

    r = subprocess.run(
        [sys.executable, "-m", "proviso.cli", "--definitely-not-a-flag"],
        env=clean_subprocess_env(tmp_path),
        capture_output=True, text=True,
    )
    assert r.returncode not in OUTCOME_CODES, (
        f"a bad flag exited {r.returncode}, which is an OUTCOME code"
    )


def test_empty_local_store_is_not_a_verified_absence():
    """`record --list` with nothing stored is an empty shelf in OUR store.
    It says nothing about the world and must not share absence's code."""
    assert EXIT_NO_LOCAL_DATA != EXIT_VERIFIED_ABSENCE
    assert EXIT_NO_LOCAL_DATA not in OUTCOME_CODES


def test_held_outcome_exits_15_in_rich_and_json_modes(capsys):
    import json
    from proviso.core.results import Coverage, Held

    assert EXIT_HELD == 15
    held = Held(
        query="https://example.gov/doc.html",
        coverage=Coverage(queried=["extract"], errored={"extract": "safety-quarantine"}),
        url="https://example.gov/doc.html",
        reason="Adversarial prompt-injection pattern detected",
        archive_ref={"capture_id": "cap123"},
        mechanical_flags={"hidden_text_detected": True, "hidden_span_count": 1, "hidden_chars": 40, "mechanisms": ["css_zero_opacity_or_font"]},
        resume_token="tok999",
        instructions="Review via proviso gate ui",
    )
    rc_txt = _emit(held, as_json=False)
    out_txt = capsys.readouterr().out
    assert rc_txt == 15
    assert "HELD" in out_txt and "tok999" in out_txt

    rc_json = _emit(held, as_json=True)
    out_j = json.loads(capsys.readouterr().out)
    assert rc_json == 15
    assert out_j["outcome"] == "Held"
    assert out_j["resume_token"] == "tok999"
