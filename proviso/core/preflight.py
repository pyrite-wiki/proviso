"""Shared per-source option preflight validation for CLI and MCP (#54).

Both front ends call ``validate_source_options`` before invoking a source so
required-argument and option-combination checks return the same ``USAGE_ERROR``
outcome and message on CLI and MCP alike.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .env import as_bool as _as_bool
from .results import AccessBlocker, Blocker, Coverage

FEC_CYCLES_REQUIRED_DETAIL = (
    'fec needs --cycles: cycles is required (e.g. "2024" or "2020-2024")'
)
FEC_COMMITTEES_REQUIRED_DETAIL = (
    "fec needs --from-committee and --to-committee (or --committee to look up an ID)"
)


def _nonempty(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, str):
        return bool(val.strip())
    if isinstance(val, (list, tuple, set, dict)):
        return bool(val)
    return True


def _opt(opts: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in opts and _nonempty(opts[key]):
            return opts[key]
    return None


def _usage_blocker(
    source: str,
    query: str,
    detail: str,
    *,
    err_code: str = "bad-option",
) -> AccessBlocker:
    return AccessBlocker(
        query=query,
        coverage=Coverage(queried=[source], errored={source: err_code}),
        mechanism=Blocker.USAGE_ERROR,
        url="",
        detail=detail,
    )


def cycles_missing(cycles: Any) -> bool:
    """Return True when FEC ``cycles`` was omitted or passed as empty."""
    if cycles is None:
        return True
    if isinstance(cycles, str):
        return not cycles.strip()
    if isinstance(cycles, (list, tuple)):
        return len(cycles) == 0
    return False


def parse_fec_cycles(cycles: Any) -> tuple[int, int]:
    """Parse FEC cycle option (string, int, or sequence of years) into ``(c_from, c_to)``.

    Raises ``ValueError`` when missing or malformed. Never defaults silently.
    """
    from ..sources import fec as fec_src

    if cycles_missing(cycles):
        raise ValueError(FEC_CYCLES_REQUIRED_DETAIL)
    if isinstance(cycles, bool):
        raise ValueError(f"{cycles!r} is not a cycle or cycle range, e.g. '2024' or '2020-2024'")
    if isinstance(cycles, (list, tuple)):
        parts: list[str] = []
        for item in cycles:
            if isinstance(item, bool):
                raise ValueError(f"{item!r} is not a cycle year, e.g. '2024'")
            parts.append(str(item).strip())
        return fec_src.parse_cycle_range(",".join(parts))
    return fec_src.parse_cycle_range(str(cycles))


def validate_source_options(
    source: str,
    query: str = "",
    options: Mapping[str, Any] | None = None,
) -> AccessBlocker | None:
    """Validate source-specific required arguments/options for CLI and MCP.

    Returns ``AccessBlocker(mechanism=Blocker.USAGE_ERROR)`` when required
    inputs are missing or malformed, or ``None`` when validation passes.
    """
    opts: Mapping[str, Any] = options or {}
    q = query or ""

    if source == "oscn":
        if not _nonempty(opts.get("case")) and not _nonempty(_opt(opts, "county", "court")):
            return _usage_blocker("oscn", q, "--county is required (or use --list-counties)")
    elif source == "courtlistener":
        if not _nonempty(opts.get("docket")) and not _nonempty(q):
            return _usage_blocker(
                "courtlistener",
                q,
                "courtlistener needs a query (or --docket <court>:<number>)",
            )
    elif source == "usaspending":
        if not any(
            _nonempty(v)
            for v in (
                q,
                opts.get("detail"),
                opts.get("idv"),
                opts.get("transactions"),
                opts.get("modifications"),
            )
        ):
            return _usage_blocker(
                "usaspending",
                q,
                "usaspending needs a recipient name (or --detail / --idv / --transactions)",
            )
    elif source == "fec":
        raw_cycles = opts.get("cycles")
        if cycles_missing(raw_cycles):
            return _usage_blocker("fec", q, FEC_CYCLES_REQUIRED_DETAIL)
        try:
            parse_fec_cycles(raw_cycles)
        except ValueError as exc:
            return _usage_blocker("fec", q, f"fec: {exc}")
        if not _nonempty(opts.get("committee")) and (
            not _nonempty(opts.get("from_committee"))
            or not _nonempty(opts.get("to_committee"))
        ):
            return _usage_blocker("fec", q, FEC_COMMITTEES_REQUIRED_DETAIL)
    elif source == "lda":
        if not any(_nonempty(v) for v in (q, opts.get("client"), opts.get("registrant"))):
            return _usage_blocker("lda", q, "lda needs --client and/or --registrant")
    elif source == "samgov":
        if not any(
            _nonempty(v)
            for v in (q, opts.get("detail"), opts.get("opp_id"), opts.get("attachments"))
        ):
            return _usage_blocker(
                "samgov",
                q,
                "samgov needs a query (or --detail <opp-id> / --attachments <opp-id>)",
            )
    elif source == "nonprofit":
        if not _nonempty(opts.get("ein")) and not _nonempty(q):
            return _usage_blocker(
                "nonprofit",
                q,
                "nonprofit needs an organization name (or --ein <EIN>)",
            )
    elif source == "sec":
        if not any(
            _nonempty(v)
            for v in (q, opts.get("company"), opts.get("cik"), opts.get("fulltext"))
        ):
            return _usage_blocker(
                "sec",
                q,
                "sec needs a query, --fulltext <query>, or --company <name|ticker|CIK>",
            )
    elif source == "fara":
        if not any(
            _nonempty(v)
            for v in (
                q,
                opts.get("principal"),
                opts.get("registrant"),
                opts.get("country"),
                opts.get("reg_number"),
            )
        ):
            return _usage_blocker(
                "fara",
                q,
                "fara needs a query or at least one filter (--principal, --registrant, --country, --reg-number)",
            )
    elif source == "openalex":
        if not any(
            [
                _nonempty(q),
                _nonempty(opts.get("author")),
                _nonempty(opts.get("institution")),
                _nonempty(opts.get("funder")),
                _nonempty(opts.get("doi")),
                _nonempty(opts.get("year")),
                _as_bool(opts.get("retracted_only"), False),
            ]
        ):
            return _usage_blocker(
                "openalex",
                q,
                "openalex needs a query or at least one filter (--author, --institution, --funder, --doi, --year, --retracted-only)",
            )
    elif source == "epa":
        if not any(
            _nonempty(v)
            for v in (q, opts.get("state"), opts.get("zip_code"), opts.get("zip"))
        ):
            return _usage_blocker("epa", q, "epa needs a facility name query or --state / --zip")
    elif source == "gleif":
        if not any(
            _nonempty(v)
            for v in (
                q,
                opts.get("lei"),
                opts.get("children"),
                opts.get("bic"),
                opts.get("isin"),
            )
        ):
            return _usage_blocker(
                "gleif",
                q,
                "gleif needs a query or one of --lei, --children, --bic, --isin",
            )
    elif source == "exclusions":
        if not any(
            _nonempty(v)
            for v in (
                q,
                opts.get("uei"),
                opts.get("cage"),
                opts.get("agency"),
                opts.get("classification"),
            )
        ):
            return _usage_blocker(
                "exclusions",
                q,
                "exclusions needs a query or one of --uei, --cage, --agency, --classification",
            )
    return None
