"""Public plugin authoring SDK for external `proviso` source packs.

External Python plugins (registered via `entry_points(group="proviso.sources")`)
and out-of-tree pack repositories should import exclusively from
`proviso.plugin_api` rather than internal `proviso.core.*` modules.
"""
from __future__ import annotations

from .core.archive import archive
from .core.bulk import (
    bulk_freshness_caveat,
    bulk_lock,
    bulk_root,
    check_bulk_cache,
    download_bulk_file,
    finalize_bulk_query,
    mark_bulk_indexed,
    open_index_db,
)
from .core.http import DEFAULT_TRANSPORT, HttpTransport, Transport, fetch, post_json, use_transport
from .core.limits import Limiter, Policy
from .core.registry import (
    PACK_DESCRIPTIONS,
    SOURCE_PACKS,
    Arg,
    SourceSpec,
    known_packs,
    register,
    spec_bounds,
    spec_from_manifest,
)
from .core.results import (
    AccessBlocker,
    AwaitingHuman,
    Blocker,
    Coverage,
    Hit,
    Probe,
    RateLimited,
    Result,
    VerifiedAbsence,
    absence_meta,
    replay_cached,
    verified_absence,
)
from .core.source import RecognizedEmpty, Unanswerable, json_rows, run_source
from .core.store import Store, cache_key, open_store

__all__ = [
    "AccessBlocker",
    "Arg",
    "AwaitingHuman",
    "DEFAULT_TRANSPORT",
    "HttpTransport",
    "PACK_DESCRIPTIONS",
    "Blocker",
    "Coverage",
    "Hit",
    "Limiter",
    "Policy",
    "Probe",
    "RateLimited",
    "RecognizedEmpty",
    "Result",
    "SOURCE_PACKS",
    "SourceSpec",
    "Store",
    "Transport",
    "Unanswerable",
    "VerifiedAbsence",
    "absence_meta",
    "archive",
    "bulk_freshness_caveat",
    "bulk_lock",
    "bulk_root",
    "cache_key",
    "check_bulk_cache",
    "download_bulk_file",
    "fetch",
    "finalize_bulk_query",
    "json_rows",
    "known_packs",
    "mark_bulk_indexed",
    "open_index_db",
    "open_store",
    "post_json",
    "register",
    "replay_cached",
    "run_source",
    "spec_bounds",
    "spec_from_manifest",
    "use_transport",
    "verified_absence",
]
