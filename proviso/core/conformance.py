"""Plugin and source conformance harness (`proviso plugin check`).

Audits any registered source (built-in, shipped manifest, user JSON manifest,
or Python entry-point plugin) against `proviso`'s six contracts:

  1. `manifest_valid` (`validate_spec` epistemic manifest check)
  2. `transport_failure_safe` (network failures never yield VerifiedAbsence)
  3. `rate_limit_safe` (exhausted limiter budget always yields RateLimited)
  4. `malformed_payload_safe` (unexpected `{}` / soft-block HTML never yields VerifiedAbsence)
  5. `positive_fixture_ok` (known positive response yields Hit with >=1 result)
  6. `empty_fixture_ok` (known empty-envelope response yields VerifiedAbsence with scopes)

Plus optional `--live` mode (`check_source(..., live=True)`) to run a real
network canary against the upstream endpoint and catch schema drift.
"""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from typing import Callable
import zipfile

from . import http as core_http
from . import limits as core_limits
from .env import env_overrides
from .limits import Limiter
from .registry import (
    ConformanceProbe,
    SourceSpec,
    all_specs,
    get_spec,
    validate_spec,
)
from .results import AccessBlocker, Blocker, Coverage, Hit, RateLimited, VerifiedAbsence
from .store import Store


_POS_HTTP_FIXTURES: dict[str, str] = {
    "news_rss.search": (
        '<rss><channel><title>Google News</title><item>'
        '<title>Probe Contract Reported</title>'
        '<link>https://news.google.com/rss/articles/CBMi1</link>'
        '<description>&lt;a href="https://example.org/1"&gt;Headline&lt;/a&gt; Example Times</description>'
        '</item></channel></rss>'
    ),
    "web.search": json.dumps({
        "type": "search",
        "query": {"original": "probe"},
        "web": {"results": [{
            "url": "https://example.gov/report",
            "title": "Probe Report",
            "description": "Contract summary",
        }]},
    }),
    "searxng.search": json.dumps({
        "results": [{"url": "https://example.gov/report", "title": "Probe Report",
                     "content": "Contract summary", "engine": "google"}],
        "unresponsive_engines": [],
    }),
    "crossref.search": json.dumps({
        "message": {
            "total-results": 1,
            "items": [{
                "DOI": "10.1000/probe", "title": ["Probe Empirical Study"],
                "container-title": ["Journal of Empirical Research"],
                "issued": {"date-parts": [[2025]]},
                "author": [{"given": "Ada", "family": "Lovelace"}],
                "URL": "https://doi.org/10.1000/probe",
            }],
        }
    }),
    "federal_register.search": json.dumps({
        "count": 1,
        "results": [{
            "document_number": "2026-01234",
            "title": "Probe Detention Rule",
            "type": "Rule",
            "publication_date": "2026-03-01",
            "html_url": "https://www.federalregister.gov/d/2026-01234",
            "agencies": [{"name": "Department of Homeland Security"}],
        }],
    }),
    "courtlistener.search": json.dumps({
        "count": 1,
        "results": [{
            "docket_id": 73218916,
            "caseName": "Probe v. United States",
            "docketNumber": "1:26-cv-01352",
            "court_id": "dcd",
            "absolute_url": "/docket/73218916/probe-v-us/",
        }],
    }),
    "courtlistener.docket": json.dumps({
        "count": 1,
        "results": [{
            "docket_id": 73218916,
            "caseName": "Common Cause v. Department of Justice",
            "docketNumber": "1:26-cv-01352",
            "docket_absolute_url": "/docket/73218916/common-cause-v-doj/",
            "recap_documents": [{"entry_number": 1, "date_filed": "2026-09-16", "description": "Complaint"}],
        }],
    }),
    "propublica_disclosures.search": json.dumps({
        "nodes": [{"type": "data", "data": [
            {"q": 1, "result": 2},
            "probe",
            [3],
            {"a_txt": 4, "a_slug": 5, "agency_name": 6, "title": 7},
            "Probe Official",
            "probe-official",
            "Department of Commerce",
            "Advisor",
        ]}]
    }),
    "oscn.search": (
        '<html><body><table><tr>'
        '<td><a href="GetCaseInformation.aspx?db=caddo&amp;number=CF-2025-00001">CF-2025-00001</a></td>'
        '<td>2025-01-15</td><td>Probe v. State</td>'
        '</tr></table></body></html>'
    ),
    "docs.search": "- [Probe Docs](https://code.claude.com/docs/en/probe)\n",
    "lda.search": json.dumps({
        "count": 1, "next": None, "previous": None,
        "results": [{
            "filing_uuid": "11111111-2222-3333-4444-555555555555",
            "filing_type": "Q1", "filing_year": 2025,
            "client": {"name": "Probe LLC"},
            "registrant": {"name": "K Street Advisors"},
            "expenses": "120000.00",
        }],
    }),
    "samgov.search": json.dumps({
        "_embedded": {"results": [{
            "_id": "opp-probe-1",
            "solicitationNumber": "70B03C26Q00000152",
            "title": "Probe Detention Support",
            "publishDate": "2026-04-01",
        }]},
        "page": {"totalElements": 1},
    }),
    "nonprofit.search": json.dumps({
        "total_results": 1,
        "organizations": [{
            "ein": 522166327, "strein": "52-2166327",
            "name": "Probe Foundation", "city": "Alexandria", "state": "VA",
        }],
    }),
    "sec.fulltext": json.dumps({
        "hits": {"total": {"value": 1}, "hits": [{
            "_id": "0001070985-26-000012:probe.htm",
            "_source": {
                "ciks": ["0001070985"], "display_names": ["Probe Corp"],
                "form": "10-Q", "file_date": "2026-08-05", "adsh": "0001070985-26-000012",
            },
        }]}
    }),
    "sec.submissions": json.dumps({
        "cik": "0001070985", "name": "Probe Corp", "tickers": ["PRB"],
        "filings": {"recent": {
            "accessionNumber": ["0001070985-26-000012"],
            "form": ["10-Q"], "filingDate": ["2026-08-05"],
            "reportDate": ["2026-06-30"], "primaryDocument": ["probe.htm"],
        }},
    }),
    "gleif.search": json.dumps({
        "meta": {"pagination": {"total": 1, "perPage": 25, "currentPage": 1}},
        "data": [{
            "id": "549300PROBESUB000139",
            "attributes": {
                "lei": "549300PROBESUB000139",
                "entity": {
                    "legalName": {"name": "Probe Corp"},
                    "jurisdiction": "US-DE",
                    "category": "GENERAL",
                    "status": "ACTIVE",
                    "registeredAs": "5550123",
                    "registeredAt": {"id": "RA000602"},
                    "legalAddress": {"addressLines": ["100 Probe Way"], "city": "Nashville", "region": "US-TN", "country": "US", "postalCode": "37215"},
                    "headquartersAddress": {"addressLines": ["100 Probe Way"], "city": "Nashville", "region": "US-TN", "country": "US", "postalCode": "37215"},
                },
                "registration": {"status": "ISSUED"},
                "bic": ["PROBEUS1"],
            },
        }],
    }),
    "gleif.hierarchy": json.dumps({
        "data": {
            "id": "549300PROBESUB000139",
            "attributes": {
                "lei": "549300PROBESUB000139",
                "entity": {
                    "legalName": {"name": "Probe Subsidiary Corp"},
                    "jurisdiction": "US-DE",
                    "category": "GENERAL",
                    "status": "ACTIVE",
                    "registeredAs": "5550123",
                    "registeredAt": {"id": "RA000602"},
                    "legalAddress": {"city": "Nashville", "country": "US"},
                },
                "registration": {"status": "ISSUED"},
                "bic": [],
            },
            "relationships": {
                "direct-parent": {"links": {"related": "https://api.gleif.org/api/v1/lei-records/549300PROBESUB000139/direct-parent"}},
                "ultimate-parent": {"links": {"related": "https://api.gleif.org/api/v1/lei-records/549300PROBESUB000139/ultimate-parent"}},
            },
        }
    }),
    "wayback.search": json.dumps([
        ["timestamp", "original", "mimetype", "statuscode", "digest", "length"],
        ["20260312140000", "https://example.gov/contract", "text/html", "200", "SHA1AAA111", "4200"],
    ]),
    "openalex.search": json.dumps({
        "meta": {"count": 1},
        "results": [{
            "id": "https://openalex.org/W123456",
            "doi": "https://doi.org/10.1000/probe",
            "title": "Probe Research Paper",
            "publication_year": 2025,
            "cited_by_count": 5,
            "is_retracted": False,
        }],
    }),
    "socrata.query": json.dumps([
        {"vendor_name": "Probe Services LLC", "agency_name": "DOC", "amount": "500000"},
    ]),
    "arcgis.query": json.dumps({
        "features": [{"attributes": {"OwnerName": "Probe Holdings LLC", "CountyName": "Gallatin", "PARCELID": "01-23"}}],
    }),
    "kev.search": json.dumps({
        "title": "CISA KEV",
        "vulnerabilities": [{
            "cveID": "CVE-2025-9999",
            "vendorProject": "ProbeVendor",
            "product": "ProbeGateway",
            "vulnerabilityName": "Probe Remote Code Execution",
            "dateAdded": "2025-02-01",
            "dueDate": "2025-02-22",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply vendor patch",
        }],
    }),
    "crtsh.search": json.dumps([{
        "id": 998877, "common_name": "probe.example.gov",
        "name_value": "probe.example.gov\napi.probe.example.gov",
        "issuer_name": "Let's Encrypt", "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
    }]),
    "epa.search": json.dumps({
        "Results": {
            "QueryRows": "1",
            "Facilities": [{
                "RegistryID": "110000000001", "FacName": "Probe Industrial Facility",
                "FacStreet": "100 Main St", "FacCity": "Baton Rouge", "FacState": "LA",
                "FacZip": "70801", "FacQtrsWithNC": "4", "FacFormalActionCount": "1",
                "FacTotalPenalties": "$25,000",
            }],
        }
    }),
    "openfda.search": json.dumps({
        "meta": {"results": {"total": 1}},
        "results": [{
            "recall_number": "Z-1234-2026", "recalling_firm": "Probe Medical Corp",
            "product_description": "Infusion Pump", "reason_for_recall": "Probe battery fault",
            "event_date_initiated": "20260115",
        }],
    }),
    "cfpb.search": json.dumps({
        "hits": {
            "total": {"value": 1},
            "hits": [{
                "_id": "998811",
                "_source": {
                    "complaint_id": "998811", "company": "Probe Financial LLC",
                    "product": "Debt collection", "issue": "False statements",
                    "date_received": "2026-02-10", "state": "TX",
                    "company_response": "Closed with explanation",
                },
            }],
        }
    }),
    "gdelt.search": json.dumps({
        "articles": [{
            "url": "https://news.example.org/probe", "title": "Probe News Report",
            "domain": "news.example.org", "seendate": "20260301T120000Z",
            "sourcecountry": "United States", "language": "English",
        }],
    }),
    "packages.search": json.dumps({
        "info": {
            "name": "httpx",
            "version": "0.28.1",
            "summary": "The next generation HTTP client.",
            "package_url": "https://pypi.org/project/httpx/",
            "yanked": False,
        },
        "ownership": {"roles": [{"role": "Owner", "user": "tomchristie"}]},
        "releases": {
            "0.7.0": [{"upload_time_iso_8601": "2019-07-19T14:23:35Z"}],
            "0.28.1": [{"upload_time_iso_8601": "2025-11-01T10:00:00Z"}],
        },
    }),
    "osv.by_id": json.dumps({
        "id": "GHSA-jfh8-c2jp-5v3q",
        "summary": "Remote code injection in Log4j",
        "aliases": ["CVE-2021-44228"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
        "published": "2021-12-10T00:00:00Z",
    }),
    "rest.query": json.dumps({
        "count": 1,
        "results": [{"title": "Probe Dataset", "name": "probe-dataset", "notes": "Probe summary"}],
        "result": {
            "count": 1,
            "results": [{"title": "Probe Dataset", "name": "probe-dataset", "notes": "Probe summary"}],
        },
    }),
}

_EMPTY_HTTP_FIXTURES: dict[str, str] = {
    "news_rss.search": "<rss><channel><title>x</title></channel></rss>",
    "web.search": '{"type": "search", "query": {"original": "probe"}, "web": {"results": []}}',
    "searxng.search": '{"results": [], "unresponsive_engines": []}',
    "crossref.search": '{"message": {"total-results": 0, "items": []}}',
    "federal_register.search": '{"count": 0, "results": []}',
    "courtlistener.search": '{"count": 0, "results": []}',
    "courtlistener.docket": '{"count": 0, "results": []}',
    "propublica_disclosures.search": '{"nodes": [{"type": "data", "data": [{"q": 1, "result": 2}, "probe", []]}]}',
    "oscn.search": "<html><body>Found No Records</body></html>",
    "docs.search": "- [Hooks](https://code.claude.com/docs/hooks)\n",
    "lda.search": '{"count": 0, "next": null, "previous": null, "results": []}',
    "samgov.search": '{"_embedded": {"results": []}, "page": {"totalElements": 0}}',
    "nonprofit.search": '{"total_results": 0, "organizations": []}',
    "sec.fulltext": '{"hits": {"total": {"value": 0}, "hits": []}}',
    "sec.submissions": '{"name": "ACME CORP", "filings": {"recent": {"accessionNumber": []}}}',
    "gleif.search": '{"data": [], "meta": {"pagination": {"total": 0}}}',
    "wayback.search": '[["timestamp","original","mimetype","statuscode","digest","length"]]',
    "openalex.search": '{"meta": {"count": 0}, "results": []}',
    "socrata.query": '[{"count": "0"}]',
    "arcgis.query": '{"features": []}',
    "kev.search": '{"title": "CISA KEV", "vulnerabilities": []}',
    "crtsh.search": '[]',
    "epa.search": '{"Results": {"QueryRows": "0", "Facilities": []}}',
    "openfda.search": '{"error": {"code": "NOT_FOUND", "message": "No matches found!"}}',
    "cfpb.search": '{"hits": {"total": {"value": 0}, "hits": []}}',
    "gdelt.search": '{"articles": []}',
    "rest.query": '{"count": 0, "results": [], "result": {"count": 0, "results": []}}',
}


def _entry_points_for(spec: SourceSpec, tmp_dir: Path) -> list[tuple[str, str, Callable]]:
    """Return `(label, policy_name, fn(store, limiter))` callables for `spec`."""
    name = spec.name
    pol = spec.policy_name
    probes = getattr(spec, "conformance_probes", ()) or ()

    if probes:
        from .investigate import invoke_source_spec

        entries: list[tuple[str, str, Callable]] = []
        for probe in probes:
            opts = {
                k: (v.replace("{tmp_dir}", str(tmp_dir)) if isinstance(v, str) else v)
                for k, v in (probe.options or {}).items()
            }

            def _run_probe(s, L, _probe=probe, _opts=opts):
                if spec.run is None:
                    raise RuntimeError(f"SourceSpec {name!r} declares conformance_probes without run")
                if _probe.env:
                    with env_overrides(_probe.env):
                        return invoke_source_spec(
                            spec,
                            _probe.query,
                            limit=25,
                            store=s,
                            limiter=L,
                            use_cache=False,
                            extra=_opts,
                        )
                return invoke_source_spec(
                    spec,
                    _probe.query,
                    limit=25,
                    store=s,
                    limiter=L,
                    use_cache=False,
                    extra=_opts,
                )

            entries.append((probe.label, pol, _run_probe))
        return entries

    # External plugins (`entrypoint` or declarative manifest) without custom probes
    if spec.run is not None:
        return [(
            f"{name}.run",
            pol,
            lambda s, L: spec.run("probe", store=s, limiter=L, use_cache=False),
        )]

    return []


def iter_fetch_modules() -> list[object]:
    """Return every `proviso.*` module that exposes a module-level `fetch`."""
    import sys
    from ..sources import courtlistener as cl_src
    from ..sources import samgov as sg_src
    from ..sources import exclusions as excl_src
    from ..sources import sec as sec_src
    from ..sources import gleif as gleif_src
    from ..sources import packages as pkg_src
    from ..sources import osv as osv_src
    from ..sources import fara as fara_src
    from ..sources import icij as icij_src
    from ..sources import brokers as brok_src
    from ..sources import socrata as soc_src
    from ..sources import wayback as wb_src
    from ..sources import crtsh as crt_src
    from ..sources import epa as epa_src
    from ..engines import searxng as sx_src
    from ..engines import web as web_src

    targets: list[object] = [
        core_http, cl_src, sg_src, excl_src, sec_src, gleif_src, pkg_src, osv_src, sx_src, web_src,
        fara_src, icij_src, brok_src, soc_src, wb_src, crt_src, epa_src,
    ]
    for mod_name, mod in list(sys.modules.items()):
        if mod is not None and mod_name.startswith("proviso.") and hasattr(mod, "fetch"):
            if mod not in targets:
                targets.append(mod)
    return targets


def patch_fetch_targets(fn_replace: Callable) -> list[tuple[object, str, object]]:
    """Patch `fetch` and `post_json` across loaded modules; return restore tokens."""
    saved: list[tuple[object, str, object]] = []
    for mod in iter_fetch_modules():
        if hasattr(mod, "fetch"):
            saved.append((mod, "fetch", getattr(mod, "fetch")))
            setattr(mod, "fetch", fn_replace)

    def _post_adapter(url: str, payload: dict, *, source: str, query: str = "",
                      headers: dict | None = None, timeout: float = 45.0):
        return fn_replace(url, source=source, query=query, headers=headers)

    for mod_name, mod in list(sys.modules.items()):
        if mod is not None and mod_name.startswith("proviso.") and hasattr(mod, "post_json"):
            saved.append((mod, "post_json", getattr(mod, "post_json")))
            setattr(mod, "post_json", _post_adapter)
    return saved


def _restore_fetches(saved: list[tuple[object, str, object]]) -> None:
    for mod, attr, orig in saved:
        setattr(mod, attr, orig)


def _set_dotted(root: dict, dotted: str, value) -> None:
    parts = [p for p in dotted.split(".") if p]
    if not parts:
        return
    cur = root
    for step in parts[:-1]:
        nxt = cur.get(step)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[step] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _synthesize_rest_fixture(manifest: dict, *, positive: bool) -> str:
    """Build a positive or empty JSON envelope matching a `rest` manifest's paths."""
    rows_path = str(manifest.get("rows_path") if manifest.get("rows_path") is not None else "results").strip()
    total_path = manifest.get("total_path")

    if not positive:
        if rows_path in ("$", ""):
            return "[]"
        out: dict = {}
        _set_dotted(out, rows_path, [])
        if total_path:
            _set_dotted(out, str(total_path), 0)
        elif "." not in rows_path:
            out["count"] = 0
        return json.dumps(out)

    row: dict = {
        "id": "probe-1",
        "slug": "probe-1",
        "name": "Probe Entity",
        "title": "Probe Record",
        "url": "https://example.org/probe/1",
    }
    for key in list(manifest.get("title_fields") or []) + list(manifest.get("snippet_fields") or []):
        if isinstance(key, str) and key.strip():
            _set_dotted(row, key.strip(), f"Probe {key.split('.')[-1]}")
    if manifest.get("url_field"):
        _set_dotted(row, str(manifest["url_field"]), "https://example.org/probe/1")
    tmpl = str(manifest.get("item_url_template") or "")
    for tok in re.findall(r"\{([a-zA-Z0-9_.-]+)\}", tmpl):
        _set_dotted(row, tok, "probe-1")

    if rows_path in ("$", ""):
        return json.dumps([row])

    out = {}
    _set_dotted(out, rows_path, [row])
    if total_path:
        _set_dotted(out, str(total_path), 1)
    elif "." not in rows_path:
        out["count"] = 1
    return json.dumps(out)


def _fixture_body(spec: SourceSpec, label: str, *, positive: bool, url: str) -> str | bytes:
    if spec.conformance_fixtures:
        key = "positive" if positive else "empty"
        if key in spec.conformance_fixtures:
            return spec.conformance_fixtures[key]
    if url.endswith("/config"):
        return '{"engines": [{"name": "google", "enabled": true, "categories": ["general"]}]}'
    if spec.driver == "socrata" and label.endswith(".run"):
        if "$select=count" in url:
            return '[{"count": "0"}]'
        return _POS_HTTP_FIXTURES["socrata.query"] if positive else _EMPTY_HTTP_FIXTURES["socrata.query"]
    if spec.driver == "arcgis" and label.endswith(".run"):
        return _POS_HTTP_FIXTURES["arcgis.query"] if positive else _EMPTY_HTTP_FIXTURES["arcgis.query"]
    if spec.driver == "rest" and label.endswith(".run"):
        if spec.manifest:
            return _synthesize_rest_fixture(spec.manifest, positive=positive)
        return _POS_HTTP_FIXTURES["rest.query"] if positive else _EMPTY_HTTP_FIXTURES["rest.query"]
    if label == "socrata.query" and "$select=count" in url:
        return '[{"count": "0"}]'
    if label == "crtsh.search" and "id=1" in url:
        return '[{"id": 1, "common_name": "crt.sh"}]'
    if label == "web.search" and "api.mwmbl.org" in url and "s=wikipedia" in url:
        return json.dumps([{
            "url": "https://en.wikipedia.org/",
            "title": [{"value": "Wikipedia", "is_bold": False}],
            "extract": [{"value": "Free encyclopedia", "is_bold": False}],
            "source": "mwmbl",
        }])

    # Tier 3 bulk HTTP payloads (fara, icij, brokers)
    if label == "fara.search":
        name = "Probe Entity" if positive else "Unrelated Ministry"
        return (
            '"Foreign Principal","Country/Location Represented","Registration Number","Registrant Name"\n'
            f'"{name}","EL SALVADOR","7391","K Street Advisors"\n'
        )
    if label == "icij.search":
        name = "Probe Entity Ltd" if positive else "Unrelated Offshore Ltd"
        return json.dumps({
            "nodes": [{"node_id": "101", "node_type": "entity", "name": name,
                       "jurisdiction": "British Virgin Islands", "source_dataset": "Panama Papers"}],
            "relationships": [],
        })
    if label == "brokers.search":
        name = "Probe Data Inc" if positive else "Unrelated Aggregator LLC"
        return json.dumps({"brokers": [{"state": "CA", "broker_name": name, "reg_number": "CA-99"}]})

    table = _POS_HTTP_FIXTURES if positive else _EMPTY_HTTP_FIXTURES
    return table.get(label, "{}")


_sleep = time.sleep

# Sources whose live canary query is intentionally designed to return VerifiedAbsence.
# Mapping of source name -> reason. Starts empty because all current canary queries
# are known positives where an absence signals upstream schema drift.
EXPECT_ABSENCE: dict[str, str] = {}

# Sources whose live canary is deliberately NOT run, mapping name -> reason. A
# skipped canary is reported as `live_status="skipped"` (never as a pass) and
# does not fail the run. Empty today: every bulk dataset fits a weekly GitHub
# runner (measured 2026-12-02 with fresh caches: icij ~630 MB on disk in ~40 s,
# fec cycle 2008 pas2+oth ~240 MB, sanctions ~110 MB, exclusions ~15 s, fara
# and CA brokers < 5 MB). Add an entry here rather than letting a source fall
# back to its conformance probe, which is designed to MISS.
LIVE_SKIP: dict[str, str] = {}

# Sources whose upstream requires a credential, mapping name -> env var. When
# the credential is absent and the canary comes back `auth-required`, it is
# reported as `live_status="needs-secret"` (an explicit skip, not a pass and not
# a hard failure). With the credential present, `auth-required` is a hard
# `blocked` failure: the token is wrong or revoked.
LIVE_NEEDS_SECRET: dict[str, str] = {
    # CourtListener's v4 search API answers anonymous requests with HTTP 401
    # {"detail": "Authentication credentials were not provided."} (verified
    # 2026-12-02); it used to be open (see sources/courtlistener.py docstring).
    "courtlistener": "COURTLISTENER_TOKEN",
}

# Sources whose upstream HTTP 5xx is retried (after LIVE_5XX_RETRY_SLEEP_S) and,
# if it persists, scored `transient` instead of `blocked`. Only for upstreams
# with evidence of routine 5xx that is not drift; mapping name -> justification.
LIVE_TRANSIENT_5XX: dict[str, str] = {
    "crtsh": (
        "crt.sh is a single best-effort Postgres-backed service: the 2026-12-02 CI canary got "
        "a 5xx in 368 ms while the identical query succeeded locally the same hour (in 63 s), "
        "and 8 identical requests minutes apart took 0.5-38 s. A 5xx there is load, not drift."
    ),
}

LIVE_TRANSIENT_RETRY_SLEEP_S = 5.0
LIVE_5XX_RETRY_SLEEP_S = 30.0
# Politeness spacing the live canary waits for instead of failing as RateLimited
# (bulk sources such as exclusions reserve twice: a listing request, then the
# download, 1 s apart).
LIVE_WAIT_MAX_S = 10.0

# Explicit known-positive canaries, run through the source's own option
# validation (`invoke_source_spec`). `{live_dir}` expands to a fresh directory
# no offline fixture has written to, so bulk sources download and index the
# real dataset. Every query here was verified live on 2026-12-02.
LIVE_CANARY_PROBES: dict[str, ConformanceProbe] = {
    # Bulk sources. Before this table they fell through to the conformance
    # probe, whose cache_dir still held the EMPTY-fixture index from check 5,
    # so they certified VerifiedAbsence in ~2 ms without touching the network.
    "fara": ConformanceProbe("fara.live", "", {"country": "El Salvador", "cache_dir": "{live_dir}/fara"}),
    "brokers": ConformanceProbe("brokers.live", "Acxiom", {"state": "CA", "cache_dir": "{live_dir}/brokers"}),
    "exclusions": ConformanceProbe("exclusions.live", "Smith", {"cache_dir": "{live_dir}/exclusions"}),
    "sanctions": ConformanceProbe("sanctions.live", "Intellexa", {"cache_dir": "{live_dir}/sanctions"}),
    "icij": ConformanceProbe("icij.live", "Mossack Fonseca", {"cache_dir": "{live_dir}/icij"}),
    "fec": ConformanceProbe(
        "fec.live",
        "",
        {
            # Purdue Pharma PAC -> Rogers for Congress (MI): 2 rows in pas2 2008,
            # the pair tests/fixtures_fec_purdue_rogers.py was extracted from.
            "from_committee": "C00370643",
            "to_committee": "C00343863",
            "cycles": "2008",
            "cache_dir": "{live_dir}/fec",
        },
    ),
    # REST sources whose conformance probe is a deliberate miss.
    "lda": ConformanceProbe("lda.live", "", {"client": "Purdue Pharma", "year": 2008}),
    "docs": ConformanceProbe("docs.live", "hooks", {"site": "claude-code"}),
    "oscn": ConformanceProbe("oscn.live", "", {"county": "tulsa", "lname": "Smith", "year": 2024}),
    "courtlistener": ConformanceProbe("courtlistener.live", "Purdue Pharma"),
    # These passed on "probe"-style conformance queries only by coincidence;
    # give them a query that is positive on purpose.
    "crossref": ConformanceProbe("crossref.live", "Retraction Watch"),
    "fedreg": ConformanceProbe("fedreg.live", "endangered species"),
    "news": ConformanceProbe("news.live", "Supreme Court"),
    "nonprofit": ConformanceProbe("nonprofit.live", "American Red Cross"),
    "propublica": ConformanceProbe("propublica.live", "Bondi"),
    "samgov": ConformanceProbe("samgov.live", "software"),
    "sec": ConformanceProbe("sec.live", '"Purdue Pharma"'),
    "usaspending": ConformanceProbe("usaspending.live", "Lockheed Martin"),
    # Generic drivers: their conformance probes point at placeholder hosts.
    "socrata": ConformanceProbe(
        "socrata.live",
        "OLIVIA",
        {"domain": "data.cityofnewyork.us", "dataset": "25th-nujf"},  # NYC Popular Baby Names
    ),
    "arcgis": ConformanceProbe(
        "arcgis.live",
        "Springfield",
        {
            # Esri's long-lived public sample server, USA cities layer.
            "layer_url": "https://sampleserver6.arcgisonline.com/arcgis/rest/services/USA/MapServer/0",
            "field": "areaname",
        },
    ),
}

# Sources whose canary is hard-coded in `_invoke_live_canary`.
_DIRECT_CANARIES = frozenset({
    "openalex", "kev", "openfda", "cfpb", "epa", "wayback", "gdelt", "crtsh",
    "montana_cadastral", "nyc_contracts", "web", "chicago_contracts",
    "datagov_catalog", "gleif", "packages", "osv",
})


def has_explicit_live_canary(spec: SourceSpec) -> bool:
    """True when `spec`'s live canary is a deliberate known-positive or an explicit skip."""
    return (
        spec.name in _DIRECT_CANARIES
        or spec.name in LIVE_CANARY_PROBES
        or spec.name in LIVE_SKIP
        or bool(spec.canary_query and spec.run is not None)
    )


def _live_secret_present(name: str) -> bool:
    if name == "courtlistener":
        from ..sources import courtlistener
        return bool(courtlistener._token())
    var = LIVE_NEEDS_SECRET.get(name)
    return bool(var and (os.environ.get(var) or "").strip())


def _run_live_probe(spec: SourceSpec, probe: ConformanceProbe, s_live: Store, L_live: Limiter,
                    live_dir: Path):
    from .investigate import invoke_source_spec

    opts = {
        k: (v.replace("{live_dir}", str(live_dir)) if isinstance(v, str) else v)
        for k, v in (probe.options or {}).items()
    }
    with env_overrides(dict(probe.env or {})):
        return invoke_source_spec(
            spec, probe.query, limit=2, store=s_live, limiter=L_live, use_cache=False, extra=opts,
        )


def _invoke_live_canary(spec: SourceSpec, ep_fn: Callable, s_live: Store, L_live: Limiter,
                        live_dir: Path | None = None):
    if spec.name in LIVE_CANARY_PROBES:
        if live_dir is None:
            live_dir = Path(tempfile.mkdtemp(prefix=f"es_live_{spec.name}_"))
        return _run_live_probe(spec, LIVE_CANARY_PROBES[spec.name], s_live, L_live, live_dir)
    if spec.name == "openalex":
        from ..sources import openalex
        return openalex.search("CISA", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "kev":
        from ..sources import kev
        return kev.search("Ivanti", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "openfda":
        from ..sources import openfda
        return openfda.search("infusion pump", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "cfpb":
        from ..sources import cfpb
        return cfpb.search("Experian", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "epa":
        from ..sources import epa
        return epa.search("Exxon", state="TX", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "wayback":
        from ..sources import wayback
        return wayback.search("https://www.courtlistener.com/", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "gdelt":
        from ..sources import gdelt
        return gdelt.search("court", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "crtsh":
        from ..sources import crtsh
        return crtsh.search("courtlistener.com", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "montana_cadastral":
        return spec.run("SMITH", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "nyc_contracts":
        return spec.run("INC", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "web":
        from ..engines import web
        return web.search("courtlistener", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "chicago_contracts":
        return spec.run("INC", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "datagov_catalog":
        return spec.run("climate", limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "gleif":
        from ..sources import gleif
        return gleif.search("CoreCivic", exact=True, limit=2, store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "packages":
        from ..sources import packages
        return packages.search("httpx", registry="pypi", store=s_live, limiter=L_live, use_cache=False)
    if spec.name == "osv":
        from ..sources import osv
        return osv.search("jinja2", ecosystem="PyPI", version="2.4.1", store=s_live, limiter=L_live, use_cache=False)
    if spec.canary_query and spec.run is not None:
        return spec.run(spec.canary_query, limit=2, store=s_live, limiter=L_live, use_cache=False)
    return ep_fn(s_live, L_live)


def _score_live_outcome(
    spec: SourceSpec,
    out,
    *,
    min_results: int = 1,
) -> tuple[bool, str | None, str]:
    """Score one live canary outcome as `(ok, live_failure_kind, live_outcome)`.

    Failure kinds: `drift-suspected`, `blocked`, `exception` (hard), `transient`
    (retried, exits 0 with a warning) and `needs-secret` (explicit skip: the
    upstream wants a credential the runner does not have).
    """
    if isinstance(out, Hit):
        outcome = f"Hit ({len(out.results)} hits)"
        if len(out.results) >= min_results:
            return True, None, outcome
        return False, "drift-suspected", outcome
    if isinstance(out, VerifiedAbsence):
        outcome = "VerifiedAbsence"
        if spec.name in EXPECT_ABSENCE:
            return True, None, outcome
        return False, "drift-suspected", outcome
    if isinstance(out, RateLimited):
        return False, "transient", "RateLimited"
    if isinstance(out, AccessBlocker):
        mech = out.mechanism.value if isinstance(out.mechanism, Blocker) else str(out.mechanism)
        outcome = f"AccessBlocker ({mech})"
        if out.mechanism in (Blocker.TIMEOUT, Blocker.NETWORK):
            return False, "transient", outcome
        if out.mechanism == Blocker.SERVER_ERROR and spec.name in LIVE_TRANSIENT_5XX:
            return False, "transient", outcome
        if (
            out.mechanism == Blocker.AUTH_WALL
            and spec.name in LIVE_NEEDS_SECRET
            and not _live_secret_present(spec.name)
        ):
            return False, "needs-secret", f"{outcome}; {LIVE_NEEDS_SECRET[spec.name]} not set"
        return False, "blocked", outcome
    return False, "blocked", type(out).__name__


#: Failure kinds that are explicit skips: reported, never passed, never failing.
LIVE_SKIP_KINDS = frozenset({"skipped", "needs-secret"})


def _live_status(ok: bool, failure_kind: str | None) -> str:
    if ok:
        return "pass"
    if failure_kind in LIVE_SKIP_KINDS:
        return str(failure_kind)
    if failure_kind == "transient":
        return "transient"
    return "fail"


def _run_live_canary(
    spec: SourceSpec,
    ep_fn: Callable,
    tmp_root: Path,
    *,
    min_results: int = 1,
) -> dict:
    """Run one live read-only network canary for `spec` (retrying once on transient failure).

    Returns `live_canary_ok` (True/False, or None for an explicit skip),
    `live_status` (pass | fail | transient | skipped | needs-secret),
    `live_outcome`, `live_failure_kind`, `live_elapsed_ms`, and
    `live_skip_reason` for the two skip statuses.
    """
    t0 = time.time()
    if spec.name in LIVE_SKIP:
        reason = LIVE_SKIP[spec.name]
        return {
            "live_canary_ok": None,
            "live_status": "skipped",
            "live_outcome": f"skipped: {reason}",
            "live_failure_kind": "skipped",
            "live_skip_reason": reason,
            "live_elapsed_ms": 0,
        }

    ok = False
    failure_kind: str | None = None
    outcome = ""
    # A directory no offline fixture check has written to: bulk canaries must
    # build their index from the real upstream, not reuse a fixture index.
    live_dir = tmp_root / "live"
    live_dir.mkdir(parents=True, exist_ok=True)

    for attempt in range(2):
        db_suffix = "" if attempt == 0 else "_retry"
        with Store(tmp_root / f"live_{spec.name}{db_suffix}.db") as s_live:
            L_live = Limiter(s_live)
            L_live.wait_for_spacing = True
            L_live.wait_max_s = LIVE_WAIT_MAX_S
            try:
                out = _invoke_live_canary(spec, ep_fn, s_live, L_live, live_dir)
            except Exception as e:
                return {
                    "live_canary_ok": False,
                    "live_status": "fail",
                    "live_outcome": f"Exception: {type(e).__name__}: {e}",
                    "live_failure_kind": "exception",
                    "live_elapsed_ms": int((time.time() - t0) * 1000),
                }

        ok, failure_kind, outcome = _score_live_outcome(spec, out, min_results=min_results)
        if failure_kind == "transient" and attempt == 0:
            server_error = isinstance(out, AccessBlocker) and out.mechanism == Blocker.SERVER_ERROR
            _sleep(LIVE_5XX_RETRY_SLEEP_S if server_error else LIVE_TRANSIENT_RETRY_SLEEP_S)
            continue
        break

    elapsed = int((time.time() - t0) * 1000)
    status = _live_status(ok, failure_kind)
    info = {
        "live_canary_ok": None if status in LIVE_SKIP_KINDS else ok,
        "live_status": status,
        "live_outcome": outcome,
        "live_failure_kind": failure_kind,
        "live_elapsed_ms": elapsed,
    }
    if status == "needs-secret":
        info["live_skip_reason"] = (
            f"{spec.name} requires {LIVE_NEEDS_SECRET[spec.name]}; "
            "set it (repository secret in CI) to run this canary"
        )
    return info


class _DeadTransport:
    """Offline Transport simulating total upstream / network failure."""

    def get(self, url: str, *, source: str, query: str = "", **kw):
        return None, AccessBlocker(
            query=query,
            coverage=Coverage(queried=[source], errored={source: "conformance-dead-net"}),
            mechanism=Blocker.SERVER_ERROR,
            url=url,
            detail="conformance test: simulated transport failure",
        )

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        return self.get(url, source=source, query=query)

    def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
        return self.get(url, source=source, query=query)


class _MalformedTransport:
    """Offline Transport serving unexpected '{}' or malformed bulk files."""

    def __init__(self, work_dir: Path):
        self.work_dir = work_dir

    def get(self, url: str, *, source: str, query: str = "", **kw):
        return "{}", None

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        if "api.usaspending.gov" in url:
            return '{"unexpected": "shape"}', None
        return "{}", None

    def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.suffix.lower() == ".zip":
            entry = "itpas2.txt" if "fec.gov" in url else "bad.csv"
            with zipfile.ZipFile(dest, "w") as zf:
                zf.writestr(entry, "bad|row\n")
        else:
            dest.write_text("{}", encoding="utf-8")
        return dest, None


class _FixtureTransport:
    """Offline Transport serving deterministic positive or empty-envelope fixtures."""

    def __init__(self, spec: SourceSpec, label: str, *, positive: bool, work_dir: Path):
        self.spec = spec
        self.label = label
        self.positive = positive
        self.work_dir = work_dir

    def get(self, url: str, *, source: str, query: str = "", **kw):
        if self.label == "exclusions.search" and "listfiles" in url:
            return json.dumps({
                "_embedded": {
                    "customS3ObjectSummaryList": [
                        {"key": "Exclusions/Public V2/SAM_Exclusions_Public_Extract_V2_26336.ZIP"}
                    ]
                }
            }), None
        if self.label == "gleif.hierarchy":
            if not self.positive:
                return None, AccessBlocker(
                    query=query,
                    coverage=Coverage(queried=[source], errored={source: "404"}),
                    mechanism=Blocker.NOT_FOUND,
                    url=url,
                    detail="conformance test: HTTP 404 LEI record not found",
                )
            if url.endswith("/direct-parent"):
                return json.dumps({
                    "data": {
                        "id": "549300PROBEDIR000153",
                        "attributes": {
                            "lei": "549300PROBEDIR000153",
                            "entity": {"legalName": {"name": "Probe Direct Parent Corp"}, "jurisdiction": "US-DE", "status": "ACTIVE"},
                        },
                    }
                }), None
            if url.endswith("/ultimate-parent"):
                return json.dumps({
                    "data": {
                        "id": "549300PROBEULT000187",
                        "attributes": {
                            "lei": "549300PROBEULT000187",
                            "entity": {"legalName": {"name": "Probe Ultimate Holdings Inc"}, "jurisdiction": "US-DE", "status": "ACTIVE"},
                        },
                    }
                }), None
        if "api.first.org/data/v1/epss" in url:
            return json.dumps({
                "status": "OK",
                "status-code": 200,
                "total": 1,
                "data": [{"cve": "CVE-2021-44228", "epss": "0.999990000", "percentile": "1.000000000", "date": "2026-12-01"}],
            }), None
        if self.label in ("packages.search", "osv.by_id") and not self.positive:
            return None, AccessBlocker(
                query=query,
                coverage=Coverage(queried=[source], errored={source: "404"}),
                mechanism=Blocker.NOT_FOUND,
                url=url,
                detail="conformance test: HTTP 404 not found",
            )
        return _fixture_body(self.spec, self.label, positive=self.positive, url=url), None

    def post_json(self, url: str, payload: dict, *, source: str, query: str = "", **kw):
        if "api.osv.dev" in url:
            if url.endswith("/v1/querybatch"):
                if self.positive:
                    return json.dumps({
                        "results": [{"vulns": [{"id": "GHSA-462w-v97r-4m45", "modified": "2024-09-24T21:03:59Z"}]}]
                    }), None
                return json.dumps({"results": [{}]}), None
            if url.endswith("/v1/query"):
                if self.positive:
                    return json.dumps({
                        "vulns": [{
                            "id": "GHSA-462w-v97r-4m45",
                            "summary": "Jinja2 sandbox escape via string formatting",
                            "aliases": ["CVE-2019-10906"],
                            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                        }]
                    }), None
                return "{}", None
        if "api.usaspending.gov" in url:
            from ..sources import usaspending as us_src
            if "count" in url:
                res = {
                    g: (1 if (self.positive and g == "contracts") else 0)
                    for g in us_src.AWARD_GROUPS
                }
            elif self.positive:
                res = [{
                    "Award ID": "CONT_AWD_0001",
                    "Recipient Name": "Probe LLC",
                    "Award Amount": 150000.0,
                    "Description": "Probe service",
                    "generated_internal_id": "CONT_AWD_0001",
                }]
            else:
                res = []
            return json.dumps({"results": res, "page_metadata": {"hasNext": False}}), None
        body = _fixture_body(self.spec, self.label, positive=self.positive, url=url)
        return (body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else body), None

    def download_file(self, url: str, dest: Path, *, source: str, query: str, **kw):
        dest.parent.mkdir(parents=True, exist_ok=True)
        if "fec.gov" in url or dest.name.startswith(("pas2", "oth", "cm")):
            is_pas2 = "pas2" in dest.name or "pas2" in url
            entry = "itpas2.txt" if is_pas2 else "itoth.txt"
            content = (
                "C00000001|N|YE|P2008|28930167488|24K|CCM|PROBE RECIPIENT|WASHINGTON|DC|20001|||12032007|5000|C00000002|H0MI08042|SB23.4889|318083|||4022020081084957002\n"
                if (self.positive and is_pas2)
                else ""
            )
            with zipfile.ZipFile(dest, "w") as zf:
                zf.writestr(entry, content)
            return dest, None

        if "fileextractservices" in url or "exclusions" in dest.name.lower() or self.label == "exclusions.search":
            csv_header = (
                "Classification,Name,Prefix,First,Middle,Last,Suffix,Address 1,Address 2,"
                "City,State/Province,Country,Zip Code,Unique Entity ID,DUNS,CAGE,SAM Number,"
                "Excluding Agency,Exclusion Program,Exclusion Type,CT Code,Active Date,"
                "Termination Date,Record Status,Cross-Reference,Additional Comments\n"
            )
            if self.positive:
                csv_rows = (
                    'Firm,Probe Entity LLC,,,,,,,,Washington,DC,USA,20001,VG1HDQR1Y1P5,,4ZVJ2,S4MR3Q101,GSA,Reciprocal,Ineligible (Proceedings Completed),01,01/15/2025,Indefinite,Active,"AKA: Probe Holdings",\n'
                    'Individual,,Ms.,Jane,A,Doe,,,,Reston,VA,USA,20190,,,,S4MR3Q102,DOD,NonProcurement,Prohibition/Restriction,02,02/01/2025,Indefinite,Active,,\n'
                )
            else:
                csv_rows = (
                    'Firm,Unrelated Debarred Corp,,,,,,,,Boston,MA,USA,02101,ZZ99AA88BB77,,9ABC1,S4MR3Q999,GSA,Reciprocal,Ineligible (Proceedings Completed),01,01/15/2025,Indefinite,Active,,\n'
                )
            with zipfile.ZipFile(dest, "w") as zf:
                zf.writestr("SAM_Exclusions_Public_Extract_V2.CSV", csv_header + csv_rows)
            return dest, None

        if "offshoreleaks" in url or dest.name.endswith(".zip"):
            ent_name = "Probe Entity Ltd" if self.positive else "Unrelated Offshore Ltd"
            with zipfile.ZipFile(dest, "w") as zf:
                zf.writestr(
                    "nodes-entities.csv",
                    "node_id,name,jurisdiction_description,country_codes,sourceID,incorporation_date,status\n"
                    f"101,{ent_name},British Virgin Islands,VGB,Panama Papers,2010-01-01,Active\n",
                )
                zf.writestr("relationships.csv", "node_id_start,rel_type,node_id_end\n")
            return dest, None

        if "SDN.CSV" in url or "ofac" in dest.name:
            row = (
                '36,"PROBE ENTITY",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
                if self.positive
                else '36,"AEROCARIBBEAN AIRLINES",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-\n'
            )
            dest.write_text(row, encoding="utf-8")
            return dest, None

        if "UK-Sanctions-List" in url or dest.name.startswith("uk"):
            uk_row = (
                "Report Date: 2026-11-30\n"
                "Unique ID,OFSI Group ID,Designation Type,Regime Name,Name 6,Name 1,Name 2,Other Information\n"
                + (
                    "UK0001,10001,Entity,Russia,PROBE ENTITY UK,,,Conformance fixture\n"
                    if self.positive
                    else "UK0001,10001,Entity,Russia,UNRELATED UK CORP,,,Conformance fixture\n"
                )
            )
            dest.write_text(uk_row, encoding="utf-8")
            return dest, None

        if "consolidated.xml" in url or dest.name.startswith("un"):
            ent_name = "PROBE ENTITY UN" if self.positive else "UNRELATED UN ORG"
            un_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<CONSOLIDATED_LIST dateGenerated="2026-11-30T00:00:00Z">'
                "<INDIVIDUALS/><ENTITIES><ENTITY>"
                "<DATAID>UN001</DATAID>"
                f"<FIRST_NAME>{ent_name}</FIRST_NAME>"
                "<UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>"
                "<COMMENTS1>Conformance fixture</COMMENTS1>"
                "</ENTITY></ENTITIES></CONSOLIDATED_LIST>"
            )
            dest.write_text(un_xml, encoding="utf-8")
            return dest, None

        eu_row = (
            "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n1001;PROBE ENTITY EU;UKRAINE\n"
            if self.positive
            else "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme\n1001;IVANOV IVAN;UKRAINE\n"
        )
        dest.write_text(eu_row, encoding="utf-8")
        return dest, None


def check_source(name: str, *, live: bool = False, include_optional: bool = False) -> dict:
    """Run 6-check manifest + fixture + absence-safety conformance suite on `name`."""
    spec = get_spec(name, include_optional=include_optional)
    if spec is None and (name.endswith(".json") or Path(name).expanduser().is_file()):
        from .registry import load_manifest_file
        try:
            spec = load_manifest_file(name)
        except Exception as e:
            return {
                "name": name,
                "passed": False,
                "errors": [f"Invalid manifest file {name!r}: {e}"],
                "checks": {},
            }
    if spec is None:
        return {
            "name": name,
            "passed": False,
            "errors": [f"Unknown source {name!r}"],
            "checks": {},
        }

    errors: list[str] = []
    manifest_errs = validate_spec(spec)
    manifest_ok = len(manifest_errs) == 0
    errors.extend(manifest_errs)

    tmp_root = Path(tempfile.mkdtemp(prefix=f"es_check_{name}_"))
    eps = _entry_points_for(spec, tmp_root)
    if not eps:
        errors.append(f"No entry points registered for {name!r}")

    transport_ok = True
    ratelimit_ok = True
    malformed_ok = True
    positive_ok = True
    empty_ok = True

    class _ExhaustedLimiter:
        wait_for_spacing = False
        wait_max_s = 0.0

        def reserve(self, source, **kw):
            return False, 60, "conformance test: simulated budget exhaustion"

        def note_outcome(self, *a, **kw):
            pass

    class _FastLimiter(Limiter):
        def policy(self, source: str):
            base = core_limits.POLICIES.get(source, core_limits.DEFAULT_POLICY)
            return replace(base, windows=[(60, 100)], min_interval_s=0.0, backoff_base_s=0.0)

    api_key_env = (spec.manifest or {}).get("api_key_env") if spec.manifest else None
    env_ctx = (
        env_overrides({str(api_key_env): "conformance-test-key"})
        if api_key_env
        else env_overrides({})
    )

    with env_ctx:
        for idx, (label, policy_name, fn) in enumerate(eps):
            # 1. Transport failure check
            with core_http.use_transport(_DeadTransport()):
                with Store(tmp_root / f"t1_{idx}.db") as s1:
                    L1 = _FastLimiter(s1)
                    out1 = fn(s1, L1)
                if isinstance(out1, VerifiedAbsence):
                    transport_ok = False
                    errors.append(f"{label}: returned VerifiedAbsence on transport failure")

            # 2. Rate-limit exhaustion check
            with core_http.use_transport(_DeadTransport()):
                with Store(tmp_root / f"t2_{idx}.db") as s2:
                    out2 = fn(s2, _ExhaustedLimiter())
                if not isinstance(out2, RateLimited):
                    ratelimit_ok = False
                    errors.append(f"{label}: expected RateLimited when budget exhausted, got {type(out2).__name__}")

            # 3. Malformed HTTP-200 payload ("{}") check
            m_work = tmp_root / f"m_{idx}"
            with core_http.use_transport(_MalformedTransport(m_work)):
                with Store(tmp_root / f"t3_{idx}.db") as s3:
                    L3 = _FastLimiter(s3)
                    out3 = fn(s3, L3)
                if isinstance(out3, VerifiedAbsence):
                    malformed_ok = False
                    errors.append(f"{label}: returned VerifiedAbsence on unexpected '{{}}' payload")

            # Clear any bulk subdirs written during malformed check before running positive/empty
            for sub in ("fara", "icij", "brokers", "sanctions", "fec", "exclusions"):
                sub_dir = tmp_root / sub
                if sub_dir.exists():
                    shutil.rmtree(sub_dir, ignore_errors=True)

            # 4. Positive fixture check -> must produce Hit with >=1 result
            p_work = tmp_root / f"p_{idx}"
            with core_http.use_transport(_FixtureTransport(spec, label, positive=True, work_dir=p_work)):
                with Store(tmp_root / f"t4_{idx}.db") as s4:
                    L4 = _FastLimiter(s4)
                    out4 = fn(s4, L4)
                if not isinstance(out4, Hit) or not out4.results:
                    positive_ok = False
                    errors.append(f"{label}: positive fixture did not yield a non-empty Hit (got {type(out4).__name__}: {getattr(out4, 'detail', '')})")

            for sub in ("fara", "icij", "brokers", "sanctions", "fec", "exclusions"):
                sub_dir = tmp_root / sub
                if sub_dir.exists():
                    shutil.rmtree(sub_dir, ignore_errors=True)

            # 5. Empty-envelope fixture check -> must produce VerifiedAbsence with scopes
            e_work = tmp_root / f"e_{idx}"
            with core_http.use_transport(_FixtureTransport(spec, label, positive=False, work_dir=e_work)):
                with Store(tmp_root / f"t5_{idx}.db") as s5:
                    L5 = _FastLimiter(s5)
                    out5 = fn(s5, L5)
                if not isinstance(out5, VerifiedAbsence) or not out5.probes or not (out5.not_searched or out5.caveats):
                    empty_ok = False
                    errors.append(f"{label}: empty fixture did not yield a scoped VerifiedAbsence (got {type(out5).__name__}: {getattr(out5, 'detail', '')})")

    checks: dict[str, bool] = {
        "manifest_valid": manifest_ok,
        "transport_failure_safe": transport_ok,
        "rate_limit_safe": ratelimit_ok,
        "malformed_payload_safe": malformed_ok,
        "positive_fixture_ok": positive_ok,
        "empty_fixture_ok": empty_ok,
    }
    report: dict = {
        "name": spec.name,
        "origin": spec.origin,
        "driver": spec.driver,
        "policy_name": spec.policy_name,
        "entry_points": [e[0] for e in eps],
        "checks": checks,
        "errors": errors,
    }

    if live and eps:
        # Rebuild the fallback entry point against the fresh live directory so a
        # `{tmp_dir}` cache_dir can never point at an offline fixture index.
        live_eps = _entry_points_for(spec, tmp_root / "live") or eps
        live_info = _run_live_canary(spec, live_eps[0][2], tmp_root)
        report["live"] = live_info
        if live_info["live_canary_ok"] is None:
            # Explicit skip (LIVE_SKIP or needs-secret): reported, not passed, not failed.
            report["live_skipped"] = live_info.get("live_skip_reason") or live_info["live_status"]
        else:
            checks["live_canary_ok"] = bool(live_info["live_canary_ok"])
        if live_info["live_canary_ok"] is False:
            kind = live_info.get("live_failure_kind")
            suffix = f" [{kind}]" if kind else ""
            errors.append(f"live canary returned {live_info['live_outcome']}{suffix}")

    shutil.rmtree(tmp_root, ignore_errors=True)
    report["passed"] = all(checks.values()) and len(errors) == 0
    return report


def check_all_sources(*, live: bool = False, include_optional: bool = False) -> list[dict]:
    return [
        check_source(s.name, live=live, include_optional=include_optional)
        for s in all_specs(include_optional=include_optional)
    ]
