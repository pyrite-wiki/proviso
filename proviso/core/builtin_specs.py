"""Declarative metadata for built-in sources, packs, and source options.

Kept separate from ``registry.py`` so registration mechanics, plugin loading,
and manifest scaffolding stay concise while built-in corpus/caveat contracts
live in one dedicated data module.
"""
from __future__ import annotations

from typing import Any


SOURCE_OPTIONS: dict[str, dict[str, str]] = {
    "web": {
        "provider": "auto | mwmbl | brave | serper | tavily | searxng (default: auto)",
        "categories": "general | news | science | files | images (default: general)",
        "page": "int page number (default: 1)",
        "base": "optional SearXNG instance URL (implies provider=searxng)",
        "freshness": "Brave only: pd | pw | pm | py | YYYY-MM-DDtoYYYY-MM-DD",
        "goggles": "list[str] (Brave only, up to 3 URLs, inline rules, or .goggle paths)",
    },
    "oscn": {
        "county": "Oklahoma county name (e.g. oklahoma, tulsa, caddo; default: oklahoma)",
        "court": "alias for county",
        "lname": "party last name (falls back to query when omitted)",
        "fname": "party first name",
        "year": "4-digit filing year",
        "case": "exact case number lookup (e.g. CJ-2024-123)",
    },
    "courtlistener": {
        "type": "r (RECAP dockets) | rd (RECAP documents) | o (opinions) | p (judges/people)",
        "kind": "alias for type",
        "court": "CourtListener court id filter (e.g. dcd, ca9)",
        "docket": "COURT:NUMBER docket-watch mode (e.g. dcd:1:26-cv-01352)",
        "since": "YYYY-MM-DD lower bound for docket-watch entries",
        "grep": "regex filter for docket-watch entries",
        "cursor": "pagination cursor from prior meta.next_cursor",
    },
    "usaspending": {
        "agency": "awarding agency code or name (e.g. ICE, CBP, DHS, DOD)",
        "detail": "numeric internal award ID for full FPDS detail",
        "idv": "parent PIID for child delivery/task orders",
        "transactions": "award ID or PIID for modification history",
        "count": "bool — return real counts by award type",
        "sum": "bool — compute Award Amount sum across pages (alias: do_sum)",
        "do_sum": "alias for sum",
        "keywords": "bool — full-text keyword search instead of recipient-name match",
        "by_recipient": "bool — recipient-name match (default: True; inverse of keywords)",
        "all_types": "bool — with count=True, include IDVs/grants/loans in total",
        "group": "contracts | idvs | grants | loans | direct_payments | other_assistance",
        "date_from": "award start on/after YYYY-MM-DD",
        "date_to": "award start on/before YYYY-MM-DD",
        "max_pages": "int page cap for sum=True (default: 10)",
        "page": "int page number (default: 1)",
    },
    "fedreg": {
        "doc_type": "rule | prorule | notice | presdocu",
        "agency": "agency slug (e.g. homeland-security-department)",
        "date_from": "YYYY-MM-DD publication start date",
        "date_to": "YYYY-MM-DD publication end date",
        "page": "int page number (default: 1)",
    },
    "docs": {
        "site": "documentation site key (default: claude-code)",
        "fetch_top": "int — fetch full page bodies for top N hits",
    },
    "lda": {
        "client": "client name filter (defaults to query when neither client nor registrant is given)",
        "registrant": "lobbying firm / registrant name filter",
        "year": "int filing year filter (or list[int] years)",
        "bill": "bill/citation regex filter across lobbying activities (e.g. H.R. 2994)",
    },
    "fec": {
        "committee": "committee name substring lookup across cm.txt",
        "from_committee": "source FEC committee ID (C00...) for committee->candidate/committee flow",
        "to_committee": "target FEC committee ID for two-committee flow",
        "cycles": "2-year cycles as string ('2024', '2022-2024') or list[int] ([2024, 2026])",
    },
    "samgov": {
        "detail": "SAM.gov opportunity ID for full notice body (alias: opp_id)",
        "opp_id": "alias for detail",
        "attachments": "SAM.gov opportunity ID for attachment listing",
        "download": "bool — with attachments, download and archive public files",
        "active_only": "bool — restrict to active opportunities",
        "notice_type": "notice type filter code",
        "page": "int page number (default: 1)",
    },
    "nonprofit": {
        "ein": "9-digit EIN for exact IRS Form 990 lookup",
        "year": "int tax year filter for ein lookup",
        "state": "2-letter U.S. state filter",
        "page": "int page number (default: 1)",
    },
    "sec": {
        "company": "ticker, company name, or 10-digit CIK for submissions (alias: cik)",
        "cik": "alias for company",
        "forms": "comma-separated form types (e.g. 10-K,10-Q,8-K)",
        "entity": "CIK or entity name filter for fulltext search",
        "date_from": "YYYY-MM-DD filing date start",
        "date_to": "YYYY-MM-DD filing date end",
        "page": "int page number (default: 1)",
    },
    "sanctions": {
        "list_choice": "all | ofac | eu",
        "exact": "bool — exact normalized name/alias match only",
        "threshold": "float similarity threshold for possible_match (default: 0.85)",
        "refresh": "bool — force re-download of bulk CSVs",
    },
    "fara": {
        "principal": "foreign principal name filter",
        "registrant": "registrant name filter",
        "country": "country filter",
        "reg_number": "FARA registration number",
        "active_only": "bool — exclude terminated principals",
        "refresh": "bool — force bulk re-download",
    },
    "wayback": {
        "match_type": "exact | prefix | host | domain (default: exact)",
        "date_from": "YYYY-MM-DD or YYYYMMDD start capture date",
        "date_to": "YYYY-MM-DD or YYYYMMDD end capture date",
        "status_code": "filter by HTTP status at capture time (e.g. 200)",
        "collapse_digest": "bool — deduplicate consecutive identical SHA-1 digests",
    },
    "openalex": {
        "author": "author name, ORCID (0000-...), or OpenAlex author ID",
        "institution": "institution name, ROR URL, or OpenAlex institution ID",
        "funder": "funding agency or grant funder name",
        "doi": "exact DOI lookup",
        "year": "publication year or range (e.g. 2024 or 2020-2025)",
        "retracted_only": "bool — only return works flagged as retracted",
    },
    "kev": {
        "vendor": "filter CISA KEV by vendorProject",
        "product": "filter CISA KEV by product",
        "cve_id": "exact CVE ID (e.g. CVE-2024-21887)",
        "ransomware_only": "bool — only KEVs with known ransomware campaign use",
        "nvd": "bool — query NIST NVD CVE 2.0 API instead of CISA KEV catalog",
    },
    "crtsh": {
        "active_only": "bool — exclude expired certificates",
    },
    "epa": {
        "state": "2-letter U.S. state filter",
        "zip_code": "5-digit ZIP code filter",
        "violators_only": "bool — only facilities currently in non-compliance",
    },
    "openfda": {
        "endpoint": "recall | 510k | enforcement | drug_event",
        "firm": "exact recalling_firm / applicant filter",
    },
    "cfpb": {
        "company": "exact company name filter",
        "product": "product category filter",
        "state": "2-letter U.S. state filter",
    },
    "icij": {
        "node_type": "all | entity | officer | intermediary",
        "jurisdiction": "jurisdiction substring filter",
        "dataset": "leak dataset filter (e.g. Panama Papers)",
        "refresh": "bool — force bulk re-download",
    },
    "brokers": {
        "state": "all | CA | VT | TX | OR",
        "exact": "bool — exact normalized name/DBA match",
        "refresh": "bool — force state feed re-download",
    },
    "gdelt": {
        "domain": "restrict articles to domain",
        "country": "source country filter",
        "language": "source language filter",
        "timespan": "time window (e.g. 7d, 24h, 3m)",
    },
    "socrata": {
        "domain": "Socrata portal hostname (e.g. data.cityofnewyork.us)",
        "dataset": "Socrata 4x4 dataset ID (alias: dataset_id)",
        "dataset_id": "alias for dataset",
        "where": "exact SoQL $where filter expression",
        "select": "SoQL $select column projection",
        "order": "SoQL $order sort clause",
    },
    "arcgis": {
        "layer_url": "ArcGIS REST FeatureServer/MapServer layer URL",
        "field": "attribute column name for case-insensitive substring match",
        "where": "explicit ArcGIS SQL WHERE clause",
        "out_fields": "comma-separated output attributes (default: *)",
    },
    "news": {},
    "propublica": {},
    "crossref": {
        "rows": "max results (integer, overrides limit)",
    },
}


PACK_DESCRIPTIONS: dict[str, str] = {
    "discovery": "General web, news RSS/artlist, web archives, and scholarly literature",
    "vendor-docs": "Optional llms.txt vendor documentation indexes (e.g. Claude Code, Claude API)",
    "federal-procurement": "U.S. federal contracts, IDVs, modifications, and SAM.gov pre-award notices",
    "federal-open-data": "Federal open-data catalogs, CKAN portals, and cross-agency dataset indices",
    "corporate-finance": "SEC filings, IRS Form 990 nonprofits, sanctions screening, and offshore leaks",
    "politics-influence": "FEC campaign finance, Senate lobbying, DOJ FARA, and executive disclosures",
    "courts-legal": "Federal/state court dockets and Federal Register rules, notices, and executive orders",
    "us-state-local": "State/municipal Socrata & ArcGIS portals, cadastral parcels, and data-broker registries",
    "environment-health": "EPA ECHO environmental compliance and FDA medical-device/drug recalls",
    "consumer-cyber": "CFPB consumer complaints, CISA KEV advisories, and Certificate Transparency logs",
}

SOURCE_PACKS: dict[str, str] = {
    "web": "discovery",
    "news": "discovery",
    "wayback": "discovery",
    "gdelt": "discovery",
    "docs": "vendor-docs",
    "crossref": "discovery",
    "openalex": "discovery",
    "usaspending": "federal-procurement",
    "samgov": "federal-procurement",
    "datagov_catalog": "federal-open-data",
    "sec": "corporate-finance",
    "nonprofit": "corporate-finance",
    "sanctions": "corporate-finance",
    "icij": "corporate-finance",
    "fec": "politics-influence",
    "lda": "politics-influence",
    "fara": "politics-influence",
    "propublica": "politics-influence",
    "courtlistener": "courts-legal",
    "fedreg": "courts-legal",
    "oscn": "courts-legal",
    "socrata": "us-state-local",
    "arcgis": "us-state-local",
    "brokers": "us-state-local",
    "chicago_contracts": "us-state-local",
    "montana_cadastral": "us-state-local",
    "nyc_contracts": "us-state-local",
    "epa": "environment-health",
    "openfda": "environment-health",
    "cfpb": "consumer-cyber",
    "kev": "consumer-cyber",
    "crtsh": "consumer-cyber",
}


def build_builtin_specs(spec_cls: Any) -> list[Any]:
    """Instantiate the built-in ``SourceSpec`` list using ``spec_cls``."""
    return [
        spec_cls(
            name="news",
            policy_name="news_rss",
            summary="Google News RSS feed search (keyless discovery; redirect URLs)",
            corpus="Google News RSS index of recent news articles.",
            not_searched=(
                "paywalled archives not indexed by Google News",
                "historical print archives prior to web indexing",
                "primary public records (dockets, contracts, filings)",
            ),
            caveats=(
                "Google News RSS returns opaque redirect URLs (citable=False); resolve the article on the publisher's site before citing.",
            ),
            exact_match_supported=True,
            counts=False,
            tier=1,
        ),
        spec_cls(
            name="web",
            policy_name="web",
            summary="General web search (zero-daemon Mwmbl default; optional API key or SearXNG)",
            corpus="General web search (keyless Mwmbl REST API by default; optional Brave, Serper, Tavily, or SearXNG override).",
            not_searched=(
                "paywalled or login-walled sites",
                "deep-web databases not indexed by general web engines (PACER, state SOS postbacks)",
            ),
            caveats=(
                "Upstream web engines largely ignore quoted phrases; result sets are fuzzy and totals are not countable.",
                "Keyless Mwmbl coverage is smaller than commercial indices; configure BRAVE_API_KEY, SERPER_API_KEY, TAVILY_API_KEY, or SEARXNG_URL if needed.",
            ),
            exact_match_supported=False,
            counts=False,
            tier=4,
            driver="engine",
        ),
        spec_cls(
            name="oscn",
            policy_name="oscn",
            summary="Oklahoma State Courts Network (OSCN) dockets and party search",
            corpus="OSCN dockets for the requested Oklahoma county/court and year filter.",
            not_searched=(
                "non-OSCN Oklahoma municipal courts",
                "sealed or expunged records",
                "federal courts in Oklahoma (N.D./E.D./W.D. Okla. — use `courtlistener`)",
            ),
            caveats=(
                "Party search matches the indexed spelling only; check maiden names or spelling variants separately.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=5,
        ),
        spec_cls(
            name="courtlistener",
            policy_name="courtlistener",
            summary="Free Law Project CourtListener opinions, RECAP dockets, and docket-watch",
            corpus="CourtListener RECAP archive of crowd-sourced PACER dockets/filings and published case-law opinions.",
            not_searched=(
                "PACER dockets or filings that no RECAP user has ever purchased/uploaded",
                "sealed federal filings",
                "most state trial-court dockets",
            ),
            caveats=(
                "Unquoted queries are tokenized and stemmed; quote multi-word names or phrases when counting.",
                "In `--docket` watch mode, RECAP reflects the docket only as of its `Last Updated` timestamp, not real-time PACER.",
            ),
            exact_match_supported=None,
            counts=True,
            requires_key="COURTLISTENER_TOKEN (optional; ~/.config/courtlistener/token)",
            tier=2,
        ),
        spec_cls(
            name="propublica",
            policy_name="propublica_disclosures",
            summary="ProPublica Trump-administration appointee financial disclosures (OGE Form 278e)",
            corpus="ProPublica's Trump-team executive-branch appointee financial disclosures index.",
            not_searched=(
                "career civil-service disclosures not in ProPublica's appointee dataset",
                "congressional financial disclosures (House Clerk / Senate eFD)",
                "blind trusts or spousal assets exempt from OGE Form 278e schedule reporting",
            ),
            caveats=(
                "Matches appointee names and disclosure text as filed; check spelling variants and holding-company LLC names.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="usaspending",
            policy_name="usaspending",
            summary="USAspending.gov federal prime contracts, IDV task orders, grants, and modifications",
            corpus="USAspending.gov prime award and transaction endpoints (FPDS-NG & FABS mirror, FY2008-present).",
            not_searched=(
                "subawards and pass-through subcontracts (prime awards only by default)",
                "classified or intelligence-community contracts exempt from FPDS reporting",
                "Other Transaction Authorities (OTAs) not reported to FPDS",
                "pre-FY2008 awards",
            ),
            caveats=(
                "DoD procurement awards carry a statutory 90-day reporting lag before appearing in USAspending.",
                "IDV parent headers carry $0 obligated; actual dollars live on child delivery/task orders (`--idv <PIID>`).",
                "`base_and_all_options_value` is not mirrored by USAspending's search endpoint; check FPDS/SAM.gov for ceiling values.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="crossref",
            policy_name="crossref",
            summary="Crossref scholarly DOI resolver and bibliographic metadata search",
            corpus="Crossref works index (~150M scholarly records with registered DOIs).",
            not_searched=(
                "works without a Crossref DOI (working papers, some books, agency reports)",
                "article full text (Crossref indexes bibliographic metadata and abstracts only)",
            ),
            caveats=(
                "DOI lookup is exact and authoritative; title/keyword search is FUZZY and totals are not countable.",
            ),
            exact_match_supported=None,
            counts=False,
            tier=1,
        ),
        spec_cls(
            name="fedreg",
            policy_name="federal_register",
            summary="U.S. Federal Register rules, proposed rules, notices, and presidential documents",
            corpus="Federal Register (federalregister.gov API v1, 1994-present).",
            not_searched=(
                "agency guidance documents or memos not published in the Federal Register",
                "individual contract J&As posted only on SAM.gov",
                "pre-1994 Federal Register issues not digitized in the v1 structured index",
            ),
            caveats=(
                "Unquoted queries are relevance-ranked across full text; read `total_matches` rather than page length.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="lda",
            policy_name="lda",
            summary="U.S. Senate Lobbying Disclosure Act (LDA) LD-1 registrations and LD-2 activity reports",
            corpus="U.S. Senate LDA filings database (lda.senate.gov API v1, 1999-present, LD-1 and LD-2 filings).",
            not_searched=(
                "LD-203 semi-annual political contribution reports (`/api/v1/contributions/`)",
                "Foreign Agents Registration Act (FARA) filings with DOJ (`proviso fara`)",
                "state and municipal lobbying registrations",
                "grassroots lobbying or coalition spending below LDA registration thresholds",
                "direct campaign contributions (`proviso fec`)",
            ),
            caveats=(
                "`client_name` and `registrant_name` perform case-insensitive substring matching; check parent and subsidiary names.",
            ),
            exact_match_supported=False,
            counts=True,
            requires_key=None,
            tier=1,
        ),
        spec_cls(
            name="fec",
            policy_name="fec",
            summary="Federal Election Commission (FEC) campaign finance (bulk SQLite index of pas2/oth/cm zips)",
            corpus="FEC campaign-finance bulk files (`pas2` committee->candidate, `oth` committee->committee, `cm` committee master, indexed locally in SQLite).",
            not_searched=(
                "individual (non-committee) itemized contributions -- the bulk `indiv` file",
                "unitemized individual contributions <= $200 cumulative per cycle",
                "501(c)(4) 'dark money' donor rolls not disclosed to the FEC",
                "state and local campaign-finance filings",
                "reports filed for the current cycle not yet processed into the published FEC bulk zip",
            ),
            caveats=(
                "Committee-name lookup (`--committee`) is a case-insensitive substring match over `cm.txt` and warns on multiple matching committee IDs.",
                "Refunds carry negative `transaction_amt` values and are netted rather than dropped.",
            ),
            exact_match_supported=None,
            counts=True,
            requires_key=None,
            tier=3,
            driver="bulk",
        ),
        spec_cls(
            name="samgov",
            policy_name="samgov",
            summary="SAM.gov federal contract opportunities, solicitation notices, and public attachments",
            corpus="SAM.gov contract opportunities index (sgs/v1/search?index=opp and opps/v2/opportunities).",
            not_searched=(
                "awarded contracts and task orders (use `usaspending`)",
                "classified or national-security-exempt procurements",
                "SAM.gov entity-registration details (JS-only SPA; use `browser` tier)",
            ),
            caveats=(
                "Quote phrases for exact matching; unquoted queries match keywords across notice text.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="nonprofit",
            policy_name="nonprofit",
            summary="ProPublica Nonprofit Explorer IRS Form 990 index, financials, and filing PDFs",
            corpus="ProPublica Nonprofit Explorer API v2 (IRS Form 990, 990-EZ, and 990-PF filings and EO BMF index).",
            not_searched=(
                "Schedule B donor names and addresses (redacted by the IRS from public Form 990 disclosures)",
                "churches and religious organizations exempt from filing Form 990",
                "grants RECEIVED by a nonprofit (Form 990 Schedule I lists grants MADE by the filer; search the grantor's 990)",
                "Officer/director names or Schedule I recipient text inside unextracted 990 PDFs (pass the filing `pdf_url` to `proviso extract`)",
            ),
            caveats=(
                "Multiple unrelated organizations can share the same or similar names across states; always verify the EIN (`strein`) and state.",
                "ProPublica's name search uses fuzzy stemming (`DonorsTrust` can match `Donorsrus Inc`); check the returned organization name.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="sec",
            policy_name="sec",
            summary="SEC EDGAR full-text filing search (EFTS) and company submission history by CIK/ticker",
            corpus="U.S. SEC EDGAR filings index (2001-present full text via EFTS; company submissions via data.sec.gov).",
            not_searched=(
                "privately held companies without SEC reporting obligations (unless named in a public filer's exhibit or 8-K)",
                "foreign issuers not trading on U.S. exchanges or exempt under Rule 12g3-2(b)",
                "pre-2001 paper filings not digitized in EDGAR EFTS",
            ),
            caveats=(
                "Quote multi-word entity names in full-text search (`'\"CoreCivic\"'`) for exact phrase matching.",
                "Company-name lookup can match multiple CIKs (parent, subsidiary, historical registrant); verify the 10-digit CIK.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="sanctions",
            policy_name="sanctions",
            summary="U.S. Treasury OFAC SDN and EU Consolidated Financial Sanctions bulk index",
            corpus="U.S. Treasury OFAC Specially Designated Nationals (SDN) list and EU Financial Sanctions Consolidated list (indexed locally in SQLite).",
            not_searched=(
                "OFAC Consolidated Non-SDN lists (SSI, CAPTA, NS-MBS) unless included in SDN",
                "UK OFSI, UN Security Council, or national autonomous sanctions lists outside OFAC and EU",
                "Entities blocked by operation of law under OFAC's '50 Percent Rule' (owned >=50% by a blocked person) that are not explicitly named on the SDN list",
            ),
            caveats=(
                "Transliteration across Cyrillic/Arabic/CJK scripts can vary; fuzzy matches (`possible_match`, Jaro-Winkler >= 0.85) are leads that must be verified against DOB, passport/tax ID, and address.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=3,
            driver="bulk",
        ),
        spec_cls(
            name="fara",
            policy_name="fara",
            summary="U.S. DOJ Foreign Agents Registration Act (FARA) registrants and foreign principals",
            corpus="U.S. Department of Justice FARA eFile bulk/API registry of active and terminated foreign principals and registrants (efile.fara.gov).",
            not_searched=(
                "Domestic lobbying registrations under the Lobbying Disclosure Act (use `proviso lda`)",
                "Unregistered foreign lobbying or covert influence operations not filed with DOJ FARA",
                "Commercial/diplomatic activities exempt from FARA under 22 U.S.C. § 613 (e.g. bona fide commercial or LDA-exempt filings)",
            ),
            caveats=(
                "Foreign principals and registrants may be indexed under formal ministry names, embassy names, or local corporate acronyms; check country and name variants.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=3,
            driver="bulk",
        ),
        spec_cls(
            name="wayback",
            policy_name="wayback",
            summary="Internet Archive Wayback Machine CDX historical URL capture index and SHA-1 digests",
            corpus="Internet Archive Wayback Machine CDX index (`web.archive.org/cdx/search/cdx`).",
            not_searched=(
                "Live web pages that were never crawled by the Internet Archive or were excluded via robots.txt / takedown request",
                "Other web archives (archive.today, Perma.cc, Library of Congress web archives)",
                "Full text inside archived captures (pass the returned `raw_archive_url` to `proviso extract` to read or diff capture contents)",
            ),
            caveats=(
                "CDX queries match exact URLs by default (`--match-type exact`); pass `--match-type prefix` or `--match-type domain` to sweep subpaths.",
            ),
            exact_match_supported=True,
            counts=False,
            tier=1,
        ),
        spec_cls(
            name="openalex",
            policy_name="openalex",
            summary="OpenAlex scholarly works, author ORCIDs, institution RORs, funding grants, and retraction flags",
            corpus="OpenAlex scholarly index (~250M works, authors, institutions, funders, and Retraction Watch flags via `api.openalex.org`).",
            not_searched=(
                "Proprietary court expert reports or agency consulting memos never published as scholarly works or preprints",
                "Full text of paywalled journal articles (OpenAlex indexes metadata, open-access PDF links, citations, and retraction flags)",
            ),
            caveats=(
                "Author name searches without an ORCID can conflate homonymous researchers; verify institution affiliation and ORCID.",
                "Any work with `is_retracted=true` is flagged in `entity_caveat` — check the retraction notice before citing.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="socrata",
            policy_name="socrata",
            summary="Generic Socrata / Tyler Data & Insights SODA v2 open-data portal driver (state/city checkbooks, contracts, registries)",
            corpus="The specified Socrata open-data dataset (`https://<domain>/resource/<dataset_id>.json`).",
            not_searched=(
                "Other datasets on the same Socrata portal not matching `--dataset <4x4-id>`",
                "Records withheld from the agency's open-data export or lagging behind the portal's last-updated date",
            ),
            caveats=(
                "`$q=` performs full-text keyword search across all text columns; pass `--where <SoQL>` for exact column filtering.",
            ),
            exact_match_supported=None,
            counts=True,
            requires_key="SOCRATA_APP_TOKEN (optional; increases throttling limits on Socrata portals)",
            tier=1,
            driver="socrata",
        ),
        spec_cls(
            name="arcgis",
            policy_name="arcgis",
            summary="Generic Esri ArcGIS REST FeatureServer / MapServer driver (county property parcels, cadastral GIS, state registries)",
            corpus="The specified Esri ArcGIS REST FeatureServer/MapServer layer (`<layer_url>/query`).",
            not_searched=(
                "Other layers in the same ArcGIS service or neighboring county GIS servers",
                "Unrecorded deeds or parcel transfers not yet synced to the county/state GIS layer",
            ),
            caveats=(
                "ArcGIS SQL `WHERE` clauses depend on the layer's field names; inspect returned `attributes` keys or pass `--field <column>`.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=1,
            driver="arcgis",
        ),
        spec_cls(
            name="kev",
            policy_name="kev",
            summary="CISA Known Exploited Vulnerabilities (KEV) catalog & NIST NVD CVE 2.0",
            corpus="CISA Known Exploited Vulnerabilities JSON catalog (federal BOD 22-01) and NIST NVD CVE 2.0 API.",
            not_searched=(
                "Unpatched zero-days or proprietary vendor advisories without a published CVE identifier",
                "Non-KEV CVEs unless `--nvd` is passed",
            ),
            caveats=(
                "Vendor and product names in CISA KEV vary (e.g. 'Ivanti' vs 'Pulse Secure'); check both `--vendor` and keyword queries.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="crtsh",
            policy_name="crtsh",
            summary="crt.sh public Certificate Transparency (CT) X.509 certificate log search",
            corpus="crt.sh PostgreSQL index of public Certificate Transparency X.509 certificates.",
            not_searched=(
                "Self-signed internal certificates or private enterprise CAs never logged to public CT logs",
                "Unencrypted HTTP hosts or DNS names with no TLS certificates issued",
            ),
            caveats=(
                "Pass a wildcard prefix (`%.example.gov`) to include subdomains; expired certificates remain in CT logs unless `--active-only` is set.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="epa",
            policy_name="epa",
            summary="EPA ECHO (Enforcement and Compliance History Online) regulated facilities & violations",
            corpus="EPA ECHO regulated facilities database covering Clean Air, Clean Water, and RCRA hazardous waste sites.",
            not_searched=(
                "Unregulated facilities or small generators exempt from EPA ECHO reporting",
                "State/local environmental citations not synced to EPA ICIS / ECHO",
            ),
            caveats=(
                "Facility names reflect permit-holder strings; check both street address and parent corporate names.",
            ),
            exact_match_supported=False,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="openfda",
            policy_name="openfda",
            summary="OpenFDA medical-device recalls, 510(k) clearances, drug enforcement, and FAERS adverse events",
            corpus="U.S. FDA OpenFDA JSON API (`/device/recall`, `/device/510k`, `/drug/enforcement`, `/drug/event`).",
            not_searched=(
                "Pending premarket approvals (PMA) or unreleased FDA Form 483 observations not indexed in OpenFDA",
                "Under-reported post-market incidents not filed to FAERS / MAUDE",
            ),
            caveats=(
                "OpenFDA search uses Lucene syntax; subsidiary and DBA manufacturer names vary across filings.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="cfpb",
            policy_name="cfpb",
            summary="CFPB Consumer Complaint Database search and narratives",
            corpus="Consumer Financial Protection Bureau public Consumer Complaint Database (2011-present).",
            not_searched=(
                "Complaints sent exclusively to state Attorneys General or FTC Sentinel without forwarding to CFPB",
                "Consumer narratives where the consumer opted out of public publication",
            ),
            caveats=(
                "Complaint narratives are unverified consumer accounts published after company verification of a commercial relationship.",
            ),
            exact_match_supported=None,
            counts=True,
            tier=1,
        ),
        spec_cls(
            name="icij",
            policy_name="icij",
            summary="ICIJ Offshore Leaks bulk SQLite index (Panama/Paradise/Pandora Papers, relationships)",
            corpus="ICIJ Offshore Leaks Database bulk CSV/ZIP archive (entities, officers, intermediaries, 1-hop relationships).",
            not_searched=(
                "Offshore entities in non-leaked corporate registries (BVI, Cayman, Delaware, Wyoming)",
                "Post-leak beneficial ownership changes not present in the published ICIJ document tranches",
            ),
            caveats=(
                "Offshore Leaks is a corpus of five leaked document tranches, not a registry of what exists — absence from it means ONLY that a name did not appear in those leaks, NOT that no offshore structure exists.",
                "Transliteration variants and nominee directors can obscure beneficial owners; appearance in ICIJ Offshore Leaks does not itself establish illegality.",
            ),
            exact_match_supported=False,
            counts=False,
            tier=3,
            driver="bulk",
        ),
        spec_cls(
            name="brokers",
            policy_name="brokers",
            summary="Four-state statutory data-broker registries (CA CPPA, VT SOS, TX SOS, OR DCBS)",
            corpus="California CPPA, Vermont SOS, Texas SOS, and Oregon DCBS statutory data-broker registration lists indexed locally.",
            not_searched=(
                "Data brokers exempt under state revenue/record thresholds or operating solely with direct-relationship exemptions",
                "U.S. states without a statutory data-broker registration law",
            ),
            caveats=(
                "Data brokers frequently register under parent holding companies while operating consumer websites under DBAs.",
            ),
            exact_match_supported=True,
            counts=True,
            tier=3,
            driver="bulk",
        ),
        spec_cls(
            name="gdelt",
            policy_name="gdelt",
            summary="GDELT DOC 2.0 global news article discovery API (uncountable discovery tier)",
            corpus="GDELT Project DOC 2.0 ArtList index of global news and broadcast transcripts.",
            not_searched=(
                "Paywalled print/wire archives not crawled by GDELT",
                "Primary public records (court dockets, contracts, corporate registries)",
            ),
            caveats=(
                "GDELT DOC 2.0 caps article lists at 250 records and emphasizes machine-translated international media; totals are not a census.",
            ),
            exact_match_supported=False,
            counts=False,
            tier=1,
        ),
    ]


def _run_docs(
    query: str = "",
    *,
    site: str = "claude-code",
    fetch_top: int = 0,
    limit: int = 20,
    store=None,
    limiter=None,
    use_cache: bool = True,
):
    from ..sources import docs as docs_src
    from .results import Hit

    out = docs_src.search(
        query,
        site=str(site or "claude-code"),
        fetch_top=int(fetch_top or 0),
        store=store,
        limiter=limiter,
        use_cache=use_cache,
    )
    if isinstance(out, Hit) and limit is not None and len(out.results) > max(1, int(limit)):
        out.results = out.results[: max(1, int(limit))]
    return out


def build_optional_python_specs(spec_cls: Any, arg_cls: Any) -> list[Any]:
    """Optional Python source-pack sources disabled until enabled via `plugin enable`."""
    return [
        spec_cls(
            name="docs",
            policy_name="docs",
            summary="Optional vendor documentation via llms.txt indexes (claude-code, claude-api)",
            corpus="Published llms.txt documentation indexes for the configured vendor site.",
            not_searched=(
                "unindexed blog posts, changelog commits, or private enterprise documentation",
            ),
            caveats=(
                "Searches the llms.txt index titles/summaries unless `--fetch-top` is used to inspect page bodies.",
            ),
            exact_match_supported=False,
            counts=False,
            tier=1,
            driver="llms_txt",
            origin="builtin-optional:vendor-docs/docs",
            pack="vendor-docs",
            args=(
                arg_cls(flags=("--site",), default="claude-code", help="documentation site key"),
                arg_cls(flags=("--fetch-top",), default=0, type=int, help="also fetch N page bodies"),
            ),
            run=_run_docs,
        ),
    ]
