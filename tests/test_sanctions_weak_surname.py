"""Sanctions fuzzy matches on people whose surname does not match are kept,
ranked after surname matches, and labelled WEAK."""
import pathlib
import tempfile

from proviso.core.limits import Limiter
from proviso.core.results import Hit
from proviso.core.store import Store
from proviso.sources import sanctions as sn

EU = (
    "Entity_LogicalId;NameAlias_WholeName;Entity_Regulation_Programme;"
    "BirthDate_Year;Address_CountryIso2Code;Entity_Regulation_PublicationUrl;"
    "Entity_SubjectType_ClassificationCode\n"
    "1;Vladimir PLAHOTNIUC;MDA;1966;MD;https://example.eu/1;person\n"
    "2;Vladimir PUTIN;RUS;1952;RU;https://example.eu/2;person\n"
    "3;Vladimir Plahotnik Trading;RUS;;RU;https://example.eu/3;enterprise\n"
)


def _search(tmp_path, q, **kw):
    store = Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")
    cache_dir = tmp_path / "sc"
    conn = sn.conn_for(cache_dir)
    ents, aliases = sn.parse_eu_csv(EU)
    sn.index_sanctions_data(conn, "eu", ents, aliases)
    conn.close()
    return sn.search(q, lists=("eu",), store=store, limiter=Limiter(store),
                     cache_dir=cache_dir, use_cache=False, **kw)


def _by_id(out):
    return {r.meta["entity_id"]: r for r in out.results}


def test_query_surname_tokens():
    assert sn.query_surname_tokens("Vladimir Putin") == {"putin"}
    assert sn.query_surname_tokens("PUTIN, Vladimir") == {"putin"}
    assert sn.query_surname_tokens("BIN LADEN, Osama") == {"laden"}
    assert sn.query_surname_tokens("Putin") == set()


def test_first_name_only_match_is_weak_and_ranked_last(tmp_path):
    out = _search(tmp_path, "Vladimir Putin", threshold=0.8)
    assert isinstance(out, Hit)
    ids = [r.meta["entity_id"] for r in out.results]
    assert ids[0] == "2"
    res = _by_id(out)
    assert res["2"].meta["match_quality"] == "exact_match"
    assert res["2"].meta["weak_match"] is False
    weak = res["1"]
    assert weak.meta["match_quality"] == "possible_match"
    assert weak.meta["weak_match"] is True
    assert weak.meta["surname_matched"] is False
    assert "WEAK" in weak.title
    assert "WEAK MATCH" in weak.meta["verify_note"]


def test_surname_match_outranks_higher_scoring_weak(tmp_path):
    out = _search(tmp_path, "Vladimir Putinn", threshold=0.8)
    assert isinstance(out, Hit)
    res = _by_id(out)
    assert res["2"].meta["weak_match"] is False and res["2"].meta["surname_matched"] is True
    order = [r.meta["entity_id"] for r in out.results]
    assert order.index("2") < order.index("1")
    assert res["1"].meta["weak_match"] is True


def test_comma_form_and_entities_never_weak(tmp_path):
    out = _search(tmp_path, "PLAHOTNIUC, Vladimir", threshold=0.8)
    res = _by_id(out)
    assert res["1"].meta["match_quality"] == "exact_match"
    assert res["3"].meta["weak_match"] is False  # an organisation: no surname to compare
    assert res["2"].meta["weak_match"] is True


def test_single_token_query_has_no_weak_label(tmp_path):
    out = _search(tmp_path, "Vladimir", threshold=0.5)
    assert isinstance(out, Hit)
    assert all(r.meta["weak_match"] is False for r in out.results)
    assert all(r.meta["surname_matched"] is None for r in out.results)
