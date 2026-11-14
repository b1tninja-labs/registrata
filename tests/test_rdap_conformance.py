"""RFC 9083 section 4.1: where rdapConformance may appear and what it holds (errata 7093, 7094)."""

from __future__ import annotations

from registrata.rdap_conformance import check_rdap_conformance


def _codes(data, **kw):
    return [(f.code, f.path) for f in check_rdap_conformance(data, **kw)]


def test_a_conforming_response_has_no_findings():
    data = {
        "rdapConformance": ["rdap_level_0", "lunarNIC_level_0"],
        "objectClassName": "domain",
        "entities": [{"objectClassName": "entity", "handle": "X"}],
    }
    assert _codes(data) == []


def test_the_topmost_object_must_carry_it():
    assert _codes({"objectClassName": "domain"}) == [("missing", "$")]
    # A fragment (errata 7985 and 7986 concern such examples) can opt out.
    assert _codes({"errorCode": 418}, require_top=False) == []
    assert _codes([1]) == [("not-an-object", "$")]


def test_it_must_not_appear_anywhere_else():
    data = {
        "rdapConformance": ["rdap_level_0"],
        "entities": [{"handle": "X", "rdapConformance": ["rdap_level_0"]}],
        "nameservers": {"a": {"b": {"rdapConformance": []}}},
    }
    assert _codes(data) == [
        ("nested", "$.entities[0].rdapConformance"),
        ("nested", "$.nameservers.a.b.rdapConformance"),
    ]


def test_erratum_7093_entries_identify_specifications_so_they_must_be_strings():
    assert _codes({"rdapConformance": "rdap_level_0"}) == [
        ("not-an-array", "$.rdapConformance")
    ]
    assert _codes({"rdapConformance": ["rdap_level_0", 7, ""]}) == [
        ("bad-entry", "$.rdapConformance[1]"),
        ("bad-entry", "$.rdapConformance[2]"),
    ]
    # rdap_level_0 is a note, since 9083 does not make listing it a MUST.
    assert _codes({"rdapConformance": ["paging"]}) == [("no-base", "$.rdapConformance")]


def test_hostile_nesting_does_not_recurse():
    deep: dict = {}
    node = deep
    for _ in range(5000):
        node["x"] = {}
        node = node["x"]
    node["rdapConformance"] = []
    data = {"rdapConformance": ["rdap_level_0"], "x": deep}
    assert (
        _codes(data) == []
    )  # beyond the depth bound it is not followed, and nothing raises
