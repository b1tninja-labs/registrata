"""RFC 8977: the count, sort and cursor parameters, the two metadata members, and the order check.

Fixtures are invented from the RFC's own grammar and examples (sections 2.2 to 2.4.1); no server is
asked anything.
"""

from __future__ import annotations

import pytest

from registrata.rdap_sortpage import (
    SortItem,
    check_response,
    first_misordered,
    format_sort,
    next_cursor,
    normalize_paging_metadata,
    normalize_sorting_metadata,
    parse_count,
    parse_sort,
    search_query,
    sort_value,
    unsupported_sort_properties,
    validate_cursor,
)

# Section 2.4: the RFC's own cursor example.
CURSOR = "wJlCDLIl6KTWypN7T6vc6nWEmEYe99Hjf1XY1xmqV-M="


def test_count_values_follow_the_section_2_2_abnf():
    for text in ("true", "yes", "1", "TRUE", "Yes"):
        assert parse_count(text) is True
    for text in ("false", "no", "0", "NO"):
        assert parse_count(text) is False
    for bad in ("", "2", "y", "truee", "on"):
        with pytest.raises(ValueError):
            parse_count(bad)


def test_sort_parses_the_section_2_3_examples():
    assert parse_sort("name") == (SortItem("name", False),)
    assert parse_sort("registrationDate:d") == (SortItem("registrationDate", True),)
    assert parse_sort("lockedDate,name") == (SortItem("lockedDate"), SortItem("name"))
    assert parse_sort("name:A") == (SortItem("name", False),)
    assert format_sort(parse_sort("lockedDate:a,name:D")) == "lockedDate,name:d"


def test_sort_refuses_what_the_abnf_refuses():
    for bad in (
        "",
        "name:",
        "name:x",
        "1name",
        "na-me",
        ",name",
        "name,",
        "name:a:d",
        "né",
        "name\n",
    ):
        with pytest.raises(ValueError):
            parse_sort(bad)
    with pytest.raises(ValueError):
        format_sort(())


def test_cursor_abnf_and_the_opaque_example():
    assert validate_cursor(CURSOR) == CURSOR
    assert (
        validate_cursor("b2Zmc2V0PTEwMCxsaW1pdD01MA==")
        == "b2Zmc2V0PTEwMCxsaW1pdD01MA=="
    )
    for bad in ("", "a+b", "a b", "a;b", "a\n"):
        with pytest.raises(ValueError):
            validate_cursor(bad)


def test_search_query_appends_the_parameters():
    base = "/domains?name=example*.com"
    assert search_query(base) == base
    assert search_query(base, count=True) == base + "&count=true"
    assert (
        search_query(base, sort="registrationDate:d")
        == base + "&sort=registrationDate:d"
    )
    assert (
        search_query(base, count=False, sort=[SortItem("name")], cursor=CURSOR)
        == f"{base}&count=false&sort=name&cursor={CURSOR}"
    )
    assert search_query("/domains", count=True) == "/domains?count=true"
    with pytest.raises(ValueError):
        search_query(base + "&count=true", count=True)
    with pytest.raises(ValueError):
        search_query(base, cursor="a b")


def test_properties_outside_table_1_are_reported_not_refused():
    items = parse_sort("name,registrationDate,ipv4,bogus")
    assert unsupported_sort_properties("domains", items) == ["ipv4", "bogus"]
    assert unsupported_sort_properties("nameservers", items) == ["bogus"]
    with pytest.raises(ValueError):
        unsupported_sort_properties("hosts", items)


def test_paging_metadata_reads_the_figure_3_shape():
    meta = {
        "totalCount": 73,
        "pageSize": 50,
        "pageNumber": 1,
        "links": [
            {
                "value": "https://example.com/rdap/domains?name=example*.com",
                "rel": "next",
                "href": f"https://example.com/rdap/domains?name=example*.com&cursor={CURSOR}",
                "title": "Result Pagination Link",
                "type": "application/rdap+json",
            }
        ],
    }
    got = normalize_paging_metadata(meta, count_requested=True, result_count=50)
    assert got is not None
    assert (got["total_count"], got["page_size"], got["page_number"]) == (73, 50, 1)
    assert got["findings"] == []
    assert next_cursor(got["next_href"]) == CURSOR
    assert normalize_paging_metadata("x") is None


def test_paging_metadata_conditional_must_rules():
    # totalCount only if count was asked for.
    assert normalize_paging_metadata({"totalCount": 3}, count_requested=False)[
        "findings"
    ]
    assert normalize_paging_metadata({}, count_requested=True)["findings"]
    assert (
        normalize_paging_metadata({"totalCount": 3}, count_requested=True)["findings"]
        == []
    )
    # pageSize and pageNumber only if the total exceeds the page.
    over = normalize_paging_metadata({"totalCount": 9}, result_count=5)
    assert over["findings"]
    fits = normalize_paging_metadata(
        {"totalCount": 5, "pageSize": 5, "pageNumber": 1}, result_count=5
    )
    assert fits["findings"]
    ok = normalize_paging_metadata({"totalCount": 5}, result_count=5)
    assert ok["findings"] == []
    # Numbers must be non-negative integers, and a boolean is not one.
    bad = normalize_paging_metadata({"totalCount": True, "pageSize": -1})
    assert len(bad["findings"]) == 2


def test_next_cursor_ignores_a_link_without_a_valid_cursor():
    assert next_cursor(None) is None
    assert next_cursor("https://example.com/rdap/domains?name=a*") is None
    assert next_cursor("https://example.com/rdap/domains?cursor=a+b") is None


def test_sorting_metadata_reads_figure_2_and_enforces_its_musts():
    meta = {
        "currentSort": "name",
        "availableSorts": [
            {
                "property": "registrationDate",
                "jsonPath": '$.domainSearchResults[*].events[?(@.eventAction=="registration")].eventDate',
                "default": False,
                "links": [
                    {
                        "value": "https://example.com/rdap/domains?name=example*.com&sort=name",
                        "rel": "alternate",
                        "href": "https://example.com/rdap/domains?name=example*.com&sort=registrationDate",
                        "type": "application/rdap+json",
                    }
                ],
            },
            {"property": "name", "default": True},
        ],
    }
    got = normalize_sorting_metadata(meta)
    assert got["findings"] == []
    assert got["default_property"] == "name"
    assert got["current_items"] == (SortItem("name"),)
    assert got["available_sorts"][0]["links"][0]["rel"] == "alternate"
    # At least one of currentSort and availableSorts.
    assert normalize_sorting_metadata({})["findings"]
    # One default only; property and boolean default required.
    two = normalize_sorting_metadata(
        {
            "availableSorts": [
                {"property": "a", "default": True},
                {"property": "b", "default": True},
            ]
        }
    )
    assert "more than one availableSorts entry is the default" in two["findings"]
    assert normalize_sorting_metadata({"availableSorts": [{"default": "yes"}]})[
        "findings"
    ]
    assert normalize_sorting_metadata([]) is None


def test_response_must_list_paging_and_sorting_in_rdap_conformance():
    body = {
        "rdapConformance": ["rdap_level_0"],
        "paging_metadata": {"totalCount": 1},
        "sorting_metadata": {"currentSort": "name"},
        "domainSearchResults": [{"ldhName": "a.example"}],
    }
    findings = check_response(body, count_requested=True)
    assert (
        'paging_metadata is present and "paging" is not in rdapConformance' in findings
    )
    assert (
        'sorting_metadata is present and "sorting" is not in rdapConformance'
        in findings
    )
    body["rdapConformance"] = ["rdap_level_0", "paging", "sorting"]
    assert check_response(body, count_requested=True) == []
    assert check_response([]) == ["the response is not an object"]


def _domain(name, registered=None, unicode_name=None):
    obj = {"objectClassName": "domain", "ldhName": name}
    if unicode_name:
        obj["unicodeName"] = unicode_name
    if registered:
        obj["events"] = [{"eventAction": "registration", "eventDate": registered}]
    return obj


def test_sort_values_follow_table_1():
    # unicodeName wins over ldhName.
    assert (
        sort_value(
            "domains", "name", _domain("xn--fo-5ja.example", unicode_name="foo.example")
        )
        == "foo.example"
    )
    assert sort_value("domains", "name", _domain("a.example")) == "a.example"
    # The most recent of several events.
    obj = {
        "events": [
            {"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"},
            {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
        ]
    }
    assert sort_value("domains", "registrationDate", obj).year == 2010
    # The first address of each family, as a number (section 2.3's worked example).
    ns = {
        "ipAddresses": {
            "v4": ["192.168.0.1", "10.0.0.1"],
            "v6": ["2001:0db8:85a3:0:0:8a2e:0370:7334"],
        }
    }
    assert sort_value("nameservers", "ipv4", ns) == 3232235521
    assert (
        sort_value("nameservers", "ipv6", ns) == 42540766452641154071740215577757643572
    )
    assert sort_value("nameservers", "ipv4", {}) is None


def test_entity_sort_values_prefer_pref_1():
    card = [
        "vcard",
        [
            ["version", {}, "text", "4.0"],
            ["email", {}, "text", "second@example.test"],
            ["email", {"pref": "1"}, "text", "first@example.test"],
            ["tel", {"type": "voice"}, "text", "tel:+1-555-0100"],
            ["tel", {"type": ["fax"]}, "text", "tel:+1-555-0199"],
            ["org", {}, "text", ["Example Org"]],
            [
                "adr",
                {"cc": "CA"},
                "text",
                ["", "", "1 Main", "Ottawa", "ON", "K1A", "Canada"],
            ],
        ],
    ]
    ent = {"handle": "H-1", "vcardArray": card}
    assert sort_value("entities", "email", ent) == "first@example.test"
    assert sort_value("entities", "voice", ent) == "tel:+1-555-0100"
    assert sort_value("entities", "org", ent) == "Example Org"
    assert sort_value("entities", "city", ent) == "Ottawa"
    assert sort_value("entities", "country", ent) == "Canada"
    assert sort_value("entities", "cc", ent) == "CA"
    assert sort_value("entities", "handle", ent) == "H-1"
    assert sort_value("entities", "fn", ent) is None
    assert sort_value("entities", "fn", "not an object") is None


def test_first_misordered_checks_direction_and_secondary_keys():
    a = _domain("a.example", "2001-01-01T00:00:00Z")
    b = _domain("b.example", "2002-01-01T00:00:00Z")
    c = _domain("c.example", "2002-01-01T00:00:00Z")
    by_name = parse_sort("name")
    assert first_misordered("domains", by_name, [a, b, c]) is None
    assert first_misordered("domains", by_name, [a, c, b]) == 2
    assert first_misordered("domains", parse_sort("name:d"), [c, b, a]) is None
    assert first_misordered("domains", parse_sort("name:d"), [a, b]) == 1
    # Ties on the first key fall to the second.
    two = parse_sort("registrationDate,name:d")
    assert first_misordered("domains", two, [a, c, b]) is None
    assert first_misordered("domains", two, [a, b, c]) == 2
    # An object with no value is skipped, not placed.
    assert (
        first_misordered(
            "domains", parse_sort("registrationDate"), [a, _domain("z.example"), b]
        )
        is None
    )
