"""RFC 8521 object tagging, with errata 5896 and 6310. Fixtures are the RFC's Figure 3 and examples."""

from __future__ import annotations

from registrata.rdap_tags import (
    OBJECT_TAG_CONFORMANCE,
    OBJECT_TAG_CONFORMANCE_AS_PRINTED,
    advertises_object_tags,
    base_urls_for_handle,
    entity_url,
    split_tagged_handle,
    tag_registry_services,
)

# RFC 8521 Figure 3.
REGISTRY = {
    "version": "1.0",
    "publication": "YYYY-MM-DDTHH:MM:SSZ",
    "description": "RDAP bootstrap file for service provider object tags",
    "services": [
        [["contact@example.com"], ["YYYY"], ["https://example.com/rdap/"]],
        [["contact@example.org"], ["ZZ54"], ["http://rdap.example.org/"]],
        [
            ["contact@example.net"],
            ["1754"],
            ["http://example.net/rdap/", "https://example.net/rdap/"],
        ],
    ],
}


def test_the_tag_follows_the_last_hyphen():
    assert split_tagged_handle("XXXX-ARIN") == ("XXXX", "ARIN")
    # Handles may contain hyphens (section 2); the last one separates.
    assert split_tagged_handle("XXXX-YYY-DNR") == ("XXXX-YYY", "DNR")


def test_what_is_not_a_tag():
    for handle in (
        "XXXX",
        "-ARIN",
        "XXXX-",
        "XXXX-TOOLONGTAG",
        "XXXX-A_B",
        "XXXX-é",
        "",
    ):
        assert split_tagged_handle(handle) is None
    assert split_tagged_handle("X-12345678") == ("X", "12345678")


def test_erratum_6310_the_registered_conformance_value_is_rdap_objecttag():
    assert OBJECT_TAG_CONFORMANCE == "rdap_objectTag"
    assert advertises_object_tags(
        {"rdapConformance": ["rdap_level_0", "rdap_objectTag"]}
    )
    # The spelling printed in the RFC is not the registered one.
    assert OBJECT_TAG_CONFORMANCE_AS_PRINTED == "rdap_objectTag_level_0"
    assert not advertises_object_tags(
        {"rdapConformance": ["rdap_level_0", "rdap_objectTag_level_0"]}
    )
    assert not advertises_object_tags([])


def test_erratum_5896_registry_has_a_contact_field_in_front():
    services = tag_registry_services(REGISTRY)
    assert services == {
        "YYYY": ["https://example.com/rdap/"],
        "ZZ54": ["http://rdap.example.org/"],
        "1754": ["http://example.net/rdap/", "https://example.net/rdap/"],
    }
    # A service without the contact field, or of the wrong length, is skipped.
    assert (
        tag_registry_services({"services": [[["YYYY"], ["https://x/"]], "junk"]}) == {}
    )
    assert tag_registry_services("junk") == {}


def test_a_tagged_handle_finds_its_base_url_https_first():
    assert base_urls_for_handle("XXXX-YYYY", REGISTRY) == ["https://example.com/rdap/"]
    assert base_urls_for_handle("abc-1754", REGISTRY) == [
        "https://example.net/rdap/",
        "http://example.net/rdap/",
    ]
    assert base_urls_for_handle("XXXX-yyyy", REGISTRY) == ["https://example.com/rdap/"]
    assert base_urls_for_handle("XXXX-NOPE", REGISTRY) == []
    assert base_urls_for_handle("untagged", REGISTRY) == []


def test_the_query_url_is_base_plus_entity_plus_handle():
    # The RFC's own example: base https://example.com/rdap/ and XXXX-YYYY.
    assert (
        entity_url("https://example.com/rdap/", "XXXX-YYYY")
        == "https://example.com/rdap/entity/XXXX-YYYY"
    )
    assert (
        entity_url("https://example.com/rdap", "a/b")
        == "https://example.com/rdap/entity/a%2Fb"
    )
