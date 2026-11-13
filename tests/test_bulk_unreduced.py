"""A bulk run over hostnames must not turn "the registry does not know this name" into "empty".

A registry holds registered names only. Asked about ``cdn.example.org``, the .org registry answers
404, and that says nothing about whether the name exists, because the name was never reduced to
its registrable domain. Reducing needs the public suffix list, which this package does not own yet
(ROADMAP.md, ``hosts.registrable-domain``), so the honest status is ``unreduced``.

Everything is offline: the RDAP bootstrap and the HTTP call are replaced, and the fixtures are
hand-written in the shape RFC 9083 section 6 gives for an error body and RFC 9224 section 4
gives for a bootstrap document.
"""

from __future__ import annotations

import pytest

from registrata.experimental import rdap, whois
from registrata.experimental.batch import batch_lookup
from registrata.experimental.lookup import lookup

BOOTSTRAP = {"services": [[["org", "net"], ["https://rdap.registry.test/"]]]}
NOT_FOUND = {
    "errorCode": 404,
    "title": "Not Found",
    "description": ["The requested object was not found."],
    "rdapConformance": ["rdap_level_0"],
}
REGISTERED = {
    "objectClassName": "domain",
    "ldhName": "debian.org",
    "rdapConformance": ["rdap_level_0"],
    "status": ["active"],
}


@pytest.fixture
def registry(monkeypatch):
    """An RDAP registry that knows only ``debian.org`` and answers 404 for everything else."""
    asked: list[str] = []

    def fake_bootstrap(kind, **kwargs):
        return BOOTSTRAP

    def fake_get(url, **kwargs):
        asked.append(url)
        if url.endswith("/domain/debian.org"):
            return rdap.RdapResult(url=url, status=200, data=dict(REGISTERED))
        if "/domain/boom." in url:
            return rdap.RdapResult(url=url, status=503, data={"errorCode": 503})
        return rdap.RdapResult(url=url, status=404, data=dict(NOT_FOUND))

    monkeypatch.setattr(rdap, "load_bootstrap", fake_bootstrap)
    monkeypatch.setattr(rdap, "http_get_json", fake_get)
    return asked


def _statuses(run):
    return {item.resource: item.status for item in run.items}


def test_unreduced_subdomains_are_reported_not_empty(registry):
    run = batch_lookup(
        ["debian.org", "ftp.debian.org", "a.b.ftp.debian.org", "nosuchname.org"],
        sources=["rdap"],
        concurrency=1,
    )
    assert _statuses(run) == {
        "debian.org": "ok",
        "ftp.debian.org": "unreduced",
        "a.b.ftp.debian.org": "unreduced",
        "nosuchname.org": "empty",
    }
    assert run.counts()["unreduced"] == 2
    assert run.counts()["empty"] == 1


def test_a_404_body_is_not_normalized_into_a_record(registry):
    result = lookup("ftp.debian.org", sources=["rdap"])
    assert result.ok is True
    assert result.records == []
    assert result.normalized == {}
    assert result.unreduced is True


def test_assume_registrable_restores_a_plain_miss(registry):
    run = batch_lookup(["ftp.debian.org"], sources=["rdap"], assume_registrable=True)
    assert _statuses(run) == {"ftp.debian.org": "empty"}
    assert run.items[0].result.unreduced is False


def test_a_found_name_is_never_unreduced(registry):
    run = batch_lookup(["debian.org"], sources=["rdap"])
    assert _statuses(run) == {"debian.org": "ok"}
    assert run.items[0].result.records[0].identifier == "debian.org"


def test_a_refused_query_is_an_error_not_an_empty_answer(registry):
    run = batch_lookup(["boom.debian.org"], sources=["rdap"])
    assert _statuses(run) == {"boom.debian.org": "error"}
    assert "503" in run.items[0].result.errors[0].message


def test_a_chosen_rdap_base_is_not_a_public_registry(registry):
    result = lookup(
        "ftp.debian.org", sources=["rdap"], rdap_base_url="https://private.test/"
    )
    assert result.unreduced is False


def test_trailing_dot_and_case_do_not_hide_the_label_count(registry):
    run = batch_lookup(["FTP.Debian.ORG."], sources=["rdap"])
    assert run.items[0].status == "unreduced"


def test_whois_not_found_for_a_subdomain_is_unreduced_too(monkeypatch):
    def fake_whois(resource, **kwargs):
        return whois.WhoisResult(
            query=resource,
            server="whois.registry.test",
            port=43,
            raw="No match for domain.",
        )

    monkeypatch.setattr(whois, "lookup_whois", fake_whois)
    run = batch_lookup(
        ["ftp.debian.org", "nosuchname.org"], sources=["whois"], concurrency=1
    )
    assert _statuses(run) == {"ftp.debian.org": "unreduced", "nosuchname.org": "empty"}


def test_unreduced_is_in_the_serialised_item(registry):
    run = batch_lookup(["ftp.debian.org"], sources=["rdap"])
    assert run.as_dict()["items"][0]["status"] == "unreduced"
    assert run.summary()["counts"]["unreduced"] == 1
