"""The ``pkgtrust.hosts/1`` adapter: hosts in, ``registrata.facts/1`` facts out, offline.

The hosts document is hand-written from the keys ``D:\\code\\pkgtrust\\tools\\host_inventory.py``
documents (``schema``, ``hosts[].host``, ``registrable_domain``, ``ip_literal``, ``roles``,
``distros``, ``aliases``, ``rejected``). The registry answer is the checked-in live fixture
``tests/fixtures/live/rdap_example_com_verisign.json``; no test queries a network.
"""

from __future__ import annotations

import datetime
import json
import pathlib
from types import SimpleNamespace

import pytest

from registrata.experimental import inventory, rdap
from registrata.experimental.batch import BatchItem, batch_lookup
from registrata.experimental.inventory import (
    InventoryError,
    describe_input,
    plan_resources,
    run_inventory,
)
from registrata.experimental.lookup import LookupResult

FIXTURE = (
    pathlib.Path(__file__).parent
    / "fixtures"
    / "live"
    / "rdap_example_com_verisign.json"
)


def hosts_doc(*rows, **extra):
    doc = {"schema": "pkgtrust.hosts/1", "hosts": list(rows)}
    doc.update(extra)
    return doc


def row(host, registrable_domain=None, ip_literal=False):
    return {
        "host": host,
        "registrable_domain": registrable_domain,
        "ip_literal": ip_literal,
        "roles": ["mirror"],
        "distros": ["debian"],
    }


def found(resource):
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    record = rdap.normalize_rdap(data)
    result = LookupResult(resource=resource, kind="domain", sources=["rdap"])
    result.results["rdap"] = rdap.RdapResult(
        url="https://rdap.registry.test/domain/x", status=200, data=data
    )
    result.records.append(record)
    return BatchItem(resource=resource, kind="domain", ok=True, result=result)


class FakeBatch:
    def __init__(self):
        self.calls = []

    def __call__(self, resources, **kwargs):
        self.calls.append((list(resources), kwargs))
        return SimpleNamespace(items=[found(r) for r in resources])


def test_unreduced_subdomains_are_reported_not_queried():
    fake = FakeBatch()
    facts = list(
        run_inventory(
            hosts_doc(row("cdn.example.org"), row("deb.debian.org")), batch=fake
        )
    )
    assert fake.calls == []
    assert [f["reduction"] for f in facts] == ["unreduced", "unreduced"]
    assert [f["status"] for f in facts] == ["unreduced", "unreduced"]
    assert all(f["resource"] is None and f["registrar"] is None for f in facts)


def test_given_registrable_domain_is_queried_once_for_many_hosts():
    fake = FakeBatch()
    doc = hosts_doc(
        row("a.debian.org", "debian.org"),
        row("b.debian.org", "debian.org"),
        row("c.debian.org", "DEBIAN.ORG."),
    )
    facts = list(run_inventory(doc, batch=fake))
    assert len(fake.calls) == 1
    assert fake.calls[0][0] == ["debian.org"]
    assert fake.calls[0][1]["assume_registrable"] is True
    assert [f["host"] for f in facts] == [
        "a.debian.org",
        "b.debian.org",
        "c.debian.org",
    ]
    assert {f["resource"] for f in facts} == {"debian.org"}
    assert {f["reduction"] for f in facts} == {"given"}


def test_ip_literal_host_queries_the_ip_path():
    fake = FakeBatch()
    facts = list(
        run_inventory(hosts_doc(row("192.0.2.7", ip_literal=True)), batch=fake)
    )
    assert fake.calls[0][0] == ["192.0.2.7"]
    assert facts[0]["reduction"] == "ip"
    assert facts[0]["resource_kind"] == "ip"


def test_psl_reduction_only_comes_from_a_supplied_callable():
    doc = hosts_doc(row("ftp.debian.org"))
    assert plan_resources(doc)[0].reduction == "unreduced"
    planned = plan_resources(doc, reduce=lambda host: "debian.org")
    assert (planned[0].resource, planned[0].reduction) == ("debian.org", "psl")
    declined = plan_resources(doc, reduce=lambda host: None)
    assert declined[0].reduction == "unreduced"


def test_facts_carry_dates_with_their_source_strings():
    (fact,) = list(
        run_inventory(hosts_doc(row("example.com", "example.com")), batch=FakeBatch())
    )
    assert fact["schema"] == "registrata.facts/1"
    assert fact["registered_utc"] == "1995-08-14T04:00:00Z"
    assert fact["registered_source"] == "1995-08-14T04:00:00Z"
    assert fact["expires_utc"] == "2027-08-13T04:00:00Z"
    assert fact["last_changed_utc"] == "2026-08-14T08:01:43Z"
    assert fact["registrar"] == {
        "name": "RESERVED-Internet Assigned Numbers Authority",
        "iana_id": "376",
    }
    assert fact["nameservers"] == [
        "elliott.ns.cloudflare.com",
        "hera.ns.cloudflare.com",
    ]
    assert fact["delegation_signed"] is True
    assert fact["status"] == "ok"
    assert fact["source"] == {
        "kind": "rdap",
        "url": "https://rdap.registry.test/domain/x",
    }
    assert fact["redacted"] is False


def test_output_is_byte_identical_across_runs_with_an_injected_clock():
    clock = lambda: datetime.datetime(2026, 11, 13, 12, 0, tzinfo=datetime.UTC)  # noqa: E731
    doc = hosts_doc(
        row("b.debian.org", "debian.org"), row("a.debian.org", "debian.org")
    )
    first = [
        json.dumps(f, sort_keys=True)
        for f in run_inventory(doc, batch=FakeBatch(), clock=clock)
    ]
    second = [
        json.dumps(f, sort_keys=True)
        for f in run_inventory(doc, batch=FakeBatch(), clock=clock)
    ]
    assert first == second
    assert json.loads(first[0])["queried_utc"] == "2026-11-13T12:00:00Z"
    assert json.loads(first[0])["host"] == "a.debian.org"
    assert "queried_utc" not in next(run_inventory(doc, batch=FakeBatch()))


def test_redacted_response_sets_redacted_true_and_leaves_registrar_null_not_empty_string():
    def redacted_batch(resources, **kwargs):
        item = found(resources[0])
        record = item.result.records[0]
        record.registrar = {"name": "", "iana_id": None}
        record.redacted = [{"name": {"type": "Registrar Name"}, "method": "emptyValue"}]
        return SimpleNamespace(items=[item])

    (fact,) = list(
        run_inventory(
            hosts_doc(row("a.debian.org", "debian.org")), batch=redacted_batch
        )
    )
    assert fact["redacted"] is True
    assert fact["registrar"] is None


def test_special_use_names_are_reserved_not_data(monkeypatch):
    monkeypatch.setattr(
        rdap, "load_bootstrap", lambda *a, **k: pytest.fail("must not be asked")
    )
    facts = list(
        run_inventory(
            hosts_doc(row("www.example.com", "example.com")),
            batch=batch_lookup,
            sources=["rdap"],
        )
    )
    assert facts[0]["status"] == "reserved"
    assert facts[0]["registrar"] is None


def test_a_failed_lookup_is_an_error_not_an_empty_answer(monkeypatch):
    monkeypatch.setattr(
        rdap,
        "load_bootstrap",
        lambda *a, **k: {"services": [[["org"], ["https://r.test/"]]]},
    )
    monkeypatch.setattr(
        rdap,
        "http_get_json",
        lambda url, **k: rdap.RdapResult(url=url, status=503, data={}),
    )
    (fact,) = list(
        run_inventory(
            hosts_doc(row("a.debian.org", "debian.org")),
            batch=batch_lookup,
            sources=["rdap"],
        )
    )
    assert fact["status"] == "error"
    assert "503" in fact["errors"][0]["message"]


def test_rejected_and_aliases_are_ignored_and_counted():
    doc = hosts_doc(
        row("a.debian.org", "debian.org"),
        aliases=[{"alias": "x", "host": "y"}],
        rejected=[
            {"value": "ftp://", "reason": "no host"},
            {"value": "", "reason": "empty"},
        ],
    )
    assert describe_input(doc) == {"hosts": 1, "aliases": 1, "rejected": 2}
    assert len(list(run_inventory(doc, batch=FakeBatch()))) == 1


@pytest.mark.parametrize(
    "doc",
    [
        None,
        [],
        {},
        {"schema": "pkgtrust.hosts/2", "hosts": []},
        {"schema": "pkgtrust.hosts/1"},
        {"schema": "pkgtrust.hosts/1", "hosts": "nope"},
        {"schema": "pkgtrust.hosts/1", "hosts": [None]},
        {"schema": "pkgtrust.hosts/1", "hosts": [{"registrable_domain": None}]},
        {"schema": "pkgtrust.hosts/1", "hosts": [{"host": 7}]},
    ],
)
def test_a_document_that_is_not_hosts_1_is_refused(doc):
    with pytest.raises(InventoryError):
        list(run_inventory(doc, batch=FakeBatch()))


@pytest.mark.parametrize(
    "bad",
    [
        "evil.example/path",
        "a b.example",
        "x.example?q=1",
        "user@x.example",
        "a\nb.example",
        "x.example#f",
    ],
)
def test_a_registrable_domain_with_url_delimiters_never_reaches_a_url(bad):
    fake = FakeBatch()
    (fact,) = list(run_inventory(hosts_doc(row("h.example", bad)), batch=fake))
    assert fake.calls == []
    assert fact["resource"] is None
    assert fact["status"] == "unreduced"
    assert "registrable_domain" in fact["errors"][0]["message"]


def test_a_non_string_registrable_domain_is_refused_for_that_row_only():
    fake = FakeBatch()
    facts = list(
        run_inventory(
            hosts_doc(row("a.debian.org", "debian.org"), row("b.example", 5)),
            batch=fake,
        )
    )
    assert fake.calls[0][0] == ["debian.org"]
    assert facts[1]["errors"][0]["message"] == "registrable_domain is not a string"


def test_a_hostile_host_value_is_reported_not_queried():
    fake = FakeBatch()
    (fact,) = list(run_inventory(hosts_doc(row("a/b")), batch=fake))
    assert fake.calls == []
    assert fact["errors"][0]["message"].startswith("host ")


def test_facts_are_yielded_lazily_for_a_large_inventory():
    rows = [row(f"h{i}.example", None) for i in range(100_000)]
    facts = run_inventory(hosts_doc(*rows), batch=FakeBatch())
    first = next(facts)
    assert first["host"] == "h0.example"


def test_module_constants_name_both_schemas():
    assert inventory.INPUT_SCHEMA == "pkgtrust.hosts/1"
    assert inventory.OUTPUT_SCHEMA == "registrata.facts/1"


def test_cli_inventory_reports_unreduced_hosts_without_a_network(
    tmp_path, capsys, monkeypatch
):
    from registrata.cli import main

    monkeypatch.setattr(
        rdap, "load_bootstrap", lambda *a, **k: pytest.fail("must not be asked")
    )
    path = tmp_path / "hosts.json"
    path.write_text(json.dumps(hosts_doc(row("cdn.example.org"))), encoding="utf-8")
    assert main(["inventory", str(path), "--jsonl", "--no-psl"]) == 0
    captured = capsys.readouterr()
    fact = json.loads(captured.out)
    assert (fact["host"], fact["reduction"], fact["status"]) == (
        "cdn.example.org",
        "unreduced",
        "unreduced",
    )
    assert "unreduced=1" in captured.err


def test_cli_inventory_refuses_a_document_of_the_wrong_schema(tmp_path, capsys):
    from registrata.cli import main

    path = tmp_path / "hosts.json"
    path.write_text(json.dumps({"schema": "other/1", "hosts": []}), encoding="utf-8")
    assert main(["inventory", str(path)]) == 2
    assert "pkgtrust.hosts/1" in capsys.readouterr().err
