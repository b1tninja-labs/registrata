"""Registration facts for a ``pkgtrust.hosts/1`` host inventory (``registrata.facts/1`` output).

pkgtrust writes the hosts a distribution depends on. This module asks "who registered it, until
when, with which name servers" for them, and writes one ``registrata.facts/1`` object per host.

A host is not a registered name. A registry knows ``example.org``, not ``cdn.example.org``, so
asking it about the host answers nothing and, worse, reads as "unregistered". The registrable
domain comes from pkgtrust (``registrable_domain``, null today because nobody owns the public
suffix list yet) or from a ``reduce`` callable the caller supplies. With neither, the host is
reported as ``unreduced`` and is not queried: this module never guesses a registrable domain,
for example by keeping the last two labels.

Nothing here fetches anything but what :func:`~registrata.experimental.batch.batch_lookup` fetches,
and nothing is written to pkgtrust.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from ..model import RegistrationRecord
from .batch import BatchItem, batch_lookup

INPUT_SCHEMA = "pkgtrust.hosts/1"
OUTPUT_SCHEMA = "registrata.facts/1"

Reduction = Literal["given", "psl", "ip", "unreduced"]
Clock = Callable[[], datetime.datetime]


class InventoryError(ValueError):
    """The input is not a ``pkgtrust.hosts/1`` document, or a row of it is malformed."""


@dataclass(frozen=True)
class Planned:
    """What will be asked for one host: the resource, and how it was reached from the host."""

    host: str
    resource: str | None
    reduction: Reduction
    problem: str | None = None


def _bad_name(text: str) -> str | None:
    if not text or text != text.strip():
        return "empty or padded with whitespace"
    if any(
        ch.isspace() or ch in "/\\?#@" or ord(ch) < 0x20 or ord(ch) == 0x7F
        for ch in text
    ):
        return "contains whitespace, a control character or a URL delimiter"
    return None


def describe_input(doc: Mapping[str, Any]) -> dict[str, int]:
    """How many hosts, aliases and rejected values the document carries (the last two are ignored)."""
    _check_document(doc)
    return {
        "hosts": len(doc["hosts"]),
        "aliases": len(doc.get("aliases") or []),
        "rejected": len(doc.get("rejected") or []),
    }


def _check_document(doc: Any) -> None:
    if not isinstance(doc, Mapping):
        raise InventoryError("the document is not a JSON object")
    if doc.get("schema") != INPUT_SCHEMA:
        raise InventoryError(f"schema is {doc.get('schema')!r}, not {INPUT_SCHEMA!r}")
    if not isinstance(doc.get("hosts"), list):
        raise InventoryError("hosts is not a list")


def plan_resources(
    doc: Mapping[str, Any], *, reduce: Callable[[str], str | None] | None = None
) -> list[Planned]:
    """Decide, per host row, which resource to query. Never queries anything.

    ``given``: pkgtrust already supplied ``registrable_domain``. ``ip``: the row is an IP literal.
    ``psl``: ``reduce`` returned a registrable domain. ``unreduced``: none of those, so there is no
    resource and the host is not queried. A row whose names contain a URL delimiter or whitespace
    keeps its reduction but carries ``problem`` and no resource, so it can never reach a URL.
    Rows come back sorted by host.
    """
    _check_document(doc)
    planned: list[Planned] = []
    for index, row in enumerate(doc["hosts"]):
        if not isinstance(row, Mapping):
            raise InventoryError(f"hosts[{index}] is not an object")
        host = row.get("host")
        if not isinstance(host, str):
            raise InventoryError(f"hosts[{index}].host is missing or not a string")
        problem = _bad_name(host)
        if problem:
            planned.append(Planned(host, None, "unreduced", f"host {problem}"))
            continue
        given = row.get("registrable_domain")
        if row.get("ip_literal") is True:
            planned.append(Planned(host, host, "ip"))
        elif isinstance(given, str) and given:
            problem = _bad_name(given)
            if problem:
                planned.append(
                    Planned(host, None, "unreduced", f"registrable_domain {problem}")
                )
            else:
                planned.append(Planned(host, given.lower().rstrip("."), "given"))
        elif given is not None and not isinstance(given, str):
            planned.append(
                Planned(host, None, "unreduced", "registrable_domain is not a string")
            )
        else:
            reduced = reduce(host) if reduce is not None else None
            if isinstance(reduced, str) and reduced and not _bad_name(reduced):
                planned.append(Planned(host, reduced.lower().rstrip("."), "psl"))
            else:
                planned.append(Planned(host, None, "unreduced"))
    return sorted(planned, key=lambda p: p.host)


def _iso_utc(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(datetime.UTC).isoformat().replace("+00:00", "Z")


def _event(record: RegistrationRecord, *actions: str) -> tuple[str | None, str | None]:
    """(normalized UTC value, the date string as the source wrote it) of the first matching event."""
    for event in record.events:
        if str(event.get("action") or "").lower() in actions:
            source = event.get("raw_date")
            source = source if isinstance(source, str) else None
            return _iso_utc(event.get("date")), source
    return None, None


def _holder(record: RegistrationRecord) -> dict[str, Any] | None:
    raw = record.raw if isinstance(record.raw, dict) else {}
    if record.kind != "ip network":
        return None
    cidr = None
    for key in ("cidr0_cidrs",):
        blocks = raw.get(key)
        if isinstance(blocks, list) and blocks and isinstance(blocks[0], dict):
            prefix = blocks[0].get("v4prefix") or blocks[0].get("v6prefix")
            length = blocks[0].get("length")
            if prefix is not None and length is not None:
                cidr = f"{prefix}/{length}"
    if cidr is None and raw.get("startAddress") and raw.get("endAddress"):
        cidr = f"{raw['startAddress']}-{raw['endAddress']}"
    return {"name": raw.get("name"), "handle": record.handle, "cidr": cidr}


def _fact(
    planned: Planned, item: BatchItem | None, queried_utc: str | None
) -> dict[str, Any]:
    fact: dict[str, Any] = {
        "schema": OUTPUT_SCHEMA,
        "host": planned.host,
        "resource": planned.resource,
        "resource_kind": "ip" if planned.reduction == "ip" else "domain",
        "reduction": planned.reduction,
        "status": "unreduced" if item is None else item.status,
        "registrar": None,
        "registered_utc": None,
        "registered_source": None,
        "expires_utc": None,
        "expires_source": None,
        "last_changed_utc": None,
        "last_changed_source": None,
        "statuses": [],
        "nameservers": [],
        "delegation_signed": None,
        "holder": None,
        "redacted": False,
        "source": None,
        "errors": [],
    }
    if queried_utc is not None:
        fact["queried_utc"] = queried_utc
    if planned.problem:
        fact["errors"].append(
            {"source": "inventory", "message": planned.problem, "kind": None}
        )
    if item is None:
        return fact
    result = item.result
    if item.error:
        fact["errors"].append({"source": "batch", "message": item.error, "kind": None})
    if result is None:
        return fact
    fact["errors"].extend(
        {"source": e.source, "message": e.message, "kind": e.kind}
        for e in result.errors
    )
    if not result.records:
        return fact
    record = result.records[0]
    registrar = record.registrar if isinstance(record.registrar, dict) else None
    if registrar and registrar.get("name"):
        fact["registrar"] = {
            "name": registrar["name"],
            "iana_id": registrar.get("iana_id"),
        }
    fact["registered_utc"], fact["registered_source"] = _event(record, "registration")
    fact["expires_utc"], fact["expires_source"] = _event(record, "expiration")
    fact["last_changed_utc"], fact["last_changed_source"] = _event(
        record, "last changed"
    )
    fact["statuses"] = list(record.statuses)
    fact["nameservers"] = sorted({ns.lower() for ns in record.nameservers})
    signed = (
        record.dnssec.get("delegationSigned")
        if isinstance(record.dnssec, dict)
        else None
    )
    fact["delegation_signed"] = signed if isinstance(signed, bool) else None
    fact["holder"] = _holder(record)
    fact["redacted"] = bool(record.redacted)
    url = None
    rdap_result = result.results.get("rdap")
    if rdap_result is not None:
        url = getattr(rdap_result, "url", None)
    elif record.source == "whois":
        url = getattr(result.results.get("whois"), "server", None)
    fact["source"] = {"kind": record.source, "url": url}
    return fact


def run_inventory(
    doc: Mapping[str, Any],
    *,
    reduce: Callable[[str], str | None] | None = None,
    batch: Callable[..., Any] = batch_lookup,
    clock: Clock | None = None,
    **batch_kwargs: Any,
) -> Iterator[dict[str, Any]]:
    """Yield one ``registrata.facts/1`` object per host, sorted by host.

    Hosts that share a resource are queried once. Unreduced hosts are not queried and come back with
    ``reduction`` and ``status`` both ``unreduced``. Every queried resource was reduced by someone
    else's rule, so a registry miss for it is a real miss: ``assume_registrable`` is passed on.
    ``clock`` is optional and adds ``queried_utc`` to every fact; without it the output is a pure
    function of the input and the registry answers.
    """
    plan = plan_resources(doc, reduce=reduce)
    resources = list(dict.fromkeys(p.resource for p in plan if p.resource is not None))
    items: dict[str, BatchItem] = {}
    if resources:
        run = batch(resources, assume_registrable=True, **batch_kwargs)
        items = {item.resource: item for item in run.items}
    stamp = None
    if clock is not None:
        stamp = clock().astimezone(datetime.UTC).isoformat().replace("+00:00", "Z")
    for planned in plan:
        item = items.get(planned.resource) if planned.resource is not None else None
        yield _fact(planned, item, stamp)


__all__ = [
    "INPUT_SCHEMA",
    "OUTPUT_SCHEMA",
    "InventoryError",
    "Planned",
    "describe_input",
    "plan_resources",
    "run_inventory",
]
