"""RDAP result sorting and paging (RFC 8977): the three query parameters, the two metadata members,
and a check of the order a server returned.

Everything here is a pure function on strings and parsed JSON. Nothing asks a server anything, so a
client that wants a search followed page by page calls :func:`search_query` to build each request,
:func:`normalize_paging_metadata` to read the answer and :func:`next_cursor` to find the next page.

RFC 8977 has no errata (publisher record read through rfclib's mirror on 2026-11-13) and is not
obsoleted. Section numbers below are the RFC's own.

Two readings the RFC leaves open are fixed here, and the tests name them:

* ABNF quoted strings are case-insensitive (RFC 5234 section 2.3), so ``count=TRUE`` and
  ``sort=name:D`` are accepted, and the direction is normalised to lower case.
* Section 2.3 says strings sort "lexicographically" and gives no collation. A client checking an
  order uses code point order, which is the only choice that needs no locale data.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .model import _as_list, _clean, _normalize_rdap_links

#: Section 2.1.1: the literals a response using each metadata member MUST carry in rdapConformance.
SORTING_CONFORMANCE = "sorting"
PAGING_CONFORMANCE = "paging"

_TRUE_VALUES = frozenset({"true", "yes", "1"})
_FALSE_VALUES = frozenset({"false", "no", "0"})
_PROPERTY_REF = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_CURSOR = re.compile(r"[A-Za-z0-9/=_-]+")

#: Section 2.3.1: the object-common sorting properties, each the "eventDate" of the event whose
#: "eventAction" is given. The mapping is the one the section's JSONPath list spells out.
COMMON_SORT_EVENTS: dict[str, str] = {
    "registrationDate": "registration",
    "reregistrationDate": "reregistration",
    "lastChangedDate": "last changed",
    "expirationDate": "expiration",
    "deletionDate": "deletion",
    "reinstantiationDate": "reinstantiation",
    "transferDate": "transfer",
    "lockedDate": "locked",
    "unlockedDate": "unlocked",
}

#: Section 2.3.1 Table 1, by RFC 9082 search path segment.
OBJECT_SORT_PROPERTIES: dict[str, tuple[str, ...]] = {
    "domains": ("name",),
    "nameservers": ("name", "ipv4", "ipv6"),
    "entities": (
        "handle",
        "fn",
        "org",
        "voice",
        "email",
        "country",
        "cc",
        "city",
    ),
}

#: The member of a search response that holds the objects, by search path segment (RFC 9083
#: section 8).
RESULT_MEMBERS: dict[str, str] = {
    "domains": "domainSearchResults",
    "nameservers": "nameserverSearchResults",
    "entities": "entitySearchResults",
}


@dataclass(frozen=True)
class SortItem:
    """One ``sortItem`` of the ``sort`` parameter (section 2.3)."""

    property: str
    descending: bool = False

    def __str__(self) -> str:
        return f"{self.property}:d" if self.descending else self.property


def parse_count(value: str) -> bool:
    """The boolean a ``count`` parameter value stands for (section 2.2: true, yes, 1, false, no, 0)."""
    text = value.lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    raise ValueError(
        f"invalid count value {value!r}: expected true, yes, 1, false, no or 0"
    )


def parse_sort(value: str) -> tuple[SortItem, ...]:
    """Parse the value of a ``sort`` parameter: ``sortItem *( "," sortItem )`` (section 2.3).

    An item without a direction is ascending. The property reference is the ABNF's
    ``ALPHA *( ALPHA / DIGIT / "_" )``, ASCII only.
    """
    items: list[SortItem] = []
    for part in value.split(","):
        name, colon, direction = part.partition(":")
        if _PROPERTY_REF.fullmatch(name) is None:
            raise ValueError(f"invalid sort property {name!r} in {value!r}")
        if colon and direction.lower() not in {"a", "d"}:
            raise ValueError(f"invalid sort direction {direction!r} in {value!r}")
        items.append(SortItem(name, direction.lower() == "d"))
    return tuple(items)


def format_sort(items: tuple[SortItem, ...] | list[SortItem]) -> str:
    """The value of a ``sort`` parameter for ``items``; the inverse of :func:`parse_sort`."""
    if not items:
        raise ValueError("a sort parameter needs at least one item")
    for item in items:
        if _PROPERTY_REF.fullmatch(item.property) is None:
            raise ValueError(f"invalid sort property {item.property!r}")
    return ",".join(str(item) for item in items)


def validate_cursor(value: str) -> str:
    """``value`` unchanged if it is a legal ``cursor`` value, else ``ValueError`` (section 2.4).

    The ABNF is ``1*( ALPHA / DIGIT / "/" / "=" / "-" / "_" )``. A cursor is opaque: the client
    sends back what the server gave it and never builds one.
    """
    if _CURSOR.fullmatch(value) is None:
        raise ValueError(f"invalid cursor {value!r}")
    return value


def unsupported_sort_properties(kind: str, items: tuple[SortItem, ...]) -> list[str]:
    """Properties in ``items`` that RFC 8977 Table 1 does not define for the search ``kind``.

    A server MAY implement any subset of the defined ones and MAY refuse the rest with a 400
    (section 3), so a name outside the table is not an error here, only a warning for the caller.
    A server MUST NOT use a defined name with another meaning, but it may define its own.
    """
    known = OBJECT_SORT_PROPERTIES.get(kind)
    if known is None:
        raise ValueError(f"unknown RDAP search path {kind!r}")
    return [
        i.property
        for i in items
        if i.property not in known and i.property not in COMMON_SORT_EVENTS
    ]


def search_query(
    path: str,
    *,
    count: bool | None = None,
    sort: tuple[SortItem, ...] | list[SortItem] | str | None = None,
    cursor: str | None = None,
) -> str:
    """``path`` (a search path with its one search parameter) with the section 2 parameters added.

    ``count`` is written ``true`` or ``false``; ``sort`` is a parsed list or a string that is
    parsed and normalised; ``cursor`` is checked against the ABNF. A parameter already on the path
    is refused rather than sent twice.
    """
    existing = {k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)}
    extra: list[str] = []
    if count is not None:
        extra.append("count=" + ("true" if count else "false"))
    if sort is not None:
        items = parse_sort(sort) if isinstance(sort, str) else tuple(sort)
        extra.append("sort=" + format_sort(items))
    if cursor is not None:
        extra.append("cursor=" + validate_cursor(cursor))
    for pair in extra:
        name = pair.split("=", 1)[0]
        if name in existing:
            raise ValueError(f"the path already carries a {name} parameter")
    if not extra:
        return path
    return path + ("&" if "?" in path else "?") + "&".join(extra)


def _non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def normalize_sorting_metadata(value: Any) -> dict[str, Any] | None:
    """Read a ``sorting_metadata`` member (section 2.1); ``None`` when it is not an object.

    ``findings`` lists what the RFC makes mandatory and the member lacks: at least one of
    ``currentSort`` and ``availableSorts``; ``property`` and ``default`` in every available sort;
    one default at most (section 2.1: a server "MUST define only one default sorting property for
    each object class", and a search response holds one class).
    """
    if not isinstance(value, dict):
        return None
    findings: list[str] = []
    current = _clean(value.get("currentSort"))
    available: list[dict[str, Any]] = []
    raw_available = value.get("availableSorts")
    for entry in _as_list(raw_available):
        if not isinstance(entry, dict):
            findings.append("an availableSorts entry is not an object")
            continue
        name = _clean(entry.get("property"))
        default = entry.get("default")
        if name is None:
            findings.append("an availableSorts entry has no property")
        if not isinstance(default, bool):
            findings.append(f"availableSorts {name or '?'} has no boolean default")
        available.append(
            {
                "property": name,
                "default": default if isinstance(default, bool) else None,
                "json_path": _clean(entry.get("jsonPath")),
                "links": _normalize_rdap_links(
                    entry.get("links"), scope=f"sorting:{name or 'sort'}"
                ),
            }
        )
    if current is None and raw_available is None:
        findings.append("neither currentSort nor availableSorts is present")
    if sum(1 for a in available if a["default"]) > 1:
        findings.append("more than one availableSorts entry is the default")
    return {
        "current_sort": current,
        "current_items": _safe_parse_sort(current),
        "available_sorts": available,
        "default_property": next(
            (a["property"] for a in available if a["default"]), None
        ),
        "findings": findings,
    }


def _safe_parse_sort(value: str | None) -> tuple[SortItem, ...]:
    if value is None:
        return ()
    try:
        return parse_sort(value)
    except ValueError:
        return ()


def normalize_paging_metadata(
    value: Any,
    *,
    count_requested: bool | None = None,
    result_count: int | None = None,
) -> dict[str, Any] | None:
    """Read a ``paging_metadata`` member (section 2.1); ``None`` when it is not an object.

    Two of its rules are conditional and are checked when the caller supplies what they depend on.
    ``totalCount`` MUST be present if and only if the query asked for ``count``
    (``count_requested``). ``pageSize`` and ``pageNumber`` MUST be present if and only if the total
    exceeds the page size, and the page size is the length of the results array (``result_count``).
    """
    if not isinstance(value, dict):
        return None
    findings: list[str] = []
    total = _non_negative_int(value.get("totalCount"))
    size = _non_negative_int(value.get("pageSize"))
    number = _non_negative_int(value.get("pageNumber"))
    for member, parsed in (
        ("totalCount", total),
        ("pageSize", size),
        ("pageNumber", number),
    ):
        if member in value and parsed is None:
            findings.append(f"{member} is not a non-negative number")
    if count_requested is not None:
        if count_requested and total is None:
            findings.append("count was requested and totalCount is missing")
        if not count_requested and "totalCount" in value:
            findings.append("count was not requested and totalCount is present")
    if result_count is not None and total is not None:
        overflow = total > result_count
        if overflow and (size is None or number is None):
            findings.append(
                "the total exceeds the page and pageSize or pageNumber is missing"
            )
        if not overflow and (size is not None or number is not None):
            findings.append(
                "the total fits the page and pageSize or pageNumber is present"
            )
    links = _normalize_rdap_links(value.get("links"), scope="paging")
    next_href = next(
        (
            link.get("href")
            for link in links
            if str(link.get("rel") or "").lower() == "next"
        ),
        None,
    )
    return {
        "total_count": total,
        "page_size": size,
        "page_number": number,
        "links": links,
        "next_href": next_href,
        "findings": findings,
    }


def next_cursor(href: str | None) -> str | None:
    """The ``cursor`` value of a next-page link, or ``None`` when it has none or it is malformed.

    The link is the server's, and section 2.4.1 has the client follow it; this reads the cursor out
    of it for a caller that builds the next request itself.
    """
    if not href:
        return None
    for name, val in parse_qsl(urlsplit(href).query, keep_blank_values=True):
        if name == "cursor":
            try:
                return validate_cursor(val)
            except ValueError:
                return None
    return None


def check_response(
    data: Any,
    *,
    count_requested: bool | None = None,
) -> list[str]:
    """Every rule of sections 2.1 and 2.1.1 that a search response breaks, as short sentences.

    Servers returning ``paging_metadata`` MUST list ``paging`` in ``rdapConformance``, and servers
    returning ``sorting_metadata`` MUST list ``sorting``. The metadata findings of
    :func:`normalize_sorting_metadata` and :func:`normalize_paging_metadata` are included.
    """
    if not isinstance(data, dict):
        return ["the response is not an object"]
    conformance = {str(t) for t in _as_list(data.get("rdapConformance"))}
    out: list[str] = []
    result_count = next(
        (
            len(data[m])
            for m in RESULT_MEMBERS.values()
            if isinstance(data.get(m), list)
        ),
        None,
    )
    if "paging_metadata" in data:
        if PAGING_CONFORMANCE not in conformance:
            out.append(
                'paging_metadata is present and "paging" is not in rdapConformance'
            )
        paging = normalize_paging_metadata(
            data["paging_metadata"],
            count_requested=count_requested,
            result_count=result_count,
        )
        out.extend(
            paging["findings"] if paging else ["paging_metadata is not an object"]
        )
    if "sorting_metadata" in data:
        if SORTING_CONFORMANCE not in conformance:
            out.append(
                'sorting_metadata is present and "sorting" is not in rdapConformance'
            )
        sorting = normalize_sorting_metadata(data["sorting_metadata"])
        out.extend(
            sorting["findings"] if sorting else ["sorting_metadata is not an object"]
        )
    return out


def _event_date(obj: dict[str, Any], action: str) -> datetime | None:
    """The most recent event of ``action`` (section 2.3.1: "sorting MUST be applied to the most
    recent event")."""
    best: datetime | None = None
    for event in _as_list(obj.get("events")):
        if not isinstance(event, dict) or event.get("eventAction") != action:
            continue
        try:
            when = datetime.fromisoformat(str(event.get("eventDate")))
        except ValueError:
            continue
        if when.tzinfo is None:
            continue
        if best is None or when > best:
            best = when
    return best


def _vcard_value(obj: dict[str, Any], name: str, *, voice: bool = False) -> Any:
    """The jCard value to sort on: the property with ``pref`` "1", else the first (section 2.3.1)."""
    card = obj.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return None
    found: list[list[Any]] = []
    for prop in card[1]:
        if not (isinstance(prop, list) and len(prop) >= 4 and prop[0] == name):
            continue
        params = prop[1] if isinstance(prop[1], dict) else {}
        if voice:
            kinds = _as_list(params.get("type"))
            if "voice" not in kinds:
                continue
        found.append(prop)
    if not found:
        return None
    preferred = [
        p for p in found if isinstance(p[1], dict) and str(p[1].get("pref")) == "1"
    ]
    return (preferred or found)[0]


def sort_value(kind: str, prop: str, obj: Any) -> Any:
    """The value an object is ordered by for sorting property ``prop`` (Table 1), or ``None``.

    Dates are aware ``datetime`` values, addresses are integers, everything else is a string.
    ``None`` means the object has no such value, which the RFC does not place.
    """
    if not isinstance(obj, dict):
        return None
    if prop in COMMON_SORT_EVENTS:
        return _event_date(obj, COMMON_SORT_EVENTS[prop])
    if prop == "name" and kind in ("domains", "nameservers"):
        # Section 2.3.1: unicodeName and ldhName are one value, and the Unicode form wins.
        return _clean(obj.get("unicodeName")) or _clean(obj.get("ldhName"))
    if kind == "nameservers" and prop in ("ipv4", "ipv6"):
        addresses = obj.get("ipAddresses")
        first = (
            _as_list(addresses.get("v4" if prop == "ipv4" else "v6"))
            if isinstance(addresses, dict)
            else []
        )
        if not first:
            return None
        try:
            return int(ipaddress.ip_address(str(first[0])))
        except ValueError:
            return None
    if kind == "entities":
        if prop == "handle":
            return _clean(obj.get("handle"))
        card_name = {"fn": "fn", "org": "org", "voice": "tel", "email": "email"}.get(
            prop
        )
        if card_name is not None:
            entry = _vcard_value(obj, card_name, voice=prop == "voice")
            if entry is None:
                return None
            value = entry[3]
            if isinstance(value, list):
                value = value[0] if value else None
            return _clean(value)
        if prop in ("country", "cc", "city"):
            entry = _vcard_value(obj, "adr")
            if entry is None:
                return None
            if prop == "cc":
                params = entry[1] if isinstance(entry[1], dict) else {}
                return _clean(params.get("cc"))
            parts = entry[3] if isinstance(entry[3], list) else []
            index = 6 if prop == "country" else 3
            return _clean(parts[index]) if len(parts) > index else None
    return None


def first_misordered(
    kind: str,
    items: tuple[SortItem, ...],
    results: list[Any],
) -> int | None:
    """Index of the first object that sorts before its predecessor, or ``None`` if the order holds.

    Objects with no value for a property are skipped for that property: the RFC does not say where
    they go. A property whose value differs in type between two objects is not compared.
    """
    # Walk the results once; compare each object to the last one that had every value it needs.
    last: list[Any] | None = None
    for index, obj in enumerate(results):
        values = [sort_value(kind, item.property, obj) for item in items]
        if any(v is None for v in values):
            continue
        if last is not None:
            for item, was, now in zip(items, last, values):
                try:
                    if was == now:
                        continue
                    out_of_order = was < now if item.descending else was > now
                except TypeError:
                    break
                if out_of_order:
                    return index
                break
        last = values
    return None
