"""RDAP object tagging (RFC 8521): split a tagged handle and pick the base URL from the tag registry.

RFC 8521 is BCP 221 and updates RFC 7484. Two verified errata change how it is read, and both are
followed here:

* Erratum 5896 (section 3): the tag registry is *based on* the RFC 7484 structure, not identical to
  it. Each service carries a contact email in the first position and the tag list in the second,
  where RFC 7484 puts entry strings.
* Erratum 6310 (section 4): the rdapConformance value is ``rdap_objectTag``, which is what IANA
  registered (section 5.2), and not the ``rdap_objectTag_level_0`` the RFC's text and Figure 4 print.
  A response carrying only the printed spelling is not treated as tagged.

Pure functions: the registry arrives as parsed JSON from the caller.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from .model import _as_list

#: The value IANA registered (section 5.2), per erratum 6310.
OBJECT_TAG_CONFORMANCE = "rdap_objectTag"
#: The spelling printed in section 4 of the RFC, which erratum 6310 corrects.
OBJECT_TAG_CONFORMANCE_AS_PRINTED = "rdap_objectTag_level_0"

# Section 3: "Alphanumeric service provider identifiers conform to the suffix portion (\w{1,8}) of
# the roidType syntax of RFC 5730 section 4.2". The registry says "alphanumeric", so ASCII letters
# and digits are taken, not the wider XML Schema \w.
_TAG = re.compile(r"[A-Za-z0-9]{1,8}")


def split_tagged_handle(handle: str) -> tuple[str, str] | None:
    """``(handle, tag)`` for ``XXXX-ARIN``, else ``None`` (section 2).

    The tag follows the *last* hyphen-minus, since handles may contain hyphens. A suffix that is not
    1 to 8 alphanumerics, or an empty handle part, is not a tag.
    """
    head, hyphen, tag = handle.rpartition("-")
    if not hyphen or not head or _TAG.fullmatch(tag) is None:
        return None
    return head, tag


def advertises_object_tags(data: Any) -> bool:
    """True when a response lists ``rdap_objectTag`` in rdapConformance (section 4, erratum 6310)."""
    if not isinstance(data, dict):
        return False
    return OBJECT_TAG_CONFORMANCE in {
        str(t) for t in _as_list(data.get("rdapConformance"))
    }


def tag_registry_services(registry: Any) -> dict[str, list[str]]:
    """Tag (upper-cased) to base URLs, from the parsed JSON of the object-tag registry (section 3).

    Each service is ``[[contact emails], [tags], [base URLs]]``. A malformed service is skipped,
    and a tag listed twice keeps its first service.
    """
    out: dict[str, list[str]] = {}
    services = registry.get("services") if isinstance(registry, dict) else None
    for service in _as_list(services):
        if not (isinstance(service, list) and len(service) == 3):
            continue
        _contacts, tags, urls = service
        bases = [u for u in _as_list(urls) if isinstance(u, str) and u]
        for tag in _as_list(tags):
            if isinstance(tag, str) and _TAG.fullmatch(tag) and bases:
                out.setdefault(tag.upper(), list(bases))
    return out


def base_urls_for_handle(handle: str, registry: Any) -> list[str]:
    """Base URLs for a tagged entity handle, https first, or ``[]`` for an untagged handle or an
    unregistered tag. The https-first order is this library's choice, as for the other bootstraps.
    """
    split = split_tagged_handle(handle)
    if split is None:
        return []
    urls = tag_registry_services(registry).get(split[1].upper(), [])
    return sorted(urls, key=lambda u: not u.lower().startswith("https://"))


def entity_url(base: str, handle: str) -> str:
    """The query URL for ``handle`` under ``base``: ``https://example.com/rdap/entity/XXXX-YYYY``."""
    return base.rstrip("/") + "/entity/" + quote(handle, safe="")
