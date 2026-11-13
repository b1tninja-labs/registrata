"""The EPP to RDAP status mapping of RFC 8056 section 2.

A WHOIS answer carries EPP statuses (``clientTransferProhibited``, often followed by an
``https://icann.org/epp#...`` URL); an RDAP answer carries the values of the IANA "RDAP JSON Values"
registry (``client transfer prohibited``). They name the same states, and RFC 8056 fixes the
correspondence: the 24 EPP statuses of RFC 5731, RFC 5732, RFC 5733 and RFC 3915, each mapped to one RDAP
value. Section 2 paragraph 4 gives the rule for the 17 values that had no RDAP equivalent before the RFC: the
RDAP value is the EPP camelCase name in lower case with a space at each word boundary. The seven that already
had one (``inactive``, ``linked``, ``ok``, the four ``pending`` statuses) are listed in paragraph 2.

The tables here are the section 2 paragraph 21 list ("the resulting mapping after registering the new RDAP
statuses"), checked against the RFC text in ``tests/test_model.py``. Statuses a registry invents outside the
list are never guessed at: :func:`rdap_status` returns ``None`` for them and the record keeps the raw text.
"""

from __future__ import annotations

import re

__all__ = ["EPP_TO_RDAP", "RDAP_TO_EPP", "epp_status", "rdap_status"]

#: RFC 8056 section 2 paragraph 21, in the order printed there.
EPP_TO_RDAP: dict[str, str] = {
    "addPeriod": "add period",
    "autoRenewPeriod": "auto renew period",
    "clientDeleteProhibited": "client delete prohibited",
    "clientHold": "client hold",
    "clientRenewProhibited": "client renew prohibited",
    "clientTransferProhibited": "client transfer prohibited",
    "clientUpdateProhibited": "client update prohibited",
    "inactive": "inactive",
    "linked": "associated",
    "ok": "active",
    "pendingCreate": "pending create",
    "pendingDelete": "pending delete",
    "pendingRenew": "pending renew",
    "pendingRestore": "pending restore",
    "pendingTransfer": "pending transfer",
    "pendingUpdate": "pending update",
    "redemptionPeriod": "redemption period",
    "renewPeriod": "renew period",
    "serverDeleteProhibited": "server delete prohibited",
    "serverRenewProhibited": "server renew prohibited",
    "serverTransferProhibited": "server transfer prohibited",
    "serverUpdateProhibited": "server update prohibited",
    "serverHold": "server hold",
    "transferPeriod": "transfer period",
}

RDAP_TO_EPP: dict[str, str] = {rdap: epp for epp, rdap in EPP_TO_RDAP.items()}

_EPP_FOLDED = {epp.lower(): epp for epp in EPP_TO_RDAP}
_SPACES = re.compile(r"[\s_-]+")


def epp_status(value: str) -> str | None:
    """The EPP status name behind ``value``, or ``None`` if it is neither form of a mapped status.

    Accepts an EPP name in any case (``CLIENTHOLD``), an EPP name followed by text, the WHOIS
    convention ``clientHold https://icann.org/epp#clientHold``, and an RDAP value.
    """
    text = value.strip()
    if not text:
        return None
    first = text.split(None, 1)[0]
    found = _EPP_FOLDED.get(first.lower())
    if found is not None and (first == text or "://" in text):
        return found
    return RDAP_TO_EPP.get(_SPACES.sub(" ", text.lower()))


def rdap_status(value: str) -> str | None:
    """The RDAP JSON Values entry for ``value`` (RFC 8056 section 2), or ``None`` when unmapped."""
    epp = epp_status(value)
    return EPP_TO_RDAP[epp] if epp is not None else None
