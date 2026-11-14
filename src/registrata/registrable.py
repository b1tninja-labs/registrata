"""Registrable domain and public suffix, from the vendored public suffix list.

The list is not an RFC. The algorithm is the one published at https://publicsuffix.org/list/
(read 2026-11-13): collect every rule that matches the rightmost labels of the name, where ``*``
in a rule matches any one label; with no match the prevailing rule is ``*``; an exception rule
(``!`` prefix) beats every other, else the rule with the most labels wins; an exception rule
loses its leftmost label; the public suffix is the labels the prevailing rule covers and the
registrable domain is that suffix plus one more label.

Labels are matched as A-labels (RFC 5890 section 2.3.2.1), converted by ``idnawire`` under IDNA
2008 (RFC 5891 section 5.5), so the sharp s, final sigma, ZWJ and ZWNJ keep their 2008 forms
(row ``hosts.registrable-idna2008``). The Unicode version of that check is the interpreter's, so
a label with a newer code point is unusable and gives None. Input already in A-label form is
exact.

The list has two sections. A registry (WHOIS or RDAP) knows names registered under an ICANN
suffix, so ``include_private`` defaults to False: the registrable domain of
``user.github.io`` for a registry query is ``github.io``. Browsers and cookie jars want the
private section too, and the PSL project's own test vectors assume it, so pass
``include_private=True`` for those.

The file is never fetched at runtime and its sha256 is checked against the pin in
``data/public_suffix_list.provenance.json`` before it is trusted. The list is MPL-2.0
(``data/LICENSE-MPL-2.0.txt``); the code around it is this package's own licence.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

import idnawire

DATA_PACKAGE = "registrata.data"
LIST_NAME = "public_suffix_list.dat"
PROVENANCE_NAME = "public_suffix_list.provenance.json"

_ICANN, _PRIVATE = 1, 2
_BEGIN = {
    "// ===BEGIN ICANN DOMAINS===": _ICANN,
    "// ===BEGIN PRIVATE DOMAINS===": _PRIVATE,
}
_END = {"// ===END ICANN DOMAINS===", "// ===END PRIVATE DOMAINS==="}


class SuffixListError(ValueError):
    """The vendored list is missing, altered or unreadable."""


def _a_label(label: str) -> str | None:
    """The lower-case A-label of one label, or None when it cannot be one.

    A label with a non-ASCII character is a U-label and goes through ``idnawire`` (IDNA 2008,
    RFC 5891 section 5.5). Lower case and NFC are the only mapping applied first, the part of RFC
    5891 section 5.2's preprocessing a lookup of a hand-typed name needs; anything else that IDNA
    2008 refuses (an uppercase-only letter, a disallowed code point, a code point newer than the
    interpreter's Unicode, a failed contextual rule) is unusable. An ASCII label is returned as
    written, lower-cased, and not validated: input already in A-label form is exact.
    """
    if not label:
        return None
    lowered = label.lower()
    if lowered.isascii():
        return lowered
    try:
        return idnawire.to_a_label(
            unicodedata.normalize("NFC", lowered), idnawire.Mode.LOOKUP
        )
    except idnawire.IdnaError:
        return None


@dataclass(frozen=True)
class SuffixList:
    """Parsed rules. Keys are A-label tuples, rightmost label first; ``*`` stays a label.

    Values are a bit mask of the sections that carry the rule: 1 ICANN, 2 private.
    """

    version: str
    rules: dict[tuple[str, ...], int]
    exceptions: dict[tuple[str, ...], int]

    def suffix_length(self, labels: tuple[str, ...], *, include_private: bool) -> int:
        """How many rightmost labels of ``labels`` (A-labels, rightmost first) are the suffix."""
        allowed = _ICANN | _PRIVATE if include_private else _ICANN
        best = 1  # the default rule "*"
        for count in range(1, len(labels) + 1):
            head = labels[:count]
            if self.exceptions.get(head, 0) & allowed:
                return count - 1  # the exception rule beats every other rule
            if self.rules.get(head, 0) & allowed:
                best = max(best, count)
            if self.rules.get((*head[:-1], "*"), 0) & allowed:
                best = max(best, count)
        return best


def parse_suffix_list(text: str) -> SuffixList:
    """Parse the list. A rule ends at the first whitespace; ``//`` starts a comment line."""
    rules: dict[tuple[str, ...], int] = {}
    exceptions: dict[tuple[str, ...], int] = {}
    version = ""
    section = 0
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("// VERSION:"):
            version = line.split(":", 1)[1].strip()
        if line in _BEGIN:
            section = _BEGIN[line]
        elif line in _END:
            section = 0
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0]
        target = rules
        if rule.startswith("!"):
            target, rule = exceptions, rule[1:]
        labels: list[str] = []
        for label in rule.split("."):
            a_label = "*" if label == "*" else _a_label(label)
            if a_label is None:
                raise SuffixListError(f"unusable label in rule {raw!r}")
            labels.append(a_label)
        key = tuple(reversed(labels))
        if "*" in key[:-1] or (target is exceptions and "*" in key):
            raise SuffixListError(f"a wildcard is the leftmost label only: {raw!r}")
        target[key] = target.get(key, 0) | (section or _ICANN)
    return SuffixList(version, rules, exceptions)


@lru_cache(maxsize=1)
def vendored_list() -> SuffixList:
    """The list shipped in ``registrata/data``, checked against its recorded sha256."""
    data = resources.files(DATA_PACKAGE)
    try:
        raw = (data / LIST_NAME).read_bytes()
        pin = json.loads((data / PROVENANCE_NAME).read_text(encoding="utf-8"))["sha256"]
    except (OSError, KeyError, ValueError) as exc:
        raise SuffixListError(
            f"the vendored public suffix list is unreadable: {exc}"
        ) from exc
    actual = hashlib.sha256(raw).hexdigest()
    if actual != pin:
        raise SuffixListError(
            f"public suffix list sha256 {actual} does not match the pin {pin}"
        )
    return parse_suffix_list(raw.decode("utf-8"))


def _split(name: str) -> tuple[list[str], tuple[str, ...]] | None:
    """Labels as written (lower case) and their A-labels rightmost first; None when unusable."""
    if not name or name.startswith("."):
        return None
    labels = name[:-1].split(".") if name.endswith(".") else name.split(".")
    shown: list[str] = []
    matched: list[str] = []
    for label in labels:
        a_label = _a_label(label)
        if a_label is None:
            return None
        shown.append(label.lower())
        matched.append(a_label)
    return shown, tuple(reversed(matched))


def _length(
    name: str, include_private: bool, suffixes: SuffixList | None
) -> tuple[list[str], int]:
    split = _split(name)
    if split is None:
        return [], 0
    shown, reversed_labels = split
    table = suffixes or vendored_list()
    return shown, table.suffix_length(reversed_labels, include_private=include_private)


def public_suffix(
    name: str, *, include_private: bool = False, suffixes: SuffixList | None = None
) -> str | None:
    """The public suffix of ``name`` as the caller spelled it, or None for an unusable name."""
    shown, length = _length(name, include_private, suffixes)
    return ".".join(shown[len(shown) - length :]) if length else None


def registrable_domain(
    name: str, *, include_private: bool = False, suffixes: SuffixList | None = None
) -> str | None:
    """The public suffix plus one label, or None when ``name`` is itself a public suffix.

    The result keeps the spelling of the input (a Unicode name stays Unicode, an A-label stays
    one) in lower case, which is what the PSL project's test vectors expect.
    """
    shown, length = _length(name, include_private, suffixes)
    if not shown or len(shown) <= length:
        return None
    return ".".join(shown[len(shown) - length - 1 :])


def reduce_host(host: str) -> str | None:
    """``registrable_domain`` over the ICANN section only: the inventory's ``reduce`` hook."""
    return registrable_domain(host)
