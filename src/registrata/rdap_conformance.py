"""The rdapConformance rules of RFC 9083 section 4.1, as findings on a parsed response.

RFC 9083 obsoletes RFC 7483 (STD 95). Two verified errata bear on this member and both are followed:

* Erratum 7093 (section 4.1): the array's strings *identify registered specifications* used to build
  the response. The printed word "hint" does not make them optional or ignorable, so an entry that is
  not a string, and a response without the member, are reported as findings and not shrugged off.
* Erratum 7094 (section 2.1): the extension prefix and its registered identifier are meant to be one
  and the same (``lunarNIC_level_0``). Section 2.1 only says SHOULD about prefixes, so this module
  reports nothing about member names.

Errata 7985 (rejected) and 7986 (verified) concern examples that omit the member from a body that is
not a whole response: the section 6 "common response body" and the section 9 elided entity. They do
not change the rule, and a fragment is the caller's to exclude (``require_top=False``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .model import RDAP_BASE_CONFORMANCE

_MAX_DEPTH = 64


@dataclass(frozen=True)
class ConformanceFinding:
    """One departure from section 4.1: a stable ``code``, where it is, and a sentence."""

    code: str
    path: str
    message: str


def check_rdap_conformance(
    data: Any, *, require_top: bool = True
) -> list[ConformanceFinding]:
    """Findings for the ``rdapConformance`` members of a parsed RDAP response.

    Codes: ``not-an-object`` (the body is not a JSON object), ``missing`` (the topmost object has
    none; skipped with ``require_top=False``), ``not-an-array`` and ``bad-entry`` (the member is not
    an array of non-empty strings), ``nested`` (the member appears below the topmost object, which
    section 4.1 forbids: "MUST NOT appear anywhere else"), and ``no-base`` (the array omits
    ``rdap_level_0``, which signifies conformance with RFC 9083 itself; the RFC does not make this a
    MUST, so it is a note, not a failure of the body).
    """
    if not isinstance(data, dict):
        return [
            ConformanceFinding(
                "not-an-object", "$", "the response is not a JSON object"
            )
        ]
    out: list[ConformanceFinding] = []
    if "rdapConformance" not in data:
        if require_top:
            out.append(
                ConformanceFinding(
                    "missing", "$", "the topmost object has no rdapConformance member"
                )
            )
    else:
        top = data["rdapConformance"]
        if not isinstance(top, list):
            out.append(
                ConformanceFinding(
                    "not-an-array",
                    "$.rdapConformance",
                    "rdapConformance is not an array",
                )
            )
        else:
            for index, entry in enumerate(top):
                if not isinstance(entry, str) or not entry:
                    out.append(
                        ConformanceFinding(
                            "bad-entry",
                            f"$.rdapConformance[{index}]",
                            "an entry is not a non-empty string",
                        )
                    )
            if RDAP_BASE_CONFORMANCE not in top:
                out.append(
                    ConformanceFinding(
                        "no-base",
                        "$.rdapConformance",
                        f"{RDAP_BASE_CONFORMANCE} is not listed",
                    )
                )
    # Anything below the top is nested; an iterative walk with a depth bound keeps hostile
    # nesting from becoming recursion.
    stack: list[tuple[Any, str, int]] = [
        (value, f"$.{key}", 1)
        for key, value in data.items()
        if key != "rdapConformance"
    ]
    while stack:
        node, path, depth = stack.pop()
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                child = f"{path}.{key}"
                if key == "rdapConformance":
                    out.append(
                        ConformanceFinding(
                            "nested",
                            child,
                            "rdapConformance appears below the topmost object",
                        )
                    )
                else:
                    stack.append((value, child, depth + 1))
        elif isinstance(node, list):
            stack.extend((v, f"{path}[{i}]", depth + 1) for i, v in enumerate(node))
    out.sort(key=lambda f: (f.path, f.code))
    return out
