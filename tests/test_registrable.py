"""The public suffix list algorithm, the vendored file and the inventory hook."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from importlib import resources
from pathlib import Path

import pytest

from registrata import registrable
from registrata.experimental.inventory import plan_resources

VECTORS = Path(__file__).parent / "psl_test_vectors.txt"
_LINE = re.compile(r"checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);")


def _vectors() -> list[tuple[str | None, str | None]]:
    found: list[tuple[str | None, str | None]] = []
    for line in VECTORS.read_text(encoding="utf-8").splitlines():
        match = _LINE.match(line)
        if match:
            name, expected = (
                None if g == "null" else g.strip("'") for g in match.groups()
            )
            found.append((name, expected))
    return found


def test_vector_file_is_the_published_one() -> None:
    # 78 live checks in the file as read on 2026-11-13 (the file also lists 4 commented ones).
    assert len(_vectors()) == 78


@pytest.mark.parametrize(("name", "expected"), _vectors())
def test_psl_algorithm_vectors(name: str | None, expected: str | None) -> None:
    got = registrable.registrable_domain(name, include_private=True) if name else None
    assert got == expected


def test_vendored_file_matches_its_recorded_sha256_and_licence() -> None:
    data = resources.files("registrata.data")
    provenance = json.loads(
        (data / registrable.PROVENANCE_NAME).read_text(encoding="utf-8")
    )
    raw = (data / registrable.LIST_NAME).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == provenance["sha256"]
    assert len(raw) == provenance["size"]
    assert provenance["licence"] == "MPL-2.0"
    licence = (data / provenance["licence_file"]).read_bytes()
    assert hashlib.sha256(licence).hexdigest() == provenance["licence_sha256"]
    assert b"Mozilla Public License Version 2.0" in licence
    assert registrable.vendored_list().version == provenance["list_version"]


def test_a_changed_list_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    class Fake:
        def __init__(self, name: str) -> None:
            self.name = name

        def read_bytes(self) -> bytes:
            return b"com\n"

        def read_text(self, encoding: str = "utf-8") -> str:
            return json.dumps({"sha256": "0" * 64})

    class Root:
        def __truediv__(self, name: str) -> Fake:
            return Fake(name)

    registrable.vendored_list.cache_clear()
    monkeypatch.setattr(registrable.resources, "files", lambda package: Root())
    try:
        with pytest.raises(registrable.SuffixListError, match="does not match the pin"):
            registrable.vendored_list()
    finally:
        registrable.vendored_list.cache_clear()


def test_icann_only_reduction_is_what_a_registry_knows() -> None:
    # github.io is a private-section rule: a WHOIS or RDAP registry has a record for github.io only.
    assert registrable.registrable_domain("user.github.io") == "github.io"
    assert (
        registrable.registrable_domain("user.github.io", include_private=True)
        == "user.github.io"
    )
    assert registrable.public_suffix("a.b.co.uk") == "co.uk"


def test_unusable_names_have_no_registrable_domain() -> None:
    for name in ("", ".", ".com", "a..com", "com", "co.uk"):
        assert registrable.registrable_domain(name) is None


def test_trailing_dot_and_case_are_ignored_and_spelling_kept() -> None:
    assert registrable.registrable_domain("WWW.Example.COM.") == "example.com"


def test_exception_and_wildcard_rules_interact_as_published() -> None:
    suffixes = registrable.parse_suffix_list("*.ck\n!www.ck\n")
    assert registrable.registrable_domain("www.ck", suffixes=suffixes) == "www.ck"
    assert registrable.registrable_domain("a.b.ck", suffixes=suffixes) == "a.b.ck"
    assert registrable.registrable_domain("b.ck", suffixes=suffixes) is None


def test_wildcard_in_the_middle_of_a_rule_is_refused() -> None:
    with pytest.raises(registrable.SuffixListError):
        registrable.parse_suffix_list("a.*.b\n")


def test_inventory_reduces_a_host_with_the_vendored_list() -> None:
    doc = {"schema": "pkgtrust.hosts/1", "hosts": [{"host": "api.example.co.uk"}]}
    (planned,) = plan_resources(doc, reduce=registrable.reduce_host)
    assert (planned.resource, planned.reduction) == ("example.co.uk", "psl")


def test_the_inventory_cli_reduces_with_the_vendored_list_unless_told_not_to(
    tmp_path, monkeypatch
):
    """hosts.registrable-domain reaches the pkgtrust adapter: `inventory` passes the PSL reducer."""
    from registrata import cli
    from registrata.experimental import inventory as inventory_module

    path = tmp_path / "hosts.json"
    path.write_text(
        json.dumps({"schema": "pkgtrust.hosts/1", "hosts": []}), encoding="utf-8"
    )
    seen = []

    def fake_run(doc, **kwargs):
        seen.append(kwargs.get("reduce"))
        return iter(())

    monkeypatch.setattr(inventory_module, "run_inventory", fake_run)
    assert cli.main(["inventory", str(path)]) == 0
    assert cli.main(["inventory", "--no-psl", str(path)]) == 0
    assert seen == [registrable.reduce_host, None]
    assert seen[0]("api.example.co.uk") == "example.co.uk"


def _list(*rules: str) -> registrable.SuffixList:
    return registrable.parse_suffix_list(
        "\n".join(
            ["// ===BEGIN ICANN DOMAINS===", *rules, "// ===END ICANN DOMAINS==="]
        )
    )


def test_idna2008_labels_match_by_their_2008_a_label() -> None:
    """hosts.registrable-idna2008: RFC 5891 section 5.5. The sharp s and the final sigma are valid
    in IDNA 2008 and keep their own A-labels; IDNA 2003 (the standard library codec) mapped them to
    "ss" and a plain sigma, which made a rule for ``x.fass`` cover ``x.faß``."""
    sharp = "faß"
    assert registrable._a_label(sharp) == "xn--fa-hia"
    twin = _list("x.fass")
    # The 2003 twin rule does not cover the sharp s name, so the default rule "*" prevails ...
    assert registrable.public_suffix(f"y.x.{sharp}", suffixes=twin) == sharp
    assert registrable.registrable_domain(f"y.x.{sharp}", suffixes=twin) == f"x.{sharp}"
    # ... and still covers its own spelling.
    assert registrable.public_suffix("y.x.fass", suffixes=twin) == "x.fass"
    listed = _list(f"x.{sharp}")
    assert registrable.public_suffix(f"y.x.{sharp}", suffixes=listed) == f"x.{sharp}"
    assert (
        registrable.registrable_domain(f"y.x.{sharp}", suffixes=listed)
        == f"y.x.{sharp}"
    )
    assert registrable.registrable_domain("y.x.fass", suffixes=listed) == "x.fass"
    # A-label input is exact, and spelled either way it meets the same rule.
    assert (
        registrable.public_suffix("y.x.xn--fa-hia", suffixes=listed) == "x.xn--fa-hia"
    )
    final_sigma, plain_sigma = "ας", "ασ"
    sigma = _list(f"x.{plain_sigma}")
    assert (
        registrable.public_suffix(f"y.x.{final_sigma}", suffixes=sigma) == final_sigma
    )
    assert (
        registrable.public_suffix(f"y.x.{plain_sigma}", suffixes=sigma)
        == f"x.{plain_sigma}"
    )
    # The zero width non-joiner is kept where IDNA 2008 has a rule for it (Persian, after a
    # dual-joining letter); IDNA 2003 deleted it, which made the label the same as one without.
    joined = "می‌خواهم"
    stripped = joined.replace("‌", "")
    # idnawire has the Joining_Type table only for Unicode 16.0.0 and refuses the label on an
    # interpreter with another version (its ROADMAP row idna.ucd.joining), so 3.12 and 3.13 get None.
    if unicodedata.unidata_version == "16.0.0":
        assert registrable._a_label(joined) is not None
    else:
        assert registrable._a_label(joined) is None
    assert registrable._a_label(joined) != registrable._a_label(stripped)
    # After a virama the rule needs no table, so every supported interpreter keeps the joiner.
    virama = "\u0915\u094d\u200c\u0937"
    assert registrable._a_label(virama) is not None
    assert registrable._a_label(virama) != registrable._a_label(
        virama.replace("\u200c", "")
    )
    assert joined.encode("idna") == stripped.encode(
        "idna"
    )  # the 2003 codec cannot tell them apart


def test_idna2008_conversion_lowercases_and_composes_but_refuses_what_it_cannot_convert() -> (
    None
):
    """Lower case and NFC are the preprocessing a lookup gets; a code point IDNA 2008 disallows (here
    a full-width letter, which only a compatibility mapping would fix) makes the name unusable."""
    listed = _list("bä")
    assert registrable._a_label("BÄ") == registrable._a_label("bä")
    assert registrable.public_suffix("x.BÄ", suffixes=listed) == "bä"
    assert registrable.registrable_domain("x.ａ.example") is None
    assert registrable.registrable_domain("x.。.example") is None
    # A fake A-label is passed through as written (input already in A-label form is exact).
    assert registrable._a_label("xn--a") == "xn--a"


def test_the_vendored_list_converts_every_unicode_rule_the_same_under_idna2008() -> (
    None
):
    """The 493 non-ASCII rule labels of the 2026-11-12 list convert without error and to the same
    A-label the IDNA 2003 codec gave, so moving to IDNA 2008 changed no rule of this list."""
    text = (
        resources.files(registrable.DATA_PACKAGE)
        .joinpath(registrable.LIST_NAME)
        .read_text(encoding="utf-8")
    )
    checked = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        for label in stripped.split()[0].lstrip("!").split("."):
            if label.isascii():
                continue
            assert registrable._a_label(label) == label.lower().encode("idna").decode()
            checked += 1
    assert checked == 493
