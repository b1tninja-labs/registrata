"""The public suffix list algorithm, the vendored file and the inventory hook."""

from __future__ import annotations

import hashlib
import json
import re
from importlib import resources
from pathlib import Path

import pytest

from registrata import registrable
from registrata.experimental.inventory import plan_resources

VECTORS = Path(__file__).parent / "psl_test_vectors.txt"
_LINE = re.compile(r"checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);")


def _vectors() -> list[tuple[str | None, str | None]]:
    found = []
    for line in VECTORS.read_text(encoding="utf-8").splitlines():
        match = _LINE.match(line)
        if match:
            found.append(
                tuple(None if g == "null" else g.strip("'") for g in match.groups())
            )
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
