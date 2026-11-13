# IANA fixtures

`special-use-domain-names.xml` is the IANA "Special-Use Domain Names" registry
(`https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xml`), fetched
2026-11-13 with the primarysource `iana` importer (`primarysource iana import special-use-domain-names`, one
request). The registry says it was last updated 2026-05-22. Size 5304 bytes, sha256
`2659dec6fdb0377ba1f12d7418eb34e38b312e5f739574aeb868e00e1bcdf1e4`.

IANA dedicates the protocol registries to the public domain (CC0 1.0); primarysource `docs/iana.md` has the
terms. `tests/test_special_names.py::test_list_matches_the_dated_iana_snapshot` reads this file. A refresh is a
deliberate edit: fetch again, update the date and hash here, and let that test say what moved.
