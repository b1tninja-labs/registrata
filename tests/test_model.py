from registrata.model import from_rdap, from_rwhois_object, from_whois_fields
from registrata.records import ObjectRecord


def test_from_rdap_extracts_contacts_registrar_and_events():
    record = from_rdap(
        {
            "objectClassName": "domain",
            "ldhName": "example.com",
            "handle": "dom-1",
            "status": ["client transfer prohibited"],
            "port43": "whois.example.com",
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
            ],
            "secureDNS": {"delegationSigned": True},
            "entities": [
                {
                    "handle": "reg-1",
                    "roles": ["registrar"],
                    "publicIds": [{"type": "IANA Registrar ID", "identifier": "1234"}],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", "Example Registrar"],
                        ],
                    ],
                },
                {
                    "handle": "contact-1",
                    "roles": ["registrant"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["fn", {}, "text", "Jane Doe"],
                            ["email", {}, "text", "jane@example.com"],
                            ["tel", {"type": "voice"}, "uri", "tel:+1.5551212"],
                        ],
                    ],
                },
            ],
        }
    )
    assert record.kind == "domain"
    assert record.identifier == "example.com"
    assert record.statuses == ["client transfer prohibited"]
    assert record.events[0]["action"] == "registration"
    assert record.events[0]["eventAction"] == "registration"
    assert record.events[0]["date"].endswith("+00:00")
    assert record.registrar["name"] == "Example Registrar"
    assert record.registrar["iana_id"] == "1234"
    registrant = next(
        contact for contact in record.contacts if "registrant" in contact["roles"]
    )
    assert registrant["name"] == "Jane Doe"
    assert registrant["emails"] == ["jane@example.com"]
    assert registrant["phones"] == ["tel:+1.5551212"]


def test_from_whois_fields_normalizes_common_domain_record():
    record = from_whois_fields(
        {
            "Domain Name": ["EXAMPLE.COM"],
            "Registrar": ["Example Registrar, Inc."],
            "Registrar IANA ID": ["1234"],
            "Registrar WHOIS Server": ["whois.example.com"],
            "Domain Status": ["clientTransferProhibited updateProhibited"],
            "Name Server": ["NS1.EXAMPLE.COM", "NS2.EXAMPLE.COM"],
            "Registry Expiry Date": ["2030-01-01T00:00:00Z"],
            "Updated Date": ["2024-01-01T00:00:00Z"],
            "Creation Date": ["2020-01-01T00:00:00Z"],
            "DNSSEC": ["signed"],
            "Abuse Contact Email": ["abuse@example.com"],
            "Abuse Contact Phone": ["+1.5551212"],
        },
        resource="example.com",
        kind="domain",
    )
    assert record.kind == "domain"
    assert record.identifier == "EXAMPLE.COM"
    assert record.statuses == ["clientTransferProhibited", "updateProhibited"]
    assert record.nameservers == ["ns1.example.com", "ns2.example.com"]
    assert record.registrar["iana_id"] == "1234"
    assert record.port43 == "whois.example.com"
    assert record.dnssec["signed"] is True
    assert [event["action"] for event in record.events] == [
        "registration",
        "expiration",
        "last changed",
    ]
    abuse = next(contact for contact in record.contacts if "abuse" in contact["roles"])
    assert abuse["emails"] == ["abuse@example.com"]


def test_from_rwhois_object_normalizes_ids_and_contacts():
    obj = ObjectRecord("domain")
    obj.add("Class-Name", "domain")
    obj.add("ID", "dom-1.example.com")
    obj.add("Updated", "19970107201111000")
    obj.add("Admin-Contact", "adm-1.example.com")
    obj.add("Tech-Contact", "tech-1.example.com")
    obj.add("Server", "hst-1.example.com", type="I")
    record = from_rwhois_object(obj)
    assert record.kind == "domain"
    assert record.identifier == "dom-1.example.com"
    assert record.nameservers == ["hst-1.example.com"]
    roles = {role for contact in record.contacts for role in contact["roles"]}
    assert roles == {"administrative", "technical"}


# --- RFC 8056 section 2: the EPP to RDAP status mapping ---

# Section 2 paragraph 2: the eight statuses that already had an RDAP value before the RFC.
_RFC8056_PRE_EXISTING = {
    "inactive": "inactive",
    "linked": "associated",
    "ok": "active",
    "pendingCreate": "pending create",
    "pendingDelete": "pending delete",
    "pendingRenew": "pending renew",
    "pendingTransfer": "pending transfer",
    "pendingUpdate": "pending update",
}
# Section 2 paragraph 4 gives the rule for the sixteen that did not: the camelCase name,
# lower-cased, with a space at each word boundary.
_RFC8056_DERIVED = [
    "addPeriod",
    "autoRenewPeriod",
    "clientDeleteProhibited",
    "clientHold",
    "clientRenewProhibited",
    "clientTransferProhibited",
    "clientUpdateProhibited",
    "pendingRestore",
    "redemptionPeriod",
    "renewPeriod",
    "serverDeleteProhibited",
    "serverRenewProhibited",
    "serverTransferProhibited",
    "serverUpdateProhibited",
    "serverHold",
    "transferPeriod",
]


def test_epp_status_mapping():
    import re

    from registrata.epp_status import EPP_TO_RDAP, RDAP_TO_EPP, epp_status, rdap_status

    expected = dict(_RFC8056_PRE_EXISTING)
    for epp in _RFC8056_DERIVED:
        expected[epp] = re.sub(r"(?<!^)(?=[A-Z])", " ", epp).lower()
    assert EPP_TO_RDAP == expected
    assert len(EPP_TO_RDAP) == 24 and len(RDAP_TO_EPP) == 24

    # Both spellings, the WHOIS spelling with its URL, and any case, land on one value.
    assert rdap_status("clientTransferProhibited") == "client transfer prohibited"
    assert (
        rdap_status(
            "clientTransferProhibited https://icann.org/epp#clientTransferProhibited"
        )
        == "client transfer prohibited"
    )
    assert rdap_status("CLIENT TRANSFER PROHIBITED") == "client transfer prohibited"
    assert rdap_status("ok") == "active" and rdap_status("linked") == "associated"
    assert epp_status("associated") == "linked"
    # Never guessed at: text that merely begins with a status name, or is unknown.
    assert rdap_status("ok but not really") is None
    assert rdap_status("") is None and rdap_status("registry-locked") is None


def test_record_rdap_statuses_unify_whois_and_rdap_spellings():
    whois = from_whois_fields(
        {
            "Domain Status": [
                "clientTransferProhibited https://icann.org/epp#clientTransferProhibited",
                "ok",
            ]
        },
        resource="example.com",
        kind="domain",
    )
    rdap = from_rdap(
        {
            "objectClassName": "domain",
            "ldhName": "example.com",
            "status": ["client transfer prohibited", "active", "x-local"],
        }
    )
    assert whois.rdap_statuses == ["client transfer prohibited", "active"]
    assert rdap.rdap_statuses == ["client transfer prohibited", "active", "x-local"]
    # statuses itself keeps the registry's spelling.
    assert whois.statuses == ["clientTransferProhibited", "ok"]
    assert rdap.statuses[0] == "client transfer prohibited"


def test_whois_status_urls_are_not_statuses():
    record = from_whois_fields(
        {
            "Domain Status": [
                "clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited",
                "clientHold https://icann.org/epp#clientHold",
            ]
        },
        resource="example.com",
        kind="domain",
    )
    assert record.statuses == ["clientDeleteProhibited", "clientHold"]


# --- RFC 8605: CONTACT-URI and the CC parameter of ADR ---


def test_icann_vcard_extensions():
    record = from_rdap(
        {
            "objectClassName": "domain",
            "ldhName": "example.com",
            "entities": [
                {
                    "handle": "reg-1",
                    "roles": ["registrant"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            [
                                "adr",
                                {"type": "work", "cc": "us"},
                                "text",
                                [
                                    "",
                                    "",
                                    "54321 Oak St",
                                    "Reston",
                                    "VA",
                                    "20190",
                                    "USA",
                                ],
                            ],
                            # RFC 8605 section 2.1 examples; the lower PREF is the preferred one.
                            [
                                "contact-uri",
                                {"pref": "2"},
                                "uri",
                                "mailto:contact@example.com",
                            ],
                            [
                                "contact-uri",
                                {"pref": "1"},
                                "uri",
                                "https://contact.example.com",
                            ],
                            ["contact-uri", {}, "uri", "ftp://not-allowed.example"],
                        ],
                    ],
                }
            ],
        }
    )
    contact = record.contacts[0]
    assert contact["country_code"] == "US"
    assert contact["contact_uris"] == [
        "https://contact.example.com",
        "mailto:contact@example.com",
    ]
    assert "_contact_uris" not in contact


def test_icann_vcard_cc_must_be_two_letters():
    from registrata.model import _parse_vcard

    for bad in ("USA", "1", "", None):
        parsed = _parse_vcard(["vcard", [["adr", {"cc": bad}, "text", []]]])
        assert "country_code" not in parsed
