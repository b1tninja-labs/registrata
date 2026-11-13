from registrata.experimental import rdap


def test_resolve_domain_base_longest_match():
    data = {
        "services": [
            [["com"], ["https://rdap.example.com/"]],
            [["foo"], ["https://rdap.foo.invalid/"]],
        ]
    }
    assert rdap.resolve_domain_base(data, "a.b.foo.com") == "https://rdap.example.com/"


def test_resolve_cidr_base_longest_prefix():
    data = {
        "services": [
            [["192.0.0.0/8"], ["https://rdap.big.invalid/"]],
            [["192.0.2.0/24"], ["https://rdap.small.invalid/"]],
        ]
    }
    assert rdap.resolve_cidr_base(data, "192.0.2.5/32") == "https://rdap.small.invalid/"


def test_resolve_autnum_base():
    data = {
        "services": [
            [["0-64511"], ["https://rdap.iana.example/"]],
            [["64496-64500"], ["https://rdap.example.test/"]],
        ]
    }
    assert rdap.resolve_autnum_base(data, 64496) == "https://rdap.example.test/"


def test_normalize_rdap():
    normalized = rdap.normalize_rdap(
        {
            "objectClassName": "domain",
            "ldhName": "example.com",
            "handle": "2",
            "status": ["active"],
            "nameservers": [{"ldhName": "ns1.example.com"}],
            "secureDNS": {"delegationSigned": True},
            "port43": "whois.example.com",
        }
    )
    assert normalized.kind == "domain"
    assert normalized.identifier == "example.com"
    assert normalized.statuses == ["active"]
    assert normalized.nameservers == ["ns1.example.com"]
    assert normalized.port43 == "whois.example.com"


def test_lookup_rdap_no_entry_offline(tmp_path):
    def fake_opener(req, timeout):
        class Resp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def read(self):
                return b'{"services":[[["com"],["https://rdap.example/"]]]}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        return Resp()

    result = rdap.lookup_rdap(
        "missing.test", cache_dir=tmp_path, timeout=1, opener=fake_opener
    )
    assert result.error is not None
    assert "bootstrap" in result.error


def test_http_get_json_retries_transient_oserror():
    from registrata.retry import Backoff

    calls = []

    class Resp:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self):
            return b'{"hello":"world"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("temporary")
        return Resp()

    result = rdap.http_get_json(
        "https://example.test/rdap",
        opener=opener,
        retries=1,
        backoff=Backoff(base_delay=0),
    )
    assert result.ok
    assert calls == [1, 1]


def test_http_get_json_retries_429_status():
    from registrata.retry import Backoff

    calls = []

    class Resp:
        def __init__(self, status):
            self.status = status
            self.headers = {"Content-Type": "application/json"}

        def read(self):
            return (
                b'{"hello":"world"}' if self.status == 200 else b'{"error":"slow down"}'
            )

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(len(calls) + 1)
        return Resp(429 if len(calls) == 1 else 200)

    result = rdap.http_get_json(
        "https://example.test/rdap",
        opener=opener,
        retries=1,
        backoff=Backoff(base_delay=0),
    )
    assert result.ok
    assert calls == [1, 2]


def test_query_rdap_uses_response_cache():
    from registrata.cache import TTLCache

    calls = []

    class Resp:
        status = 200
        headers = {"Content-Type": "application/rdap+json"}

        def read(self):
            return b'{"objectClassName":"domain","ldhName":"example.com"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(req.full_url)
        return Resp()

    cache = TTLCache(default_ttl=60)
    first = rdap.query_rdap(
        "https://rdap.example/", "/domain/example.com", opener=opener, cache=cache
    )
    second = rdap.query_rdap(
        "https://rdap.example/", "/domain/example.com", opener=opener, cache=cache
    )
    assert first.ok
    assert second.data == first.data
    assert len(calls) == 1


def test_query_rdap_force_refresh_bypasses_response_cache():
    from registrata.cache import TTLCache

    calls = []

    class Resp:
        status = 200
        headers = {"Content-Type": "application/rdap+json"}

        def read(self):
            return b'{"objectClassName":"domain","ldhName":"example.com"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(req.full_url)
        return Resp()

    cache = TTLCache(default_ttl=60)
    rdap.query_rdap(
        "https://rdap.example/", "/domain/example.com", opener=opener, cache=cache
    )
    rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        force_refresh=True,
    )
    assert len(calls) == 2


def test_http_get_json_rejects_invalid_json():
    class Resp:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, size=None):
            return b"not-json"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    result = rdap.http_get_json(
        "https://example.test/rdap", opener=lambda req, timeout: Resp()
    )
    assert result.status == 200
    assert result.error is not None
    assert "invalid JSON" in result.error


def test_http_get_json_rejects_oversized_response():
    class Resp:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self, size=None):
            size = size or 1024
            return b"x" * size

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    result = rdap.http_get_json(
        "https://example.test/rdap", opener=lambda req, timeout: Resp(), max_bytes=32
    )
    assert result.error == "RDAP response exceeds maximum size"
    assert not result.ok


def test_http_get_json_retry_logs_event(caplog):
    import logging
    from registrata.retry import Backoff

    calls = []

    class Resp:
        status = 200
        headers = {"Content-Type": "application/json"}

        def read(self):
            return b'{"hello":"world"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("temporary")
        return Resp()

    with caplog.at_level(logging.INFO, logger="registrata.experimental.rdap"):
        result = rdap.http_get_json(
            "https://example.test/rdap",
            opener=opener,
            retries=1,
            backoff=Backoff(base_delay=0),
        )

    assert result.ok
    events = [
        getattr(record, "registrata", {}).get("event") for record in caplog.records
    ]
    assert "rdap_retry" in events


def test_load_bootstrap_conditional_refresh_returns_stale_on_304(tmp_path):
    calls: list[str | None] = []
    services = {"services": [[["com"], ["https://rdap.example/"]]]}

    class Resp200:
        status = 200
        headers = {"Content-Type": "application/json", "ETag": "abc"}

        def read(self):
            return b'{"services": [[["com"], ["https://rdap.example/"]]]}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Resp304:
        status = 304
        headers = {}

        def read(self):
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(req.headers.get("If-none-match"))
        if len(calls) == 1:
            return Resp200()
        return Resp304()

    first = rdap.load_bootstrap(
        "domain",
        cache_dir=tmp_path,
        url="https://bootstrap.invalid/dns.json",
        max_age_seconds=0,
        opener=opener,
    )
    second = rdap.load_bootstrap(
        "domain",
        cache_dir=tmp_path,
        url="https://bootstrap.invalid/dns.json",
        max_age_seconds=0,
        opener=opener,
    )

    assert first == services
    assert second == services
    assert calls == [None, "abc"]


def test_load_bootstrap_falls_back_to_stale_cache_on_fetch_failure(tmp_path):
    calls: list[int] = []
    services = {"services": [[["net"], ["https://rdap.net.invalid/"]]]}

    class Resp200:
        status = 200
        headers = {"Content-Type": "application/json", "Last-Modified": "today"}

        def read(self):
            return b'{"services": [[["net"], ["https://rdap.net.invalid/"]]]}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            return Resp200()
        raise OSError("offline")

    first = rdap.load_bootstrap(
        "domain",
        cache_dir=tmp_path,
        url="https://bootstrap.invalid/dns.json",
        max_age_seconds=0,
        opener=opener,
    )
    second = rdap.load_bootstrap(
        "domain",
        cache_dir=tmp_path,
        url="https://bootstrap.invalid/dns.json",
        max_age_seconds=0,
        opener=opener,
    )

    assert first == services
    assert second == services
    assert len(calls) == 2


def test_query_rdap_stores_etag_and_revalidates_on_304():
    from registrata.cache import TTLCache

    calls: list[str | None] = []
    data = {"objectClassName": "domain", "ldhName": "example.com"}

    class Resp200:
        status = 200
        headers = {"Content-Type": "application/rdap+json", "ETag": "v1"}

        def read(self):
            return b'{"objectClassName":"domain","ldhName":"example.com"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Resp304:
        status = 304
        headers = {}

        def read(self):
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(req.headers.get("If-none-match"))
        if len(calls) == 1:
            return Resp200()
        return Resp304()

    cache = TTLCache(default_ttl=60)
    first = rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
    )
    second = rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
    )

    assert first.ok
    assert second.ok
    assert first.data == data
    assert second.data == data
    assert second.cache_mode == "revalidated"
    assert second.status == 200
    assert calls == [None, "v1"]


def test_query_rdap_falls_back_to_stale_response_on_transient_error():
    from registrata.cache import TTLCache

    calls: list[int] = []
    data = {"objectClassName": "domain", "ldhName": "example.com"}

    class Resp200:
        status = 200
        headers = {"Content-Type": "application/rdap+json"}

        def read(self):
            return b'{"objectClassName":"domain","ldhName":"example.com"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            return Resp200()
        raise OSError("offline")

    cache = TTLCache(default_ttl=60)
    rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
    )
    second = rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
    )

    assert second.ok
    assert second.stale is True
    assert second.cache_mode == "stale"
    assert second.data == data
    assert len(calls) == 2


def test_query_rdap_force_refresh_bypasses_conditional_revalidation():
    from registrata.cache import TTLCache

    calls: list[str | None] = []

    class Resp200:
        status = 200
        headers = {"Content-Type": "application/rdap+json", "ETag": "v1"}

        def read(self):
            return b'{"objectClassName":"domain","ldhName":"example.com"}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(req, timeout):
        calls.append(req.headers.get("If-none-match"))
        return Resp200()

    cache = TTLCache(default_ttl=60)
    rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
    )
    rdap.query_rdap(
        "https://rdap.example/",
        "/domain/example.com",
        opener=opener,
        cache=cache,
        cache_ttl=0,
        revalidation_ttl=60,
        force_refresh=True,
    )

    assert calls == [None, None]


# RFC 9224 section 3 paragraph 5 (verbatim shape): entry1..entry3 list an https and an http base URL.
RFC_SECTION_3_EXAMPLE = {
    "version": "1.0",
    "publication": "YYYY-MM-DDTHH:MM:SSZ",
    "description": "Some text",
    "services": [
        [
            ["entry1", "entry2", "entry3"],
            [
                "https://registry.example.com/myrdap/",
                "http://registry.example.com/myrdap/",
            ],
        ],
        [["entry4"], ["https://example.org/"]],
    ],
}

# RFC 9224 section 4 paragraph 2: the xn--zckzah entry lists https then http.
RFC_SECTION_4_EXAMPLE = {
    "version": "1.0",
    "publication": "2024-01-07T10:11:12Z",
    "description": "Some text",
    "services": [
        [["net", "com"], ["https://registry.example.com/myrdap/"]],
        [["org", "mytld"], ["https://example.org/"]],
        [
            ["xn--zckzah"],
            [
                "https://example.net/rdap/xn--zckzah/",
                "http://example.net/rdap/xn--zckzah/",
            ],
        ],
    ],
}


def test_rfc_examples_resolve_as_the_rfc_says():
    # Section 4 paragraph 4: a.b.example.com matches the com entry.
    assert (
        rdap.resolve_domain_base(RFC_SECTION_4_EXAMPLE, "a.b.example.com")
        == "https://registry.example.com/myrdap/"
    )
    assert rdap.resolve_domain_candidates(RFC_SECTION_4_EXAMPLE, "x.xn--zckzah") == [
        "https://example.net/rdap/xn--zckzah/",
        "http://example.net/rdap/xn--zckzah/",
    ]
    assert rdap.resolve_domain_base(RFC_SECTION_3_EXAMPLE, "x.entry2") == (
        "https://registry.example.com/myrdap/"
    )


def test_bootstrap_prefers_https_whatever_the_array_order():
    http_first = [
        "http://rdap.example.test/",
        "https://rdap.example.test/",
    ]
    domain = {"services": [[["test"], list(http_first)]]}
    cidr = {"services": [[["192.0.2.0/24"], list(http_first)]]}
    autnum = {"services": [[["64496-64500"], list(http_first)]]}
    assert rdap.resolve_domain_base(domain, "a.test") == "https://rdap.example.test/"
    assert rdap.resolve_cidr_base(cidr, "192.0.2.5/32") == "https://rdap.example.test/"
    assert rdap.resolve_autnum_base(autnum, 64497) == "https://rdap.example.test/"
    assert rdap.resolve_domain_candidates(domain, "a.test") == [
        "https://rdap.example.test/",
        "http://rdap.example.test/",
    ]


def test_equal_length_matches_are_equivalent_not_first_wins():
    services = {
        "services": [
            [["test"], ["http://one.example/"]],
            [["test"], ["https://two.example/"]],
            [["other"], ["https://other.example/"]],
        ]
    }
    # Section 4 paragraph 3: multiple longest matches are equivalent, so both are candidates
    # and the https one leads although its entry comes second.
    assert rdap.resolve_domain_candidates(services, "a.test") == [
        "https://two.example/",
        "http://one.example/",
    ]
    cidr = {
        "services": [
            [["192.0.2.0/24"], ["http://one.example/"]],
            [["192.0.2.0/24"], ["https://two.example/"]],
        ]
    }
    assert (
        rdap.resolve_cidr_candidates(cidr, "192.0.2.1/32")[0] == "https://two.example/"
    )
    autnum = {
        "services": [
            [["64496-64500"], ["http://one.example/"]],
            [["64496-64500"], ["https://two.example/"]],
        ]
    }
    assert rdap.resolve_autnum_candidates(autnum, 64496)[0] == "https://two.example/"


def test_a_longer_match_still_beats_an_https_url_on_a_shorter_one():
    services = {
        "services": [
            [["com"], ["https://generic.example/"]],
            [["example.com"], ["http://specific.example/"]],
        ]
    }
    # Section 4 paragraph 5: the longest match applies; transport preference only orders one array.
    assert rdap.resolve_domain_candidates(services, "www.example.com") == [
        "http://specific.example/"
    ]


def test_http_only_entry_is_returned_last_not_dropped():
    services = {"services": [[["test"], ["http://plain.example/"]]]}
    assert rdap.resolve_domain_base(services, "a.test") == "http://plain.example/"


def test_a_service_url_without_trailing_slash_is_rejected_and_recorded():
    rejected: list = []
    ordered = rdap.order_service_urls(
        ["https://no-slash.example/rdap", "https://ok.example/rdap/"], rejected=rejected
    )
    assert ordered == ["https://ok.example/rdap/"]
    assert rejected == [("https://no-slash.example/rdap", "does not end in /")]
    services = {"services": [[["test"], ["https://no-slash.example/rdap"]]]}
    assert rdap.resolve_domain_base(services, "a.test") is None


def test_label_wise_match_not_substring():
    # Section 4 paragraph 6: example.com does not match goodexample.com.
    services = {"services": [[["goodexample.com"], ["https://good.example/"]]]}
    assert rdap.resolve_domain_base(services, "example.com") is None


def test_hostile_bootstrap_content_is_ignored_never_returned():
    hostile = [
        "file:///etc/passwd/",
        "javascript:alert(1)//",
        "ftp://x.example/",
        "https://",
        "https://bad host.example/",
        "https://crlf.example/\r\nX: y/",
        "",
        None,
        7,
        ["https://nested.example/"],
        "https://good.example/",
    ]
    rejected: list = []
    assert rdap.order_service_urls(hostile, rejected=rejected) == [
        "https://good.example/"
    ]
    assert len(rejected) == len(hostile) - 1
    assert rdap.order_service_urls("https://not-a-list.example/") == []
    assert rdap.order_service_urls(None) == []


def test_malformed_services_documents_resolve_to_nothing():
    for services in (
        {},
        {"services": None},
        {"services": "nope"},
        {"services": []},
        {"services": [None, 5, "x", [], [["test"]], [["test"], "https://x.example/"]]},
        {"services": [[["test"], []]]},
        {"services": [[[None, 5], ["https://x.example/"]]]},
        [],
        None,
    ):
        assert rdap.resolve_domain_base(services, "a.test") is None
        assert rdap.resolve_domain_candidates(services, "a.test") == []
        assert rdap.resolve_autnum_base(services, 1) is None
        assert rdap.resolve_cidr_base(services, "192.0.2.0/24") is None


def test_cidr_family_mismatch_and_bad_prefixes_are_skipped():
    services = {
        "services": [
            [["2001:db8::/32", "not-a-prefix"], ["https://v6.example/"]],
            [["192.0.2.0/24"], ["https://v4.example/"]],
        ]
    }
    assert rdap.resolve_cidr_base(services, "192.0.2.1/32") == "https://v4.example/"
    assert rdap.resolve_cidr_base(services, "2001:db8::1/128") == "https://v6.example/"


# --- RFC 9224 section 4 paragraph 7 (root entry) and section 3 paragraph 10 (fallback) ---


def test_root_entry_matches_every_domain():
    services = {
        "services": [
            [["com"], ["https://rdap.com.example/"]],
            [[""], ["https://rdap.root.example/"]],
        ]
    }
    # "" is the root of the name space (RFC 9224 section 4 paragraph 7): it answers for a
    # name no other entry covers, and any real match outranks it.
    assert (
        rdap.resolve_domain_base(services, "something.unlisted")
        == "https://rdap.root.example/"
    )
    assert (
        rdap.resolve_domain_base(services, "a.example.com")
        == "https://rdap.com.example/"
    )
    # Without a root entry an unlisted name still has no service.
    only_com = {"services": services["services"][:1]}
    assert rdap.resolve_domain_base(only_com, "x.org") is None


class _Resp:
    status = 200
    headers: dict[str, str] = {"Content-Type": "application/rdap+json"}

    def __init__(self, body):
        self.body = body

    def read(self, *args):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_lookup_falls_back_to_the_next_base_on_a_transport_failure(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("REGISTRATA_ENABLE_EXPERIMENTAL_RDAP", "1")
    bootstrap = (
        b'{"services":[[["test"],["http://plain.example/","https://secure.example/"]]]}'
    )
    asked: list[str] = []

    def opener(req, timeout):
        asked.append(req.full_url)
        if req.full_url.endswith("dns.json"):
            return _Resp(bootstrap)
        if req.full_url.startswith("https://secure.example/"):
            raise OSError("connection refused")
        return _Resp(b'{"objectClassName":"domain","ldhName":"a.test"}')

    result = rdap.lookup_rdap("a.test", cache_dir=tmp_path, timeout=1, opener=opener)
    # https first (RFC 9224 section 3 paragraph 10), then the next base.
    assert asked[1:] == [
        "https://secure.example/domain/a.test",
        "http://plain.example/domain/a.test",
    ]
    assert result.ok
    assert result.url == "http://plain.example/domain/a.test"


def test_lookup_does_not_fall_back_after_an_answer(tmp_path, monkeypatch):
    import io

    monkeypatch.setenv("REGISTRATA_ENABLE_EXPERIMENTAL_RDAP", "1")
    asked: list[str] = []

    def opener(req, timeout):
        asked.append(req.full_url)
        if req.full_url.endswith("dns.json"):
            return _Resp(
                b'{"services":[[["test"],["https://a.example/","http://b.example/"]]]}'
            )
        raise rdap.error.HTTPError(
            req.full_url, 404, "Not Found", {}, io.BytesIO(b"{}")
        )

    result = rdap.lookup_rdap("a.test", cache_dir=tmp_path, timeout=1, opener=opener)
    assert result.status == 404
    assert asked[1:] == ["https://a.example/domain/a.test"]
