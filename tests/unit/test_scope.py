"""Target validation and scope matching (backend/utils/scope.py)."""

import pytest

from backend.utils.scope import InvalidDomain, in_scope, normalize_domain


class TestNormalizeDomain:
    @pytest.mark.parametrize("raw, expected", [
        ("example.com", "example.com"),
        ("  Example.COM. ", "example.com"),
        ("sub.domain.example.co.uk", "sub.domain.example.co.uk"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ])
    def test_accepts_and_normalises_domains(self, raw, expected):
        assert normalize_domain(raw) == expected

    @pytest.mark.parametrize("raw", [
        "", "   ", None,
        "localhost",                 # single label
        "http://example.com",        # scheme
        "example.com/admin",         # path
        "example.com:8443",          # port
        "user@example.com",
        "192.0.2.1", "10.0.0.0/8",   # addresses and ranges
        "-oG/tmp/out", "--script=x.example.com",   # would be read as a tool option
        "example.com;id", "example.com && id", "$(id).example.com", "a b.example.com",
        "-bad.example.com", "bad-.example.com", "a..example.com", ".example.com",
        "exa_mple.com",
        "a" * 64 + ".example.com",   # label too long
        ".".join(["a" * 60] * 5),    # name too long
    ])
    def test_rejects_everything_else(self, raw):
        with pytest.raises(InvalidDomain):
            normalize_domain(raw)


class TestInScope:
    @pytest.mark.parametrize("host", [
        "example.com", "EXAMPLE.com", "api.example.com", "a.b.c.example.com", "api.example.com.",
    ])
    def test_domain_and_subdomains_match(self, host):
        assert in_scope(host, "example.com")

    @pytest.mark.parametrize("host", [
        "notexample.com",              # shares a suffix, different registrable name
        "example.com.attacker.net",    # target used as a prefix
        "example.org", "com", "", None,
    ])
    def test_lookalikes_do_not_match(self, host):
        assert not in_scope(host, "example.com")

    def test_empty_domain_matches_nothing(self):
        assert not in_scope("example.com", "")
