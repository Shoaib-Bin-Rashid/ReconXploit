"""
ReconXploit - Target and scope validation.

A target is a DNS domain name. Everything a scan touches is derived from it, so
the name is validated once at the edge (CLI argument, API body) and results
coming back from discovery tools are kept only when they sit under it.
"""

import re

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
MAX_DOMAIN_LENGTH = 253


class InvalidDomain(ValueError):
    """The value is not a plain DNS domain name."""


def normalize_domain(value: str) -> str:
    """
    Return the domain lower-cased with any trailing dot removed.

    Raises InvalidDomain for anything that is not a multi-label hostname:
    URLs, paths, IP addresses, option-like strings ("-oG ..."), whitespace or
    shell metacharacters. Tool arguments are passed as argv lists (never through
    a shell), but a leading "-" would still be read as an option by the tool.
    """
    domain = (value or "").strip().lower().rstrip(".")
    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        raise InvalidDomain(f"not a valid domain name: {value!r}")
    labels = domain.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidDomain(f"not a valid domain name: {value!r}")
    if labels[-1].isdigit():
        raise InvalidDomain(f"IP addresses are not accepted as targets: {value!r}")
    return domain


def in_scope(host: str, domain: str) -> bool:
    """
    True when `host` is `domain` itself or a subdomain of it.

    A substring test is not enough: "notexample.com" and
    "example.com.attacker.net" both contain "example.com".
    """
    host = (host or "").strip().lower().rstrip(".")
    domain = (domain or "").strip().lower().rstrip(".")
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)
