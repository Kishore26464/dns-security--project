import ipaddress
import re
from typing import Optional

RESERVED_TLDS = {
    "local",
    "localhost",
    "internal",
    "localdomain",
    "lan",
    "home",
    "corp",
    "intranet",
    "arpa",
    "invalid",
    "test",
    "onion",
}

RESERVED_EXACT_DOMAINS = {
    "localhost",
    "localhost.localdomain",
}

LABEL_REGEX = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_REGEX = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
DKIM_SELECTOR_REGEX = re.compile(r"^[a-zA-Z0-9._-]{1,63}$")


class DomainValidationError(ValueError):
    pass


def validate_and_normalize_domain(raw_domain: str) -> str:
    """
    Validate and normalize a public DNS domain name.
    Protects against SSRF, command injection, URL smuggling, IP literals, and internal/reserved hosts.
    """
    if not raw_domain or not isinstance(raw_domain, str):
        raise DomainValidationError("Domain name is required.")

    domain = raw_domain.strip().lower().rstrip(".")

    if not domain:
        raise DomainValidationError("Domain name cannot be empty.")

    if len(domain) > 253:
        raise DomainValidationError("Domain name exceeds maximum length of 253 characters.")

    # Disallow URLs, paths, credentials, ports, spaces, control chars
    forbidden_chars = set(" /\\:@?#[]{}<>\"'`;|&$!*()+=,~")
    if any(ch in forbidden_chars for ch in domain) or any(ord(ch) < 32 for ch in domain):
        raise DomainValidationError(
            "Enter a valid hostname only (e.g., example.com) without schemes, paths, ports, or special characters."
        )

    # Disallow IPv4 / IPv6 literals (SSRF protection)
    try:
        ipaddress.ip_address(domain)
        raise DomainValidationError("IP addresses cannot be scanned; please enter a public domain name.")
    except ValueError:
        pass

    if domain in RESERVED_EXACT_DOMAINS:
        raise DomainValidationError("Scanning local or reserved hostnames is not permitted.")

    labels = domain.split(".")
    if len(labels) < 2:
        raise DomainValidationError("Domain must contain at least a domain label and a public TLD (e.g., example.com).")

    for idx, label in enumerate(labels):
        if not label or len(label) > 63:
            raise DomainValidationError(f"Invalid DNS label '{label}'.")
        if not LABEL_REGEX.match(label):
            raise DomainValidationError(
                f"Invalid DNS label '{label}'. Labels may contain only a-z, 0-9, and hyphens (not at start/end)."
            )
        if idx == len(labels) - 1:
            if label in RESERVED_TLDS:
                raise DomainValidationError(f"Scanning reserved/internal TLD '.{label}' is not permitted.")
            if not TLD_REGEX.match(label):
                raise DomainValidationError(f"Invalid top-level domain '.{label}'.")

    return domain


def validate_dkim_selector(selector: Optional[str]) -> Optional[str]:
    if selector is None:
        return None
    cleaned = selector.strip()
    if not cleaned:
        return None
    if not DKIM_SELECTOR_REGEX.match(cleaned) or ".." in cleaned:
        raise DomainValidationError("Invalid DKIM selector format.")
    return cleaned


def is_non_public_ip(ip_str: str) -> bool:
    """Returns True if the IP is private, loopback, link-local, multicast, or reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False
