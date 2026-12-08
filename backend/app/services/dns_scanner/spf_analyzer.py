import re
from typing import Any, Dict, List, Set
from app.services.dns_scanner.resolver import SafeDNSResolver

SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
VALID_MECHANISM_RE = re.compile(
    r"^[+\-~?]?(?:all|include:[^\s]+|a(?::[^\s/]+)?(?:/\d+)?|mx(?::[^\s/]+)?(?:/\d+)?|"
    r"ptr(?::[^\s]+)?|ip4:[0-9./]+|ip6:[0-9a-fA-F:/]+|exists:[^\s]+)$",
    re.IGNORECASE,
)
VALID_MODIFIER_RE = re.compile(r"^(?:redirect=[^\s]+|exp=[^\s]+)$", re.IGNORECASE)


def _is_spf_record(txt_val: str) -> bool:
    return bool(SPF_PREFIX_RE.match(txt_val.strip()))


async def _count_dns_lookups(
    record: str,
    resolver: SafeDNSResolver,
    visited: Set[str],
    depth: int = 0,
) -> int:
    """Estimates RFC 7208 DNS-querying mechanisms including nested includes (max depth 3)."""
    tokens = record.strip().split()[1:]
    count = 0
    for tok in tokens:
        low = tok.lower()
        bare = low.lstrip("+-~?")
        if bare.startswith("include:"):
            count += 1
            target = bare.split(":", 1)[1]
            if depth < 3 and target and target not in visited and count <= 15:
                visited.add(target)
                res = await resolver.query(target, "TXT")
                if res.status == "NOERROR":
                    for rdata in res.records:
                        txt = "".join(
                            s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                            for s in getattr(rdata, "strings", [])
                        )
                        if _is_spf_record(txt):
                            count += await _count_dns_lookups(txt, resolver, visited, depth + 1)
                            break
        elif bare.startswith(("a", "mx", "ptr", "exists:")) and (
            bare in ("a", "mx", "ptr") or bare.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:"))
        ):
            count += 1
        elif bare.startswith("redirect="):
            count += 1
            target = bare.split("=", 1)[1]
            if depth < 3 and target and target not in visited and count <= 15:
                visited.add(target)
                res = await resolver.query(target, "TXT")
                if res.status == "NOERROR":
                    for rdata in res.records:
                        txt = "".join(
                            s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                            for s in getattr(rdata, "strings", [])
                        )
                        if _is_spf_record(txt):
                            count += await _count_dns_lookups(txt, resolver, visited, depth + 1)
                            break
    return count


async def analyze_spf(
    domain: str,
    txt_values: List[str],
    txt_query_status: str,
    resolver: SafeDNSResolver,
) -> Dict[str, Any]:
    if txt_query_status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": "Unavailable",
            "check_status": "unavailable",
            "records": [],
            "all_policy": None,
            "lookup_count": None,
            "syntax_errors": [],
            "explanation": f"TXT records could not be queried ({txt_query_status}); SPF could not be evaluated.",
        }

    spf_records = [val.strip() for val in txt_values if _is_spf_record(val)]

    if not spf_records:
        return {
            "status": "Missing",
            "check_status": "performed",
            "records": [],
            "all_policy": None,
            "lookup_count": 0,
            "syntax_errors": [],
            "explanation": "No SPF (v=spf1) TXT record was found for this domain.",
        }

    if len(spf_records) > 1:
        return {
            "status": "Multiple SPF Records",
            "check_status": "performed",
            "records": spf_records,
            "all_policy": None,
            "lookup_count": None,
            "syntax_errors": ["Multiple v=spf1 records present; RFC 7208 specifies PermError."],
            "explanation": (
                f"Found {len(spf_records)} SPF TXT records. RFC 7208 requires at most one SPF record per domain; "
                "multiple records cause SPF evaluation to return PermError."
            ),
        }

    record = spf_records[0]
    tokens = record.split()[1:]
    syntax_errors: List[str] = []
    all_policies: List[str] = []

    for tok in tokens:
        low = tok.lower()
        if low.endswith("all") and len(low) in (3, 4) and low in ("all", "+all", "-all", "~all", "?all"):
            all_policies.append("+all" if low == "all" else low)
        elif not VALID_MECHANISM_RE.match(tok) and not VALID_MODIFIER_RE.match(tok):
            syntax_errors.append(f"Unrecognized or malformed SPF token: '{tok}'")

    all_policy = all_policies[-1] if all_policies else None
    has_redirect = any(t.lower().startswith("redirect=") for t in tokens)
    lookup_count = await _count_dns_lookups(record, resolver, {domain})

    if syntax_errors:
        status = "Invalid Syntax"
    elif all_policy == "+all":
        status = "Permissive (+all)"
    elif all_policy == "?all":
        status = "Neutral (?all)"
    elif lookup_count > 10:
        status = "Lookup Limit Exceeded"
    elif all_policy == "~all":
        status = "SoftFail (~all)"
    elif all_policy == "-all":
        status = "Valid (-all)"
    elif has_redirect:
        status = "Redirect"
    else:
        status = "Missing All Mechanism"

    return {
        "status": status,
        "check_status": "performed",
        "records": spf_records,
        "all_policy": all_policy,
        "lookup_count": lookup_count,
        "syntax_errors": syntax_errors,
        "explanation": (
            f"SPF record detected ({status}), estimated DNS lookups: {lookup_count}/10, "
            f"terminal policy: {all_policy or ('redirect' if has_redirect else 'none')}."
        ),
    }
