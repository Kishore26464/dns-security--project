from typing import Any, Dict, Optional
from app.services.dns_scanner.resolver import SafeDNSResolver


async def analyze_dkim(
    domain: str,
    selector: Optional[str],
    resolver: SafeDNSResolver,
) -> Dict[str, Any]:
    """
    Verify DKIM when a selector is explicitly provided.
    Clearly documents selector discovery limitations when no selector is provided.
    """
    if not selector:
        return {
            "status": "Not Checked (Selector Not Provided)",
            "check_status": "not_checked",
            "selector": None,
            "qname": None,
            "record": None,
            "key_type": None,
            "revoked": False,
            "testing_mode": False,
            "explanation": (
                "No DKIM selector was provided. Because DKIM keys are published at <selector>._domainkey.<domain> "
                "and DNS does not support enumerating unknown selectors, DKIM cannot be reliably discovered without "
                "a known selector from outbound mail headers or provider configuration."
            ),
        }

    qname = f"{selector}._domainkey.{domain}"
    res = await resolver.query(qname, "TXT")

    if res.status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": f"Query Error ({res.status})",
            "check_status": "unavailable",
            "selector": selector,
            "qname": qname,
            "record": None,
            "key_type": None,
            "revoked": False,
            "testing_mode": False,
            "explanation": f"DKIM lookup for '{qname}' returned {res.status}: {res.error_detail}",
        }

    if res.status in ("NXDOMAIN", "NODATA") or not res.records:
        return {
            "status": "Not Found for Selector",
            "check_status": "performed",
            "selector": selector,
            "qname": qname,
            "record": None,
            "key_type": None,
            "revoked": False,
            "testing_mode": False,
            "explanation": (
                f"No DKIM TXT record was found at '{qname}'. Verify that '{selector}' is the active selector "
                "used by your outbound mail provider."
            ),
        }

    txt_values = [
        "".join(s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s) for s in r.strings)
        for r in res.records
    ]
    record = txt_values[0].strip()

    tags: Dict[str, str] = {}
    for seg in record.split(";"):
        seg = seg.strip()
        if "=" in seg:
            k, v = seg.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    key_type = tags.get("k", "rsa")
    public_key = tags.get("p", "")
    flags = tags.get("t", "")
    revoked = "p" in tags and public_key == ""
    testing_mode = "y" in flags.lower().split(":") if flags else False

    if revoked:
        status = "Revoked Key (Empty p=)"
    elif not public_key:
        status = "Invalid (Missing p=)"
    elif testing_mode:
        status = "Valid (Testing Mode t=y)"
    else:
        status = "Valid"

    return {
        "status": status,
        "check_status": "performed",
        "selector": selector,
        "qname": qname,
        "record": record,
        "key_type": key_type,
        "revoked": revoked,
        "testing_mode": testing_mode,
        "explanation": (
            f"DKIM record found at '{qname}' (key type: {key_type}, status: {status})."
        ),
    }
