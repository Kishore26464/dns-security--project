import re
from typing import Any, Dict, List
from app.services.dns_scanner.resolver import SafeDNSResolver

VALID_DMARC_TAGS = {"v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri"}
VALID_POLICIES = {"none", "quarantine", "reject"}
MAILTO_URI_RE = re.compile(r"^mailto:[^@\s]+@[^@\s]+\.[^@\s]+(?:!\d+[kmgKMG]?)?$", re.IGNORECASE)


async def analyze_dmarc(domain: str, resolver: SafeDNSResolver) -> Dict[str, Any]:
    dmarc_name = f"_dmarc.{domain}"
    res = await resolver.query(dmarc_name, "TXT")

    if res.status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": "Unavailable",
            "check_status": "unavailable",
            "record": None,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
            "issues": [],
            "explanation": f"DMARC query for {dmarc_name} failed ({res.status}); check unavailable.",
        }

    if res.status in ("NXDOMAIN", "NODATA") or not res.records:
        return {
            "status": "Missing",
            "check_status": "performed",
            "record": None,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
            "issues": ["No DMARC TXT record at _dmarc." + domain],
            "explanation": f"No DMARC record was found at {dmarc_name}.",
        }

    txt_values = [
        "".join(s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s) for s in r.strings)
        for r in res.records
    ]
    dmarc_records = [v.strip() for v in txt_values if v.strip().lower().startswith("v=dmarc1")]

    if not dmarc_records:
        return {
            "status": "Invalid",
            "check_status": "performed",
            "record": txt_values[0] if txt_values else None,
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
            "issues": ["TXT record exists at _dmarc but does not begin with v=DMARC1."],
            "explanation": f"TXT record at {dmarc_name} is missing the required v=DMARC1 version tag.",
        }

    if len(dmarc_records) > 1:
        return {
            "status": "Multiple DMARC Records",
            "check_status": "performed",
            "record": " | ".join(dmarc_records),
            "policy": None,
            "subdomain_policy": None,
            "pct": None,
            "rua": [],
            "ruf": [],
            "issues": ["Multiple DMARC records found; receivers ignore DMARC when multiple records exist."],
            "explanation": f"Found {len(dmarc_records)} DMARC records at {dmarc_name}; only one is permitted.",
        }

    record = dmarc_records[0]
    tags: Dict[str, str] = {}
    issues: List[str] = []

    for part in record.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            issues.append(f"Malformed DMARC tag segment: '{part}'")
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k not in VALID_DMARC_TAGS:
            issues.append(f"Unknown DMARC tag '{k}'")
        tags[k] = v

    policy = tags.get("p", "").lower() if "p" in tags else None
    sp = tags.get("sp", "").lower() if "sp" in tags else None
    pct = None
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if pct < 0 or pct > 100:
                issues.append(f"Invalid pct value '{tags['pct']}' (must be 0-100).")
        except ValueError:
            issues.append(f"Non-numeric pct value '{tags['pct']}'.")

    rua_list = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf_list = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    for uri in rua_list:
        if not MAILTO_URI_RE.match(uri):
            issues.append(f"Invalid rua reporting URI '{uri}' (expected mailto:user@domain).")
    for uri in ruf_list:
        if not MAILTO_URI_RE.match(uri):
            issues.append(f"Invalid ruf reporting URI '{uri}' (expected mailto:user@domain).")

    if policy is None:
        issues.append("Missing required 'p=' policy tag.")
        status = "Missing Policy"
    elif policy not in VALID_POLICIES:
        issues.append(f"Invalid policy value 'p={policy}'.")
        status = "Invalid Policy"
    elif issues and any("Malformed" in i or "Invalid rua" in i or "Invalid ruf" in i for i in issues):
        status = f"Weak / Syntax Issues (p={policy})"
    elif policy == "none":
        status = "Monitoring Only (p=none)"
    elif policy == "quarantine":
        status = "Enforced (p=quarantine)"
    else:
        status = "Enforced (p=reject)"

    return {
        "status": status,
        "check_status": "performed",
        "record": record,
        "policy": policy,
        "subdomain_policy": sp,
        "pct": pct,
        "rua": rua_list,
        "ruf": ruf_list,
        "issues": issues,
        "explanation": (
            f"DMARC record found at {dmarc_name} with policy p={policy or 'missing'}"
            + (f", sp={sp}" if sp else "")
            + (f", pct={pct}%" if pct is not None else "")
            + (f", rua={len(rua_list)} endpoint(s)" if rua_list else ", no rua reporting configured")
            + "."
        ),
    }
