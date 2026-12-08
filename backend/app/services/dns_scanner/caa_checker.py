from typing import Any, Dict, List
from app.services.dns_scanner.record_collector import NormalizedDNSRecord


def analyze_caa(caa_records: List[NormalizedDNSRecord], query_status: str) -> Dict[str, Any]:
    if query_status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": "Unavailable",
            "check_status": "unavailable",
            "records": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "explanation": f"CAA query failed ({query_status}); certificate authority restrictions could not be verified.",
        }

    valid = [r for r in caa_records if r.query_status == "NOERROR" and r.record_value]
    if not valid:
        return {
            "status": "Missing",
            "check_status": "performed",
            "records": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "explanation": (
                "No CAA records are published. Any publicly trusted Certificate Authority (CA) can potentially "
                "issue TLS certificates for this domain if domain validation is passed."
            ),
        }

    issue: List[str] = []
    issuewild: List[str] = []
    iodef: List[str] = []
    for r in valid:
        tag = (r.extra or {}).get("tag", "").lower()
        val = (r.extra or {}).get("value", "")
        if tag == "issue":
            issue.append(val)
        elif tag == "issuewild":
            issuewild.append(val)
        elif tag == "iodef":
            iodef.append(val)

    return {
        "status": "Configured",
        "check_status": "performed",
        "records": [r.record_value for r in valid],
        "issue": issue,
        "issuewild": issuewild,
        "iodef": iodef,
        "explanation": (
            f"Found {len(valid)} CAA record(s): issue={len(issue)}, issuewild={len(issuewild)}, iodef={len(iodef)}."
        ),
    }
