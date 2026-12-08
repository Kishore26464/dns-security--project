import asyncio
import ipaddress
from typing import Any, Dict, List
from app.services.dns_scanner.record_collector import NormalizedDNSRecord
from app.services.dns_scanner.resolver import SafeDNSResolver


async def analyze_mx(
    mx_records: List[NormalizedDNSRecord],
    query_status: str,
    resolver: SafeDNSResolver,
) -> Dict[str, Any]:
    if query_status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": "Unavailable",
            "check_status": "unavailable",
            "records": [],
            "resolved_targets": [],
            "unresolved_targets": [],
            "ip_literal_targets": [],
            "is_null_mx": False,
            "explanation": f"MX query returned {query_status}; mail exchanger configuration could not be evaluated.",
        }

    valid = [r for r in mx_records if r.query_status == "NOERROR" and r.record_value]
    if not valid:
        return {
            "status": "Missing",
            "check_status": "performed",
            "records": [],
            "resolved_targets": [],
            "unresolved_targets": [],
            "ip_literal_targets": [],
            "is_null_mx": False,
            "explanation": "No MX records found. Inbound email delivery is not explicitly configured via MX.",
        }

    parsed = sorted(
        [
            {
                "priority": (r.extra or {}).get("priority", 0),
                "exchange": (r.extra or {}).get("exchange", ""),
                "raw": r.record_value,
            }
            for r in valid
        ],
        key=lambda x: x["priority"],
    )

    # RFC 7505 Null MX: single record "0 ."
    if len(parsed) == 1 and parsed[0]["exchange"] == ".":
        return {
            "status": "Null MX (No Mail Accepted)",
            "check_status": "performed",
            "records": parsed,
            "resolved_targets": [],
            "unresolved_targets": [],
            "ip_literal_targets": [],
            "is_null_mx": True,
            "explanation": "Domain publishes an RFC 7505 Null MX record ('0 .'), explicitly indicating it does not accept email.",
        }

    ip_literal_targets: List[str] = []
    hosts_to_resolve: List[str] = []
    for item in parsed:
        exch = item["exchange"]
        if not exch or exch == ".":
            continue
        try:
            ipaddress.ip_address(exch)
            ip_literal_targets.append(exch)
        except ValueError:
            if exch not in hosts_to_resolve:
                hosts_to_resolve.append(exch)

    resolved_targets: List[Dict[str, Any]] = []
    unresolved_targets: List[str] = []

    if hosts_to_resolve:
        probes = await asyncio.gather(
            *[asyncio.gather(resolver.query(h, "A"), resolver.query(h, "AAAA")) for h in hosts_to_resolve]
        )
        for host, (a_res, aaaa_res) in zip(hosts_to_resolve, probes):
            ips = []
            if a_res.status == "NOERROR":
                ips.extend(r.address for r in a_res.records)
            if aaaa_res.status == "NOERROR":
                ips.extend(r.address for r in aaaa_res.records)
            if ips:
                resolved_targets.append({"host": host, "ips": ips})
            else:
                unresolved_targets.append(host)

    if ip_literal_targets or unresolved_targets:
        status = "Misconfigured"
    elif len(parsed) == 1:
        status = "Single MX (No Redundancy)"
    else:
        status = "Configured"

    return {
        "status": status,
        "check_status": "performed",
        "records": parsed,
        "resolved_targets": resolved_targets,
        "unresolved_targets": unresolved_targets,
        "ip_literal_targets": ip_literal_targets,
        "is_null_mx": False,
        "explanation": (
            f"Found {len(parsed)} MX record(s); {len(resolved_targets)} resolved target(s), "
            f"{len(unresolved_targets)} unresolved target(s)"
            + (f", {len(ip_literal_targets)} invalid IP-literal MX target(s)" if ip_literal_targets else "")
            + "."
        ),
    }
