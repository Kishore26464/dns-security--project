import asyncio
from typing import Any, Dict, List, Optional
from app.services.dns_scanner.record_collector import NormalizedDNSRecord
from app.services.dns_scanner.resolver import SafeDNSResolver


async def analyze_nameservers(
    ns_records: List[NormalizedDNSRecord],
    ns_query_status: str,
    soa_records: List[NormalizedDNSRecord],
    resolver: SafeDNSResolver,
) -> Dict[str, Any]:
    if ns_query_status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
        return {
            "status": "Unavailable",
            "check_status": "unavailable",
            "nameservers": [],
            "resolved_ns": [],
            "unresolved_ns": [],
            "soa_primary_ns": None,
            "soa_consistent": None,
            "explanation": f"NS query returned {ns_query_status}; nameserver configuration could not be verified.",
        }

    valid_ns = [r.record_value.lower() for r in ns_records if r.query_status == "NOERROR" and r.record_value]
    if not valid_ns:
        return {
            "status": "Missing",
            "check_status": "performed",
            "nameservers": [],
            "resolved_ns": [],
            "unresolved_ns": [],
            "soa_primary_ns": None,
            "soa_consistent": None,
            "explanation": "No authoritative NS records were returned for this domain.",
        }

    unique_ns = list(dict.fromkeys(valid_ns))
    probes = await asyncio.gather(
        *[asyncio.gather(resolver.query(ns, "A"), resolver.query(ns, "AAAA")) for ns in unique_ns]
    )

    resolved_ns: List[Dict[str, Any]] = []
    unresolved_ns: List[str] = []
    for ns_host, (a_res, aaaa_res) in zip(unique_ns, probes):
        ips = []
        if a_res.status == "NOERROR":
            ips.extend(r.address for r in a_res.records)
        if aaaa_res.status == "NOERROR":
            ips.extend(r.address for r in aaaa_res.records)
        if ips:
            resolved_ns.append({"host": ns_host, "ips": ips})
        else:
            unresolved_ns.append(ns_host)

    soa_primary: Optional[str] = None
    soa_consistent: Optional[bool] = None
    valid_soa = [r for r in soa_records if r.query_status == "NOERROR" and r.extra]
    if valid_soa:
        soa_primary = (valid_soa[0].extra.get("primary_ns") or "").lower() or None
        if soa_primary:
            soa_consistent = soa_primary in unique_ns

    if unresolved_ns:
        status = "Issues Detected"
    elif len(unique_ns) < 2:
        status = "Single Nameserver"
    elif soa_consistent is False:
        status = "SOA/NS Mismatch"
    else:
        status = "Healthy"

    return {
        "status": status,
        "check_status": "performed",
        "nameservers": unique_ns,
        "resolved_ns": resolved_ns,
        "unresolved_ns": unresolved_ns,
        "soa_primary_ns": soa_primary,
        "soa_consistent": soa_consistent,
        "explanation": (
            f"Found {len(unique_ns)} nameserver(s), {len(resolved_ns)} resolved cleanly"
            + (f", {len(unresolved_ns)} failed resolution" if unresolved_ns else "")
            + (f", SOA primary '{soa_primary}' matches NS set: {soa_consistent}" if soa_primary else "")
            + "."
        ),
    }
