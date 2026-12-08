import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from app.services.dns_scanner.resolver import DNSQueryResult, SafeDNSResolver


@dataclass
class NormalizedDNSRecord:
    record_type: str
    record_name: str
    record_value: str
    ttl: Optional[int]
    query_status: str
    extra: Dict[str, Any] = field(default_factory=dict)


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "SOA", "TXT", "CNAME", "CAA"]


def _decode_txt_rdata(rdata: Any) -> str:
    parts = []
    for s in getattr(rdata, "strings", []):
        if isinstance(s, bytes):
            parts.append(s.decode("utf-8", errors="replace"))
        else:
            parts.append(str(s))
    return "".join(parts)


def _normalize_query_result(qname: str, rdtype: str, res: DNSQueryResult) -> List[NormalizedDNSRecord]:
    if res.status != "NOERROR" or not res.records:
        return [
            NormalizedDNSRecord(
                record_type=rdtype,
                record_name=qname,
                record_value="",
                ttl=None,
                query_status=res.status,
                extra={"error_detail": res.error_detail} if res.error_detail else {},
            )
        ]

    normalized: List[NormalizedDNSRecord] = []
    for rdata in res.records:
        extra: Dict[str, Any] = {}
        if rdtype in ("A", "AAAA"):
            value = rdata.address
        elif rdtype == "MX":
            exchange = str(rdata.exchange).rstrip(".")
            value = f"{rdata.preference} {exchange or '.'}"
            extra = {"priority": int(rdata.preference), "exchange": exchange or "."}
        elif rdtype == "NS":
            value = str(rdata.target).rstrip(".")
        elif rdtype == "CNAME":
            value = str(rdata.target).rstrip(".")
        elif rdtype == "SOA":
            mname = str(rdata.mname).rstrip(".")
            rname = str(rdata.rname).rstrip(".")
            value = (
                f"primary={mname} mailbox={rname} serial={rdata.serial} "
                f"refresh={rdata.refresh} retry={rdata.retry} expire={rdata.expire} minimum={rdata.minimum}"
            )
            extra = {
                "primary_ns": mname,
                "responsible_mailbox": rname,
                "serial": int(rdata.serial),
                "refresh": int(rdata.refresh),
                "retry": int(rdata.retry),
                "expire": int(rdata.expire),
                "minimum": int(rdata.minimum),
            }
        elif rdtype == "TXT":
            value = _decode_txt_rdata(rdata)
        elif rdtype == "CAA":
            tag = rdata.tag.decode("utf-8", errors="replace") if isinstance(rdata.tag, bytes) else str(rdata.tag)
            val = rdata.value.decode("utf-8", errors="replace") if isinstance(rdata.value, bytes) else str(rdata.value)
            value = f'{rdata.flags} {tag} "{val}"'
            extra = {"flags": int(rdata.flags), "tag": tag, "value": val}
        else:
            value = str(rdata)

        normalized.append(
            NormalizedDNSRecord(
                record_type=rdtype,
                record_name=qname,
                record_value=value,
                ttl=res.ttl,
                query_status=res.status,
                extra=extra,
            )
        )
    return normalized


async def collect_dns_records(
    domain: str,
    resolver: SafeDNSResolver,
) -> Dict[str, Any]:
    """Collects core DNS records and www CNAME check concurrently."""
    tasks = [resolver.query(domain, rdtype) for rdtype in RECORD_TYPES]
    tasks.append(resolver.query(f"www.{domain}", "CNAME"))

    results = await asyncio.gather(*tasks)
    raw_results: Dict[str, DNSQueryResult] = {}
    records: List[NormalizedDNSRecord] = []

    for rdtype, res in zip(RECORD_TYPES, results[:-1]):
        raw_results[rdtype] = res
        records.extend(_normalize_query_result(domain, rdtype, res))

    www_cname_res = results[-1]
    raw_results["WWW_CNAME"] = www_cname_res
    if www_cname_res.status == "NOERROR" and www_cname_res.records:
        records.extend(_normalize_query_result(f"www.{domain}", "CNAME", www_cname_res))

    return {
        "raw_results": raw_results,
        "records": records,
    }
