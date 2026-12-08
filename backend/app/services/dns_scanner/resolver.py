from dataclasses import dataclass, field
from typing import Any, List, Optional
import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.resolver
from app.config import get_settings


@dataclass
class DNSQueryResult:
    qname: str
    rdtype: str
    status: str  # NOERROR, NODATA, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, ERROR
    records: List[Any] = field(default_factory=list)
    ttl: Optional[int] = None
    ad_flag: bool = False
    has_rrsig: bool = False
    error_detail: Optional[str] = None
    raw_answer: Optional[Any] = None


class SafeDNSResolver:
    """Async DNS resolver wrapper with timeouts, retries, and DNSSEC flag inspection."""

    def __init__(
        self,
        nameservers: Optional[List[str]] = None,
        timeout: Optional[float] = None,
        lifetime: Optional[float] = None,
    ):
        settings = get_settings()
        self.nameservers = nameservers or settings.dns_nameservers_list
        self.timeout = timeout or settings.DNS_TIMEOUT_SECONDS
        self.lifetime = lifetime or settings.DNS_LIFETIME_SECONDS

    def _build_resolver(self, dnssec_ok: bool = False, checking_disabled: bool = False) -> dns.asyncresolver.Resolver:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = self.nameservers
        resolver.timeout = self.timeout
        resolver.lifetime = self.lifetime
        resolver.retry_servfail = False
        if dnssec_ok:
            flags = dns.flags.RD
            if checking_disabled:
                flags |= dns.flags.CD
            resolver.set_flags(flags)
            resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
        return resolver

    async def query(
        self,
        qname: str,
        rdtype: str,
        dnssec_ok: bool = False,
        checking_disabled: bool = False,
    ) -> DNSQueryResult:
        resolver = self._build_resolver(dnssec_ok=dnssec_ok, checking_disabled=checking_disabled)
        try:
            answer = await resolver.resolve(qname, rdtype, raise_on_no_answer=True)
            ttl = answer.rrset.ttl if answer.rrset is not None else None
            ad_flag = False
            has_rrsig = False
            if answer.response is not None:
                ad_flag = bool(answer.response.flags & dns.flags.AD)
                for rrset in answer.response.answer:
                    if rrset.rdtype == dns.rdatatype.RRSIG:
                        has_rrsig = True
                        break
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="NOERROR",
                records=list(answer),
                ttl=ttl,
                ad_flag=ad_flag,
                has_rrsig=has_rrsig,
                raw_answer=answer,
            )
        except dns.resolver.NoAnswer:
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="NODATA",
                error_detail=f"Domain exists but has no {rdtype} records.",
            )
        except dns.resolver.NXDOMAIN:
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="NXDOMAIN",
                error_detail=f"Domain '{qname}' does not exist (NXDOMAIN).",
            )
        except dns.resolver.LifetimeTimeout:
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="TIMEOUT",
                error_detail=f"DNS query for {qname} ({rdtype}) timed out after {self.lifetime}s.",
            )
        except dns.exception.Timeout:
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="TIMEOUT",
                error_detail=f"DNS query for {qname} ({rdtype}) timed out.",
            )
        except dns.resolver.NoNameservers as exc:
            msg = str(exc)
            upper = msg.upper()
            if "REFUSED" in upper:
                status = "REFUSED"
            elif "SERVFAIL" in upper:
                status = "SERVFAIL"
            else:
                status = "SERVFAIL"
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status=status,
                error_detail=f"Nameservers returned {status} for {qname} ({rdtype}): {msg}",
            )
        except Exception as exc:
            return DNSQueryResult(
                qname=qname,
                rdtype=rdtype,
                status="ERROR",
                error_detail=f"DNS query error for {qname} ({rdtype}): {str(exc)}",
            )
