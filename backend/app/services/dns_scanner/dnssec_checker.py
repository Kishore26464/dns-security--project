import asyncio
from typing import Any, Dict
from app.services.dns_scanner.resolver import SafeDNSResolver


async def analyze_dnssec(domain: str, resolver: SafeDNSResolver) -> Dict[str, Any]:
    """
    Perform DNSSEC-aware resolution and inspect DS, DNSKEY, RRSIG, and AD flags.
    Statuses:
      - Secure
      - Insecure
      - Bogus / validation failure
      - Indeterminate
    """
    soa_do, ds_res, dnskey_res = await asyncio.gather(
        resolver.query(domain, "SOA", dnssec_ok=True, checking_disabled=False),
        resolver.query(domain, "DS", dnssec_ok=True, checking_disabled=False),
        resolver.query(domain, "DNSKEY", dnssec_ok=True, checking_disabled=False),
    )

    # Fallback check with A record if SOA returned NODATA
    ad_validated = soa_do.ad_flag
    has_rrsig = soa_do.has_rrsig
    if soa_do.status == "NODATA":
        a_do = await resolver.query(domain, "A", dnssec_ok=True, checking_disabled=False)
        ad_validated = a_do.ad_flag
        has_rrsig = a_do.has_rrsig
        primary_probe = a_do
    else:
        primary_probe = soa_do

    has_ds = ds_res.status == "NOERROR" and len(ds_res.records) > 0
    has_dnskey = dnskey_res.status == "NOERROR" and len(dnskey_res.records) > 0

    # Check if validation failed (SERVFAIL with DO=1, but succeeds with CD=1)
    if primary_probe.status == "SERVFAIL" or ds_res.status == "SERVFAIL" or dnskey_res.status == "SERVFAIL":
        cd_probe = await resolver.query(domain, "SOA", dnssec_ok=True, checking_disabled=True)
        if cd_probe.status in ("NOERROR", "NODATA"):
            return {
                "status": "Bogus / validation failure",
                "check_status": "performed",
                "ad_flag": False,
                "has_ds": has_ds,
                "has_dnskey": has_dnskey,
                "has_rrsig": has_rrsig,
                "explanation": (
                    "Validating DNS resolution failed with SERVFAIL while checking-disabled (CD=1) "
                    "succeeded, indicating a broken DNSSEC chain of trust or invalid RRSIG/DS signature."
                ),
            }
        return {
            "status": "Indeterminate",
            "check_status": "unavailable",
            "ad_flag": False,
            "has_ds": has_ds,
            "has_dnskey": has_dnskey,
            "has_rrsig": has_rrsig,
            "explanation": (
                "Both validating and non-validating queries returned SERVFAIL; DNSSEC status cannot be determined."
            ),
        }

    if primary_probe.status in ("TIMEOUT", "REFUSED", "ERROR"):
        return {
            "status": "Indeterminate",
            "check_status": "unavailable",
            "ad_flag": False,
            "has_ds": has_ds,
            "has_dnskey": has_dnskey,
            "has_rrsig": has_rrsig,
            "explanation": f"DNSSEC check could not complete due to resolver status: {primary_probe.status}.",
        }

    if primary_probe.status == "NXDOMAIN":
        return {
            "status": "Indeterminate",
            "check_status": "unavailable",
            "ad_flag": False,
            "has_ds": False,
            "has_dnskey": False,
            "has_rrsig": False,
            "explanation": f"Domain '{domain}' returned NXDOMAIN; DNSSEC validation is not applicable.",
        }

    # Authenticated Data flag set by validating recursive resolver + DS/DNSKEY evidence
    if ad_validated and (has_ds or has_dnskey or has_rrsig):
        return {
            "status": "Secure",
            "check_status": "performed",
            "ad_flag": True,
            "has_ds": has_ds,
            "has_dnskey": has_dnskey,
            "has_rrsig": has_rrsig,
            "explanation": (
                "Validating resolver returned Authenticated Data (AD=1) with cryptographic DNSSEC records "
                f"(DS={has_ds}, DNSKEY={has_dnskey}, RRSIG={has_rrsig})."
            ),
        }

    # Partial DNSSEC signs (DNSKEY or RRSIG present, but no DS or AD=0)
    if (has_dnskey or has_rrsig) and not has_ds:
        return {
            "status": "Insecure",
            "check_status": "performed",
            "ad_flag": False,
            "has_ds": False,
            "has_dnskey": has_dnskey,
            "has_rrsig": has_rrsig,
            "explanation": (
                "DNSKEY/RRSIG records were observed on the zone, but no DS delegation signer record was found "
                "at the parent zone and AD=0. Chain of trust is incomplete (Insecure)."
            ),
        }

    return {
        "status": "Insecure",
        "check_status": "performed",
        "ad_flag": False,
        "has_ds": has_ds,
        "has_dnskey": has_dnskey,
        "has_rrsig": has_rrsig,
        "explanation": (
            "Domain resolved without DNSSEC validation (AD=0, no DS/DNSKEY chain). "
            "DNSSEC is not configured for this domain."
        ),
    }
