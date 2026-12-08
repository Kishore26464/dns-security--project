import asyncio
from typing import Any, Dict, List
from app.services.dns_scanner.record_collector import NormalizedDNSRecord
from app.services.dns_scanner.resolver import DNSQueryResult, SafeDNSResolver
from app.utils.domain_validator import is_non_public_ip

VERIFICATION_PREFIXES = [
    ("google-site-verification=", "Google Search Console / Workspace"),
    ("ms=", "Microsoft 365 / Entra ID"),
    ("apple-domain-verification=", "Apple Business / iCloud"),
    ("atlassian-domain-verification=", "Atlassian Cloud"),
    ("facebook-domain-verification=", "Meta / Facebook"),
    ("stripe-verification=", "Stripe"),
    ("zoom_verify", "Zoom"),
    ("slack-domain-verification=", "Slack"),
    ("docusign=", "DocuSign"),
    ("adobe-idp-site-verification=", "Adobe"),
    ("cloudflare-verify", "Cloudflare"),
    ("globalsign-domain-verification=", "GlobalSign"),
    ("knowbe4-site-verification=", "KnowBe4"),
    ("have-i-been-pwned-verification=", "Have I Been Pwned"),
]

TAKEOVER_PRONE_SUFFIXES = (
    ".github.io",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".s3.amazonaws.com",
    ".s3-website",
    ".cloudfront.net",
    ".netlify.app",
    ".vercel.app",
    ".pantheonsite.io",
    ".zendesk.com",
    ".shopify.com",
    ".myshopify.com",
    ".ghost.io",
    ".wpengine.com",
)


def classify_txt_records(txt_records: List[NormalizedDNSRecord]) -> List[Dict[str, str]]:
    classified = []
    for r in txt_records:
        if r.query_status != "NOERROR" or not r.record_value:
            continue
        val = r.record_value
        low = val.lower()
        kind = "General TXT"
        if low.startswith("v=spf1"):
            kind = "SPF Policy"
        elif low.startswith("v=dmarc1"):
            kind = "DMARC Policy"
        else:
            for prefix, provider in VERIFICATION_PREFIXES:
                if prefix in low:
                    kind = f"Domain Verification ({provider})"
                    break
        classified.append({"value": val, "classification": kind})
    return classified


async def analyze_cnames(
    cname_records: List[NormalizedDNSRecord],
    resolver: SafeDNSResolver,
) -> List[Dict[str, Any]]:
    valid = [r for r in cname_records if r.query_status == "NOERROR" and r.record_value]
    if not valid:
        return []

    results = []
    probes = await asyncio.gather(
        *[asyncio.gather(resolver.query(r.record_value, "A"), resolver.query(r.record_value, "AAAA")) for r in valid]
    )

    for rec, (a_res, aaaa_res) in zip(valid, probes):
        target = rec.record_value.lower()
        resolved_ips = []
        if a_res.status == "NOERROR":
            resolved_ips.extend(x.address for x in a_res.records)
        if aaaa_res.status == "NOERROR":
            resolved_ips.extend(x.address for x in aaaa_res.records)

        if resolved_ips:
            status = "Target resolved"
        elif a_res.status == "NXDOMAIN" or aaaa_res.status == "NXDOMAIN":
            if any(target.endswith(sfx) or sfx in target for sfx in TAKEOVER_PRONE_SUFFIXES):
                status = "Possible dangling reference"
            else:
                status = "Unresolved target"
        elif a_res.status in ("TIMEOUT", "SERVFAIL", "REFUSED", "ERROR"):
            status = "Requires manual verification"
        else:
            status = "Unresolved target"

        results.append(
            {
                "record_name": rec.record_name,
                "target": rec.record_value,
                "status": status,
                "a_status": a_res.status,
                "aaaa_status": aaaa_res.status,
                "resolved_ips": resolved_ips,
            }
        )
    return results


def _finding(
    title: str,
    category: str,
    severity: str,
    description: str,
    evidence: str,
    risk_explanation: str,
    recommendation: str,
    finding_status: str = "Open",
) -> Dict[str, str]:
    return {
        "title": title,
        "category": category,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "risk_explanation": risk_explanation,
        "recommendation": recommendation,
        "finding_status": finding_status,
    }


def run_misconfiguration_engine(
    domain: str,
    raw_results: Dict[str, DNSQueryResult],
    records: List[NormalizedDNSRecord],
    dnssec_result: Dict[str, Any],
    spf_result: Dict[str, Any],
    dmarc_result: Dict[str, Any],
    dkim_result: Dict[str, Any],
    caa_result: Dict[str, Any],
    mx_result: Dict[str, Any],
    ns_result: Dict[str, Any],
    cname_analysis: List[Dict[str, Any]],
    txt_classification: List[Dict[str, str]],
) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    consistency_issues: List[str] = []

    # 1 & 2. DMARC Checks
    dmarc_status = dmarc_result["status"]
    if dmarc_status == "Missing":
        has_mx = mx_result["status"] not in ("Missing", "Null MX (No Mail Accepted)", "Unavailable")
        findings.append(
            _finding(
                title="Missing DMARC Record",
                category="DMARC",
                severity="High" if has_mx else "Medium",
                description=f"No DMARC TXT record was found at _dmarc.{domain}.",
                evidence=f"TXT query for _dmarc.{domain} returned no v=DMARC1 record.",
                risk_explanation=(
                    "Without DMARC, receiving mail servers lack domain-owner instructions on handling "
                    "unauthenticated or spoofed messages, increasing phishing and brand impersonation risk."
                ),
                recommendation=(
                    "Publish a DMARC TXT record at _dmarc." + domain + " starting with p=none and rua reporting, "
                    "then transition to p=quarantine or p=reject after verifying legitimate senders."
                ),
            )
        )
    elif dmarc_status in ("Invalid", "Multiple DMARC Records", "Missing Policy", "Invalid Policy"):
        findings.append(
            _finding(
                title=f"DMARC Configuration Error ({dmarc_status})",
                category="DMARC",
                severity="High",
                description="The published DMARC record contains syntax or structural errors that prevent valid enforcement.",
                evidence=f"Record: {dmarc_result.get('record') or 'N/A'} | Issues: {'; '.join(dmarc_result.get('issues', []))}",
                risk_explanation="Malformed or duplicate DMARC records cause receiving MTAs to skip DMARC policy evaluation.",
                recommendation="Publish exactly one valid v=DMARC1 TXT record with a valid p= tag (none, quarantine, or reject).",
            )
        )
    elif dmarc_status == "Monitoring Only (p=none)":
        findings.append(
            _finding(
                title="Weak DMARC Policy (p=none Monitoring Only)",
                category="DMARC",
                severity="Medium",
                description="DMARC is configured with p=none, which only collects reports without blocking or quarantining spoofed email.",
                evidence=f"DMARC record: {dmarc_result.get('record')}",
                risk_explanation="Attackers can still spoof the domain and reach user inboxes because no enforcement action is requested.",
                recommendation="Review aggregate (rua) reports to verify legitimate mail streams, then transition toward p=quarantine and p=reject.",
            )
        )
    elif dmarc_result.get("issues"):
        findings.append(
            _finding(
                title="DMARC Tag or Reporting Configuration Issue",
                category="DMARC",
                severity="Low",
                description="The DMARC record is enforced but contains tag or reporting URI issues.",
                evidence=f"Record: {dmarc_result.get('record')} | Issues: {'; '.join(dmarc_result['issues'])}",
                risk_explanation="Incorrect rua/ruf URIs prevent visibility into authentication failures and spoofing attempts.",
                recommendation="Ensure rua/ruf endpoints use valid mailto: URIs and remove unrecognized DMARC tags.",
            )
        )
    elif dmarc_status == "Enforced (p=quarantine)" or dmarc_status == "Enforced (p=reject)":
        if dmarc_result.get("pct") is not None and dmarc_result["pct"] < 100:
            findings.append(
                _finding(
                    title=f"Partial DMARC Enforcement (pct={dmarc_result['pct']}%)",
                    category="DMARC",
                    severity="Low",
                    description=f"DMARC enforcement is applied to only {dmarc_result['pct']}% of failing messages.",
                    evidence=f"DMARC record: {dmarc_result.get('record')}",
                    risk_explanation="Remaining messages are not subjected to the full quarantine/reject policy.",
                    recommendation="Increase pct=100 once mail stream monitoring confirms zero false positives.",
                )
            )
        else:
            findings.append(
                _finding(
                    title=f"DMARC Properly Enforced ({dmarc_status})",
                    category="DMARC",
                    severity="Informational",
                    description="Domain publishes a valid, enforced DMARC policy.",
                    evidence=f"DMARC record: {dmarc_result.get('record')}",
                    risk_explanation="Enforced DMARC helps protect recipients from direct-domain email spoofing.",
                    recommendation="Continue monitoring DMARC aggregate reports for unexpected sending sources.",
                    finding_status="Verified",
                )
            )

    # 3, 4 & 11. SPF Checks
    spf_status = spf_result["status"]
    if spf_status == "Missing":
        has_mx = mx_result["status"] not in ("Missing", "Null MX (No Mail Accepted)", "Unavailable")
        findings.append(
            _finding(
                title="Missing SPF Record",
                category="SPF",
                severity="High" if has_mx else "Medium",
                description=f"No v=spf1 TXT record was found for {domain}.",
                evidence="TXT lookup returned no record starting with v=spf1.",
                risk_explanation="Without SPF, receiving servers cannot verify which IP addresses or hosts are authorized to send mail for this domain.",
                recommendation="Publish a single v=spf1 TXT record enumerating authorized mail senders and ending with ~all or -all.",
            )
        )
    elif spf_status == "Multiple SPF Records":
        findings.append(
            _finding(
                title="Multiple SPF Records Detected",
                category="SPF",
                severity="High",
                description="More than one v=spf1 TXT record was found on the apex domain.",
                evidence=" | ".join(spf_result.get("records", [])),
                risk_explanation="RFC 7208 mandates that multiple SPF records produce a permanent error (PermError), breaking SPF authentication.",
                recommendation="Merge all authorized mechanisms into a single v=spf1 TXT record and remove duplicates.",
            )
        )
    elif spf_status == "Permissive (+all)":
        findings.append(
            _finding(
                title="Overly Permissive SPF Record (+all)",
                category="SPF",
                severity="Critical",
                description="The SPF record terminates with +all, explicitly authorizing every host on the internet to send mail.",
                evidence=spf_result["records"][0],
                risk_explanation="Any attacker can pass SPF checks when spoofing this domain, completely neutralizing SPF protection.",
                recommendation="Replace +all immediately with -all (or ~all during transition) and list only legitimate sending IPs/includes.",
            )
        )
    elif spf_status == "Neutral (?all)":
        findings.append(
            _finding(
                title="Neutral SPF Policy (?all)",
                category="SPF",
                severity="Medium",
                description="The SPF record ends with ?all (Neutral), offering no assertion against unauthorized senders.",
                evidence=spf_result["records"][0],
                risk_explanation="Receivers treat ?all similarly to having no SPF restriction at all.",
                recommendation="Audit authorized senders and tighten the policy to ~all or -all.",
            )
        )
    elif spf_status == "Invalid Syntax":
        findings.append(
            _finding(
                title="Invalid SPF Record Syntax",
                category="SPF",
                severity="High",
                description="The SPF record contains malformed or unrecognized mechanisms.",
                evidence=f"Record: {spf_result['records'][0]} | Errors: {'; '.join(spf_result['syntax_errors'])}",
                risk_explanation="Syntax errors cause SPF PermError on receiving mail servers, failing authentication.",
                recommendation="Correct the flagged SPF tokens and validate against RFC 7208 syntax.",
            )
        )
    elif spf_status == "Lookup Limit Exceeded":
        findings.append(
            _finding(
                title="SPF DNS Lookup Limit Exceeded (>10 Lookups)",
                category="SPF",
                severity="Medium",
                description=f"SPF evaluation requires approximately {spf_result['lookup_count']} DNS lookups, exceeding the RFC 7208 limit of 10.",
                evidence=f"Record: {spf_result['records'][0]} (estimated lookups: {spf_result['lookup_count']}/10)",
                risk_explanation="Exceeding 10 DNS-querying mechanisms triggers SPF PermError, causing legitimate mail to fail SPF.",
                recommendation="Flatten nested includes, consolidate mail providers, or remove unused include mechanisms to stay at or below 10 lookups.",
            )
        )
    elif spf_status == "SoftFail (~all)":
        dmarc_enforced = dmarc_result.get("policy") in ("quarantine", "reject")
        findings.append(
            _finding(
                title="SPF Configured with SoftFail (~all)",
                category="SPF",
                severity="Informational" if dmarc_enforced else "Low",
                description=(
                    "The SPF record uses ~all (SoftFail). "
                    + (
                        "Because DMARC is enforced (p=" + str(dmarc_result.get("policy")) + "), ~all is commonly used safely alongside DKIM/DMARC."
                        if dmarc_enforced
                        else "Without an enforced DMARC policy (p=quarantine/reject), ~all alone only marks unauthorized mail rather than rejecting it."
                    )
                ),
                evidence=spf_result["records"][0],
                risk_explanation=(
                    "~all is not inherently a vulnerability when paired with strict DMARC and DKIM, "
                    "but standalone ~all relies on receiver scoring heuristics."
                ),
                recommendation=(
                    "Maintain current alignment with DMARC, or consider -all if all legitimate outbound mail relays are strictly verified."
                ),
                finding_status="Verified" if dmarc_enforced else "Open",
            )
        )
    elif spf_status == "Missing All Mechanism":
        findings.append(
            _finding(
                title="SPF Record Missing Terminal 'all' Mechanism",
                category="SPF",
                severity="Medium",
                description="The SPF record lacks an explicit 'all' or 'redirect=' directive.",
                evidence=spf_result["records"][0],
                risk_explanation="Without a terminal 'all' mechanism, SPF defaults to Neutral for non-matching senders.",
                recommendation="Add '-all' (or '~all' during testing) at the end of the SPF record.",
            )
        )
    elif spf_status in ("Valid (-all)", "Redirect"):
        findings.append(
            _finding(
                title=f"SPF Policy Valid ({spf_status})",
                category="SPF",
                severity="Informational",
                description=spf_result["explanation"],
                evidence=spf_result["records"][0],
                risk_explanation="A valid, lookup-compliant SPF record helps receivers authenticate authorized outbound senders.",
                recommendation="Periodically audit included third-party services to remain under the 10-lookup limit.",
                finding_status="Verified",
            )
        )

    # 5 & 6. DNSSEC Checks
    dnssec_status = dnssec_result["status"]
    if dnssec_status == "Bogus / validation failure":
        findings.append(
            _finding(
                title="DNSSEC Validation Failure (Bogus)",
                category="DNSSEC",
                severity="Critical",
                description="DNSSEC signatures or DS delegation failed cryptographic validation on recursive resolvers.",
                evidence=dnssec_result["explanation"],
                risk_explanation="Validating resolvers return SERVFAIL for Bogus domains, making the domain unreachable to DNSSEC-enforcing users and networks.",
                recommendation="Urgently verify DS records at the registrar match active KSK/DNSKEY records and re-sign expired RRSIGs.",
            )
        )
    elif dnssec_status == "Insecure":
        findings.append(
            _finding(
                title="DNSSEC Not Configured (Insecure)",
                category="DNSSEC",
                severity="Medium",
                description="The domain does not have a complete validated DNSSEC chain of trust.",
                evidence=dnssec_result["explanation"],
                risk_explanation="Without DNSSEC, DNS responses are not cryptographically signed, leaving resolvers susceptible to cache poisoning or on-path spoofing.",
                recommendation="Enable DNSSEC signing with your authoritative DNS provider and publish the DS record at your domain registrar.",
            )
        )
    elif dnssec_status == "Indeterminate":
        findings.append(
            _finding(
                title="DNSSEC Status Indeterminate",
                category="DNSSEC",
                severity="Low",
                description="DNSSEC validation status could not be conclusively determined during the scan.",
                evidence=dnssec_result["explanation"],
                risk_explanation="Transient resolver errors or timeouts prevented DNSSEC chain verification.",
                recommendation="Re-run the scan or inspect DS/DNSKEY records directly with a validating resolver.",
                finding_status="Unavailable",
            )
        )
    elif dnssec_status == "Secure":
        findings.append(
            _finding(
                title="DNSSEC Cryptographically Validated (Secure)",
                category="DNSSEC",
                severity="Informational",
                description="DNSSEC chain of trust verified with Authenticated Data (AD=1).",
                evidence=dnssec_result["explanation"],
                risk_explanation="DNSSEC protects domain records against DNS spoofing and cache poisoning.",
                recommendation="Monitor key rollover schedules and RRSIG expiration dates.",
                finding_status="Verified",
            )
        )

    # 7. CAA Checks
    if caa_result["status"] == "Missing":
        findings.append(
            _finding(
                title="Missing CAA Records",
                category="CAA",
                severity="Low",
                description=f"No Certification Authority Authorization (CAA) records exist for {domain}.",
                evidence="CAA query returned no records.",
                risk_explanation="Without CAA, any publicly trusted CA can issue TLS certificates for the domain if validation is tricked or compromised.",
                recommendation="Publish CAA 'issue' and 'issuewild' records restricting certificate issuance to your approved CAs and optionally add an 'iodef' reporting address.",
            )
        )
    elif caa_result["status"] == "Configured":
        findings.append(
            _finding(
                title="CAA Records Configured",
                category="CAA",
                severity="Informational",
                description="Domain restricts TLS certificate issuance via CAA records.",
                evidence=" | ".join(caa_result["records"]),
                risk_explanation="CAA reduces the risk of unauthorized certificate issuance.",
                recommendation="Keep CAA issuer entries aligned with active TLS certificate vendors.",
                finding_status="Verified",
            )
        )

    # 8. Dangling CNAME Detection
    for c_item in cname_analysis:
        c_status = c_item["status"]
        if c_status == "Possible dangling reference":
            findings.append(
                _finding(
                    title=f"Possible Dangling CNAME on {c_item['record_name']}",
                    category="CNAME",
                    severity="High",
                    description=f"CNAME {c_item['record_name']} -> {c_item['target']} returned NXDOMAIN on a cloud/hosting suffix.",
                    evidence=f"Target: {c_item['target']} | A status: {c_item['a_status']} | AAAA status: {c_item['aaaa_status']} | Status: {c_status}",
                    risk_explanation=(
                        "If the third-party service endpoint is unclaimed, an attacker might be able to claim it "
                        "and serve content under your subdomain (subdomain takeover). Manual verification is required."
                    ),
                    recommendation="Verify whether the target resource is still active; if decommissioned, remove the CNAME record immediately.",
                    finding_status="Possible dangling reference",
                )
            )
        elif c_status == "Unresolved target":
            consistency_issues.append(f"Unresolved CNAME target {c_item['target']} for {c_item['record_name']}")
            findings.append(
                _finding(
                    title=f"Unresolved CNAME Target on {c_item['record_name']}",
                    category="CNAME",
                    severity="Medium",
                    description=f"CNAME target '{c_item['target']}' did not resolve to A or AAAA addresses.",
                    evidence=f"Target: {c_item['target']} | A: {c_item['a_status']} | AAAA: {c_item['aaaa_status']}",
                    risk_explanation="Unresolved CNAME chains cause service outages and may indicate stale infrastructure.",
                    recommendation="Confirm whether the target hostname is still needed or update/remove the CNAME record.",
                    finding_status="Unresolved target",
                )
            )
        elif c_status == "Requires manual verification":
            findings.append(
                _finding(
                    title=f"CNAME Target Resolution Requires Verification ({c_item['record_name']})",
                    category="CNAME",
                    severity="Low",
                    description=f"CNAME target '{c_item['target']}' returned transient resolver errors.",
                    evidence=f"A status: {c_item['a_status']} | AAAA status: {c_item['aaaa_status']}",
                    risk_explanation="Could not confirm whether the CNAME target is active.",
                    recommendation="Manually check the CNAME destination and ensure it resolves cleanly.",
                    finding_status="Requires manual verification",
                )
            )

    # 9. MX Configuration Analysis
    if mx_result["status"] == "Misconfigured":
        consistency_issues.append("MX target resolution/configuration issue")
        findings.append(
            _finding(
                title="Misconfigured MX Target(s)",
                category="MX",
                severity="High",
                description="One or more MX records point to unresolvable hostnames or invalid IP literals.",
                evidence=(
                    f"Unresolved: {mx_result['unresolved_targets']} | IP literals: {mx_result['ip_literal_targets']}"
                ),
                risk_explanation="RFC 5321 prohibits IP literals in MX records, and unresolvable MX targets cause email delivery failures.",
                recommendation="Point MX records only to valid hostnames that resolve to public A/AAAA records.",
            )
        )
    elif mx_result["status"] == "Single MX (No Redundancy)":
        findings.append(
            _finding(
                title="Single MX Record Without Redundancy",
                category="MX",
                severity="Low",
                description="Only one MX mail exchanger is configured.",
                evidence=str(mx_result["records"][0]["raw"]),
                risk_explanation="If the single mail exchanger experiences downtime, inbound email delivery may be delayed or bounced.",
                recommendation="Consider adding a secondary backup MX record if high availability is required.",
            )
        )

    # 10. Nameserver Analysis
    if ns_result["status"] == "Missing":
        consistency_issues.append("Missing NS records")
        findings.append(
            _finding(
                title="No Authoritative NS Records Returned",
                category="Nameservers",
                severity="High",
                description="DNS query returned no authoritative nameservers for this domain.",
                evidence=ns_result["explanation"],
                risk_explanation="Missing or unreachable NS delegation leads to domain resolution failure.",
                recommendation="Verify NS delegation at the domain registrar and authoritative DNS host.",
            )
        )
    elif ns_result["status"] == "Single Nameserver":
        findings.append(
            _finding(
                title="Single Authoritative Nameserver (No Redundancy)",
                category="Nameservers",
                severity="Medium",
                description=f"Only one nameserver ({ns_result['nameservers'][0]}) is configured.",
                evidence=", ".join(ns_result["nameservers"]),
                risk_explanation="RFC 2182 recommends at least two geographically/topologically diverse nameservers to prevent single-point-of-failure outages.",
                recommendation="Configure at least two authoritative nameservers on separate networks.",
            )
        )
    elif ns_result["status"] == "Issues Detected":
        consistency_issues.append("Unresolvable nameserver(s)")
        findings.append(
            _finding(
                title="Unresolvable Authoritative Nameserver(s)",
                category="Nameservers",
                severity="High",
                description="One or more NS hostnames failed to resolve to IPv4/IPv6 addresses.",
                evidence=f"Unresolved NS: {', '.join(ns_result['unresolved_ns'])}",
                risk_explanation="Lame or unresolvable delegation degrades DNS reliability and can cause intermittent resolution failures.",
                recommendation="Ensure glue records and A/AAAA records exist for all listed authoritative nameservers.",
            )
        )
    elif ns_result["status"] == "SOA/NS Mismatch":
        consistency_issues.append("SOA primary NS not in NS set")
        findings.append(
            _finding(
                title="SOA Primary Nameserver Not Listed in NS Records",
                category="DNS Consistency",
                severity="Low",
                description=f"SOA MNAME '{ns_result['soa_primary_ns']}' is not present in the authoritative NS list.",
                evidence=f"SOA MNAME: {ns_result['soa_primary_ns']} | NS: {', '.join(ns_result['nameservers'])}",
                risk_explanation="Inconsistent SOA and NS records may indicate hidden primary configurations or stale zone metadata.",
                recommendation="Confirm whether a hidden-primary setup is intentional; otherwise align SOA MNAME with an active NS record.",
            )
        )

    # DKIM finding (when checked)
    if dkim_result["check_status"] == "performed":
        if dkim_result["status"] == "Not Found for Selector":
            findings.append(
                _finding(
                    title=f"DKIM Record Not Found for Selector '{dkim_result['selector']}'",
                    category="DKIM",
                    severity="Medium",
                    description=dkim_result["explanation"],
                    evidence=f"Queried {dkim_result['qname']} TXT",
                    risk_explanation="If the active selector lacks a valid public key, receivers cannot verify DKIM signatures.",
                    recommendation="Verify the active selector name in your mail provider and ensure its TXT/CNAME record is published.",
                )
            )
        elif dkim_result["revoked"]:
            findings.append(
                _finding(
                    title=f"DKIM Key Revoked for Selector '{dkim_result['selector']}'",
                    category="DKIM",
                    severity="Low",
                    description="The DKIM record has an empty public key (p=), indicating the selector has been revoked.",
                    evidence=dkim_result["record"] or "",
                    risk_explanation="Messages signed with this selector will fail DKIM verification.",
                    recommendation="Ensure outbound mail uses an active non-revoked DKIM selector.",
                )
            )
        elif dkim_result["status"].startswith("Valid"):
            findings.append(
                _finding(
                    title=f"DKIM Key Verified for Selector '{dkim_result['selector']}'",
                    category="DKIM",
                    severity="Informational",
                    description=dkim_result["explanation"],
                    evidence=dkim_result["record"] or "",
                    risk_explanation="Valid DKIM signing enables cryptographic message integrity and DMARC alignment.",
                    recommendation="Rotate DKIM keys periodically and keep unused selectors cleaned up.",
                    finding_status="Verified",
                )
            )

    # 12. TXT Verification summary (Informational)
    verif = [t for t in txt_classification if t["classification"].startswith("Domain Verification")]
    if verif:
        findings.append(
            _finding(
                title=f"Third-Party Service Verification TXT Records Detected ({len(verif)})",
                category="TXT Analysis",
                severity="Informational",
                description="Public TXT records indicate domain ownership verification for external SaaS/cloud services.",
                evidence="; ".join(f"{v['classification']}" for v in verif),
                risk_explanation="Old verification tokens may reveal historical third-party integrations; remove stale tokens when services are decommissioned.",
                recommendation="Audit third-party verification TXT records periodically and delete unused entries.",
                finding_status="Informational",
            )
        )

    # 13. DNS Query Errors & Non-Public IP in Public DNS
    for rtype, res in raw_results.items():
        if rtype == "WWW_CNAME":
            continue
        if res.status in ("NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT", "ERROR"):
            consistency_issues.append(f"{rtype} query returned {res.status}")
            findings.append(
                _finding(
                    title=f"DNS Query Issue on {rtype} Lookup ({res.status})",
                    category="DNS Availability",
                    severity="High" if res.status in ("NXDOMAIN", "SERVFAIL", "REFUSED") else "Medium",
                    description=f"Querying {rtype} records for {domain} returned status {res.status}.",
                    evidence=res.error_detail or res.status,
                    risk_explanation="DNS resolution errors prevent reliable record retrieval and may affect domain availability or security checks.",
                    recommendation="Investigate authoritative nameserver responsiveness, delegation health, and DNSSEC status.",
                )
            )

    # Check A / AAAA for private/loopback IP exposure
    for r in records:
        if r.record_type in ("A", "AAAA") and r.query_status == "NOERROR" and r.record_value:
            if is_non_public_ip(r.record_value):
                consistency_issues.append(f"Non-public IP {r.record_value} in public {r.record_type} record")
                findings.append(
                    _finding(
                        title=f"Non-Public IP Address Published in Public {r.record_type} Record",
                        category="DNS Consistency",
                        severity="Medium",
                        description=f"Public DNS {r.record_type} record resolves to non-routable/internal IP {r.record_value}.",
                        evidence=f"{r.record_name} {r.record_type} -> {r.record_value}",
                        risk_explanation="Publishing internal RFC1918/loopback addresses in public DNS leaks internal addressing topology and fails external reachability.",
                        recommendation="Restrict internal IP records to private split-horizon DNS zones.",
                    )
                )

    return {
        "findings": findings,
        "consistency_issues": consistency_issues,
    }
