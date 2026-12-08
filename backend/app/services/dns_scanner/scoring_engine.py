from typing import Any, Dict, List, Optional


WEIGHTS = {
    "DNSSEC": 20.0,
    "DMARC": 20.0,
    "SPF": 20.0,
    "CAA": 10.0,
    "Nameservers": 10.0,
    "MX": 10.0,
    "DNS Consistency": 10.0,
}


def classify_risk(score: Optional[float]) -> str:
    if score is None:
        return "Indeterminate"
    if score >= 90:
        return "Strong"
    if score >= 75:
        return "Good"
    if score >= 60:
        return "Moderate"
    if score >= 40:
        return "Weak"
    return "Poor"


def calculate_security_score(
    dnssec_result: Dict[str, Any],
    dmarc_result: Dict[str, Any],
    spf_result: Dict[str, Any],
    caa_result: Dict[str, Any],
    ns_result: Dict[str, Any],
    mx_result: Dict[str, Any],
    consistency_issues: List[str],
    records_collected_ok: bool,
) -> Dict[str, Any]:
    """
    Transparent weighted rule-based scoring engine (0-100).
    Only scores checks that were successfully performed; unavailable checks are tracked separately.
    """
    checks_summary: List[Dict[str, Any]] = []
    deductions: List[Dict[str, Any]] = []
    unavailable_checks: List[str] = []

    earned_total = 0.0
    performed_max = 0.0

    # 1. DNSSEC (20 pts)
    if dnssec_result["check_status"] == "performed":
        performed_max += WEIGHTS["DNSSEC"]
        st = dnssec_result["status"]
        if st == "Secure":
            pts = 20.0
        elif st == "Insecure":
            pts = 5.0
            deductions.append({"category": "DNSSEC", "deduction": 15.0, "reason": "DNSSEC is not configured (Insecure)."})
        else:  # Bogus / validation failure
            pts = 0.0
            deductions.append({"category": "DNSSEC", "deduction": 20.0, "reason": "DNSSEC validation failed (Bogus)."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "DNSSEC",
                "check_status": "performed",
                "check_result": st,
                "explanation": dnssec_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["DNSSEC"],
            }
        )
    else:
        unavailable_checks.append("DNSSEC")
        checks_summary.append(
            {
                "check_name": "DNSSEC",
                "check_status": "unavailable",
                "check_result": dnssec_result["status"],
                "explanation": dnssec_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["DNSSEC"],
            }
        )

    # 2. DMARC (20 pts)
    if dmarc_result["check_status"] == "performed":
        performed_max += WEIGHTS["DMARC"]
        st = dmarc_result["status"]
        if st == "Enforced (p=reject)":
            pts = 20.0
        elif st == "Enforced (p=quarantine)":
            pts = 17.0
            deductions.append({"category": "DMARC", "deduction": 3.0, "reason": "DMARC policy is p=quarantine rather than p=reject."})
        elif st == "Monitoring Only (p=none)":
            pts = 8.0
            deductions.append({"category": "DMARC", "deduction": 12.0, "reason": "DMARC is in monitoring-only mode (p=none)."})
        elif st.startswith("Weak / Syntax Issues"):
            pts = 10.0
            deductions.append({"category": "DMARC", "deduction": 10.0, "reason": "DMARC record has tag or reporting URI syntax issues."})
        elif st == "Missing":
            pts = 0.0
            deductions.append({"category": "DMARC", "deduction": 20.0, "reason": "No DMARC record found."})
        else:
            pts = 2.0
            deductions.append({"category": "DMARC", "deduction": 18.0, "reason": f"DMARC configuration error ({st})."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "DMARC",
                "check_status": "performed",
                "check_result": st,
                "explanation": dmarc_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["DMARC"],
            }
        )
    else:
        unavailable_checks.append("DMARC")
        checks_summary.append(
            {
                "check_name": "DMARC",
                "check_status": "unavailable",
                "check_result": dmarc_result["status"],
                "explanation": dmarc_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["DMARC"],
            }
        )

    # 3. SPF (20 pts)
    if spf_result["check_status"] == "performed":
        performed_max += WEIGHTS["SPF"]
        st = spf_result["status"]
        if st in ("Valid (-all)", "Redirect"):
            pts = 20.0
        elif st == "SoftFail (~all)":
            dmarc_enforced = dmarc_result.get("policy") in ("quarantine", "reject")
            pts = 17.0 if dmarc_enforced else 14.0
            deductions.append(
                {
                    "category": "SPF",
                    "deduction": WEIGHTS["SPF"] - pts,
                    "reason": (
                        "SPF uses ~all (SoftFail) alongside enforced DMARC."
                        if dmarc_enforced
                        else "SPF uses ~all (SoftFail) without enforced DMARC."
                    ),
                }
            )
        elif st == "Lookup Limit Exceeded":
            pts = 8.0
            deductions.append({"category": "SPF", "deduction": 12.0, "reason": "SPF exceeds the RFC 7208 10-DNS-lookup limit."})
        elif st in ("Neutral (?all)", "Missing All Mechanism"):
            pts = 6.0
            deductions.append({"category": "SPF", "deduction": 14.0, "reason": f"SPF policy is weak ({st})."})
        elif st == "Missing":
            pts = 0.0
            deductions.append({"category": "SPF", "deduction": 20.0, "reason": "No SPF record found."})
        else:
            pts = 0.0
            deductions.append({"category": "SPF", "deduction": 20.0, "reason": f"SPF error ({st})."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "SPF",
                "check_status": "performed",
                "check_result": st,
                "explanation": spf_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["SPF"],
            }
        )
    else:
        unavailable_checks.append("SPF")
        checks_summary.append(
            {
                "check_name": "SPF",
                "check_status": "unavailable",
                "check_result": spf_result["status"],
                "explanation": spf_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["SPF"],
            }
        )

    # 4. CAA (10 pts)
    if caa_result["check_status"] == "performed":
        performed_max += WEIGHTS["CAA"]
        st = caa_result["status"]
        if st == "Configured":
            pts = 10.0
        else:
            pts = 3.0
            deductions.append({"category": "CAA", "deduction": 7.0, "reason": "No CAA records published to restrict CA issuance."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "CAA",
                "check_status": "performed",
                "check_result": st,
                "explanation": caa_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["CAA"],
            }
        )
    else:
        unavailable_checks.append("CAA")
        checks_summary.append(
            {
                "check_name": "CAA",
                "check_status": "unavailable",
                "check_result": caa_result["status"],
                "explanation": caa_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["CAA"],
            }
        )

    # 5. Nameservers (10 pts)
    if ns_result["check_status"] == "performed":
        performed_max += WEIGHTS["Nameservers"]
        st = ns_result["status"]
        if st == "Healthy":
            pts = 10.0
        elif st == "SOA/NS Mismatch":
            pts = 8.0
            deductions.append({"category": "Nameservers", "deduction": 2.0, "reason": "SOA primary NS is not in the NS list."})
        elif st == "Single Nameserver":
            pts = 5.0
            deductions.append({"category": "Nameservers", "deduction": 5.0, "reason": "Only a single nameserver is configured."})
        else:
            pts = 2.0
            deductions.append({"category": "Nameservers", "deduction": 8.0, "reason": f"Nameserver issue detected ({st})."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "Nameservers",
                "check_status": "performed",
                "check_result": st,
                "explanation": ns_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["Nameservers"],
            }
        )
    else:
        unavailable_checks.append("Nameservers")
        checks_summary.append(
            {
                "check_name": "Nameservers",
                "check_status": "unavailable",
                "check_result": ns_result["status"],
                "explanation": ns_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["Nameservers"],
            }
        )

    # 6. MX (10 pts)
    if mx_result["check_status"] == "performed":
        performed_max += WEIGHTS["MX"]
        st = mx_result["status"]
        if st in ("Configured", "Null MX (No Mail Accepted)"):
            pts = 10.0
        elif st == "Single MX (No Redundancy)":
            pts = 8.0
            deductions.append({"category": "MX", "deduction": 2.0, "reason": "Single MX record without backup exchanger."})
        elif st == "Missing":
            pts = 6.0
            deductions.append({"category": "MX", "deduction": 4.0, "reason": "No MX records published (if domain is web-only, consider Null MX '0 .')."})
        else:
            pts = 2.0
            deductions.append({"category": "MX", "deduction": 8.0, "reason": "MX target resolution or syntax failure."})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "MX",
                "check_status": "performed",
                "check_result": st,
                "explanation": mx_result["explanation"],
                "points_earned": pts,
                "max_points": WEIGHTS["MX"],
            }
        )
    else:
        unavailable_checks.append("MX")
        checks_summary.append(
            {
                "check_name": "MX",
                "check_status": "unavailable",
                "check_result": mx_result["status"],
                "explanation": mx_result["explanation"],
                "points_earned": None,
                "max_points": WEIGHTS["MX"],
            }
        )

    # 7. DNS Consistency (10 pts)
    if records_collected_ok:
        performed_max += WEIGHTS["DNS Consistency"]
        issue_count = len(consistency_issues)
        if issue_count == 0:
            pts = 10.0
            res_label = "Consistent"
            expl = "Core DNS records, targets, and resolver responses are consistent."
        else:
            penalty = min(10.0, issue_count * 4.0)
            pts = max(0.0, 10.0 - penalty)
            res_label = "Inconsistencies Found"
            expl = "; ".join(consistency_issues)
            deductions.append({"category": "DNS Consistency", "deduction": penalty, "reason": expl})
        earned_total += pts
        checks_summary.append(
            {
                "check_name": "DNS Consistency",
                "check_status": "performed",
                "check_result": res_label,
                "explanation": expl,
                "points_earned": pts,
                "max_points": WEIGHTS["DNS Consistency"],
            }
        )
    else:
        unavailable_checks.append("DNS Consistency")
        checks_summary.append(
            {
                "check_name": "DNS Consistency",
                "check_status": "unavailable",
                "check_result": "Unavailable",
                "explanation": "Core DNS records could not be collected reliably.",
                "points_earned": None,
                "max_points": WEIGHTS["DNS Consistency"],
            }
        )

    total_possible = sum(WEIGHTS.values())
    scan_coverage = round((performed_max / total_possible) * 100.0, 1)

    if performed_max > 0:
        normalized_score = round((earned_total / performed_max) * 100.0, 1)
    else:
        normalized_score = None

    if scan_coverage >= 85.0:
        confidence = "High"
    elif scan_coverage >= 60.0:
        confidence = "Medium"
    else:
        confidence = "Low"

    is_preliminary = scan_coverage < 100.0
    risk_level = classify_risk(normalized_score)

    explanation = (
        f"Score {normalized_score}/100 ({risk_level}) calculated from {len(WEIGHTS) - len(unavailable_checks)}/{len(WEIGHTS)} "
        f"performed weighted security checks ({scan_coverage}% coverage, {confidence} confidence)."
        if normalized_score is not None
        else "Security score could not be calculated because all weighted checks were unavailable."
    )

    return {
        "security_score": normalized_score,
        "risk_level": risk_level,
        "scan_coverage": scan_coverage,
        "confidence_level": confidence,
        "is_preliminary": is_preliminary,
        "earned_points": earned_total,
        "performed_max_points": performed_max,
        "unavailable_checks": unavailable_checks,
        "deductions": deductions,
        "checks_summary": checks_summary,
        "explanation": explanation,
    }
