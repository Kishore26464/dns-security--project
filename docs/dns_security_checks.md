# DNS Security Checks & Risk Scoring Methodology

## Implemented Detection Rules
1. **Missing DMARC**: Queries `_dmarc.<domain>` TXT for `v=DMARC1`.
2. **Weak DMARC Policy**: Flags `p=none`, missing `p=`, invalid syntax, partial `pct<100`, or malformed `rua`/`ruf` URIs.
3. **Missing SPF**: Checks apex `TXT` for `v=spf1`.
4. **SPF Permissive Configuration**: Flags `+all` (Critical), `?all` (Medium), missing `all`, and contextualizes `~all` based on DMARC enforcement.
5. **Multiple SPF Records**: Detects duplicate `v=spf1` records (RFC 7208 PermError).
6. **SPF Lookup Limit**: Counts direct and nested `include:`/`a`/`mx`/`ptr`/`exists`/`redirect` lookups against the 10-lookup RFC 7208 threshold.
7. **DNSSEC Validation**: Evaluates `AD` flag, `DS`, `DNSKEY`, `RRSIG`, and `CD=1` fallback to classify `Secure`, `Insecure`, `Bogus / validation failure`, or `Indeterminate`.
8. **Missing CAA**: Checks CAA records (`issue`, `issuewild`, `iodef`).
9. **Dangling CNAME Detection**: Resolves CNAME targets and classifies `Target resolved`, `Unresolved target`, `Possible dangling reference`, or `Requires manual verification`.
10. **MX Analysis**: Validates Null MX (`0 .`), resolves MX hostnames, flags IP literals and unresolvable targets.
11. **Nameserver Analysis**: Checks NS count (>=2), resolves NS targets, compares SOA `MNAME` with NS list.
12. **TXT Verification Identification**: Recognizes Google, Microsoft, Apple, Atlassian, Meta, Stripe, Zoom, Slack, DocuSign, Adobe, Cloudflare, etc.
13. **DNS Query Errors & Private IP Exposure**: Surfaces `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `TIMEOUT`, and non-public IPv4/IPv6 answers.

## Weighted Scoring (0–100)
| Control | Weight |
|---|---|
| DNSSEC | 20 |
| DMARC | 20 |
| SPF | 20 |
| CAA | 10 |
| Nameservers | 10 |
| MX | 10 |
| DNS Consistency | 10 |

- Unavailable checks are excluded from the denominator (`performed_max`), and `scan_coverage` reflects the percentage of total weights evaluated.
- Scans with `<100%` coverage are marked **Preliminary**.
- Risk Bands: `90–100 Strong`, `75–89 Good`, `60–74 Moderate`, `40–59 Weak`, `0–39 Poor`.
