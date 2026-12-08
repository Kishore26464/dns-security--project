import { useState } from 'react';
import { BookOpen, CheckCircle2, Copy, Check } from 'lucide-react';

const GUIDES = [
  {
    id: 'DNSSEC',
    title: 'DNSSEC (Domain Name System Security Extensions)',
    whatItMeans:
      'DNSSEC adds cryptographic signatures (RRSIG) and key delegation (DNSKEY/DS) so recursive resolvers can verify DNS responses have not been forged or tampered with.',
    whyItMatters:
      'Without DNSSEC, attackers on-path or via cache poisoning can redirect users to malicious IP addresses while appearing legitimate.',
    risk: 'Medium (Unprotected against spoofing) to Critical (if Bogus/broken DS causes SERVFAIL outages).',
    howToFix: [
      'Enable DNSSEC signing in your authoritative DNS provider control panel.',
      'Copy the generated DS record (Key Tag, Algorithm, Digest Type, Digest) to your domain registrar.',
      'Wait for parent zone propagation and verify AD=1 on validating resolvers.',
    ],
    example: `; DS record published at parent registrar (example)\nexample.com.  IN  DS  2371 13 2 1F987...ABC123`,
    verify: 'dig +dnssec example.com SOA @1.1.1.1  # Look for "flags: ... ad" and RRSIG',
  },
  {
    id: 'SPF',
    title: 'SPF (Sender Policy Framework)',
    whatItMeans:
      'SPF is a TXT record at the domain apex declaring which mail servers and IP ranges are authorized to send email on behalf of the domain.',
    whyItMatters:
      'Missing, duplicate, or overly permissive (+all) SPF records allow attackers to spoof your domain without failing IP authorization checks.',
    risk: 'High when missing or duplicate; Critical when configured with +all.',
    howToFix: [
      'Maintain strictly ONE v=spf1 TXT record at the apex domain.',
      'List only authorized sending IPs and provider includes, keeping total DNS lookups <= 10.',
      'End with -all (HardFail) or ~all (SoftFail paired with enforced DMARC). Never use +all.',
    ],
    example: `example.com.  3600  IN  TXT  "v=spf1 include:_spf.google.com ip4:198.51.100.10 -all"`,
    verify: 'dig TXT example.com +short | grep "v=spf1"',
  },
  {
    id: 'DMARC',
    title: 'DMARC (Domain-based Message Authentication, Reporting & Conformance)',
    whatItMeans:
      'DMARC sits at _dmarc.<domain> and instructs receiving mail servers how to handle messages failing SPF/DKIM alignment, while sending aggregate/forensic reports.',
    whyItMatters:
      'Without an enforced DMARC policy (quarantine/reject), spoofed emails using your From: domain can still reach recipient inboxes.',
    risk: 'High when missing; Medium when set to p=none (monitoring only).',
    howToFix: [
      'Start with p=none and a valid mailto: rua address to gather visibility on legitimate senders.',
      'Confirm SPF and DKIM alignment for all authorized mail streams.',
      'Gradually enforce p=quarantine and then p=reject (pct=100).',
    ],
    example: `_dmarc.example.com.  3600  IN  TXT  "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.com; pct=100"`,
    verify: 'dig TXT _dmarc.example.com +short',
  },
  {
    id: 'DKIM',
    title: 'DKIM (DomainKeys Identified Mail)',
    whatItMeans:
      'DKIM publishes public cryptographic keys at <selector>._domainkey.<domain> so receivers can verify email signatures and message integrity.',
    whyItMatters:
      'DKIM survives email forwarding (unlike SPF IP checks) and provides strong cryptographic alignment for DMARC.',
    risk: 'Medium if active selector is missing or revoked.',
    howToFix: [
      'Generate 2048-bit DKIM keys inside your email provider (e.g., Google Workspace, Microsoft 365).',
      'Publish the provided TXT or CNAME record at <selector>._domainkey.<domain>.',
      'Enable DKIM signing in your mail platform and test with a known selector.',
    ],
    example: `selector1._domainkey.example.com.  3600  IN  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."`,
    verify: 'dig TXT selector1._domainkey.example.com +short',
  },
  {
    id: 'CAA',
    title: 'CAA (Certification Authority Authorization)',
    whatItMeans:
      'CAA records specify which Certificate Authorities (CAs) are authorized to issue TLS/SSL certificates for your domain.',
    whyItMatters:
      'Without CAA, any of dozens of globally trusted CAs can issue certificates for your domain if a validation check is bypassed.',
    risk: 'Low — Defense-in-depth control against unauthorized TLS certificate issuance.',
    howToFix: [
      'Identify the CAs your organization uses (e.g., letsencrypt.org, digicert.com).',
      'Publish issue and issuewild records, plus an optional iodef reporting URI.',
    ],
    example: `example.com.  3600  IN  CAA  0 issue "letsencrypt.org"\nexample.com.  3600  IN  CAA  0 issuewild ";"\nexample.com.  3600  IN  CAA  0 iodef "mailto:security@example.com"`,
    verify: 'dig CAA example.com +short',
  },
  {
    id: 'MX',
    title: 'MX (Mail Exchanger) Records',
    whatItMeans:
      'MX records specify prioritized mail servers responsible for accepting inbound SMTP email for a domain.',
    whyItMatters:
      'Pointing MX to unresolvable hostnames or IP literals breaks email delivery; non-mail domains should publish Null MX to prevent unwanted delivery attempts.',
    risk: 'High if target is unresolvable/IP literal; Low if single MX lacks redundancy.',
    howToFix: [
      'Ensure every MX target is a hostname (never an IP address) with valid A/AAAA records.',
      'Configure primary and secondary MX priorities where redundancy is needed.',
      'For domains that never receive email, publish RFC 7505 Null MX (0 .).',
    ],
    example: `example.com.  3600  IN  MX  10 mail1.example.com.\nexample.com.  3600  IN  MX  20 mail2.example.com.`,
    verify: 'dig MX example.com +short',
  },
  {
    id: 'NS',
    title: 'NS (Authoritative Nameservers)',
    whatItMeans:
      'NS records delegate DNS authority for a zone to redundant authoritative nameserver hostnames.',
    whyItMatters:
      'Single nameservers or lame/unresolvable NS delegations create single points of failure and domain resolution outages.',
    risk: 'High if NS targets fail to resolve; Medium for single nameserver configurations.',
    howToFix: [
      'Publish at least two geographically and topologically diverse authoritative nameservers.',
      'Verify glue/A/AAAA records resolve cleanly for every NS hostname.',
      'Keep SOA MNAME aligned with an authoritative nameserver unless intentionally using a hidden primary.',
    ],
    example: `example.com.  86400  IN  NS  ns1.dnsprovider.net.\nexample.com.  86400  IN  NS  ns2.dnsprovider.net.`,
    verify: 'dig NS example.com +short',
  },
  {
    id: 'TTL',
    title: 'TTL (Time To Live) & Record Hygiene',
    whatItMeans:
      'TTL controls how long recursive resolvers cache DNS responses (in seconds) before re-querying authoritative nameservers.',
    whyItMatters:
      'Excessively high TTLs delay emergency failovers or security fixes; overly low TTLs increase query load and latency.',
    risk: 'Informational / Operational — Impacts incident response agility and DNS availability.',
    howToFix: [
      'Use standard TTLs (300–3600s) for dynamic records (A, AAAA, CNAME, TXT) and longer TTLs (3600–86400s) for stable NS records.',
      'Lower TTLs ahead of planned migrations, then restore normal values afterward.',
      'Remove stale CNAMEs and decommissioned verification TXT tokens regularly.',
    ],
    example: `www.example.com.  300  IN  CNAME  app.example.com.`,
    verify: 'dig A example.com +noall +answer',
  },
];

export default function RemediationPage() {
  const [activeId, setActiveId] = useState('DNSSEC');
  const [copied, setCopied] = useState(false);

  const guide = GUIDES.find((g) => g.id === activeId) || GUIDES[0];

  const handleCopy = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">DNS Remediation Guide</h1>
        <p className="text-sm text-slate-400">
          Practical, safe configuration guidance and verification commands. DNS Shield never modifies DNS records automatically.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {GUIDES.map((g) => (
          <button
            key={g.id}
            onClick={() => setActiveId(g.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold border transition-colors ${
              activeId === g.id
                ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                : 'bg-[#182235] text-slate-400 border-[#26334D] hover:text-white'
            }`}
          >
            {g.id}
          </button>
        ))}
      </div>

      <div className="soc-card p-6 space-y-5">
        <div className="flex items-start gap-3">
          <div className="p-2.5 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
            <BookOpen className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">{guide.title}</h2>
            <p className="text-xs text-amber-300 mt-1">Risk Profile: {guide.risk}</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="p-4 rounded-lg bg-[#0F172A] border border-slate-800">
            <h3 className="font-semibold text-cyan-400 uppercase tracking-wider mb-1.5">What It Means</h3>
            <p className="text-slate-300 leading-relaxed">{guide.whatItMeans}</p>
          </div>
          <div className="p-4 rounded-lg bg-[#0F172A] border border-slate-800">
            <h3 className="font-semibold text-purple-400 uppercase tracking-wider mb-1.5">Why It Matters</h3>
            <p className="text-slate-300 leading-relaxed">{guide.whyItMatters}</p>
          </div>
        </div>

        <div>
          <h3 className="text-xs font-semibold text-emerald-400 uppercase tracking-wider mb-2">How To Fix It</h3>
          <ul className="space-y-2 text-xs text-slate-300">
            {guide.howToFix.map((step, i) => (
              <li key={i} className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">Safe Example Configuration</h3>
            <button
              onClick={() => handleCopy(guide.example)}
              className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:underline"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto">
            {guide.example}
          </pre>
        </div>

        <div>
          <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">Verification Steps</h3>
          <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto">
            {guide.verify}
          </pre>
        </div>
      </div>
    </div>
  );
}
