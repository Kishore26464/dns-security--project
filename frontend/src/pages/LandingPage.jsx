import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Database,
  FileText,
  Lock,
  MailCheck,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const FEATURES = [
  { title: 'DNS Record Analysis', desc: 'Collects and normalizes A, AAAA, MX, NS, SOA, TXT, CNAME, and CAA records.', icon: Database },
  { title: 'DNSSEC Validation', desc: 'Inspects DS, DNSKEY, RRSIG, and resolver AD flags to detect insecure or bogus chains.', icon: Lock },
  { title: 'SPF Validation', desc: 'Evaluates syntax, duplicate SPF records, +all/?all/~all context, and 10-lookup limits.', icon: MailCheck },
  { title: 'DKIM Verification', desc: 'Validates DKIM public keys for known selectors with transparent discovery notes.', icon: CheckCircle2 },
  { title: 'DMARC Analysis', desc: 'Checks _dmarc policy strength (none, quarantine, reject), pct, and reporting URIs.', icon: ShieldCheck },
  { title: 'DNS Misconfiguration Detection', desc: 'Identifies dangling CNAMEs, unresolvable MX/NS targets, and resolver errors.', icon: ShieldAlert },
  { title: 'Security Risk Assessment', desc: 'Weighted 0–100 scoring with coverage metrics and explained deductions.', icon: Activity },
  { title: 'Automated Security Reports', desc: 'Generates structured 20-section assessments with PDF, CSV, and print exports.', icon: FileText },
];

const STEPS = [
  { step: '01', title: 'Submit Public Domain', desc: 'Enter a validated public domain and optional DKIM selector with authorization confirmation.' },
  { step: '02', title: 'Live Recursive Analysis', desc: 'Asynchronous dnspython queries collect records and test DNSSEC, SPF, DMARC, CAA, MX, and NS.' },
  { step: '03', title: 'Detect & Score Risks', desc: 'The rule-based misconfiguration engine classifies findings and calculates a transparent weighted score.' },
  { step: '04', title: 'Remediate & Export', desc: 'Review step-by-step remediation examples, compare domains, and export PDF/CSV reports.' },
];

const CHECKS = [
  'Missing or Weak DMARC (p=none, syntax, rua/ruf)',
  'Missing, Duplicate, or Permissive SPF (+all, >10 lookups)',
  'DNSSEC Secure vs Insecure vs Bogus Validation',
  'Missing CAA Certificate Issuance Restrictions',
  'Dangling CNAME & Unresolved Target Detection',
  'MX Target Resolution & Null MX Support',
  'Nameserver Redundancy & SOA Consistency',
  'DNS Query Errors (NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT)',
];

export default function LandingPage() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100">
      {/* Header */}
      <header className="border-b border-slate-800/80 bg-[#0B1120]/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <img src="/logo.svg" alt="DNS Shield" className="w-8 h-8" />
            <div>
              <span className="font-bold text-white text-base tracking-tight">DNS Shield</span>
              <span className="hidden sm:block text-[10px] uppercase tracking-widest text-cyan-400">
                DNS Security Platform
              </span>
            </div>
          </Link>

          <nav className="hidden md:flex items-center gap-6 text-sm text-slate-300">
            <a href="#features" className="hover:text-cyan-400 transition-colors">Features</a>
            <a href="#how-it-works" className="hover:text-cyan-400 transition-colors">How It Works</a>
            <a href="#checks" className="hover:text-cyan-400 transition-colors">Security Checks</a>
            <a href="#about" className="hover:text-cyan-400 transition-colors">About</a>
          </nav>

          <div className="flex items-center gap-3">
            {user ? (
              <Link
                to="/dashboard"
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-sm font-semibold text-white hover:opacity-95 transition"
              >
                Open Dashboard
              </Link>
            ) : (
              <>
                <Link to="/login" className="text-sm font-medium text-slate-300 hover:text-white px-3 py-2">
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-sm font-semibold text-white hover:opacity-95 transition"
                >
                  Get Started
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="relative overflow-hidden border-b border-slate-800/70">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,_rgba(6,182,212,0.14),_transparent_55%),radial-gradient(ellipse_at_bottom_left,_rgba(139,92,246,0.12),_transparent_55%)] pointer-events-none" />
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-20 lg:py-28 relative">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-xs font-medium mb-6">
              <Shield className="w-3.5 h-3.5" />
              DNS Security Analysis and Misconfiguration Detection System
            </div>
            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-white leading-tight">
              Discover DNS Security Risks{' '}
              <span className="bg-gradient-to-r from-cyan-400 via-blue-400 to-purple-400 bg-clip-text text-transparent">
                Before Attackers Do.
              </span>
            </h1>
            <p className="mt-6 text-lg text-slate-300 leading-relaxed max-w-2xl">
              Analyze DNS configurations, detect security misconfigurations, evaluate domain security posture, and
              receive actionable remediation recommendations through an intelligent DNS security analysis platform.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-4">
              <Link
                to={user ? '/scan' : '/register'}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold shadow-lg shadow-cyan-500/20 transition-all"
              >
                <Search className="w-4 h-4" />
                Start DNS Scan
              </Link>
              <Link
                to={user ? '/dashboard' : '/login'}
                className="inline-flex items-center gap-2 px-6 py-3 rounded-lg bg-[#182235] hover:bg-[#1F2C43] border border-[#26334D] text-slate-200 font-semibold transition-colors"
              >
                Get Started
                <ArrowRight className="w-4 h-4" />
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="features" className="max-w-7xl mx-auto px-4 sm:px-6 py-16">
        <div className="mb-10">
          <h2 className="text-2xl sm:text-3xl font-bold text-white">Comprehensive DNS Security Capabilities</h2>
          <p className="mt-2 text-slate-400 max-w-2xl">
            Built for security analysts and engineers to inspect real DNS zone posture without fabricated metrics.
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {FEATURES.map(({ title, desc, icon: Icon }) => (
            <div key={title} className="soc-card p-5 hover:border-cyan-500/40 transition-colors">
              <div className="w-10 h-10 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 mb-4">
                <Icon className="w-5 h-5" />
              </div>
              <h3 className="text-sm font-semibold text-white">{title}</h3>
              <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="border-y border-slate-800/70 bg-[#111827]/50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-16">
          <h2 className="text-2xl sm:text-3xl font-bold text-white mb-10">How DNS Shield Works</h2>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-5">
            {STEPS.map((item) => (
              <div key={item.step} className="soc-card p-5">
                <span className="text-xs font-mono font-bold text-cyan-400">STEP {item.step}</span>
                <h3 className="mt-2 text-base font-semibold text-white">{item.title}</h3>
                <p className="mt-2 text-xs text-slate-400 leading-relaxed">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Security Checks */}
      <section id="checks" className="max-w-7xl mx-auto px-4 sm:px-6 py-16">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-10 items-center">
          <div>
            <h2 className="text-2xl sm:text-3xl font-bold text-white">Rule-Based Misconfiguration Engine</h2>
            <p className="mt-3 text-sm text-slate-400 leading-relaxed">
              Every scan performs real recursive DNS resolution using dnspython with strict timeout, SSRF, and
              rate-limit controls—distinguishing missing records, failed queries, unavailable checks, and confirmed
              misconfigurations.
            </p>
            <div className="mt-6 grid grid-cols-1 sm:grid-cols-2 gap-3">
              {CHECKS.map((chk) => (
                <div key={chk} className="flex items-start gap-2.5 text-xs text-slate-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>{chk}</span>
                </div>
              ))}
            </div>
          </div>

          <div id="about" className="soc-card p-6 space-y-4">
            <h3 className="text-lg font-semibold text-white">About the Project</h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              The <strong>DNS Security Analysis and Misconfiguration Detection System</strong> (DNS Shield) is a
              full-stack cybersecurity assessment platform combining a React + Tailwind SOC dashboard with a FastAPI +
              dnspython analysis engine and SQLite persistence.
            </p>
            <p className="text-xs text-slate-400 leading-relaxed">
              Designed for transparent security auditing: scores are normalized strictly across executed checks,
              assumptions and selector limitations are explicitly disclosed, and no automated changes are made to
              external DNS zones.
            </p>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-slate-800 bg-[#111827] py-8">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-2">
            <img src="/logo.svg" alt="DNS Shield" className="w-5 h-5" />
            <span>DNS Shield — DNS Security Analysis and Misconfiguration Detection System</span>
          </div>
          <span>Passive Public DNS Assessment Platform</span>
        </div>
      </footer>
    </div>
  );
}
