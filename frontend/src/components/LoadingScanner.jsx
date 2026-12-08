import { useEffect, useState } from 'react';
import { CheckCircle2, Loader2, Shield } from 'lucide-react';

const SCAN_STAGES = [
  'Validating domain & SSRF safety rules',
  'Collecting A, AAAA, MX, NS, SOA, TXT, CNAME & CAA records',
  'Probing DNSSEC chain of trust (DS, DNSKEY, AD flag)',
  'Analyzing SPF, DMARC & DKIM policies',
  'Running misconfiguration detection & scoring engines',
];

export default function LoadingScanner({ domain }) {
  const [activeStage, setActiveStage] = useState(0);

  useEffect(() => {
    const timer = setInterval(() => {
      setActiveStage((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 900);
    return () => clearInterval(timer);
  }, []);

  const progress = Math.round(((activeStage + 1) / SCAN_STAGES.length) * 100);

  return (
    <div className="soc-card p-6 border-cyan-500/30">
      <div className="flex items-center justify-between gap-4 mb-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Shield className="w-5 h-5 animate-pulse" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Scanning <span className="text-cyan-400 font-mono">{domain}</span>
            </h3>
            <p className="text-xs text-slate-400">Executing live recursive DNS & security checks...</p>
          </div>
        </div>
        <span className="text-xs font-mono text-cyan-400">{progress}%</span>
      </div>

      <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden mb-5">
        <div
          className="h-full bg-gradient-to-r from-cyan-500 to-purple-500 transition-all duration-500"
          style={{ width: `${progress}%` }}
        />
      </div>

      <div className="space-y-2.5">
        {SCAN_STAGES.map((stage, idx) => {
          const done = idx < activeStage;
          const current = idx === activeStage;
          return (
            <div key={stage} className="flex items-center gap-2.5 text-xs">
              {done ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : current ? (
                <Loader2 className="w-4 h-4 text-cyan-400 animate-spin shrink-0" />
              ) : (
                <span className="w-4 h-4 rounded-full border border-slate-700 shrink-0" />
              )}
              <span className={done ? 'text-slate-300' : current ? 'text-cyan-300 font-medium' : 'text-slate-500'}>
                {stage}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
