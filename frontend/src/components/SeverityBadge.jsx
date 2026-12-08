const SEVERITY_MAP = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/40',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Low: 'bg-blue-500/15 text-blue-400 border-blue-500/40',
  Informational: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
};

export default function SeverityBadge({ severity }) {
  const cls = SEVERITY_MAP[severity] || 'bg-slate-500/15 text-slate-300 border-slate-500/40';
  return (
    <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      {severity || 'Unknown'}
    </span>
  );
}
