export function formatDateTime(isoString) {
  if (!isoString) return 'N/A';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return '—';
  return `${Number(seconds).toFixed(2)}s`;
}

export function getRiskColor(riskLevel) {
  switch (riskLevel) {
    case 'Strong':
      return { text: 'text-emerald-400', bg: 'bg-emerald-500/15', border: 'border-emerald-500/30', hex: '#10B981' };
    case 'Good':
      return { text: 'text-cyan-400', bg: 'bg-cyan-500/15', border: 'border-cyan-500/30', hex: '#06B6D4' };
    case 'Moderate':
      return { text: 'text-amber-400', bg: 'bg-amber-500/15', border: 'border-amber-500/30', hex: '#F59E0B' };
    case 'Weak':
      return { text: 'text-orange-400', bg: 'bg-orange-500/15', border: 'border-orange-500/30', hex: '#F97316' };
    case 'Poor':
      return { text: 'text-red-400', bg: 'bg-red-500/15', border: 'border-red-500/30', hex: '#EF4444' };
    default:
      return { text: 'text-slate-400', bg: 'bg-slate-500/15', border: 'border-slate-500/30', hex: '#94A3B8' };
  }
}

export function getScoreStrokeColor(score) {
  if (score === null || score === undefined) return '#64748B';
  if (score >= 90) return '#10B981';
  if (score >= 75) return '#06B6D4';
  if (score >= 60) return '#F59E0B';
  if (score >= 40) return '#F97316';
  return '#EF4444';
}

export function exportRowsToCsv(filename, headers, rows) {
  const escape = (val) => {
    const s = String(val ?? '');
    return `"${s.replace(/"/g, '""')}"`;
  };
  const csv = [headers.map(escape).join(','), ...rows.map((r) => r.map(escape).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
