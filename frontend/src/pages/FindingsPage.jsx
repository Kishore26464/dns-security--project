import { useEffect, useState } from 'react';
import { Filter, ShieldAlert } from 'lucide-react';
import EmptyState from '../components/EmptyState';
import FindingsTable from '../components/FindingsTable';
import { useDebounce } from '../hooks/useDebounce';
import { scanService } from '../services/scanService';

const SEVERITIES = ['', 'Critical', 'High', 'Medium', 'Low', 'Informational'];
const CATEGORIES = ['', 'DMARC', 'SPF', 'DNSSEC', 'DKIM', 'CAA', 'MX', 'Nameservers', 'CNAME', 'DNS Consistency', 'DNS Availability', 'TXT Analysis'];

export default function FindingsPage() {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [domain, setDomain] = useState('');
  const [scanDate, setScanDate] = useState('');
  const debouncedDomain = useDebounce(domain, 300);

  useEffect(() => {
    setLoading(true);
    scanService
      .listFindings({
        severity: severity || undefined,
        category: category || undefined,
        domain: debouncedDomain || undefined,
        scan_date: scanDate || undefined,
      })
      .then(setFindings)
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  }, [severity, category, debouncedDomain, scanDate]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Findings</h1>
        <p className="text-sm text-slate-400">
          Review evidence-backed DNS misconfigurations, severity classifications, and remediation advice.
        </p>
      </div>

      <div className="soc-card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div>
          <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Severity</label>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="soc-input w-full px-3 py-2 text-xs">
            {SEVERITIES.map((s) => (
              <option key={s || 'all'} value={s}>
                {s || 'All Severities'}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Category</label>
          <select value={category} onChange={(e) => setCategory(e.target.value)} className="soc-input w-full px-3 py-2 text-xs">
            {CATEGORIES.map((c) => (
              <option key={c || 'all'} value={c}>
                {c || 'All Categories'}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Domain</label>
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="Filter by domain..."
            className="soc-input w-full px-3 py-2 text-xs font-mono"
          />
        </div>

        <div>
          <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Scan Date</label>
          <input
            type="date"
            value={scanDate}
            onChange={(e) => setScanDate(e.target.value)}
            className="soc-input w-full px-3 py-2 text-xs"
          />
        </div>
      </div>

      {loading ? (
        <div className="soc-card h-56 animate-pulse bg-slate-800/40" />
      ) : findings.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No Security Findings Found"
          description="Try clearing your filters or run a new DNS scan to detect findings."
          action={
            <button
              onClick={() => {
                setSeverity('');
                setCategory('');
                setDomain('');
                setScanDate('');
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-800 text-xs text-slate-200 border border-slate-700"
            >
              <Filter className="w-3.5 h-3.5" /> Clear Filters
            </button>
          }
        />
      ) : (
        <div className="soc-card">
          <FindingsTable findings={findings} showDomain />
        </div>
      )}
    </div>
  );
}
