import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { GitCompare, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import ChartCard from '../components/ChartCard';
import EmptyState from '../components/EmptyState';
import { extractErrorMessage } from '../services/api';
import { scanService } from '../services/scanService';
import { getRiskColor } from '../utils/formatters';

export default function ComparePage() {
  const [scannedDomains, setScannedDomains] = useState([]);
  const [selected, setSelected] = useState([]);
  const [comparison, setComparison] = useState([]);
  const [loading, setLoading] = useState(true);
  const [comparing, setComparing] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    scanService
      .listScans({ page: 1, page_size: 100 })
      .then((res) => {
        const unique = Array.from(new Set((res.items || []).map((s) => s.domain)));
        setScannedDomains(unique);
        if (unique.length >= 2) {
          setSelected([unique[0], unique[1]]);
        }
      })
      .finally(() => setLoading(false));
  }, []);

  const toggleDomain = (dom) => {
    setSelected((prev) =>
      prev.includes(dom) ? prev.filter((d) => d !== dom) : prev.length < 5 ? [...prev, dom] : prev
    );
  };

  const handleCompare = async () => {
    if (selected.length < 2) {
      setError('Select at least 2 previously scanned domains.');
      return;
    }
    setError('');
    setComparing(true);
    try {
      const data = await scanService.compareDomains(selected);
      setComparison(data);
    } catch (err) {
      setError(extractErrorMessage(err, 'Comparison failed.'));
    } finally {
      setComparing(false);
    }
  };

  useEffect(() => {
    if (selected.length >= 2 && comparison.length === 0 && !comparing) {
      handleCompare();
    }
  }, [scannedDomains]);

  if (loading) {
    return <div className="soc-card h-64 animate-pulse bg-slate-800/40" />;
  }

  if (scannedDomains.length < 2) {
    return (
      <EmptyState
        icon={GitCompare}
        title="Scan at Least Two Domains to Compare"
        description="Domain comparison evaluates previously scanned domains side-by-side. Run scans for at least two distinct domains first."
        action={
          <Link
            to="/scan"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-sm"
          >
            <Search className="w-4 h-4" /> Scan Another Domain
          </Link>
        }
      />
    );
  }

  const chartData = comparison.map((c) => ({
    domain: c.domain,
    score: c.security_score ?? 0,
    critical: c.severity_counts.Critical || 0,
    high: c.severity_counts.High || 0,
    medium: c.severity_counts.Medium || 0,
    low: c.severity_counts.Low || 0,
  }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Domain Security Comparison</h1>
        <p className="text-sm text-slate-400">
          Compare security posture, protocol enforcement, and risk distributions across previously scanned domains.
        </p>
      </div>

      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Select 2–5 Scanned Domains ({selected.length} selected)
          </span>
          <button
            onClick={handleCompare}
            disabled={comparing || selected.length < 2}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-purple-600 disabled:opacity-50 text-white text-xs font-semibold"
          >
            <GitCompare className="w-4 h-4" />
            {comparing ? 'Comparing...' : 'Compare Selected'}
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          {scannedDomains.map((dom) => {
            const active = selected.includes(dom);
            return (
              <button
                key={dom}
                onClick={() => toggleDomain(dom)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors ${
                  active
                    ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                    : 'bg-[#0F172A] text-slate-400 border-slate-800 hover:text-white'
                }`}
              >
                {dom}
              </button>
            );
          })}
        </div>

        {error && <p className="text-xs text-red-400">{error}</p>}
      </div>

      {comparison.length >= 2 && (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <ChartCard title="Security Score Comparison" subtitle="Weighted 0–100 DNS security posture">
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#26334D" />
                  <XAxis dataKey="domain" stroke="#94A3B8" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
                  <Tooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', fontSize: 12 }} />
                  <Bar dataKey="score" name="Security Score" fill="#06B6D4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>

            <ChartCard title="Risk Distribution by Severity" subtitle="Actionable findings count per domain">
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#26334D" />
                  <XAxis dataKey="domain" stroke="#94A3B8" fontSize={11} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Bar dataKey="critical" name="Critical" stackId="a" fill="#EF4444" />
                  <Bar dataKey="high" name="High" stackId="a" fill="#F97316" />
                  <Bar dataKey="medium" name="Medium" stackId="a" fill="#F59E0B" />
                  <Bar dataKey="low" name="Low" stackId="a" fill="#3B82F6" />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>
          </div>

          <div className="soc-card overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="py-3 px-4">Domain</th>
                  <th className="py-3 px-4">Score / Risk</th>
                  <th className="py-3 px-4">DNSSEC</th>
                  <th className="py-3 px-4">SPF</th>
                  <th className="py-3 px-4">DMARC</th>
                  <th className="py-3 px-4">CAA</th>
                  <th className="py-3 px-4">MX</th>
                  <th className="py-3 px-4">Nameservers</th>
                  <th className="py-3 px-4">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {comparison.map((item) => {
                  const risk = getRiskColor(item.risk_level);
                  return (
                    <tr key={item.scan_id} className="hover:bg-slate-800/35">
                      <td className="py-3.5 px-4 font-mono font-semibold text-cyan-300">
                        <Link to={`/scans/${item.scan_id}`} className="hover:underline">
                          {item.domain}
                        </Link>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span className="font-bold text-white mr-2">{item.security_score ?? 'N/A'}</span>
                        <span className={`px-2 py-0.5 rounded-full border text-[10px] ${risk.bg} ${risk.text} ${risk.border}`}>
                          {item.risk_level}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-slate-300">{item.dnssec_status}</td>
                      <td className="py-3.5 px-4 text-slate-300">{item.spf_status}</td>
                      <td className="py-3.5 px-4 text-slate-300">{item.dmarc_status}</td>
                      <td className="py-3.5 px-4 text-slate-300">{item.caa_status}</td>
                      <td className="py-3.5 px-4 text-slate-300">{item.mx_status}</td>
                      <td className="py-3.5 px-4 text-slate-300">{item.ns_status}</td>
                      <td className="py-3.5 px-4 font-semibold text-white">{item.total_findings}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
