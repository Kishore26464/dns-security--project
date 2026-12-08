import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Eye, FileText, GitCompare, Search, Trash2 } from 'lucide-react';
import EmptyState from '../components/EmptyState';
import { useDebounce } from '../hooks/useDebounce';
import { scanService } from '../services/scanService';
import { formatDateTime, getRiskColor } from '../utils/formatters';

export default function ScanHistoryPage() {
  const [searchParams] = useSearchParams();
  const [scans, setScans] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState(searchParams.get('search') || '');
  const [riskLevel, setRiskLevel] = useState('');
  const [loading, setLoading] = useState(true);
  const [confirmDelete, setConfirmDelete] = useState(null);
  const debouncedSearch = useDebounce(search, 300);

  const pageSize = 10;

  const loadScans = () => {
    setLoading(true);
    scanService
      .listScans({
        search: debouncedSearch || undefined,
        risk_level: riskLevel || undefined,
        page,
        page_size: pageSize,
      })
      .then((res) => {
        setScans(res.items || []);
        setTotal(res.total || 0);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadScans();
  }, [page, debouncedSearch, riskLevel]);

  const handleDelete = async (id) => {
    await scanService.deleteScan(id);
    setConfirmDelete(null);
    loadScans();
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan History</h1>
          <p className="text-sm text-slate-400">Browse, filter, compare, or remove stored DNS security scans.</p>
        </div>
        <div className="flex gap-2">
          <Link
            to="/compare"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700"
          >
            <GitCompare className="w-4 h-4 text-purple-400" /> Compare Domains
          </Link>
          <Link
            to="/scan"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold"
          >
            <Search className="w-4 h-4" /> New Scan
          </Link>
        </div>
      </div>

      <div className="soc-card p-4 flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(1);
          }}
          placeholder="Search domain name..."
          className="soc-input flex-1 px-3.5 py-2 text-xs font-mono"
        />
        <select
          value={riskLevel}
          onChange={(e) => {
            setRiskLevel(e.target.value);
            setPage(1);
          }}
          className="soc-input px-3.5 py-2 text-xs"
        >
          <option value="">All Risk Levels</option>
          <option value="Strong">Strong (90–100)</option>
          <option value="Good">Good (75–89)</option>
          <option value="Moderate">Moderate (60–74)</option>
          <option value="Weak">Weak (40–59)</option>
          <option value="Poor">Poor (0–39)</option>
        </select>
      </div>

      {loading ? (
        <div className="soc-card h-64 animate-pulse bg-slate-800/40" />
      ) : scans.length === 0 ? (
        <EmptyState
          title="No Matching Scans"
          description="No scan history entries match your filters."
        />
      ) : (
        <div className="soc-card overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Scan ID</th>
                <th className="py-3 px-4">Domain</th>
                <th className="py-3 px-4">Date & Time</th>
                <th className="py-3 px-4">Score</th>
                <th className="py-3 px-4">Risk Level</th>
                <th className="py-3 px-4">Findings</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.map((s) => {
                const risk = getRiskColor(s.risk_level);
                return (
                  <tr key={s.id} className="hover:bg-slate-800/40">
                    <td className="py-3.5 px-4 font-mono text-slate-400">#{s.id}</td>
                    <td className="py-3.5 px-4 font-mono font-medium text-cyan-300">{s.domain}</td>
                    <td className="py-3.5 px-4 text-slate-400 whitespace-nowrap">{formatDateTime(s.started_at)}</td>
                    <td className="py-3.5 px-4 font-bold text-white">
                      {s.security_score !== null && s.security_score !== undefined ? `${s.security_score}/100` : 'N/A'}
                    </td>
                    <td className="py-3.5 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full border text-[11px] ${risk.bg} ${risk.text} ${risk.border}`}>
                        {s.risk_level}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-slate-300">{s.findings_count}</td>
                    <td className="py-3.5 px-4 capitalize text-emerald-400">{s.scan_status}</td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Link
                          to={`/scans/${s.id}`}
                          className="p-1.5 rounded hover:bg-slate-700 text-slate-300 hover:text-white"
                          title="View Scan Details"
                        >
                          <Eye className="w-4 h-4" />
                        </Link>
                        <Link
                          to={`/reports/${s.id}`}
                          className="p-1.5 rounded hover:bg-slate-700 text-cyan-400 hover:text-cyan-300"
                          title="View Report"
                        >
                          <FileText className="w-4 h-4" />
                        </Link>
                        <button
                          onClick={() => setConfirmDelete(s)}
                          className="p-1.5 rounded hover:bg-red-500/20 text-slate-400 hover:text-red-400"
                          title="Delete Scan"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>

          {/* Pagination */}
          <div className="p-4 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>
              Showing page {page} of {totalPages} ({total} total scans)
            </span>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
              >
                Previous
              </button>
              <button
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete confirmation modal */}
      {confirmDelete && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4">
          <div className="soc-card p-6 max-w-sm w-full space-y-4">
            <h3 className="text-base font-semibold text-white">Delete Scan #{confirmDelete.id}?</h3>
            <p className="text-xs text-slate-400">
              This will permanently delete the DNS scan for{' '}
              <span className="font-mono text-cyan-300">{confirmDelete.domain}</span> and all associated records and
              findings.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setConfirmDelete(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
              >
                Cancel
              </button>
              <button
                onClick={() => handleDelete(confirmDelete.id)}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white"
              >
                Delete Scan
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
