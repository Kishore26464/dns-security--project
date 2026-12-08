import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { exportRowsToCsv } from '../utils/formatters';

const RECORD_FILTERS = ['ALL', 'A', 'AAAA', 'MX', 'NS', 'SOA', 'TXT', 'CNAME', 'CAA', 'DMARC', 'DKIM'];

export default function DNSRecordsTable({ records = [], domain = 'domain' }) {
  const [selectedType, setSelectedType] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [copiedId, setCopiedId] = useState(null);

  const filtered = records.filter((rec) => {
    if (selectedType !== 'ALL' && rec.record_type !== selectedType) return false;
    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      return (
        rec.record_type.toLowerCase().includes(q) ||
        rec.record_name.toLowerCase().includes(q) ||
        (rec.record_value || '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const handleCopy = async (id, text) => {
    try {
      await navigator.clipboard.writeText(text || '');
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard blocked
    }
  };

  const handleExportCsv = () => {
    exportRowsToCsv(
      `dns-records-${domain}.csv`,
      ['Type', 'Name', 'Value', 'TTL', 'Query Status'],
      filtered.map((r) => [r.record_type, r.record_name, r.record_value || '(none)', r.ttl ?? 'N/A', r.query_status])
    );
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {RECORD_FILTERS.map((rt) => (
            <button
              key={rt}
              onClick={() => setSelectedType(rt)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                selectedType === rt
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                  : 'bg-slate-800/70 text-slate-400 border border-slate-700/70 hover:text-white'
              }`}
            >
              {rt}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter record values..."
            className="soc-input px-3 py-1.5 text-xs w-48"
          />
          <button
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export CSV
          </button>
        </div>
      </div>

      <div className="overflow-x-auto soc-card">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-3 px-4">Type</th>
              <th className="py-3 px-4">Record Name</th>
              <th className="py-3 px-4">Value / Structured Details</th>
              <th className="py-3 px-4">TTL</th>
              <th className="py-3 px-4">Status</th>
              <th className="py-3 px-4 text-right">Copy</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-400">
                  No DNS records match your selection.
                </td>
              </tr>
            ) : (
              filtered.map((rec, idx) => {
                const rowId = rec.id ?? `${rec.record_type}-${idx}`;
                const statusOk = rec.query_status === 'NOERROR';
                return (
                  <tr key={rowId} className="hover:bg-slate-800/35">
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-mono font-semibold">
                        {rec.record_type}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{rec.record_name}</td>
                    <td className="py-3 px-4 font-mono text-slate-200 break-all max-w-xl">
                      {rec.record_value ? (
                        <div>
                          <span>{rec.record_value}</span>
                          {rec.record_type === 'SOA' && rec.extra?.serial && (
                            <div className="mt-1 flex flex-wrap gap-2 text-[11px] text-slate-400">
                              <span>Primary: {rec.extra.primary_ns}</span>
                              <span>Mailbox: {rec.extra.responsible_mailbox}</span>
                              <span>Serial: {rec.extra.serial}</span>
                              <span>Refresh: {rec.extra.refresh}s</span>
                              <span>Retry: {rec.extra.retry}s</span>
                              <span>Expire: {rec.extra.expire}s</span>
                              <span>Min TTL: {rec.extra.minimum}s</span>
                            </div>
                          )}
                          {rec.record_type === 'MX' && rec.extra?.exchange && (
                            <span className="ml-2 text-[11px] text-purple-300">
                              (Priority: {rec.extra.priority})
                            </span>
                          )}
                          {rec.record_type === 'CAA' && rec.extra?.tag && (
                            <span className="ml-2 text-[11px] text-cyan-300">
                              ({rec.extra.tag}: {rec.extra.value})
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500 italic">
                          {rec.extra?.error_detail || 'No records returned'}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                      {rec.ttl !== null && rec.ttl !== undefined ? `${rec.ttl}s` : '—'}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-medium border ${
                          statusOk
                            ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                            : rec.query_status === 'NODATA'
                            ? 'bg-slate-700/40 text-slate-400 border-slate-600/50'
                            : 'bg-red-500/15 text-red-400 border-red-500/30'
                        }`}
                      >
                        {rec.query_status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      {rec.record_value && (
                        <button
                          onClick={() => handleCopy(rowId, rec.record_value)}
                          className="p-1.5 rounded hover:bg-slate-700 text-slate-400 hover:text-white transition-colors"
                          title="Copy value"
                        >
                          {copiedId === rowId ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
