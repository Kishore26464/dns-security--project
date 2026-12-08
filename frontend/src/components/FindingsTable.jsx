import { Fragment, useState } from 'react';
import { ChevronDown, ChevronUp, ArrowUpDown } from 'lucide-react';
import SeverityBadge from './SeverityBadge';
import { formatDateTime } from '../utils/formatters';

const SEVERITY_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };

export default function FindingsTable({ findings = [], showDomain = true }) {
  const [expandedId, setExpandedId] = useState(null);
  const [sortBy, setSortBy] = useState('severity');
  const [sortAsc, setSortAsc] = useState(true);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortBy(field);
      setSortAsc(true);
    }
  };

  const sorted = [...findings].sort((a, b) => {
    let cmp = 0;
    if (sortBy === 'severity') {
      cmp = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    } else if (sortBy === 'category') {
      cmp = (a.category || '').localeCompare(b.category || '');
    } else if (sortBy === 'domain') {
      cmp = (a.domain || '').localeCompare(b.domain || '');
    } else {
      cmp = (a.title || '').localeCompare(b.title || '');
    }
    return sortAsc ? cmp : -cmp;
  });

  if (!findings.length) {
    return (
      <div className="p-8 text-center text-sm text-slate-400">
        No findings match the current filter criteria.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
            <th className="py-3 px-4">
              <button onClick={() => toggleSort('severity')} className="inline-flex items-center gap-1 hover:text-white">
                Severity <ArrowUpDown className="w-3 h-3" />
              </button>
            </th>
            <th className="py-3 px-4">
              <button onClick={() => toggleSort('title')} className="inline-flex items-center gap-1 hover:text-white">
                Finding <ArrowUpDown className="w-3 h-3" />
              </button>
            </th>
            {showDomain && (
              <th className="py-3 px-4">
                <button onClick={() => toggleSort('domain')} className="inline-flex items-center gap-1 hover:text-white">
                  Domain <ArrowUpDown className="w-3 h-3" />
                </button>
              </th>
            )}
            <th className="py-3 px-4">
              <button onClick={() => toggleSort('category')} className="inline-flex items-center gap-1 hover:text-white">
                Category <ArrowUpDown className="w-3 h-3" />
              </button>
            </th>
            <th className="py-3 px-4">Status</th>
            <th className="py-3 px-4">Detected</th>
            <th className="py-3 px-4 text-right">Details</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70 text-sm">
          {sorted.map((f) => {
            const isOpen = expandedId === f.id;
            return (
              <Fragment key={f.id}>
                <tr
                  onClick={() => setExpandedId(isOpen ? null : f.id)}
                  className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                >
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="py-3.5 px-4 font-medium text-slate-100">{f.title}</td>
                  {showDomain && <td className="py-3.5 px-4 font-mono text-xs text-cyan-300">{f.domain || '—'}</td>}
                  <td className="py-3.5 px-4 text-xs text-slate-300">{f.category}</td>
                  <td className="py-3.5 px-4">
                    <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                      {f.finding_status}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 text-xs text-slate-400 whitespace-nowrap">
                    {formatDateTime(f.created_at)}
                  </td>
                  <td className="py-3.5 px-4 text-right text-slate-400">
                    {isOpen ? <ChevronUp className="w-4 h-4 inline" /> : <ChevronDown className="w-4 h-4 inline" />}
                  </td>
                </tr>
                {isOpen && (
                  <tr className="bg-[#0F172A]/80">
                    <td colSpan={showDomain ? 7 : 6} className="p-5">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                        <div className="space-y-2">
                          <div>
                            <span className="font-semibold text-slate-300 uppercase tracking-wider">Description</span>
                            <p className="mt-1 text-slate-400 leading-relaxed">{f.description}</p>
                          </div>
                          <div>
                            <span className="font-semibold text-slate-300 uppercase tracking-wider">Risk Explanation</span>
                            <p className="mt-1 text-slate-400 leading-relaxed">{f.risk_explanation}</p>
                          </div>
                        </div>
                        <div className="space-y-2">
                          <div>
                            <span className="font-semibold text-cyan-300 uppercase tracking-wider">Evidence</span>
                            <pre className="mt-1 p-2.5 rounded bg-slate-950 border border-slate-800 text-slate-300 font-mono whitespace-pre-wrap break-all">
                              {f.evidence}
                            </pre>
                          </div>
                          <div>
                            <span className="font-semibold text-emerald-400 uppercase tracking-wider">Recommendation</span>
                            <p className="mt-1 text-slate-300 leading-relaxed">{f.recommendation}</p>
                          </div>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
