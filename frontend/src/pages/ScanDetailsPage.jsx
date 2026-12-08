import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, FileBarChart2, ShieldCheck } from 'lucide-react';
import DNSRecordsTable from '../components/DNSRecordsTable';
import EmptyState from '../components/EmptyState';
import FindingsTable from '../components/FindingsTable';
import SecurityScore from '../components/SecurityScore';
import { extractErrorMessage } from '../services/api';
import { scanService } from '../services/scanService';
import { formatDateTime, formatDuration } from '../utils/formatters';

export default function ScanDetailsPage() {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    scanService
      .getScan(scanId)
      .then(setScan)
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load scan details.')))
      .finally(() => setLoading(false));
  }, [scanId]);

  if (loading) {
    return <div className="soc-card h-64 animate-pulse bg-slate-800/40" />;
  }

  if (error || !scan) {
    return <EmptyState title="Scan Not Found" description={error || 'Unable to locate this scan.'} />;
  }

  const breakdown = scan.score_breakdown || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link to="/history" className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300">
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <h1 className="text-2xl font-bold text-white font-mono">{scan.domain}</h1>
            <p className="text-xs text-slate-400">
              Scan #{scan.id} · {formatDateTime(scan.started_at)} · Duration: {formatDuration(scan.scan_duration)}
            </p>
          </div>
        </div>
        <Link
          to={`/reports/${scan.id}`}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-xs font-semibold"
        >
          <FileBarChart2 className="w-4 h-4" /> Open Full Report
        </Link>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="soc-card p-6 flex items-center justify-center">
          <SecurityScore
            score={scan.security_score}
            riskLevel={scan.risk_level}
            coverage={scan.scan_coverage}
            confidence={scan.confidence_level}
            isPreliminary={scan.is_preliminary}
          />
        </div>

        <div className="soc-card p-6 lg:col-span-2 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
            Weighted Check Evaluation & Deductions
          </div>
          <p className="text-xs text-slate-300">{breakdown.explanation}</p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {scan.scan_checks.map((chk) => (
              <div key={chk.id} className="p-3 rounded-lg bg-[#0F172A] border border-slate-800 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-white">{chk.check_name}</span>
                  <span className="font-mono text-cyan-400">
                    {chk.points_earned !== null && chk.points_earned !== undefined
                      ? `${chk.points_earned}/${chk.max_points}`
                      : chk.check_status}
                  </span>
                </div>
                <p className="mt-1 text-cyan-300 font-medium">{chk.check_result}</p>
                <p className="mt-1 text-slate-400 leading-relaxed">{chk.explanation}</p>
              </div>
            ))}
          </div>

          {breakdown.unavailable_checks?.length > 0 && (
            <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200">
              Unavailable checks excluded from denominator: {breakdown.unavailable_checks.join(', ')}
            </div>
          )}
        </div>
      </div>

      <div className="soc-card p-5">
        <h2 className="text-base font-semibold text-white mb-4">Security Findings ({scan.findings.length})</h2>
        <FindingsTable findings={scan.findings} showDomain={false} />
      </div>

      <div>
        <h2 className="text-base font-semibold text-white mb-3">DNS Records</h2>
        <DNSRecordsTable records={scan.dns_records} domain={scan.domain} />
      </div>
    </div>
  );
}
