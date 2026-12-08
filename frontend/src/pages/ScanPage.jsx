import { useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, ArrowRight, CheckCircle2, FileText, Info } from 'lucide-react';
import DNSRecordsTable from '../components/DNSRecordsTable';
import FindingsTable from '../components/FindingsTable';
import LoadingScanner from '../components/LoadingScanner';
import ScanForm from '../components/ScanForm';
import SecurityScore from '../components/SecurityScore';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage } from '../services/api';
import { scanService } from '../services/scanService';
import { formatDateTime, formatDuration } from '../utils/formatters';

export default function ScanPage() {
  const { user } = useAuth();
  const [scanning, setScanning] = useState(false);
  const [targetDomain, setTargetDomain] = useState('');
  const [scanResult, setScanResult] = useState(null);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('findings');

  const handleStartScan = async (payload) => {
    setScanning(true);
    setTargetDomain(payload.domain);
    setError('');
    setScanResult(null);
    try {
      const result = await scanService.startScan(payload);
      setScanResult(result);
    } catch (err) {
      setError(extractErrorMessage(err, 'DNS scan failed.'));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">DNS Security Scanner</h1>
        <p className="text-sm text-slate-400">
          Perform real-time recursive DNS record collection, DNSSEC validation, email authentication checks, and risk scoring.
        </p>
      </div>

      <ScanForm
        onSubmit={handleStartScan}
        isLoading={scanning}
        defaultSelector={user?.default_dkim_selector || ''}
      />

      {scanning && <LoadingScanner domain={targetDomain} />}

      {error && (
        <div className="soc-card p-4 border-red-500/40 bg-red-500/10 flex items-start gap-3 text-sm text-red-300">
          <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Scan Error</p>
            <p className="text-xs mt-1">{error}</p>
          </div>
        </div>
      )}

      {scanResult && (
        <div className="space-y-6">
          {/* Scan Summary Header */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="soc-card p-6 flex items-center justify-center">
              <SecurityScore
                score={scanResult.security_score}
                riskLevel={scanResult.risk_level}
                coverage={scanResult.scan_coverage}
                confidence={scanResult.confidence_level}
                isPreliminary={scanResult.is_preliminary}
              />
            </div>

            <div className="soc-card p-6 lg:col-span-2 flex flex-col justify-between space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <span className="text-xs uppercase tracking-wider text-cyan-400 font-semibold">
                    Scan Completed
                  </span>
                  <h2 className="text-2xl font-bold font-mono text-white mt-0.5">{scanResult.domain}</h2>
                  <p className="text-xs text-slate-400 mt-1">
                    Scan #{scanResult.id} · {formatDateTime(scanResult.started_at)} · Duration:{' '}
                    {formatDuration(scanResult.scan_duration)}
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  <Link
                    to={`/scans/${scanResult.id}`}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white border border-slate-700"
                  >
                    Full Analysis <ArrowRight className="w-3.5 h-3.5" />
                  </Link>
                  <Link
                    to={`/reports/${scanResult.id}`}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-xs font-medium text-cyan-300 border border-cyan-500/30"
                  >
                    <FileText className="w-3.5 h-3.5" /> View Report
                  </Link>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">
                {scanResult.score_breakdown?.explanation}
              </p>

              {/* Security Check Status Pills */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                {scanResult.scan_checks.map((chk) => (
                  <div key={chk.id} className="p-2.5 rounded-lg bg-[#0F172A] border border-slate-800">
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>{chk.check_name}</span>
                      {chk.points_earned !== null && chk.points_earned !== undefined && (
                        <span className="font-mono text-cyan-400">
                          {chk.points_earned}/{chk.max_points}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-xs font-semibold text-white truncate" title={chk.check_result}>
                      {chk.check_result}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* DKIM Limitation Notice if selector wasn't provided */}
          {!scanResult.dkim_selector && (
            <div className="p-3.5 rounded-lg bg-blue-500/10 border border-blue-500/30 flex items-start gap-2.5 text-xs text-blue-200">
              <Info className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
              <span>
                <strong>DKIM Selector Note:</strong> No DKIM selector was supplied for this scan. DNS does not allow
                enumerating arbitrary DKIM selectors; provide a known selector (e.g., <code className="font-mono">google</code>,{' '}
                <code className="font-mono">selector1</code>) to verify DKIM public keys.
              </span>
            </div>
          )}

          {/* Tabbed Results */}
          <div className="space-y-4">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
              <button
                onClick={() => setActiveTab('findings')}
                className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
                  activeTab === 'findings'
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Security Findings ({scanResult.findings.length})
              </button>
              <button
                onClick={() => setActiveTab('records')}
                className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
                  activeTab === 'records'
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Discovered DNS Records ({scanResult.dns_records.filter((r) => r.record_value).length})
              </button>
              <button
                onClick={() => setActiveTab('deductions')}
                className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors ${
                  activeTab === 'deductions'
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Score Deductions ({scanResult.score_breakdown?.deductions?.length || 0})
              </button>
            </div>

            {activeTab === 'findings' && (
              <div className="soc-card">
                <FindingsTable findings={scanResult.findings} showDomain={false} />
              </div>
            )}

            {activeTab === 'records' && (
              <DNSRecordsTable records={scanResult.dns_records} domain={scanResult.domain} />
            )}

            {activeTab === 'deductions' && (
              <div className="soc-card p-5 space-y-3">
                {scanResult.score_breakdown?.deductions?.length ? (
                  scanResult.score_breakdown.deductions.map((d, i) => (
                    <div
                      key={i}
                      className="flex items-center justify-between gap-4 p-3 rounded-lg bg-[#0F172A] border border-slate-800 text-xs"
                    >
                      <div>
                        <span className="font-semibold text-white">{d.category}</span>
                        <p className="text-slate-400 mt-0.5">{d.reason}</p>
                      </div>
                      <span className="font-mono font-bold text-orange-400 shrink-0">-{d.deduction} pts</span>
                    </div>
                  ))
                ) : (
                  <div className="flex items-center gap-2 text-xs text-emerald-400 py-4">
                    <CheckCircle2 className="w-4 h-4" />
                    No score deductions across evaluated checks.
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
