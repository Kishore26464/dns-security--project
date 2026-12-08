import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Download, FileBarChart2, FileSpreadsheet, Printer, Search } from 'lucide-react';
import EmptyState from '../components/EmptyState';
import SecurityScore from '../components/SecurityScore';
import SeverityBadge from '../components/SeverityBadge';
import { reportService } from '../services/reportService';
import { scanService } from '../services/scanService';
import { formatDateTime, formatDuration } from '../utils/formatters';

export default function ReportsPage() {
  const { scanId: routeScanId } = useParams();
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(routeScanId || '');
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    scanService
      .listScans({ page: 1, page_size: 50 })
      .then((res) => {
        const items = res.items || [];
        setScans(items);
        if (!routeScanId && items.length > 0) {
          setSelectedScanId(String(items[0].id));
        }
      })
      .finally(() => {
        if (!routeScanId) setLoading(false);
      });
  }, [routeScanId]);

  useEffect(() => {
    if (routeScanId) setSelectedScanId(routeScanId);
  }, [routeScanId]);

  useEffect(() => {
    if (!selectedScanId) return;
    setLoading(true);
    reportService
      .getReport(selectedScanId)
      .then(setReport)
      .catch(() => setReport(null))
      .finally(() => setLoading(false));
  }, [selectedScanId]);

  const handleDownloadPdf = async () => {
    if (!report) return;
    setDownloading(true);
    try {
      await reportService.downloadPdf(report.scan_id, report.domain);
    } finally {
      setDownloading(false);
    }
  };

  const handleDownloadCsv = async () => {
    if (!report) return;
    setDownloading(true);
    try {
      await reportService.downloadCsv(report.scan_id, report.domain);
    } finally {
      setDownloading(false);
    }
  };

  if (loading) {
    return <div className="soc-card h-80 animate-pulse bg-slate-800/40" />;
  }

  if (!scans.length && !report) {
    return (
      <EmptyState
        icon={FileBarChart2}
        title="No Security Reports Yet"
        description="Complete a DNS scan to generate a downloadable PDF/CSV security assessment report."
        action={
          <Link
            to="/scan"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-sm"
          >
            <Search className="w-4 h-4" /> Start DNS Scan
          </Link>
        }
      />
    );
  }

  if (!report) {
    return <EmptyState title="Report Not Found" description="Could not load the requested scan report." />;
  }

  const validRecords = (report.dns_records || []).filter((r) => r.query_status === 'NOERROR' && r.record_value);

  return (
    <div className="space-y-6">
      {/* Action Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 no-print">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-bold text-white">Security Reports</h1>
          {scans.length > 0 && (
            <select
              value={selectedScanId}
              onChange={(e) => setSelectedScanId(e.target.value)}
              className="soc-input px-3 py-1.5 text-xs font-mono"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} — {s.domain} ({formatDateTime(s.started_at)})
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleDownloadPdf}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition"
          >
            <Download className="w-4 h-4" /> Download PDF
          </button>
          <button
            onClick={handleDownloadCsv}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium transition"
          >
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" /> Export CSV
          </button>
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium transition"
          >
            <Printer className="w-4 h-4 text-purple-400" /> Print Report
          </button>
        </div>
      </div>

      {/* Report Document */}
      <div className="soc-card print-panel p-6 lg:p-8 space-y-8">
        {/* Sections 1-4: Header & Metadata */}
        <div className="border-b border-slate-800 pb-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <span className="text-xs uppercase tracking-widest text-cyan-400 font-semibold">
              DNS Shield Security Assessment
            </span>
            <h2 className="text-2xl font-bold text-white">{report.report_title}</h2>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-2 text-xs">
              <div>
                <span className="text-slate-400 block">Domain</span>
                <span className="font-mono font-semibold text-cyan-300">{report.domain}</span>
              </div>
              <div>
                <span className="text-slate-400 block">Scan ID</span>
                <span className="font-mono text-white">#{report.scan_id}</span>
              </div>
              <div>
                <span className="text-slate-400 block">Scan Date</span>
                <span className="text-white">{formatDateTime(report.scan_date)}</span>
              </div>
              <div>
                <span className="text-slate-400 block">Duration</span>
                <span className="text-white">{formatDuration(report.scan_duration)}</span>
              </div>
            </div>
          </div>

          <div className="shrink-0">
            <SecurityScore
              score={report.security_score}
              riskLevel={report.risk_classification}
              coverage={report.scan_coverage?.coverage_percent}
              confidence={report.scan_coverage?.confidence_level}
              isPreliminary={report.scan_coverage?.is_preliminary}
              size={116}
            />
          </div>
        </div>

        {/* Section 5 & 8: Executive Summary & Scan Coverage */}
        <section className="space-y-3">
          <h3 className="text-base font-semibold text-cyan-400">Executive Summary & Scan Coverage</h3>
          <p className="text-sm text-slate-300 leading-relaxed">{report.executive_summary}</p>
          <div className="p-3.5 rounded-lg bg-[#0F172A] border border-slate-800 text-xs text-slate-300">
            <span className="font-semibold text-white">Coverage & Scoring Explanation: </span>
            {report.scan_coverage?.explanation}
          </div>
        </section>

        {/* Sections 10-15: Protocol & Infrastructure Analyses */}
        <section className="space-y-3">
          <h3 className="text-base font-semibold text-cyan-400">Security Control & Infrastructure Analysis</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            {[
              { label: 'DNSSEC Status', data: report.dnssec_status },
              { label: 'SPF Analysis', data: report.spf_analysis },
              { label: 'DMARC Analysis', data: report.dmarc_analysis },
              { label: 'DKIM Status', data: report.dkim_status },
              { label: 'CAA Analysis', data: report.caa_analysis },
              { label: 'MX Analysis', data: report.mx_and_ns_analysis?.mx },
              { label: 'Nameserver Analysis', data: report.mx_and_ns_analysis?.ns },
            ].map(({ label, data }) => (
              <div key={label} className="p-4 rounded-lg bg-[#0F172A] border border-slate-800">
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-semibold text-white">{label}</span>
                  <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-medium">
                    {data?.status || 'N/A'}
                  </span>
                </div>
                <p className="text-slate-400 leading-relaxed">{data?.explanation || 'No data recorded.'}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Section 9: DNS Records */}
        <section className="space-y-3">
          <h3 className="text-base font-semibold text-cyan-400">Discovered DNS Records ({validRecords.length})</h3>
          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0F172A] text-slate-400">
                <tr>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Name</th>
                  <th className="py-2.5 px-3">Value</th>
                  <th className="py-2.5 px-3">TTL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {validRecords.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 px-3 font-mono font-semibold text-cyan-300">{r.record_type}</td>
                    <td className="py-2 px-3 font-mono text-slate-300">{r.record_name}</td>
                    <td className="py-2 px-3 font-mono text-slate-200 break-all">{r.record_value}</td>
                    <td className="py-2 px-3 font-mono text-slate-400">{r.ttl ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Sections 16-18: Findings, Evidence & Recommendations */}
        <section className="space-y-3">
          <h3 className="text-base font-semibold text-cyan-400">
            Misconfiguration Findings, Evidence & Recommendations ({report.misconfiguration_findings?.length || 0})
          </h3>
          <div className="space-y-3">
            {(report.misconfiguration_findings || []).map((f) => (
              <div key={f.id} className="p-4 rounded-lg bg-[#0F172A] border border-slate-800 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-sm text-white">{f.title}</span>
                  <SeverityBadge severity={f.severity} />
                </div>
                <p className="text-slate-300">{f.description}</p>
                <div className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-slate-300 break-all">
                  <strong>Evidence:</strong> {f.evidence}
                </div>
                <p className="text-emerald-300">
                  <strong>Recommendation:</strong> {f.recommendation}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* Sections 19-20: Limitations & Conclusion */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-amber-400 mb-2">Assessment Limitations</h3>
            <ul className="list-disc pl-4 space-y-1.5 text-xs text-slate-400">
              {(report.limitations || []).map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-cyan-400 mb-2">Conclusion</h3>
            <p className="text-xs text-slate-300 leading-relaxed">{report.conclusion}</p>
          </div>
        </section>
      </div>
    </div>
  );
}
