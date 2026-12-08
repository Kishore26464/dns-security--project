import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Database, Search } from 'lucide-react';
import DNSRecordsTable from '../components/DNSRecordsTable';
import EmptyState from '../components/EmptyState';
import { scanService } from '../services/scanService';
import { formatDateTime } from '../utils/formatters';

export default function DNSRecordsPage() {
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [records, setRecords] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    scanService
      .listScans({ page: 1, page_size: 50 })
      .then((res) => {
        setScans(res.items || []);
        if (res.items?.length > 0) {
          setSelectedScanId(String(res.items[0].id));
          setSelectedScan(res.items[0]);
        }
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!selectedScanId) return;
    const found = scans.find((s) => String(s.id) === String(selectedScanId));
    setSelectedScan(found || null);
    scanService.getScanRecords(selectedScanId).then(setRecords).catch(() => setRecords([]));
  }, [selectedScanId, scans]);

  if (loading) {
    return <div className="soc-card h-64 animate-pulse bg-slate-800/40" />;
  }

  if (!scans.length) {
    return (
      <EmptyState
        icon={Database}
        title="No DNS Records Available"
        description="Run a DNS scan first to explore structured A, AAAA, MX, NS, SOA, TXT, CNAME, and CAA records."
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

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">DNS Record Explorer</h1>
          <p className="text-sm text-slate-400">
            Inspect structured A, AAAA, MX, NS, TXT, CNAME, SOA, and CAA records from completed scans.
          </p>
        </div>

        <select
          value={selectedScanId}
          onChange={(e) => setSelectedScanId(e.target.value)}
          className="soc-input px-3.5 py-2 text-sm font-mono min-w-[260px]"
        >
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              #{s.id} — {s.domain} ({formatDateTime(s.started_at)})
            </option>
          ))}
        </select>
      </div>

      <DNSRecordsTable records={records} domain={selectedScan?.domain || 'domain'} />
    </div>
  );
}
