import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Globe,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import ChartCard from '../components/ChartCard';
import EmptyState from '../components/EmptyState';
import SeverityBadge from '../components/SeverityBadge';
import StatCard from '../components/StatCard';
import { scanService } from '../services/scanService';
import { formatDateTime, getRiskColor } from '../utils/formatters';

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [recentFindings, setRecentFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([
      scanService.getDashboardStats(),
      scanService.getRecentScans(6),
      scanService.getFindingsSummary(6),
    ])
      .then(([s, r, f]) => {
        setStats(s);
        setRecentScans(r);
        setRecentFindings(f);
      })
      .catch(() => setError('Failed to load dashboard telemetry from backend.'))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="soc-card h-28 animate-pulse bg-slate-800/40" />
          ))}
        </div>
        <div className="soc-card h-72 animate-pulse bg-slate-800/40" />
      </div>
    );
  }

  if (error) {
    return <EmptyState title="Dashboard Unavailable" description={error} />;
  }

  if (!stats || stats.total_scans === 0) {
    return (
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-bold text-white">Security Operations Dashboard</h1>
            <p className="text-sm text-slate-400">Live DNS security posture across your scanned domains</p>
          </div>
          <Link
            to="/scan"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition"
          >
            <Search className="w-4 h-4" />
            New DNS Scan
          </Link>
        </div>
        <EmptyState
          icon={Globe}
          title="No DNS Scans Recorded Yet"
          description="Run your first live DNS security scan to populate real database analytics, charts, and misconfiguration findings."
          action={
            <Link
              to="/scan"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold"
            >
              <Search className="w-4 h-4" />
              Scan a Domain Now
            </Link>
          }
        />
      </div>
    );
  }

  const totalIssues = stats.warning_findings + stats.critical_findings;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Operations Dashboard</h1>
          <p className="text-sm text-slate-400">
            Real-time telemetry from {stats.total_scans} completed scan(s) across {stats.total_domains_scanned} domain(s)
          </p>
        </div>
        <Link
          to="/scan"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm transition self-start"
        >
          <Search className="w-4 h-4" />
          New DNS Scan
        </Link>
      </div>

      {/* Row 1: Primary KPI Cards + Breakdown */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Scans"
          value={stats.total_scans}
          subtitle={`${stats.total_domains_scanned} unique domain(s) analyzed`}
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Domains Analyzed"
          value={stats.total_domains_scanned}
          subtitle={`${stats.secure_findings} verified secure controls`}
          icon={Globe}
          accent="purple"
        />
        <StatCard
          title="Security Issues"
          value={totalIssues}
          subtitle={`${stats.critical_findings} critical/high · ${stats.warning_findings} medium/low`}
          icon={ShieldAlert}
          accent={stats.critical_findings > 0 ? 'red' : 'orange'}
        />
        <StatCard
          title="Average Security Score"
          value={`${stats.average_security_score}/100`}
          subtitle="Weighted across executed checks"
          icon={ShieldCheck}
          accent="green"
        />
      </div>

      {/* Secondary Status Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="soc-card px-4 py-3 flex items-center justify-between">
          <span className="text-xs text-slate-400 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" /> Secure / Verified Findings
          </span>
          <span className="text-sm font-bold text-emerald-400">{stats.secure_findings}</span>
        </div>
        <div className="soc-card px-4 py-3 flex items-center justify-between">
          <span className="text-xs text-slate-400 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" /> Warning (Medium/Low)
          </span>
          <span className="text-sm font-bold text-amber-400">{stats.warning_findings}</span>
        </div>
        <div className="soc-card px-4 py-3 flex items-center justify-between">
          <span className="text-xs text-slate-400 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Critical / High Findings
          </span>
          <span className="text-sm font-bold text-red-400">{stats.critical_findings}</span>
        </div>
      </div>

      {/* Row 2: Security Score Chart + Finding Severity Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <ChartCard title="Security Score Trend" subtitle="Latest domain security scores (0–100)">
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={stats.score_trend}>
              <defs>
                <linearGradient id="scoreGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#26334D" />
              <XAxis dataKey="domain" stroke="#94A3B8" fontSize={11} />
              <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={11} />
              <Tooltip
                contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', borderRadius: 8, fontSize: 12 }}
              />
              <Area type="monotone" dataKey="score" stroke="#06B6D4" strokeWidth={2} fill="url(#scoreGrad)" />
            </AreaChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Finding Severity Distribution" subtitle="Breakdown of findings across all scans">
          <ResponsiveContainer width="100%" height={240}>
            <PieChart>
              <Pie
                data={stats.severity_distribution.filter((d) => d.count > 0)}
                dataKey="count"
                nameKey="name"
                cx="50%"
                cy="50%"
                innerRadius={55}
                outerRadius={88}
                paddingAngle={3}
              >
                {stats.severity_distribution
                  .filter((d) => d.count > 0)
                  .map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', borderRadius: 8, fontSize: 12 }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="flex flex-wrap justify-center gap-3 mt-2">
            {stats.severity_distribution.map((s) => (
              <span key={s.name} className="inline-flex items-center gap-1.5 text-xs text-slate-300">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: s.color }} />
                {s.name}: {s.count}
              </span>
            ))}
          </div>
        </ChartCard>
      </div>

      {/* Extra Analytics Row: DNS Record Status & Scan Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <ChartCard title="DNS Record Status" subtitle="Resolved vs Missing vs Error across scanned zones">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={stats.record_status_distribution}>
              <CartesianGrid strokeDasharray="3 3" stroke="#26334D" />
              <XAxis dataKey="record_type" stroke="#94A3B8" fontSize={11} />
              <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
              <Tooltip
                contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', borderRadius: 8, fontSize: 12 }}
              />
              <Bar dataKey="resolved" name="Resolved" stackId="a" fill="#10B981" />
              <Bar dataKey="missing" name="Missing / NODATA" stackId="a" fill="#F59E0B" />
              <Bar dataKey="error" name="Error / Timeout" stackId="a" fill="#EF4444" />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Scan Activity" subtitle="Daily scan volume and average score">
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={stats.scan_activity}>
              <CartesianGrid strokeDasharray="3 3" stroke="#26334D" />
              <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
              <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} />
              <Tooltip
                contentStyle={{ backgroundColor: '#0F172A', borderColor: '#26334D', borderRadius: 8, fontSize: 12 }}
              />
              <Bar dataKey="scans" name="Scans" fill="#8B5CF6" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      {/* Row 3: Recent Scans + Latest Security Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Scans</h3>
            <Link to="/history" className="text-xs text-cyan-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="pb-2">Domain</th>
                  <th className="pb-2">Score</th>
                  <th className="pb-2">Risk</th>
                  <th className="pb-2">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recentScans.map((s) => {
                  const risk = getRiskColor(s.risk_level);
                  return (
                    <tr key={s.id} className="hover:bg-slate-800/40">
                      <td className="py-2.5 font-mono text-cyan-300">
                        <Link to={`/scans/${s.id}`} className="hover:underline">
                          {s.domain}
                        </Link>
                      </td>
                      <td className="py-2.5 font-semibold text-white">{s.security_score ?? 'N/A'}</td>
                      <td className="py-2.5">
                        <span className={`px-2 py-0.5 rounded-full border text-[11px] ${risk.bg} ${risk.text} ${risk.border}`}>
                          {s.risk_level}
                        </span>
                      </td>
                      <td className="py-2.5 text-slate-400">{formatDateTime(s.started_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Latest Security Findings</h3>
            <Link to="/findings" className="text-xs text-cyan-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="space-y-2.5">
            {recentFindings.map((f) => (
              <Link
                key={f.id}
                to={`/scans/${f.scan_id}`}
                className="block p-3 rounded-lg bg-[#0F172A]/70 hover:bg-slate-800/70 border border-slate-800 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-white truncate">{f.title}</span>
                  <SeverityBadge severity={f.severity} />
                </div>
                <p className="mt-1 text-[11px] text-slate-400">
                  <span className="font-mono text-cyan-300">{f.domain}</span> · {f.category}
                </p>
              </Link>
            ))}
          </div>
        </div>
      </div>

      {/* Domain Scan Summary */}
      <div className="soc-card p-5">
        <h3 className="text-sm font-semibold text-white mb-4">Domain Scan Summary</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider text-[11px]">
                <th className="pb-2.5">Domain</th>
                <th className="pb-2.5">Latest Score</th>
                <th className="pb-2.5">Risk Level</th>
                <th className="pb-2.5">Coverage</th>
                <th className="pb-2.5">Actionable Findings</th>
                <th className="pb-2.5">Last Scanned</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {stats.domain_summary.map((d) => {
                const risk = getRiskColor(d.risk_level);
                return (
                  <tr key={d.scan_id} className="hover:bg-slate-800/35">
                    <td className="py-3 font-mono text-cyan-300">
                      <Link to={`/scans/${d.scan_id}`} className="hover:underline">
                        {d.domain}
                      </Link>
                    </td>
                    <td className="py-3 font-semibold text-white">{d.security_score ?? 'N/A'}/100</td>
                    <td className="py-3">
                      <span className={`px-2 py-0.5 rounded-full border text-[11px] ${risk.bg} ${risk.text} ${risk.border}`}>
                        {d.risk_level}
                      </span>
                    </td>
                    <td className="py-3 text-slate-300">{d.scan_coverage}%</td>
                    <td className="py-3 text-slate-300">{d.actionable_findings}</td>
                    <td className="py-3 text-slate-400">{formatDateTime(d.last_scanned)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
