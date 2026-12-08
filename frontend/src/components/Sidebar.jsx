import { NavLink } from 'react-router-dom';
import {
  Activity,
  BookOpen,
  Database,
  FileBarChart2,
  GitCompare,
  History,
  LayoutDashboard,
  Search,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scan', label: 'New DNS Scan', icon: Search },
  { to: '/dns-records', label: 'DNS Records', icon: Database },
  { to: '/findings', label: 'Security Findings', icon: ShieldAlert },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/compare', label: 'Domain Comparison', icon: GitCompare },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/remediation', label: 'Remediation Guide', icon: BookOpen },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({ open, onClose }) {
  return (
    <>
      {open && (
        <div
          onClick={onClose}
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
        />
      )}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-[#111827] border-r border-slate-800 flex flex-col transition-transform duration-200 no-print ${
          open ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
          <NavLink to="/" className="flex items-center gap-2.5">
            <img src="/logo.svg" alt="DNS Shield" className="w-8 h-8" />
            <div>
              <span className="text-base font-bold tracking-tight text-white">DNS Shield</span>
              <span className="block text-[10px] uppercase tracking-widest text-cyan-400">SOC Analyzer</span>
            </div>
          </NavLink>
          <button onClick={onClose} className="lg:hidden p-1 text-slate-400 hover:text-white">
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              onClick={onClose}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800">
          <div className="p-3 rounded-lg bg-[#182235] border border-[#26334D]">
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
              <Activity className="w-3.5 h-3.5" />
              <span>Resolver Engine Active</span>
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              DNSSEC-aware async queries with SSRF & rate-limit guards.
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
