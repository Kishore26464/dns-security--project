import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bell, ChevronDown, LogOut, Menu, Search, Settings, ShieldAlert, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { scanService } from '../services/scanService';

export default function Navbar({ onMenuClick }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [searchQuery, setSearchQuery] = useState('');
  const [showProfile, setShowProfile] = useState(false);
  const [showNotifications, setShowNotifications] = useState(false);
  const [alerts, setAlerts] = useState([]);

  useEffect(() => {
    scanService
      .getFindingsSummary(5)
      .then((data) => {
        setAlerts(data.filter((f) => f.severity !== 'Informational'));
      })
      .catch(() => {});
  }, []);

  const handleSearch = (e) => {
    e.preventDefault();
    if (searchQuery.trim()) {
      navigate(`/history?search=${encodeURIComponent(searchQuery.trim())}`);
      setSearchQuery('');
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <header className="h-16 bg-[#111827]/95 backdrop-blur border-b border-slate-800 px-4 lg:px-6 flex items-center justify-between gap-4 no-print">
      <div className="flex items-center gap-3 flex-1">
        <button
          onClick={onMenuClick}
          className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          aria-label="Open navigation"
        >
          <Menu className="w-5 h-5" />
        </button>

        <form onSubmit={handleSearch} className="relative max-w-md w-full hidden sm:block">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search scanned domains..."
            className="soc-input w-full pl-9 pr-4 py-1.5 text-sm"
          />
        </form>
      </div>

      <div className="flex items-center gap-2 relative">
        {/* Notifications */}
        <div className="relative">
          <button
            onClick={() => {
              setShowNotifications(!showNotifications);
              setShowProfile(false);
            }}
            className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 relative"
            aria-label="Notifications"
          >
            <Bell className="w-5 h-5" />
            {alerts.length > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-cyan-400" />
            )}
          </button>

          {showNotifications && (
            <div className="absolute right-0 mt-2 w-80 soc-card shadow-2xl z-50 p-3">
              <div className="flex items-center justify-between pb-2 mb-2 border-b border-slate-800">
                <span className="text-xs font-semibold text-white">Recent Security Alerts</span>
                <button
                  onClick={() => {
                    setShowNotifications(false);
                    navigate('/findings');
                  }}
                  className="text-[11px] text-cyan-400 hover:underline"
                >
                  View all
                </button>
              </div>
              {alerts.length === 0 ? (
                <p className="text-xs text-slate-400 py-4 text-center">No recent security alerts.</p>
              ) : (
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {alerts.map((a) => (
                    <button
                      key={a.id}
                      onClick={() => {
                        setShowNotifications(false);
                        navigate(`/scans/${a.scan_id}`);
                      }}
                      className="w-full text-left p-2 rounded-lg hover:bg-slate-800/70 transition-colors flex items-start gap-2"
                    >
                      <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <p className="text-xs font-medium text-slate-200 truncate">{a.title}</p>
                        <p className="text-[11px] text-slate-400">
                          {a.domain} · {a.severity}
                        </p>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Profile menu */}
        <div className="relative">
          <button
            onClick={() => {
              setShowProfile(!showProfile);
              setShowNotifications(false);
            }}
            className="flex items-center gap-2.5 pl-2 pr-3 py-1.5 rounded-lg hover:bg-slate-800 transition-colors"
          >
            <div className="w-8 h-8 rounded-full bg-gradient-to-br from-cyan-500 to-purple-600 flex items-center justify-center text-xs font-bold text-white">
              {user?.name?.charAt(0)?.toUpperCase() || 'U'}
            </div>
            <div className="hidden md:block text-left">
              <p className="text-xs font-medium text-white leading-tight">{user?.name || 'Analyst'}</p>
              <p className="text-[11px] text-slate-400 leading-tight">{user?.email}</p>
            </div>
            <ChevronDown className="w-4 h-4 text-slate-400" />
          </button>

          {showProfile && (
            <div className="absolute right-0 mt-2 w-48 soc-card shadow-2xl z-50 py-1.5">
              <button
                onClick={() => {
                  setShowProfile(false);
                  navigate('/settings');
                }}
                className="w-full px-3.5 py-2 text-left text-xs text-slate-300 hover:bg-slate-800 flex items-center gap-2"
              >
                <User className="w-3.5 h-3.5 text-cyan-400" />
                Profile & Preferences
              </button>
              <button
                onClick={() => {
                  setShowProfile(false);
                  navigate('/settings');
                }}
                className="w-full px-3.5 py-2 text-left text-xs text-slate-300 hover:bg-slate-800 flex items-center gap-2"
              >
                <Settings className="w-3.5 h-3.5 text-purple-400" />
                Scan Settings
              </button>
              <div className="my-1 border-t border-slate-800" />
              <button
                onClick={handleLogout}
                className="w-full px-3.5 py-2 text-left text-xs text-red-400 hover:bg-slate-800 flex items-center gap-2"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
