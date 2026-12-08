import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { LogOut, Save, Settings, Shield, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage } from '../services/api';
import { authService } from '../services/authService';
import { formatDateTime } from '../utils/formatters';

export default function ProfilePage() {
  const { user, updateUser, logout } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState(user?.name || '');
  const [defaultSelector, setDefaultSelector] = useState(user?.default_dkim_selector || '');
  const [timeoutSec, setTimeoutSec] = useState(user?.default_timeout_seconds ?? 4.0);
  const [includeInfo, setIncludeInfo] = useState(user?.include_info_in_reports ?? true);
  const [reportFormat, setReportFormat] = useState(user?.report_format_preference || 'pdf');
  const [themePref, setThemePref] = useState(user?.theme_preference || 'dark-soc');
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setMessage('');
    setError('');
    try {
      const updated = await authService.updateProfile({
        name: name.trim(),
        default_dkim_selector: defaultSelector.trim(),
        default_timeout_seconds: Number(timeoutSec),
        include_info_in_reports: includeInfo,
        report_format_preference: reportFormat,
        theme_preference: themePref,
      });
      updateUser(updated);
      setMessage('Profile and preferences saved.');
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save settings.'));
    } finally {
      setSaving(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Profile & Settings</h1>
        <p className="text-sm text-slate-400">Manage account details, DNS scan defaults, report formatting, and theme.</p>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {/* Account */}
        <div className="soc-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white border-b border-slate-800 pb-3">
            <User className="w-4 h-4 text-cyan-400" /> Account Profile
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-400 mb-1.5">Full Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="soc-input w-full px-3 py-2 text-sm"
                required
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1.5">Email Address</label>
              <input
                type="email"
                value={user?.email || ''}
                disabled
                className="soc-input w-full px-3 py-2 text-sm opacity-60 cursor-not-allowed"
              />
            </div>
          </div>

          <p className="text-[11px] text-slate-500">Account created: {formatDateTime(user?.created_at)}</p>
        </div>

        {/* Scan Preferences */}
        <div className="soc-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white border-b border-slate-800 pb-3">
            <Shield className="w-4 h-4 text-purple-400" /> DNS Scan Preferences
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-400 mb-1.5">Default DKIM Selector (Optional)</label>
              <input
                type="text"
                value={defaultSelector}
                onChange={(e) => setDefaultSelector(e.target.value)}
                placeholder="e.g., google, selector1"
                className="soc-input w-full px-3 py-2 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1.5">DNS Query Timeout (Seconds)</label>
              <input
                type="number"
                min={1}
                max={15}
                step={0.5}
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(e.target.value)}
                className="soc-input w-full px-3 py-2 text-sm font-mono"
              />
            </div>
          </div>
        </div>

        {/* Report & Theme Preferences */}
        <div className="soc-card p-6 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white border-b border-slate-800 pb-3">
            <Settings className="w-4 h-4 text-emerald-400" /> Report & Interface Preferences
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-400 mb-1.5">Preferred Export Format</label>
              <select
                value={reportFormat}
                onChange={(e) => setReportFormat(e.target.value)}
                className="soc-input w-full px-3 py-2 text-sm"
              >
                <option value="pdf">PDF Executive Report</option>
                <option value="csv">CSV Data Export</option>
                <option value="print">Printable HTML View</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1.5">SOC Theme</label>
              <select
                value={themePref}
                onChange={(e) => setThemePref(e.target.value)}
                className="soc-input w-full px-3 py-2 text-sm"
              >
                <option value="dark-soc">Dark SOC (Default #0B1120)</option>
                <option value="high-contrast">High Contrast Dark</option>
              </select>
            </div>
          </div>

          <label className="inline-flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={includeInfo}
              onChange={(e) => setIncludeInfo(e.target.checked)}
              className="w-4 h-4 rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            Include Informational & Verified control findings in generated reports
          </label>
        </div>

        {message && (
          <div className="p-3 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300">
            {message}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/30 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-4">
          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-300 text-xs font-semibold transition"
          >
            <LogOut className="w-4 h-4" /> Sign Out
          </button>

          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60 text-white text-xs font-semibold transition"
          >
            <Save className="w-4 h-4" /> {saving ? 'Saving...' : 'Save Preferences'}
          </button>
        </div>
      </form>
    </div>
  );
}
