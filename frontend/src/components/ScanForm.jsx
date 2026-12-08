import { useState } from 'react';
import { Globe, KeyRound, Play, ShieldCheck } from 'lucide-react';
import { validateDkimSelector, validateDomain } from '../utils/validators';

const QUICK_EXAMPLES = ['example.com', 'google.com', 'github.com', 'cloudflare.com'];

export default function ScanForm({ onSubmit, isLoading = false, defaultSelector = '' }) {
  const [domain, setDomain] = useState('');
  const [dkimSelector, setDkimSelector] = useState(defaultSelector);
  const [authorized, setAuthorized] = useState(true);
  const [validationError, setValidationError] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    const domErr = validateDomain(domain);
    if (domErr) {
      setValidationError(domErr);
      return;
    }
    const selErr = validateDkimSelector(dkimSelector);
    if (selErr) {
      setValidationError(selErr);
      return;
    }
    if (!authorized) {
      setValidationError('Please confirm that the target is a public domain or authorized for assessment.');
      return;
    }
    setValidationError('');
    onSubmit({
      domain: domain.trim().toLowerCase().replace(/\.+$/, ''),
      dkim_selector: dkimSelector.trim() || null,
      authorized,
    });
  };

  return (
    <form onSubmit={handleSubmit} className="soc-card p-6 space-y-5">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="md:col-span-2">
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400 mb-2">
            Target Public Domain
          </label>
          <div className="relative">
            <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="e.g., example.com"
              disabled={isLoading}
              className="soc-input w-full pl-10 pr-4 py-2.5 text-sm font-mono"
            />
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <span className="text-[11px] text-slate-500">Examples:</span>
            {QUICK_EXAMPLES.map((ex) => (
              <button
                key={ex}
                type="button"
                disabled={isLoading}
                onClick={() => {
                  setDomain(ex);
                  setValidationError('');
                }}
                className="text-[11px] px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition-colors"
              >
                {ex}
              </button>
            ))}
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium uppercase tracking-wider text-slate-400 mb-2">
            DKIM Selector <span className="text-slate-500 normal-case">(Optional)</span>
          </label>
          <div className="relative">
            <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={dkimSelector}
              onChange={(e) => setDkimSelector(e.target.value)}
              placeholder="e.g., google, selector1"
              disabled={isLoading}
              className="soc-input w-full pl-10 pr-4 py-2.5 text-sm font-mono"
            />
          </div>
          <p className="mt-2 text-[11px] text-slate-500">
            DKIM selectors cannot be blindly enumerated; provide a known selector if available.
          </p>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2 border-t border-slate-800">
        <label className="inline-flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            className="w-4 h-4 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
          />
          <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>I confirm this is a public domain or I am authorized to perform passive DNS assessment.</span>
        </label>

        <button
          type="submit"
          disabled={isLoading}
          className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60 text-white text-sm font-semibold shadow-lg shadow-cyan-500/20 transition-all shrink-0"
        >
          <Play className="w-4 h-4 fill-current" />
          {isLoading ? 'Scanning DNS...' : 'Start DNS Scan'}
        </button>
      </div>

      {validationError && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {validationError}
        </div>
      )}
    </form>
  );
}
