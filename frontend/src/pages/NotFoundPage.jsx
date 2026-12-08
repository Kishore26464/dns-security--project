import { Link } from 'react-router-dom';
import { ShieldQuestion } from 'lucide-react';

export default function NotFoundPage() {
  return (
    <div className="min-h-screen bg-[#0B1120] flex items-center justify-center p-4">
      <div className="soc-card p-10 max-w-md text-center">
        <ShieldQuestion className="w-12 h-12 text-cyan-400 mx-auto mb-4" />
        <h1 className="text-2xl font-bold text-white">404 — Route Not Found</h1>
        <p className="mt-2 text-sm text-slate-400">
          The requested DNS Shield view does not exist or has moved.
        </p>
        <Link
          to="/dashboard"
          className="mt-6 inline-block px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition"
        >
          Return to Dashboard
        </Link>
      </div>
    </div>
  );
}
