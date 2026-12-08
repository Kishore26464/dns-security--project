import { Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import DashboardLayout from './layouts/DashboardLayout';
import ComparePage from './pages/ComparePage';
import DashboardPage from './pages/DashboardPage';
import DNSRecordsPage from './pages/DNSRecordsPage';
import FindingsPage from './pages/FindingsPage';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import NotFoundPage from './pages/NotFoundPage';
import ProfilePage from './pages/ProfilePage';
import RegisterPage from './pages/RegisterPage';
import RemediationPage from './pages/RemediationPage';
import ReportsPage from './pages/ReportsPage';
import ScanDetailsPage from './pages/ScanDetailsPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import ScanPage from './pages/ScanPage';

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#0B1120] flex items-center justify-center text-cyan-400 text-sm">
        Initializing DNS Shield SOC...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />

        <Route
          element={
            <ProtectedRoute>
              <DashboardLayout />
            </ProtectedRoute>
          }
        >
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/scan" element={<ScanPage />} />
          <Route path="/scans/:scanId" element={<ScanDetailsPage />} />
          <Route path="/dns-records" element={<DNSRecordsPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/history" element={<ScanHistoryPage />} />
          <Route path="/compare" element={<ComparePage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/reports/:scanId" element={<ReportsPage />} />
          <Route path="/remediation" element={<RemediationPage />} />
          <Route path="/settings" element={<ProfilePage />} />
        </Route>

        <Route path="*" element={<NotFoundPage />} />
      </Routes>
    </AuthProvider>
  );
}
