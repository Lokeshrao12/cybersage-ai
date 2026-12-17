import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "@/hooks/useAuth";
import { SocLayout } from "@/layouts/SocLayout";
import { AiAssistantPage } from "@/pages/AiAssistantPage";
import { CorrelationPage } from "@/pages/CorrelationPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { EventsExplorerPage } from "@/pages/EventsExplorerPage";
import { IncidentDetailPage } from "@/pages/IncidentDetailPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { InvestigationsPage } from "@/pages/InvestigationsPage";
import { LoginPage } from "@/pages/LoginPage";
import { MemoryDashboardPage } from "@/pages/MemoryDashboardPage";
import { RcaPage } from "@/pages/RcaPage";
import { RemediationPage } from "@/pages/RemediationPage";
import { ReportsDemoPage } from "@/pages/ReportsDemoPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ThreatDetectionPage } from "@/pages/ThreatDetectionPage";
import { ThreatIntelPage } from "@/pages/ThreatIntelPage";

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060B14] text-xs text-slate-400">
        Verifying SOC session...
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <SocLayout />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="events" element={<EventsExplorerPage />} />
        <Route path="detection" element={<ThreatDetectionPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route path="investigations" element={<InvestigationsPage />} />
        <Route path="correlation" element={<CorrelationPage />} />
        <Route path="rca" element={<RcaPage />} />
        <Route path="remediation" element={<RemediationPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="memory" element={<MemoryDashboardPage />} />
        <Route path="assistant" element={<AiAssistantPage />} />
        <Route path="reports" element={<ReportsDemoPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
