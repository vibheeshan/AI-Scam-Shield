import { useEffect, useState } from 'react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AccessibilityProvider } from './hooks/useAccessibility';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { DashboardLayout } from './layouts/DashboardLayout';
import { AssistantPage } from './pages/AssistantPage';
import { AwarenessCenterPage } from './pages/AwarenessCenterPage';
import { DashboardPage } from './pages/DashboardPage';
import { DocumentAnalyzerPage } from './pages/DocumentAnalyzerPage';
import { EmailAnalyzerPage } from './pages/EmailAnalyzerPage';
import { FamilySafetyPage } from './pages/FamilySafetyPage';
import { LandingPage } from './pages/LandingPage';
import { MessageScannerPage } from './pages/MessageScannerPage';
import { QrScannerPage } from './pages/QrScannerPage';
import { ReportingGuidancePage } from './pages/ReportingGuidancePage';
import { SafetyPlanPage } from './pages/SafetyPlanPage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { ScanPlaygroundPage } from './pages/ScanPlaygroundPage';
import { ScreenshotAnalyzerPage } from './pages/ScreenshotAnalyzerPage';
import { SettingsProfilePage } from './pages/SettingsProfilePage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { TranscriptAnalyzerPage } from './pages/TranscriptAnalyzerPage';
import { UrlScannerPage } from './pages/UrlScannerPage';
import type { SupportedLanguage } from './types/scam';
import type { PageId } from './utils/i18n';

function AppShell() {
  const { settings, isDeveloper } = useAuth();
  const [activePage, setActivePage] = useState<PageId>('landing');
  const [language, setLanguage] = useState<SupportedLanguage>('en');
  const [attachedScanSummary, setAttachedScanSummary] = useState<string | null>(null);
  const [selectedHistoryScanId, setSelectedHistoryScanId] = useState<string | null>(null);

  useEffect(() => {
    if (settings.preferredLanguage) {
      setLanguage(settings.preferredLanguage);
    }
  }, [settings.preferredLanguage]);

  const handleAskAssistant = (summaryContext: string) => {
    setAttachedScanSummary(summaryContext);
    setActivePage('assistant');
  };

  const handleOpenScanInHistory = (scanId: string) => {
    setSelectedHistoryScanId(scanId);
    setActivePage('history');
  };

  if (activePage === 'landing') {
    return <LandingPage onNavigate={setActivePage} />;
  }

  return (
    <DashboardLayout
      activePage={activePage}
      onNavigate={setActivePage}
      language={language}
      onLanguageChange={setLanguage}
    >
      {activePage === 'dashboard' && (
        <DashboardPage
          language={language}
          onNavigate={setActivePage}
          onSelectScan={handleOpenScanInHistory}
        />
      )}
      {activePage === 'scan-message' && (
        <MessageScannerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-url' && (
        <UrlScannerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-email' && (
        <EmailAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-screenshot' && (
        <ScreenshotAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-qr' && (
        <QrScannerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-document' && (
        <DocumentAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'scan-transcript' && (
        <TranscriptAnalyzerPage language={language} onAskAssistant={handleAskAssistant} />
      )}
      {activePage === 'assistant' && (
        <AssistantPage
          language={language}
          attachedScanSummary={attachedScanSummary}
          onClearAttachedScan={() => setAttachedScanSummary(null)}
        />
      )}
      {activePage === 'history' && (
        <ScanHistoryPage language={language} initialSelectedScanId={selectedHistoryScanId} />
      )}
      {activePage === 'intelligence' && <ThreatIntelligencePage language={language} />}
      {activePage === 'safety-plan' && <SafetyPlanPage language={language} />}
      {activePage === 'family-safety' && <FamilySafetyPage language={language} />}
      {activePage === 'awareness' && <AwarenessCenterPage />}
      {activePage === 'reporting' && <ReportingGuidancePage />}
      {activePage === 'playground' &&
        (isDeveloper ? (
          <ScanPlaygroundPage language={language} />
        ) : (
          <div className="bg-[#0B1222] border border-red-500/30 rounded-xl p-6 max-w-2xl space-y-2">
            <h1 className="font-display text-lg font-bold text-slate-100">
              Restricted Developer Access (403)
            </h1>
            <p className="text-xs text-slate-400">
              Developer Diagnostics, Security Audit Logs, and QA Playground are restricted to server-verified developer accounts.
            </p>
          </div>
        ))}
      {activePage === 'settings' && (
        <SettingsProfilePage language={language} onLanguageChange={setLanguage} />
      )}
    </DashboardLayout>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AccessibilityProvider>
        <AuthProvider>
          <AppShell />
        </AuthProvider>
      </AccessibilityProvider>
    </ErrorBoundary>
  );
}
