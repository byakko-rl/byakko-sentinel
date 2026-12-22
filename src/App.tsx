import { useCallback, useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { Layout } from "@/app/Layout";
import { AuditPage } from "@/features/audit/AuditPage";
import { DashboardPage } from "@/features/dashboard/DashboardPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import {
  checkForAppUpdate,
  getAppInfo,
  getLatestAudit,
  getPreferences,
  getStorageStats,
  isTauriRuntime,
  runPrivilegedAudit,
  runSecurityAudit,
  updatePreferences,
} from "@/shared/api/sentinelApi";
import { DEFAULT_LOCALE, I18nProvider, useI18n } from "@/shared/i18n";
import type {
  AppInfo,
  AppPreferences,
  AuditRun,
  FindingsInitialFilter,
  ModuleId,
  NavigationSection,
  StorageStats,
  SupportedLocale,
} from "@/shared/types";
import { Card } from "@/shared/ui/Primitives";
import { ElevatedAuditModal } from "@/shared/ui/ElevatedAuditModal";

const DEFAULT_PREFERENCES: AppPreferences = {
  language: DEFAULT_LOCALE,
  autoExpandEvidence: false,
  historyRetentionDays: 90,
  autoCheckUpdates: false,
};

function formatError(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

interface AppContentProps {
  section: NavigationSection;
  setSection: (section: NavigationSection) => void;
  appInfo: AppInfo | null;
  storageStats: StorageStats | null;
  latestAudit: AuditRun | null;
  preferences: AppPreferences;
  loading: boolean;
  runningAudit: boolean;
  runtimeWarning: boolean;
  errorMessage: string | null;
  availableUpdateVersion: string | null;
  findingsFilter: FindingsInitialFilter | null;
  onRunAudit: (modules?: ModuleId[]) => Promise<void>;
  onOpenElevatedAudit: () => void;
  onNavigateFindings: (filter: FindingsInitialFilter) => void;
  onRefreshData: () => Promise<void>;
  onSavePreferences: (next: AppPreferences) => Promise<void>;
  onQuickLocaleChange: (locale: SupportedLocale) => Promise<void>;
}

function AppContent({
  section,
  setSection,
  appInfo,
  storageStats,
  latestAudit,
  preferences,
  loading,
  runningAudit,
  runtimeWarning,
  errorMessage,
  availableUpdateVersion,
  findingsFilter,
  onRunAudit,
  onOpenElevatedAudit,
  onNavigateFindings,
  onRefreshData,
  onSavePreferences,
  onQuickLocaleChange,
}: AppContentProps) {
  const { t } = useI18n();
  const canRunAudit = !runtimeWarning;

  return (
    <Layout
      activeSection={section}
      onSelectSection={setSection}
      locale={preferences.language}
      onChangeLocale={(loc) => void onQuickLocaleChange(loc)}
      appInfo={appInfo}
    >
      {runtimeWarning && (
        <Card className="mb-6 border-[#F59E0B]/30 bg-[#1C1912] p-4 flex items-start gap-3">
          <AlertTriangle className="h-4 w-4 text-[#FBBF24] mt-0.5 shrink-0" />
          <div className="text-xs">
            <div className="font-semibold text-[#FDE68A]">
              {t("common.desktopRuntimeRequired")}
            </div>
            <p className="mt-1 text-[#94A3B8]">
              {t("common.desktopRuntimeHint")}
            </p>
          </div>
        </Card>
      )}

      {availableUpdateVersion && (
        <Card className="mb-6 border-[#3B82F6]/35 bg-[#111E33] px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <span className="font-medium text-[#93C5FD]">
            {t("settings.updateAvailable").replace(
              "{version}",
              availableUpdateVersion,
            )}
          </span>
          <button
            type="button"
            onClick={() => setSection("settings")}
            className="rounded-md bg-[#2563EB] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1D4ED8] transition-colors cursor-pointer"
          >
            {t("nav.settings")}
          </button>
        </Card>
      )}

      {errorMessage && (
        <Card className="mb-6 border-[#EF4444]/30 bg-[#1D1214] p-4 text-xs text-[#F87171]">
          {t("common.errorPrefix")}: {errorMessage}
        </Card>
      )}

      {loading ? (
        <div className="py-16 text-center text-sm text-[#94A3B8]">
          {t("common.loading")}
        </div>
      ) : (
        <>
          {section === "dashboard" && (
            <DashboardPage
              appInfo={appInfo}
              storageStats={storageStats}
              latestAudit={latestAudit}
              runningAudit={runningAudit}
              canRunAudit={canRunAudit}
              autoExpandEvidence={preferences.autoExpandEvidence}
              onRunFullAudit={() => void onRunAudit(undefined)}
              onNavigate={setSection}
              onNavigateFindings={onNavigateFindings}
            />
          )}
          {section === "audit" && (
            <AuditPage
              latestAudit={latestAudit}
              runningAudit={runningAudit}
              canRunAudit={canRunAudit}
              autoExpandEvidence={preferences.autoExpandEvidence}
              onRunAudit={(mods) => void onRunAudit(mods)}
              onOpenElevatedAudit={onOpenElevatedAudit}
            />
          )}
          {section === "findings" && (
            <FindingsPage
              latestAudit={latestAudit}
              initialFilter={findingsFilter}
              autoExpandEvidence={preferences.autoExpandEvidence}
            />
          )}
          {section === "reports" && (
            <ReportsPage
              storageStats={storageStats}
              canUseDesktopRuntime={canRunAudit}
              autoExpandEvidence={preferences.autoExpandEvidence}
              onDataMutated={onRefreshData}
            />
          )}
          {section === "settings" && (
            <SettingsPage
              preferences={preferences}
              storageStats={storageStats}
              appVersion={appInfo?.version ?? "0.2.0"}
              canUseDesktopRuntime={canRunAudit}
              onOpenElevatedAudit={onOpenElevatedAudit}
              onSavePreferences={onSavePreferences}
            />
          )}
        </>
      )}
    </Layout>
  );
}

export default function App() {
  const [section, setSection] = useState<NavigationSection>("dashboard");
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [storageStats, setStorageStats] = useState<StorageStats | null>(null);
  const [latestAudit, setLatestAudit] = useState<AuditRun | null>(null);
  const [preferences, setPreferences] =
    useState<AppPreferences>(DEFAULT_PREFERENCES);
  const [loading, setLoading] = useState(true);
  const [runningAudit, setRunningAudit] = useState(false);
  const [runtimeWarning, setRuntimeWarning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [availableUpdateVersion, setAvailableUpdateVersion] = useState<
    string | null
  >(null);
  const [elevatedModalOpen, setElevatedModalOpen] = useState(false);
  const [elevatedRunning, setElevatedRunning] = useState(false);
  const [elevatedError, setElevatedError] = useState<string | null>(null);
  const [elevatedCancelled, setElevatedCancelled] = useState(false);
  const [findingsFilter, setFindingsFilter] =
    useState<FindingsInitialFilter | null>(null);

  const loadBootstrap = useCallback(async () => {
    if (!isTauriRuntime()) {
      setRuntimeWarning(true);
      setLoading(false);
      return;
    }

    try {
      const [info, prefs, stats, audit] = await Promise.all([
        getAppInfo(),
        getPreferences(),
        getStorageStats(),
        getLatestAudit(),
      ]);
      setAppInfo(info);
      setPreferences(prefs);
      setStorageStats(stats);
      setLatestAudit(audit);

      if (prefs.autoCheckUpdates) {
        void checkForAppUpdate()
          .then((upd) => {
            if (upd) setAvailableUpdateVersion(upd.version);
          })
          .catch(() => {
            // Silent background opt-in check: manual check in Settings shows details.
          });
      }
    } catch (err) {
      setErrorMessage(formatError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  const handleRunAudit = useCallback(async (modules?: ModuleId[]) => {
    if (!isTauriRuntime()) return;
    setRunningAudit(true);
    setErrorMessage(null);
    try {
      const audit = await runSecurityAudit(modules);
      setLatestAudit(audit);
      const stats = await getStorageStats();
      setStorageStats(stats);
    } catch (err) {
      setErrorMessage(formatError(err));
    } finally {
      setRunningAudit(false);
    }
  }, []);

  const handleOpenElevatedAudit = useCallback(() => {
    setElevatedError(null);
    setElevatedCancelled(false);
    setElevatedModalOpen(true);
  }, []);

  const handleRunElevatedAudit = useCallback(async (modules: ModuleId[]) => {
    if (!isTauriRuntime()) return;
    setElevatedRunning(true);
    setElevatedError(null);
    setElevatedCancelled(false);
    try {
      const audit = await runPrivilegedAudit(modules);
      setLatestAudit(audit);
      const stats = await getStorageStats();
      setStorageStats(stats);
      setElevatedModalOpen(false);
      setSection("dashboard");
    } catch (err) {
      if (
        typeof err === "object" &&
        err !== null &&
        "code" in err &&
        (err as { code: unknown }).code === "CANCELLED"
      ) {
        setElevatedCancelled(true);
      } else {
        setElevatedError(formatError(err));
      }
    } finally {
      setElevatedRunning(false);
    }
  }, []);

  const handleNavigateFindings = useCallback(
    (filter: FindingsInitialFilter) => {
      setFindingsFilter({ ...filter });
      setSection("findings");
    },
    [],
  );

  const handleRefreshData = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const [stats, audit] = await Promise.all([
      getStorageStats(),
      getLatestAudit(),
    ]);
    setStorageStats(stats);
    setLatestAudit(audit);
  }, []);

  const handleSavePreferences = useCallback(async (next: AppPreferences) => {
    if (!isTauriRuntime()) {
      setPreferences(next);
      return;
    }
    const saved = await updatePreferences(next);
    setPreferences(saved);
    const stats = await getStorageStats();
    setStorageStats(stats);
  }, []);

  const handleQuickLocaleChange = useCallback(
    async (locale: SupportedLocale) => {
      const next: AppPreferences = { ...preferences, language: locale };
      await handleSavePreferences(next);
    },
    [preferences, handleSavePreferences],
  );

  return (
    <I18nProvider locale={preferences.language}>
      <AppContent
        section={section}
        setSection={setSection}
        appInfo={appInfo}
        storageStats={storageStats}
        latestAudit={latestAudit}
        preferences={preferences}
        loading={loading}
        runningAudit={runningAudit}
        runtimeWarning={runtimeWarning}
        errorMessage={errorMessage}
        availableUpdateVersion={availableUpdateVersion}
        findingsFilter={findingsFilter}
        onRunAudit={handleRunAudit}
        onOpenElevatedAudit={handleOpenElevatedAudit}
        onNavigateFindings={handleNavigateFindings}
        onRefreshData={handleRefreshData}
        onSavePreferences={handleSavePreferences}
        onQuickLocaleChange={handleQuickLocaleChange}
      />
      <ElevatedAuditModal
        open={elevatedModalOpen}
        running={elevatedRunning}
        errorMessage={elevatedError}
        cancelled={elevatedCancelled}
        onClose={() => setElevatedModalOpen(false)}
        onConfirmRun={(mods) => void handleRunElevatedAudit(mods)}
      />
    </I18nProvider>
  );
}
