import { useCallback, useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { Layout } from "@/app/Layout";
import { AuditPage } from "@/features/audit/AuditPage";
import { DashboardPage } from "@/features/dashboard/DashboardPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import {
  appendClientLog,
  checkForAndroidUpdate,
  checkForAppUpdate,
  getAppInfo,
  getLatestAudit,
  getPreferences,
  getStorageStats,
  isTauriRuntime,
  recalculateLatestAudit,
  runPrivilegedAudit,
  runSecurityAudit,
  updatePreferences,
} from "@/shared/api/sentinelApi";
import { DEFAULT_LOCALE, I18nProvider, useI18n } from "@/shared/i18n";
import type {
  AppInfo,
  AppPreferences,
  AuditRun,
  ModuleId,
  NavigationSection,
  StorageStats,
} from "@/shared/types";
import { ElevatedAuditModal } from "@/shared/ui/ElevatedAuditModal";
import { useBackHandler } from "@/shared/ui/backNavigation";
import { useSpatialNavigation } from "@/shared/ui/useSpatialNavigation";

const DEFAULT_PREFERENCES: AppPreferences = {
  language: DEFAULT_LOCALE,
  autoExpandEvidence: false,
  historyRetentionDays: 90,
  autoCheckUpdates: false,
  themeConcept: "soft-graphite",
  themeMode: "dark",
  uiScale: "standard",
  auditProfile: "home",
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
  onRunAudit: (modules?: ModuleId[]) => Promise<void>;
  onOpenElevatedAudit: () => void;
  onRefreshData: () => Promise<void>;
  onAuditUpdated: (audit: AuditRun) => void;
  onSavePreferences: (next: AppPreferences) => Promise<void>;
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
  onRunAudit,
  onOpenElevatedAudit,
  onRefreshData,
  onAuditUpdated,
  onSavePreferences,
}: AppContentProps) {
  const { t } = useI18n();
  const canRunAudit = !runtimeWarning;
  const osFamily = appInfo?.systemInfo.osFamily;
  const isTv = Boolean(
    appInfo?.systemInfo.osName.toLowerCase().includes("tv"),
  );

  useSpatialNavigation(osFamily === "android");
  useBackHandler(section !== "dashboard", () => setSection("dashboard"));

  return (
    <Layout
      activeSection={section}
      onSelectSection={setSection}
      runningAudit={runningAudit}
      canRunAudit={canRunAudit}
      osFamily={osFamily}
      isTv={isTv}
      onRunFullAudit={() => void onRunAudit(undefined)}
      onOpenElevatedAudit={onOpenElevatedAudit}
    >
      {/* Inline System Notices (hairline banners, no floating SaaS cards) */}
      {runtimeWarning && (
        <div className="flex items-start gap-2.5 border-b border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)] px-5 py-2.5 text-xs shrink-0">
          <AlertTriangle className="h-4 w-4 text-[var(--byakko-warning)] mt-0.5 shrink-0" />
          <div>
            <span className="font-semibold text-[var(--byakko-warning)]">
              {t("common.desktopRuntimeRequired")}
            </span>{" "}
            <span className="text-[var(--byakko-text-secondary)]">
              — {t("common.desktopRuntimeHint")}
            </span>
          </div>
        </div>
      )}

      {availableUpdateVersion && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--byakko-info-border)] bg-[var(--byakko-info-soft)] px-5 py-2 text-xs shrink-0">
          <span className="font-medium text-[var(--byakko-info)]">
            {t("settings.updateAvailable").replace(
              "{version}",
              availableUpdateVersion,
            )}
          </span>
          <button
            type="button"
            onClick={() => setSection("settings")}
            className="rounded-[4px] bg-[var(--byakko-accent)] px-2.5 py-1 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] transition-colors cursor-pointer"
          >
            {t("nav.settings")}
          </button>
        </div>
      )}

      {errorMessage && (
        <div className="border-b border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-5 py-2.5 text-xs text-[var(--byakko-error)] shrink-0">
          {t("common.errorPrefix")}: {errorMessage}
        </div>
      )}

      {loading ? (
        <div className="flex flex-1 items-center justify-center text-xs text-[var(--byakko-text-muted)]">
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
              isTv={isTv}
              onRunFullAudit={() => void onRunAudit(undefined)}
              onOpenElevatedAudit={onOpenElevatedAudit}
              onAuditUpdated={onAuditUpdated}
            />
          )}
          {section === "audit" && (
            <AuditPage
              latestAudit={latestAudit}
              runningAudit={runningAudit}
              canRunAudit={canRunAudit}
              osFamily={osFamily}
              autoExpandEvidence={preferences.autoExpandEvidence}
              onRunAudit={(mods) => void onRunAudit(mods)}
              onAuditUpdated={onAuditUpdated}
            />
          )}
          {section === "reports" && (
            <ReportsPage
              storageStats={storageStats}
              latestAudit={latestAudit}
              canUseDesktopRuntime={canRunAudit}
              autoExpandEvidence={preferences.autoExpandEvidence}
              osFamily={osFamily}
              onDataMutated={onRefreshData}
            />
          )}
          {section === "settings" && (
            <SettingsPage
              preferences={preferences}
              storageStats={storageStats}
              appVersion={appInfo?.version ?? "0.7.1"}
              osFamily={osFamily}
              isTv={isTv}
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

  // Global UI error & unhandled rejection capture into local diagnostics log
  useEffect(() => {
    function handleWindowError(event: ErrorEvent) {
      const location = event.filename
        ? ` (${event.filename}:${event.lineno}:${event.colno})`
        : "";
      const detail = event.message || formatError(event.error);
      void appendClientLog("ERROR", "ui", `window.error: ${detail}${location}`);
    }

    function handleUnhandledRejection(event: PromiseRejectionEvent) {
      void appendClientLog(
        "ERROR",
        "ui",
        `unhandledrejection: ${formatError(event.reason)}`,
      );
    }

    window.addEventListener("error", handleWindowError);
    window.addEventListener("unhandledrejection", handleUnhandledRejection);
    return () => {
      window.removeEventListener("error", handleWindowError);
      window.removeEventListener(
        "unhandledrejection",
        handleUnhandledRejection,
      );
    };
  }, []);

  // Sync Byakko theme & UI scale tokens onto <html>
  useEffect(() => {
    document.documentElement.setAttribute(
      "data-concept",
      preferences.themeConcept,
    );
    document.documentElement.setAttribute("data-mode", preferences.themeMode);
    document.documentElement.setAttribute(
      "data-scale",
      preferences.uiScale ?? "standard",
    );
  }, [preferences.themeConcept, preferences.themeMode, preferences.uiScale]);

  const handleSavePreferences = useCallback(async (next: AppPreferences) => {
    const profileChanged = next.auditProfile !== preferences.auditProfile;
    setPreferences(next);
    if (!isTauriRuntime()) {
      return;
    }
    const saved = await updatePreferences(next);
    setPreferences(saved);
    if (profileChanged) {
      const recalculated = await recalculateLatestAudit();
      if (recalculated) {
        setLatestAudit(recalculated);
      }
    }
    const stats = await getStorageStats();
    setStorageStats(stats);
  }, [preferences.auditProfile]);

  // Global hotkey: KeyT toggles Light / Dark on any keyboard layout (EN/RU)
  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      const tag = document.activeElement?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.code === "KeyT") {
        const nextMode = preferences.themeMode === "dark" ? "light" : "dark";
        void handleSavePreferences({ ...preferences, themeMode: nextMode });
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [preferences, handleSavePreferences]);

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
      const mergedPrefs: AppPreferences = {
        ...DEFAULT_PREFERENCES,
        ...prefs,
      };
      setPreferences(mergedPrefs);
      setStorageStats(stats);
      setLatestAudit(audit);

      void appendClientLog(
        "INFO",
        "ui",
        `startup os=${info.systemInfo.osFamily} version=${info.version} viewport=${window.innerWidth}x${window.innerHeight} dpr=${window.devicePixelRatio} uiScale=${mergedPrefs.uiScale}`,
      );

      if (prefs.autoCheckUpdates) {
        if (info.systemInfo.osFamily === "android") {
          void checkForAndroidUpdate(info.version)
            .then((res) => {
              if (res.status === "available") {
                setAvailableUpdateVersion(res.version);
              }
            })
            .catch(() => {
              // Silent opt-in check
            });
        } else {
          void checkForAppUpdate()
            .then((upd) => {
              if (upd) setAvailableUpdateVersion(upd.version);
            })
            .catch(() => {
              // Silent opt-in check
            });
        }
      }
    } catch (err) {
      const msg = formatError(err);
      setErrorMessage(msg);
      void appendClientLog("ERROR", "ui", `loadBootstrap failed: ${msg}`);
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
      const msg = formatError(err);
      setErrorMessage(msg);
      void appendClientLog("ERROR", "audit", `runSecurityAudit failed: ${msg}`);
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
        void appendClientLog(
          "WARN",
          "privileged",
          "Elevated audit cancelled by user",
        );
      } else {
        const msg = formatError(err);
        setElevatedError(msg);
        void appendClientLog(
          "ERROR",
          "privileged",
          `runPrivilegedAudit failed: ${msg}`,
        );
      }
    } finally {
      setElevatedRunning(false);
    }
  }, []);

  const handleRefreshData = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const [stats, audit] = await Promise.all([
      getStorageStats(),
      getLatestAudit(),
    ]);
    setStorageStats(stats);
    setLatestAudit(audit);
  }, []);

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
        onRunAudit={handleRunAudit}
        onOpenElevatedAudit={handleOpenElevatedAudit}
        onRefreshData={handleRefreshData}
        onAuditUpdated={setLatestAudit}
        onSavePreferences={handleSavePreferences}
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
