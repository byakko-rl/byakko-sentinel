import { useEffect, useState } from "react";
import {
  Check,
  Download,
  ExternalLink,
  FileText,
  FolderOpen,
  KeyRound,
  Loader2,
  RefreshCw,
  RotateCcw,
  Share2,
  Trash2,
} from "lucide-react";
import type { Update } from "@tauri-apps/plugin-updater";
import {
  appendClientLog,
  checkForAndroidUpdate,
  checkForAppUpdate,
  clearDiagnosticsLog,
  exportDiagnosticsLog,
  getAndroidBridge,
  getDiagnosticsLog,
  listAcceptedRisks,
  openAndroidExternalUrl,
  openStorageDirectory,
  pickDiagnosticsLogSavePath,
  relaunchApp,
  revokeFindingRisk,
} from "@/shared/api/sentinelApi";
import { LOCALE_OPTIONS, useI18n } from "@/shared/i18n";
import type {
  AcceptedRisk,
  AppPreferences,
  AuditProfile,
  AuditRun,
  StorageStats,
  SupportedLocale,
  ThemeConcept,
  ThemeMode,
  UiScale,
} from "@/shared/types";
import { SectionHeader, formatBytes } from "@/shared/ui/Primitives";
import { DarkSelect, DarkSwitch, NumberStepper } from "@/shared/ui/Controls";

interface SettingsPageProps {
  preferences: AppPreferences;
  storageStats: StorageStats | null;
  appVersion: string;
  osFamily?: string;
  canUseDesktopRuntime: boolean;
  onOpenElevatedAudit: () => void;
  onAuditUpdated?: (audit: AuditRun) => void;
  onSavePreferences: (next: AppPreferences) => Promise<void>;
}

const AUDIT_PROFILES: AuditProfile[] = ["home", "public_wifi", "developer"];

type UpdateCheckState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "up_to_date" }
  | { kind: "available"; update: Update }
  | {
      kind: "android_available";
      version: string;
      notes: string;
      downloadUrl: string;
    }
  | { kind: "installing"; progressText: string }
  | { kind: "unavailable"; detail: string };

const PALETTE_OPTIONS: Array<{
  id: ThemeConcept;
  swatches: [string, string, string];
}> = [
  { id: "soft-graphite", swatches: ["#141817", "#5EA685", "#EEF2F0"] },
  { id: "warm-neutral", swatches: ["#1B1815", "#D47B52", "#F3EDE4"] },
  { id: "arctic-neutral", swatches: ["#10171B", "#49AAB0", "#EBF2F4"] },
  { id: "byakko-ink", swatches: ["#101113", "#818791", "#F2F3F5"] },
];

const UI_SCALE_OPTIONS: Array<{ id: UiScale; percent: string }> = [
  { id: "compact", percent: "90%" },
  { id: "standard", percent: "100%" },
  { id: "comfortable", percent: "112%" },
  { id: "large", percent: "125%" },
];

function buildDiagnosticsFileName(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return `byakko-sentinel-logs-${stamp}.txt`;
}

function formatErr(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

export function SettingsPage({
  preferences,
  storageStats,
  appVersion,
  osFamily,
  canUseDesktopRuntime,
  onOpenElevatedAudit,
  onAuditUpdated,
  onSavePreferences,
}: SettingsPageProps) {
  const { t } = useI18n();
  const isAndroid = osFamily === "android";
  const isWindows = osFamily === "windows";
  const [draft, setDraft] = useState<AppPreferences>(preferences);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [folderError, setFolderError] = useState<string | null>(null);
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagNotice, setDiagNotice] = useState<string | null>(null);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [updateState, setUpdateState] = useState<UpdateCheckState>({
    kind: "idle",
  });
  const [browserFallbackUrl, setBrowserFallbackUrl] = useState<string | null>(
    null,
  );
  const [acceptedRisks, setAcceptedRisks] = useState<AcceptedRisk[]>([]);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  useEffect(() => {
    setDraft(preferences);
  }, [preferences]);

  useEffect(() => {
    if (!canUseDesktopRuntime) return;
    void listAcceptedRisks()
      .then(setAcceptedRisks)
      .catch(() => {
        // ignore if unavailable
      });
  }, [canUseDesktopRuntime]);

  const isDirty =
    draft.language !== preferences.language ||
    draft.autoExpandEvidence !== preferences.autoExpandEvidence ||
    draft.historyRetentionDays !== preferences.historyRetentionDays ||
    draft.autoCheckUpdates !== preferences.autoCheckUpdates ||
    draft.themeConcept !== preferences.themeConcept ||
    draft.themeMode !== preferences.themeMode ||
    draft.uiScale !== preferences.uiScale ||
    draft.auditProfile !== preferences.auditProfile;

  async function applyAuditProfileImmediately(nextProfile: AuditProfile) {
    const next: AppPreferences = { ...draft, auditProfile: nextProfile };
    setDraft(next);
    setErrorMsg(null);
    try {
      await onSavePreferences(next);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRevokeAcceptedRisk(risk: AcceptedRisk) {
    setRevokingId(risk.id);
    try {
      const updated = await revokeFindingRisk(
        undefined,
        risk.ruleId,
        risk.component,
      );
      if (updated) onAuditUpdated?.(updated);
      setAcceptedRisks((prev) => prev.filter((item) => item.id !== risk.id));
    } finally {
      setRevokingId(null);
    }
  }

  async function applyThemeImmediately(
    nextConcept: ThemeConcept,
    nextMode: ThemeMode,
  ) {
    const next: AppPreferences = {
      ...draft,
      themeConcept: nextConcept,
      themeMode: nextMode,
    };
    setDraft(next);
    setErrorMsg(null);
    try {
      await onSavePreferences(next);
    } catch (err) {
      const msg =
        typeof err === "object" && err !== null && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setErrorMsg(msg);
    }
  }

  async function applyScaleImmediately(nextScale: UiScale) {
    const next: AppPreferences = {
      ...draft,
      uiScale: nextScale,
    };
    setDraft(next);
    setErrorMsg(null);
    try {
      await onSavePreferences(next);
    } catch (err) {
      const msg =
        typeof err === "object" && err !== null && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setErrorMsg(msg);
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    setSavedNotice(false);

    try {
      await onSavePreferences(draft);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 2500);
    } catch (err) {
      const msg =
        typeof err === "object" && err !== null && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setErrorMsg(msg);
    } finally {
      setSaving(false);
    }
  }

  async function handleOpenFolder() {
    setFolderError(null);
    try {
      await openStorageDirectory();
    } catch (err) {
      setFolderError(formatErr(err));
    }
  }

  async function handleExportDiagnostics() {
    if (!canUseDesktopRuntime) return;
    setDiagBusy(true);
    setDiagNotice(null);
    setDiagError(null);
    try {
      const fileName = buildDiagnosticsFileName();
      if (isAndroid) {
        const content = await getDiagnosticsLog();
        const bridge = getAndroidBridge();
        if (bridge?.saveReportToDownloads) {
          const raw = bridge.saveReportToDownloads(
            fileName,
            "text/plain",
            content,
          );
          const parsed = JSON.parse(raw) as {
            ok: boolean;
            path?: string;
            error?: string;
          };
          if (!parsed.ok) {
            throw new Error(parsed.error ?? t("diagnostics.exportError"));
          }
          setDiagNotice(
            `${t("diagnostics.exportedNotice")}: ${parsed.path ?? fileName}`,
          );
          return;
        }
        const savedPath = await exportDiagnosticsLog("auto");
        setDiagNotice(`${t("diagnostics.exportedNotice")}: ${savedPath}`);
        return;
      }

      const destination = await pickDiagnosticsLogSavePath(fileName);
      if (!destination) return;
      const savedPath = await exportDiagnosticsLog(destination);
      setDiagNotice(`${t("diagnostics.exportedNotice")}: ${savedPath}`);
    } catch (err) {
      setDiagError(`${t("diagnostics.exportError")}: ${formatErr(err)}`);
    } finally {
      setDiagBusy(false);
    }
  }

  async function handleShareDiagnostics() {
    if (!canUseDesktopRuntime) return;
    setDiagBusy(true);
    setDiagNotice(null);
    setDiagError(null);
    try {
      const bridge = getAndroidBridge();
      if (!bridge?.shareReport) {
        throw new Error("Android Share bridge is not available");
      }
      const content = await getDiagnosticsLog();
      const raw = bridge.shareReport(
        buildDiagnosticsFileName(),
        "text/plain",
        content,
      );
      const parsed = JSON.parse(raw) as { ok: boolean; error?: string };
      if (!parsed.ok) {
        throw new Error(parsed.error ?? t("diagnostics.exportError"));
      }
      setDiagNotice(t("diagnostics.sharedNotice"));
    } catch (err) {
      setDiagError(`${t("diagnostics.exportError")}: ${formatErr(err)}`);
    } finally {
      setDiagBusy(false);
    }
  }

  async function handleClearDiagnostics() {
    if (!canUseDesktopRuntime) return;
    setDiagBusy(true);
    setDiagNotice(null);
    setDiagError(null);
    try {
      await clearDiagnosticsLog();
      setDiagNotice(t("diagnostics.clearedNotice"));
    } catch (err) {
      setDiagError(formatErr(err));
    } finally {
      setDiagBusy(false);
    }
  }

  async function handleCheckUpdates() {
    if (!canUseDesktopRuntime) return;
    setUpdateState({ kind: "checking" });
    setBrowserFallbackUrl(null);
    try {
      if (isAndroid) {
        const res = await checkForAndroidUpdate(appVersion);
        if (res.status === "available") {
          setUpdateState({
            kind: "android_available",
            version: res.version,
            notes: res.notes,
            downloadUrl: res.downloadUrl,
          });
        } else if (res.status === "up_to_date") {
          setUpdateState({ kind: "up_to_date" });
        } else {
          void appendClientLog(
            "WARN",
            "updates",
            `Android update check failed: ${res.error}`,
          );
          setUpdateState({ kind: "unavailable", detail: res.error });
        }
        return;
      }

      const update = await checkForAppUpdate();
      if (update) {
        setUpdateState({ kind: "available", update });
      } else {
        setUpdateState({ kind: "up_to_date" });
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      if (isAndroid) {
        void appendClientLog(
          "ERROR",
          "updates",
          `Android update check threw: ${detail}`,
        );
      }
      setUpdateState({ kind: "unavailable", detail });
    }
  }

  function handleOpenAndroidDownload(downloadUrl: string) {
    setBrowserFallbackUrl(null);
    const opened = openAndroidExternalUrl(downloadUrl);
    if (!opened) {
      setBrowserFallbackUrl(downloadUrl);
      void appendClientLog(
        "WARN",
        "updates",
        `No browser available to open release URL: ${downloadUrl}`,
      );
    }
  }

  async function handleInstallUpdate(update: Update) {
    setUpdateState({
      kind: "installing",
      progressText: t("settings.installingUpdate"),
    });
    try {
      let downloaded = 0;
      let total = 0;
      await update.downloadAndInstall((event) => {
        if (event.event === "Started") {
          total = event.data.contentLength ?? 0;
        } else if (event.event === "Progress") {
          downloaded += event.data.chunkLength;
          if (total > 0) {
            const pct = Math.min(100, Math.round((downloaded / total) * 100));
            setUpdateState({
              kind: "installing",
              progressText: `${t("settings.installingUpdate")} (${pct}%)`,
            });
          }
        }
      });
      await relaunchApp();
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      setUpdateState({ kind: "unavailable", detail });
    }
  }

  return (
    <div className="flex flex-1 flex-col min-h-0">
      <SectionHeader
        title={t("settings.title")}
        subtitle={t("settings.subtitle")}
        action={
          <div className="flex items-center gap-3">
            {savedNotice && (
              <span className="inline-flex items-center gap-1 text-xs text-[var(--byakko-success)]">
                <Check className="h-3.5 w-3.5" />
                {t("common.saved")}
              </span>
            )}
            <button
              type="submit"
              form="sentinel-settings-form"
              disabled={!isDirty || saving}
              className="rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
            >
              {saving ? t("common.saving") : t("common.saveChanges")}
            </button>
          </div>
        }
      />

      {errorMsg && (
        <div className="border-b border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-5 py-2.5 text-xs text-[var(--byakko-error)] shrink-0">
          {t("common.errorPrefix")}: {errorMsg}
        </div>
      )}

      <div className="flex-1 overflow-y-auto px-4 sm:px-7 py-5">
        <form
          id="sentinel-settings-form"
          onSubmit={handleSave}
          className="max-w-[920px] divide-y divide-[var(--byakko-border)]"
        >
          {/* 1. Appearance & Theme (4 Palettes × Light/Dark) */}
          <section className="grid grid-cols-1 gap-5 py-5 first:pt-1 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.appearanceTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("settings.appearanceDescription")}
              </p>
            </div>

            <div className="space-y-4">
              <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--byakko-text-primary)]">
                    {t("settings.themeModeLabel")}
                  </div>
                  <div className="mt-0.5 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                    {t("settings.themeModeHint")}
                  </div>
                </div>
                <div
                  role="group"
                  aria-label={t("settings.themeModeLabel")}
                  className="inline-flex w-fit shrink-0 overflow-hidden rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)]"
                >
                  <button
                    type="button"
                    onClick={() =>
                      void applyThemeImmediately(draft.themeConcept, "dark")
                    }
                    className={`px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
                      draft.themeMode === "dark"
                        ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                        : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                    }`}
                  >
                    {t("settings.themeDark")}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void applyThemeImmediately(draft.themeConcept, "light")
                    }
                    className={`border-l border-[var(--byakko-border)] px-3 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
                      draft.themeMode === "light"
                        ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                        : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                    }`}
                  >
                    {t("settings.themeLight")}
                  </button>
                </div>
              </div>

              <div>
                <div className="mb-2 text-[13px] font-medium text-[var(--byakko-text-primary)]">
                  {t("settings.themePaletteLabel")}
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {PALETTE_OPTIONS.map((pal) => {
                    const active = draft.themeConcept === pal.id;
                    return (
                      <button
                        key={pal.id}
                        type="button"
                        onClick={() =>
                          void applyThemeImmediately(pal.id, draft.themeMode)
                        }
                        className={`flex items-center justify-between gap-3 rounded-[5px] border px-3 py-2.5 text-left transition-colors cursor-pointer ${
                          active
                            ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent-soft)]"
                            : "border-[var(--byakko-border)] bg-[var(--byakko-bg)] hover:bg-[var(--byakko-surface-hover)]"
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="truncate text-[12.5px] font-semibold text-[var(--byakko-text-primary)]">
                            {t(`settings.palettes.${pal.id}.name`)}
                          </div>
                          <div className="truncate text-[11px] text-[var(--byakko-text-muted)]">
                            {t(`settings.palettes.${pal.id}.desc`)}
                          </div>
                        </div>
                        <div className="flex shrink-0 gap-1">
                          {pal.swatches.map((hex) => (
                            <span
                              key={hex}
                              style={{ backgroundColor: hex }}
                              className="h-3 w-3 rounded-[3px] border border-black/20"
                            />
                          ))}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="flex flex-col gap-2.5 border-t border-[var(--byakko-border)] pt-4 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--byakko-text-primary)]">
                    {t("settings.uiScaleLabel")}
                  </div>
                  <div className="mt-0.5 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                    {t("settings.uiScaleHint")}
                  </div>
                </div>
                <div
                  role="group"
                  aria-label={t("settings.uiScaleLabel")}
                  className="grid w-full grid-cols-2 overflow-hidden rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] sm:inline-flex sm:w-fit sm:shrink-0"
                >
                  {UI_SCALE_OPTIONS.map((opt, idx) => {
                    const active = draft.uiScale === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => void applyScaleImmediately(opt.id)}
                        className={`flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${
                          idx > 0
                            ? "sm:border-l border-[var(--byakko-border)]"
                            : ""
                        } ${
                          idx >= 2
                            ? "border-t border-[var(--byakko-border)] sm:border-t-0"
                            : ""
                        } ${
                          idx % 2 === 1
                            ? "border-l border-[var(--byakko-border)]"
                            : ""
                        } ${
                          active
                            ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                            : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                        }`}
                      >
                        <span>{t(`settings.uiScales.${opt.id}`)}</span>
                        <span className="font-mono text-[10.5px] text-[var(--byakko-text-muted)]">
                          {opt.percent}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>

          {/* 2. Audit Profile & Accepted Risks */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.auditProfileTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("settings.auditProfileDescription")}
              </p>
            </div>

            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                {AUDIT_PROFILES.map((prof) => {
                  const active = (draft.auditProfile ?? "home") === prof;
                  return (
                    <button
                      key={prof}
                      type="button"
                      onClick={() => void applyAuditProfileImmediately(prof)}
                      className={`rounded-[6px] border p-3 text-left transition-colors cursor-pointer ${
                        active
                          ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent-soft)]"
                          : "border-[var(--byakko-border)] bg-[var(--byakko-bg)] hover:border-[var(--byakko-text-muted)]"
                      }`}
                    >
                      <div className="text-xs font-semibold text-[var(--byakko-text-primary)]">
                        {t(`settings.auditProfiles.${prof}`)}
                      </div>
                      <p className="mt-1 text-[11px] leading-relaxed text-[var(--byakko-text-muted)]">
                        {t(`settings.auditProfiles.${prof}Hint`)}
                      </p>
                    </button>
                  );
                })}
              </div>

              <div className="border-t border-[var(--byakko-border)] pt-3">
                <div className="text-xs font-semibold text-[var(--byakko-text-primary)]">
                  {t("settings.acceptedRisksTitle")} ({acceptedRisks.length})
                </div>
                {acceptedRisks.length === 0 ? (
                  <p className="mt-1 text-xs text-[var(--byakko-text-muted)]">
                    {t("settings.acceptedRisksEmpty")}
                  </p>
                ) : (
                  <div className="mt-2 space-y-1.5">
                    {acceptedRisks.map((risk) => (
                      <div
                        key={risk.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-2.5 py-2 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="font-mono text-[11px] font-semibold text-[var(--byakko-text-primary)] truncate">
                            {risk.ruleId} · {risk.component}
                          </div>
                          {risk.reason && (
                            <div className="mt-0.5 text-[11px] text-[var(--byakko-text-muted)] truncate">
                              {risk.reason}
                            </div>
                          )}
                        </div>
                        <button
                          type="button"
                          disabled={revokingId === risk.id}
                          onClick={() => void handleRevokeAcceptedRisk(risk)}
                          className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-1 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                        >
                          <RotateCcw className="h-3 w-3" />
                          <span>{t("settings.acceptedRisksRevoke")}</span>
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* 3. Localization */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.localizationTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("settings.localizationDescription")}
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4">
              <label
                htmlFor="language-select"
                className="text-[13px] font-medium text-[var(--byakko-text-primary)]"
              >
                {t("settings.languageLabel")}
              </label>
              <DarkSelect
                id="language-select"
                ariaLabel={t("settings.languageLabel")}
                value={draft.language}
                align="right"
                className="w-52"
                onChange={(val) =>
                  setDraft({ ...draft, language: val as SupportedLocale })
                }
                options={LOCALE_OPTIONS.map((opt) => ({
                  value: opt.code,
                  label: `${opt.nativeLabel} (${opt.code.toUpperCase()})`,
                }))}
              />
            </div>
          </section>

          {/* 3. Audit View & Local Storage */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.storageTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("settings.storageDescription")}
              </p>
            </div>

            <div className="space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <label
                    htmlFor="auto-expand-evidence"
                    className="text-[13px] font-medium text-[var(--byakko-text-primary)]"
                  >
                    {t("settings.autoExpandLabel")}
                  </label>
                  <p className="mt-0.5 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                    {t("settings.autoExpandHint")}
                  </p>
                </div>
                <DarkSwitch
                  id="auto-expand-evidence"
                  ariaLabel={t("settings.autoExpandLabel")}
                  checked={draft.autoExpandEvidence}
                  onChange={(checked) =>
                    setDraft({ ...draft, autoExpandEvidence: checked })
                  }
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <label
                    htmlFor="retention-days"
                    className="text-[13px] font-medium text-[var(--byakko-text-primary)]"
                  >
                    {t("settings.retentionLabel")}
                  </label>
                  <p className="mt-0.5 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                    {isAndroid ? t("android.retentionHint") : t("settings.retentionHint")}
                  </p>
                </div>
                <NumberStepper
                  id="retention-days"
                  ariaLabel={t("settings.retentionLabel")}
                  value={draft.historyRetentionDays}
                  min={1}
                  max={3650}
                  onChange={(nextVal) =>
                    setDraft((prev) => ({
                      ...prev,
                      historyRetentionDays: nextVal,
                    }))
                  }
                />
              </div>

              {storageStats && (
                <div className="space-y-2 border-t border-[var(--byakko-border)] pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-[var(--byakko-text-primary)]">
                        {t("settings.dbPath")}
                      </div>
                      <div className="mt-0.5 break-all font-mono text-xs text-[var(--byakko-text-muted)]">
                        {storageStats.databasePath}
                      </div>
                    </div>
                    {!isAndroid && (
                      <button
                        type="button"
                        disabled={!canUseDesktopRuntime}
                        onClick={() => void handleOpenFolder()}
                        className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer shrink-0"
                      >
                        <FolderOpen className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                        <span>{t("settings.openFolder")}</span>
                      </button>
                    )}
                  </div>
                  {folderError && (
                    <p className="text-[11px] text-[var(--byakko-error)]">
                      {folderError}
                    </p>
                  )}
                  <div className="flex flex-wrap gap-5 font-mono text-[11px] text-[var(--byakko-text-muted)]">
                    <span>
                      {t("settings.dbSize")}:{" "}
                      <strong className="text-[var(--byakko-text-primary)]">
                        {formatBytes(storageStats.databaseSizeBytes)}
                      </strong>
                    </span>
                    <span>
                      {t("settings.schemaVersion")}:{" "}
                      <strong className="text-[var(--byakko-text-primary)]">
                        v{storageStats.schemaVersion}
                      </strong>
                    </span>
                    <span>
                      {t("settings.savedAudits")}:{" "}
                      <strong className="text-[var(--byakko-text-primary)]">
                        {storageStats.auditRunsCount}
                      </strong>
                    </span>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* 4. Updates & Privileges (Updates on all platforms; Elevated Audit on Desktop only) */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.updatesTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("settings.updatesDescription")}
              </p>
            </div>

            <div className="space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <label
                    htmlFor="auto-check-updates"
                    className="text-[13px] font-medium text-[var(--byakko-text-primary)]"
                  >
                    {t("settings.autoCheckUpdatesLabel")}
                  </label>
                  <p className="mt-0.5 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                    {t("settings.autoCheckUpdatesHint")}
                  </p>
                </div>
                <DarkSwitch
                  id="auto-check-updates"
                  ariaLabel={t("settings.autoCheckUpdatesLabel")}
                  checked={draft.autoCheckUpdates}
                  onChange={(checked) =>
                    setDraft({ ...draft, autoCheckUpdates: checked })
                  }
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="text-xs">
                  <div className="text-[var(--byakko-text-primary)]">
                    {t("settings.currentVersionLabel")}:{" "}
                    <span className="font-mono font-semibold">
                      v{appVersion}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-[var(--byakko-text-muted)]">
                    GitHub Releases (byakko-rl/byakko-sentinel)
                  </div>
                </div>

                <button
                  type="button"
                  disabled={
                    !canUseDesktopRuntime ||
                    updateState.kind === "checking" ||
                    updateState.kind === "installing"
                  }
                  onClick={() => void handleCheckUpdates()}
                  className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                >
                  {updateState.kind === "checking" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  <span>
                    {updateState.kind === "checking"
                      ? t("settings.checkingUpdates")
                      : t("settings.checkForUpdates")}
                  </span>
                </button>
              </div>

              {updateState.kind === "up_to_date" && (
                <div className="rounded-[5px] border border-[var(--byakko-success-border)] bg-[var(--byakko-success-soft)] px-3 py-2 text-xs text-[var(--byakko-success)] flex items-center gap-2">
                  <Check className="h-4 w-4 shrink-0" />
                  <span>{t("settings.upToDate")}</span>
                </div>
              )}

              {updateState.kind === "available" && (
                <div className="rounded-[5px] border border-[var(--byakko-info-border)] bg-[var(--byakko-info-soft)] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div>
                    <div className="font-semibold text-[var(--byakko-info)]">
                      {t("settings.updateAvailable").replace(
                        "{version}",
                        updateState.update.version,
                      )}
                    </div>
                    {updateState.update.body && (
                      <p className="mt-1 text-[var(--byakko-text-secondary)] whitespace-pre-wrap">
                        {updateState.update.body}
                      </p>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleInstallUpdate(updateState.update)}
                    className="inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>{t("settings.installAndRestart")}</span>
                  </button>
                </div>
              )}

              {updateState.kind === "android_available" && (
                <div className="rounded-[5px] border border-[var(--byakko-info-border)] bg-[var(--byakko-info-soft)] px-3.5 py-2.5 space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-semibold text-[var(--byakko-info)]">
                        {t("settings.updateAvailable").replace(
                          "{version}",
                          updateState.version,
                        )}
                      </div>
                      {updateState.notes && (
                        <p className="mt-1 text-[var(--byakko-text-secondary)] whitespace-pre-wrap">
                          {updateState.notes}
                        </p>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        handleOpenAndroidDownload(updateState.downloadUrl)
                      }
                      className="inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] cursor-pointer shrink-0"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      <span>{t("settings.downloadApkOnGithub")}</span>
                    </button>
                  </div>
                  {browserFallbackUrl && (
                    <div className="rounded-[4px] border border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)] px-2.5 py-2 space-y-1">
                      <div className="text-[var(--byakko-warning)]">
                        {t("settings.openBrowserFallback")}
                      </div>
                      <div className="font-mono text-[11px] text-[var(--byakko-text-primary)] break-all select-all">
                        {browserFallbackUrl}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {updateState.kind === "installing" && (
                <div className="rounded-[5px] border border-[var(--byakko-info-border)] bg-[var(--byakko-info-soft)] px-3 py-2 text-xs text-[var(--byakko-info)] flex items-center gap-2">
                  <Loader2 className="h-4 w-4 animate-spin shrink-0" />
                  <span>{updateState.progressText}</span>
                </div>
              )}

              {updateState.kind === "unavailable" && (
                <div className="rounded-[5px] border border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)] px-3 py-2 text-xs space-y-1">
                  <div className="text-[var(--byakko-warning)]">
                    {t("settings.updateUnavailableHint")}
                  </div>
                  <div className="font-mono text-[11px] text-[var(--byakko-text-secondary)] break-all">
                    {updateState.detail}
                  </div>
                </div>
              )}

              {!isAndroid && (
                <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[var(--byakko-border)] pt-4">
                  <div>
                    <div className="text-[13px] font-medium text-[var(--byakko-text-primary)]">
                      {t(
                        isWindows
                          ? "settings.winRootAccessTitle"
                          : "settings.rootAccessTitle",
                      )}
                    </div>
                    <div className="mt-0.5 max-w-md text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                      {t(
                        isWindows
                          ? "settings.winRootAccessDescription"
                          : "settings.rootAccessDescription",
                      )}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!canUseDesktopRuntime}
                    onClick={onOpenElevatedAudit}
                    className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer shrink-0"
                  >
                    <KeyRound className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                    <span>
                      {t(
                        isWindows
                          ? "settings.winRootAccessAction"
                          : "settings.rootAccessAction",
                      )}
                    </span>
                  </button>
                </div>
              )}
            </div>
          </section>

          {/* 5. Diagnostic Logs */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("diagnostics.sectionTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-muted)]">
                {t("diagnostics.sectionDescription")}
              </p>
            </div>

            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={!canUseDesktopRuntime || diagBusy}
                  onClick={() => void handleExportDiagnostics()}
                  className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                >
                  {diagBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <FileText className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                  )}
                  <span>{t("diagnostics.exportButton")}</span>
                </button>

                {isAndroid && (
                  <button
                    type="button"
                    disabled={!canUseDesktopRuntime || diagBusy}
                    onClick={() => void handleShareDiagnostics()}
                    className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-accent)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                  >
                    <Share2 className="h-3.5 w-3.5" />
                    <span>{t("diagnostics.shareButton")}</span>
                  </button>
                )}

                <button
                  type="button"
                  disabled={!canUseDesktopRuntime || diagBusy}
                  onClick={() => void handleClearDiagnostics()}
                  className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-secondary)] hover:border-[var(--byakko-error-border)] hover:bg-[var(--byakko-error-soft)] hover:text-[var(--byakko-error)] disabled:opacity-45 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>{t("diagnostics.clearButton")}</span>
                </button>
              </div>

              {diagNotice && (
                <div className="rounded-[5px] border border-[var(--byakko-success-border)] bg-[var(--byakko-success-soft)] px-3 py-2 text-xs text-[var(--byakko-success)] break-all flex items-center gap-2">
                  <Check className="h-4 w-4 shrink-0" />
                  <span>{diagNotice}</span>
                </div>
              )}

              {diagError && (
                <div className="rounded-[5px] border border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-3 py-2 text-xs text-[var(--byakko-error)] break-all">
                  {diagError}
                </div>
              )}
            </div>
          </section>

          {/* 6. Privacy Guarantees */}
          <section className="grid grid-cols-1 gap-5 py-5 md:grid-cols-[240px_1fr]">
            <div>
              <h2 className="text-[13.5px] font-semibold text-[var(--byakko-text-primary)]">
                {t("settings.privacyTitle")}
              </h2>
            </div>
            <ul className="space-y-2 text-xs leading-relaxed text-[var(--byakko-text-secondary)]">
              <li className="flex items-start gap-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--byakko-success)]" />
                <span>{t("settings.privacyItem1")}</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--byakko-success)]" />
                <span>{t("settings.privacyItem2")}</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--byakko-success)]" />
                <span>{t("settings.privacyItem3")}</span>
              </li>
            </ul>
          </section>
        </form>
      </div>
    </div>
  );
}
