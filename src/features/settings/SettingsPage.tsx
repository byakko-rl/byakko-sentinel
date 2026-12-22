import { useEffect, useState } from "react";
import {
  Check,
  Database,
  Download,
  FolderOpen,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  Sliders,
} from "lucide-react";
import type { Update } from "@tauri-apps/plugin-updater";
import {
  checkForAppUpdate,
  openStorageDirectory,
  relaunchApp,
} from "@/shared/api/sentinelApi";
import { LOCALE_OPTIONS, useI18n } from "@/shared/i18n";
import type {
  AppPreferences,
  StorageStats,
  SupportedLocale,
} from "@/shared/types";
import { Card, SectionHeader, formatBytes } from "@/shared/ui/Primitives";
import { DarkSelect, DarkSwitch, NumberStepper } from "@/shared/ui/Controls";

interface SettingsPageProps {
  preferences: AppPreferences;
  storageStats: StorageStats | null;
  appVersion: string;
  canUseDesktopRuntime: boolean;
  onOpenElevatedAudit: () => void;
  onSavePreferences: (next: AppPreferences) => Promise<void>;
}

type UpdateCheckState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "up_to_date" }
  | { kind: "available"; update: Update }
  | { kind: "installing"; progressText: string }
  | { kind: "unavailable"; detail: string };

export function SettingsPage({
  preferences,
  storageStats,
  appVersion,
  canUseDesktopRuntime,
  onOpenElevatedAudit,
  onSavePreferences,
}: SettingsPageProps) {
  const { t } = useI18n();
  const [draft, setDraft] = useState<AppPreferences>(preferences);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [folderError, setFolderError] = useState<string | null>(null);
  const [updateState, setUpdateState] = useState<UpdateCheckState>({
    kind: "idle",
  });

  useEffect(() => {
    setDraft(preferences);
  }, [preferences]);

  const isDirty =
    draft.language !== preferences.language ||
    draft.autoExpandEvidence !== preferences.autoExpandEvidence ||
    draft.historyRetentionDays !== preferences.historyRetentionDays ||
    draft.autoCheckUpdates !== preferences.autoCheckUpdates;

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
      const msg =
        typeof err === "object" && err !== null && "message" in err
          ? String((err as { message: unknown }).message)
          : String(err);
      setFolderError(msg);
    }
  }

  async function handleCheckUpdates() {
    if (!canUseDesktopRuntime) return;
    setUpdateState({ kind: "checking" });
    try {
      const update = await checkForAppUpdate();
      if (update) {
        setUpdateState({ kind: "available", update });
      } else {
        setUpdateState({ kind: "up_to_date" });
      }
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      setUpdateState({ kind: "unavailable", detail });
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
    <div className="space-y-6">
      <SectionHeader
        title={t("settings.title")}
        subtitle={t("settings.subtitle")}
      />

      <form onSubmit={handleSave} className="space-y-5">
        {/* Localization */}
        <Card className="p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-[#1F2D3D]">
            <Globe className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.localizationTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {t("settings.localizationDescription")}
              </p>
            </div>
          </div>

          <div className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <label
              htmlFor="language-select"
              className="text-xs font-medium text-[#E6EDF3]"
            >
              {t("settings.languageLabel")}
            </label>
            <DarkSelect
              id="language-select"
              ariaLabel={t("settings.languageLabel")}
              value={draft.language}
              align="right"
              className="w-full sm:w-56"
              onChange={(val) =>
                setDraft({
                  ...draft,
                  language: val as SupportedLocale,
                })
              }
              options={LOCALE_OPTIONS.map((opt) => ({
                value: opt.code,
                label: `${opt.nativeLabel} (${opt.code.toUpperCase()})`,
              }))}
            />
          </div>
        </Card>

        {/* Behavior & Retention */}
        <Card className="p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-[#1F2D3D]">
            <Sliders className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.behaviorTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {t("settings.behaviorDescription")}
              </p>
            </div>
          </div>

          <div className="mt-4 space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <label
                  htmlFor="auto-expand-evidence"
                  className="text-xs font-medium text-[#E6EDF3]"
                >
                  {t("settings.autoExpandLabel")}
                </label>
                <p className="mt-0.5 text-xs text-[#64748B]">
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

            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-t border-[#1F2D3D] pt-4">
              <div>
                <label
                  htmlFor="retention-days"
                  className="text-xs font-medium text-[#E6EDF3]"
                >
                  {t("settings.retentionLabel")}
                </label>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  {t("settings.retentionHint")}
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
          </div>
        </Card>

        {/* Application Updates (Opt-in Signed GitHub Releases) */}
        <Card className="p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-[#1F2D3D]">
            <RefreshCw className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.updatesTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {t("settings.updatesDescription")}
              </p>
            </div>
          </div>

          <div className="mt-4 space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <label
                  htmlFor="auto-check-updates"
                  className="text-xs font-medium text-[#E6EDF3]"
                >
                  {t("settings.autoCheckUpdatesLabel")}
                </label>
                <p className="mt-0.5 text-xs text-[#64748B]">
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

            <div className="flex flex-wrap items-center justify-between gap-4 border-t border-[#1F2D3D] pt-4 text-xs">
              <div className="space-y-1">
                <div className="text-[#94A3B8]">
                  {t("settings.currentVersionLabel")}:{" "}
                  <span className="font-mono text-[#E6EDF3]">v{appVersion}</span>
                </div>
                <div className="text-[#64748B] font-mono text-[11px]">
                  {t("settings.updateChannelLabel")}: GitHub Releases (byakko-rl/byakko-sentinel)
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
                className="inline-flex items-center gap-2 rounded-lg border border-[#2B3E54] bg-[#17212E] px-3.5 py-2 text-xs font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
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
              <div className="rounded-lg border border-[#10B981]/30 bg-[#0F1E18] px-3.5 py-2.5 text-xs text-[#34D399] flex items-center gap-2">
                <Check className="h-4 w-4 shrink-0" />
                <span>{t("settings.upToDate")}</span>
              </div>
            )}

            {updateState.kind === "available" && (
              <div className="rounded-lg border border-[#3B82F6]/35 bg-[#122036] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs">
                  <div className="font-semibold text-[#93C5FD]">
                    {t("settings.updateAvailable").replace(
                      "{version}",
                      updateState.update.version,
                    )}
                  </div>
                  {updateState.update.body && (
                    <p className="mt-1 text-[#CBD5E1] whitespace-pre-wrap">
                      {updateState.update.body}
                    </p>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => void handleInstallUpdate(updateState.update)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] transition-colors cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>{t("settings.installAndRestart")}</span>
                </button>
              </div>
            )}

            {updateState.kind === "installing" && (
              <div className="rounded-lg border border-[#3B82F6]/30 bg-[#122036] px-3.5 py-2.5 text-xs text-[#93C5FD] flex items-center gap-2">
                <Loader2 className="h-4 w-4 animate-spin shrink-0" />
                <span>{updateState.progressText}</span>
              </div>
            )}

            {updateState.kind === "unavailable" && (
              <div className="rounded-lg border border-[#3B2E1A] bg-[#19150E] px-3.5 py-2.5 text-xs text-[#CBD5E1] space-y-1">
                <div className="text-[#FBBF24]">
                  {t("settings.updateUnavailableHint")}
                </div>
                <div className="font-mono text-[11px] text-[#94A3B8] break-all">
                  {updateState.detail}
                </div>
              </div>
            )}
          </div>

          {/* Unified Save Bar for Preferences */}
          <div className="mt-5 flex items-center justify-between gap-4 border-t border-[#1F2D3D] pt-4">
            <div className="min-h-5 text-xs">
              {errorMsg && (
                <span className="text-[#F87171]">
                  {t("common.errorPrefix")}: {errorMsg}
                </span>
              )}
              {savedNotice && (
                <span className="inline-flex items-center gap-1.5 text-[#34D399]">
                  <Check className="h-3.5 w-3.5" />
                  {t("common.saved")}
                </span>
              )}
            </div>

            <button
              type="submit"
              disabled={!isDirty || saving}
              className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
            >
              {saving ? t("common.saving") : t("common.saveChanges")}
            </button>
          </div>
        </Card>
      </form>

      {/* Elevated Audit (On-Demand Root via Polkit) */}
      <Card className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3 max-w-2xl">
            <KeyRound className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.rootAccessTitle")}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                {t("settings.rootAccessDescription")}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={!canUseDesktopRuntime}
            onClick={onOpenElevatedAudit}
            className="inline-flex items-center gap-2 rounded-lg border border-[#3B82F6]/40 bg-[#17263D] px-4 py-2 text-xs font-medium text-[#93C5FD] hover:bg-[#1E3352] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer shrink-0"
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>{t("settings.rootAccessAction")}</span>
          </button>
        </div>
      </Card>

      {/* Local Storage Info */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card className="p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-[#1F2D3D]">
            <Database className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.storageTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {t("settings.storageDescription")}
              </p>
            </div>
          </div>

          {storageStats ? (
            <dl className="mt-4 space-y-3 text-xs">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-[#64748B]">{t("settings.dbPath")}</dt>
                  <button
                    type="button"
                    disabled={!canUseDesktopRuntime}
                    onClick={() => void handleOpenFolder()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#2B3E54] bg-[#17212E] px-2.5 py-1 text-xs font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] disabled:opacity-45 transition-colors cursor-pointer"
                  >
                    <FolderOpen className="h-3.5 w-3.5 text-[#60A5FA]" />
                    <span>{t("settings.openFolder")}</span>
                  </button>
                </div>
                <dd className="mt-1.5 break-all rounded-md border border-[#1F2D3D] bg-[#0B0F14] px-2.5 py-1.5 font-mono text-[11px] text-[#94A3B8]">
                  {storageStats.databasePath}
                </dd>
                {folderError && (
                  <p className="mt-1 text-[11px] text-[#F87171]">
                    {folderError}
                  </p>
                )}
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#64748B]">{t("settings.dbSize")}</dt>
                <dd className="font-mono text-[#E6EDF3] tabular-nums">
                  {formatBytes(storageStats.databaseSizeBytes)}
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#64748B]">{t("settings.schemaVersion")}</dt>
                <dd className="font-mono text-[#E6EDF3] tabular-nums">
                  v{storageStats.schemaVersion}
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-[#64748B]">{t("settings.savedAudits")}</dt>
                <dd className="font-mono text-[#E6EDF3] tabular-nums">
                  {storageStats.auditRunsCount}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="mt-4 text-xs text-[#64748B]">
              {t("common.notAvailable")}
            </p>
          )}
        </Card>

        <Card className="p-6">
          <div className="flex items-start gap-3 pb-4 border-b border-[#1F2D3D]">
            <Lock className="h-4 w-4 text-[#34D399] mt-0.5 shrink-0" />
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("settings.privacyTitle")}
              </h2>
            </div>
          </div>

          <ul className="mt-4 space-y-2.5 text-xs text-[#94A3B8]">
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#34D399] shrink-0" />
              <span>{t("settings.privacyItem1")}</span>
            </li>
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#34D399] shrink-0" />
              <span>{t("settings.privacyItem2")}</span>
            </li>
            <li className="flex items-start gap-2">
              <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#34D399] shrink-0" />
              <span>{t("settings.privacyItem3")}</span>
            </li>
          </ul>
        </Card>
      </div>
    </div>
  );
}
