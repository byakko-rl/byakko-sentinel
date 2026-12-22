import { useEffect, useState } from "react";
import { Check, Database, Globe, Lock, Sliders } from "lucide-react";
import { LOCALE_OPTIONS, useI18n } from "@/shared/i18n";
import type {
  AppPreferences,
  StorageStats,
  SupportedLocale,
} from "@/shared/types";
import { Card, SectionHeader, formatBytes } from "@/shared/ui/Primitives";

interface SettingsPageProps {
  preferences: AppPreferences;
  storageStats: StorageStats | null;
  onSavePreferences: (next: AppPreferences) => Promise<void>;
}

export function SettingsPage({
  preferences,
  storageStats,
  onSavePreferences,
}: SettingsPageProps) {
  const { t } = useI18n();
  const [draft, setDraft] = useState<AppPreferences>(preferences);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setDraft(preferences);
  }, [preferences]);

  const isDirty =
    draft.language !== preferences.language ||
    draft.autoExpandEvidence !== preferences.autoExpandEvidence ||
    draft.historyRetentionDays !== preferences.historyRetentionDays;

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
            <select
              id="language-select"
              value={draft.language}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  language: e.target.value as SupportedLocale,
                })
              }
              className="w-full sm:w-56 rounded-lg border border-[#2B3E54] bg-[#0E141B] px-3 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
            >
              {LOCALE_OPTIONS.map((opt) => (
                <option key={opt.code} value={opt.code}>
                  {opt.nativeLabel} ({opt.code.toUpperCase()})
                </option>
              ))}
            </select>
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
              <input
                id="auto-expand-evidence"
                type="checkbox"
                checked={draft.autoExpandEvidence}
                onChange={(e) =>
                  setDraft({ ...draft, autoExpandEvidence: e.target.checked })
                }
                className="mt-0.5 h-4 w-4 rounded border-[#2B3E54] bg-[#0E141B] accent-[#3B82F6] cursor-pointer"
              />
            </div>

            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between border-t border-[#1F2D3D] pt-4">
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
              <input
                id="retention-days"
                type="number"
                min={1}
                max={3650}
                value={draft.historyRetentionDays}
                onChange={(e) => {
                  const parsed = Number.parseInt(e.target.value, 10);
                  setDraft({
                    ...draft,
                    historyRetentionDays: Number.isNaN(parsed) ? 1 : parsed,
                  });
                }}
                className="w-full sm:w-32 rounded-lg border border-[#2B3E54] bg-[#0E141B] px-3 py-2 text-xs font-mono text-[#E6EDF3] outline-none focus:border-[#3B82F6] tabular-nums"
              />
            </div>
          </div>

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
                <dt className="text-[#64748B]">{t("settings.dbPath")}</dt>
                <dd className="mt-1 break-all rounded-md border border-[#1F2D3D] bg-[#0B0F14] px-2.5 py-1.5 font-mono text-[11px] text-[#94A3B8]">
                  {storageStats.databasePath}
                </dd>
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
