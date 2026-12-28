import { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  ShieldAlert,
} from "lucide-react";
import {
  openAndroidSystemSettings,
  saveFindingSelfCheck,
} from "@/shared/api/sentinelApi";
import { useI18n } from "@/shared/i18n";
import type { AuditRun, Finding } from "@/shared/types";
import {
  getAndroidSelfCheck,
  type SelfCheckTone,
} from "@/shared/ui/androidSelfCheck";

interface AndroidSelfCheckPanelProps {
  finding: Finding;
  auditId?: string;
  onAuditUpdated?: (audit: AuditRun) => void;
}

function readSavedOptionId(finding: Finding): string | null {
  const raw = finding.params?.manualSelfCheck;
  if (
    typeof raw === "object" &&
    raw !== null &&
    "optionId" in raw &&
    typeof (raw as { optionId: unknown }).optionId === "string"
  ) {
    return (raw as { optionId: string }).optionId;
  }
  return null;
}

function verdictStyles(tone: SelfCheckTone): {
  box: string;
  title: string;
} {
  switch (tone) {
    case "safe":
      return {
        box: "border-[var(--byakko-success-border)] bg-[var(--byakko-success-soft)]",
        title: "text-[var(--byakko-success)]",
      };
    case "warn":
      return {
        box: "border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)]",
        title: "text-[var(--byakko-warning)]",
      };
    case "high":
      return {
        box: "border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)]",
        title: "text-[var(--byakko-error)]",
      };
  }
}

export function AndroidSelfCheckPanel({
  finding,
  auditId,
  onAuditUpdated,
}: AndroidSelfCheckPanelProps) {
  const { t, locale } = useI18n();
  const savedOptionId = readSavedOptionId(finding);
  const [selectedOptionId, setSelectedOptionId] = useState<string | null>(
    savedOptionId,
  );
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(Boolean(savedOptionId));

  useEffect(() => {
    const next = readSavedOptionId(finding);
    setSelectedOptionId(next);
    setSavedNotice(Boolean(next));
  }, [finding.id, savedOptionId]);

  const spec = getAndroidSelfCheck(finding.ruleId, finding.module, locale);
  const selected =
    spec.options.find((opt) => opt.id === selectedOptionId) ?? null;

  async function handleSelectOption(optionId: string) {
    setSelectedOptionId(optionId);
    if (!auditId) return;
    setSaving(true);
    try {
      const updated = await saveFindingSelfCheck(auditId, finding.id, optionId);
      setSavedNotice(true);
      onAuditUpdated?.(updated);
    } catch {
      // Keep local selection visible even if persistence fails
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-2.5 rounded-[6px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-surface)] p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-accent)]">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          <span>{t("android.selfCheckTitle")}</span>
        </div>
        <button
          type="button"
          onClick={() => openAndroidSystemSettings(spec.settingsSection)}
          className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-1 text-[11px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] cursor-pointer shrink-0"
        >
          <ExternalLink className="h-3 w-3 text-[var(--byakko-accent)]" />
          <span>{t("android.openSystemSettings")}</span>
        </button>
      </div>

      <p className="text-xs font-medium leading-relaxed text-[var(--byakko-text-primary)]">
        {spec.question}
      </p>

      <div className="flex flex-col gap-1.5">
        {spec.options.map((opt) => {
          const active = selectedOptionId === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              disabled={saving}
              onClick={() => void handleSelectOption(opt.id)}
              className={`w-full rounded-[5px] border px-3 py-2 text-left text-xs font-medium transition-colors cursor-pointer disabled:opacity-60 ${
                active
                  ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                  : "border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)]"
              }`}
            >
              {opt.label}
            </button>
          );
        })}
      </div>

      {selected && (
        <div
          className={`mt-1 flex flex-col gap-2 rounded-[5px] border p-3 text-xs ${verdictStyles(selected.tone).box}`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              className={`flex items-center gap-1.5 font-semibold ${verdictStyles(selected.tone).title}`}
            >
              {selected.tone === "safe" ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              )}
              <span>{selected.verdictTitle}</span>
            </div>
            {savedNotice && (
              <span className="inline-flex items-center gap-1 font-mono text-[10.5px] text-[var(--byakko-text-secondary)]">
                <Check className="h-3 w-3 text-[var(--byakko-success)]" />
                <span>{t("android.selfCheckSaved")}</span>
              </span>
            )}
          </div>
          <div className="text-[var(--byakko-text-primary)] leading-relaxed">
            <span className="font-semibold">
              {t("android.selfCheckImpactLabel")}:{" "}
            </span>
            {selected.impact}
          </div>
          <div className="text-[var(--byakko-text-primary)] leading-relaxed">
            <span className="font-semibold">
              {t("android.selfCheckActionLabel")}:{" "}
            </span>
            {selected.action}
          </div>
        </div>
      )}
    </div>
  );
}
