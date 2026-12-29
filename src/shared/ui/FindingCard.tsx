import { useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Lock,
  RotateCcw,
  ShieldOff,
  Terminal,
} from "lucide-react";
import {
  acceptFindingRisk,
  isTauriRuntime,
  revokeFindingRisk,
} from "@/shared/api/sentinelApi";
import { useI18n } from "@/shared/i18n";
import { localizeFinding } from "@/shared/i18n/findingLocalizer";
import type { AuditRun, Finding } from "@/shared/types";
import { Badge, Card } from "@/shared/ui/Primitives";
import { AndroidSelfCheckPanel } from "@/shared/ui/AndroidSelfCheckPanel";
import { resolveManualSelfCheck } from "@/shared/ui/androidSelfCheck";
import { InlineCodeText } from "@/shared/ui/Controls";
import { findingStatusTone, severityTone } from "@/shared/ui/auditHelpers";

interface FindingCardProps {
  finding: Finding;
  defaultExpanded?: boolean;
  compact?: boolean;
  isAndroid?: boolean;
  auditId?: string;
  onAuditUpdated?: (audit: AuditRun) => void;
}

export function FindingCard({
  finding,
  defaultExpanded = false,
  compact = false,
  isAndroid = false,
  auditId,
  onAuditUpdated,
}: FindingCardProps) {
  const { t, locale } = useI18n();
  const localized = localizeFinding(finding, locale);
  const [detailsOpen, setDetailsOpen] = useState(!compact);
  const [evidenceOpen, setEvidenceOpen] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);
  const [optimisticOptionId, setOptimisticOptionId] = useState<string | null>(
    null,
  );
  const [acceptOpen, setAcceptOpen] = useState(false);
  const [acceptReason, setAcceptReason] = useState("");
  const [riskBusy, setRiskBusy] = useState(false);

  const acceptedRiskRaw = finding.params?.acceptedRisk;
  const acceptedRisk =
    acceptedRiskRaw &&
    typeof acceptedRiskRaw === "object" &&
    (acceptedRiskRaw as { accepted?: unknown }).accepted === true
      ? {
          reason:
            typeof (acceptedRiskRaw as { reason?: unknown }).reason === "string"
              ? ((acceptedRiskRaw as { reason: string }).reason ?? "")
              : "",
        }
      : null;

  const canAcceptRisk =
    isTauriRuntime() &&
    (finding.status === "fail" || finding.status === "warn") &&
    !acceptedRisk;

  async function handleConfirmAcceptRisk() {
    setRiskBusy(true);
    try {
      const updated = await acceptFindingRisk(
        auditId,
        finding.ruleId,
        finding.component,
        acceptReason.trim(),
      );
      setAcceptOpen(false);
      setAcceptReason("");
      if (updated) onAuditUpdated?.(updated);
    } finally {
      setRiskBusy(false);
    }
  }

  async function handleRevokeRisk() {
    setRiskBusy(true);
    try {
      const updated = await revokeFindingRisk(
        auditId,
        finding.ruleId,
        finding.component,
      );
      if (updated) onAuditUpdated?.(updated);
    } finally {
      setRiskBusy(false);
    }
  }

  useEffect(() => {
    setOptimisticOptionId(null);
  }, [finding.id]);

  const manualCheck = resolveManualSelfCheck(
    finding,
    locale,
    optimisticOptionId,
  );

  useEffect(() => {
    setEvidenceOpen(defaultExpanded);
  }, [defaultExpanded]);

  useEffect(() => {
    setDetailsOpen(!compact);
  }, [compact]);

  async function handleCopyEvidence() {
    try {
      await navigator.clipboard.writeText(finding.technicalEvidence);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore if clipboard unavailable
    }
  }

  return (
    <Card className={`${compact ? "p-3.5" : "p-4"} ${acceptedRisk ? "opacity-80" : ""}`}>
      <div
        role={compact ? "button" : undefined}
        tabIndex={compact ? 0 : undefined}
        onClick={compact ? () => setDetailsOpen((prev) => !prev) : undefined}
        onKeyDown={
          compact
            ? (e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setDetailsOpen((prev) => !prev);
                }
              }
            : undefined
        }
        className={`flex flex-col gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3 ${
          compact ? "cursor-pointer select-none" : ""
        }`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone={severityTone(finding.severity)}>
              {t(`severity.${finding.severity}`)}
            </Badge>
            {acceptedRisk ? (
              <Badge tone="neutral">{t("findings.acceptedBadge")}</Badge>
            ) : manualCheck ? (
              <Badge tone={manualCheck.badgeTone}>
                {manualCheck.shortBadge}
              </Badge>
            ) : (
              <Badge tone={findingStatusTone(finding.status)}>
                {t(`findingStatus.${finding.status}`)}
              </Badge>
            )}
            <Badge tone="neutral">
              {t(`audit.modules.${finding.module}.name`)}
            </Badge>
            {finding.requiresElevation && (
              <Badge tone="accent">
                <Lock className="h-3 w-3" />
                {t("findings.requiresElevation")}
              </Badge>
            )}
          </div>

          <h3 className="mt-2 text-[13px] font-semibold text-[var(--byakko-text-primary)] leading-snug break-words">
            <InlineCodeText text={localized.title} />
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-secondary)] break-words">
            <InlineCodeText text={localized.description} />
          </p>
        </div>

        <div className="flex flex-col items-start sm:items-end gap-1 text-[11px] font-mono text-[var(--byakko-text-muted)] sm:shrink-0 border-t border-[var(--byakko-border)] pt-2 sm:border-t-0 sm:pt-0">
          <span>
            {t("findings.component")}:{" "}
            <span className="text-[var(--byakko-text-secondary)]">
              {finding.component}
            </span>
          </span>
          <span>
            {t("findings.ruleId")}:{" "}
            <span className="text-[var(--byakko-text-secondary)]">
              {finding.ruleId}
            </span>
          </span>
          {compact && (
            <span className="mt-1 inline-flex items-center gap-1 font-sans text-xs font-medium text-[var(--byakko-accent)]">
              {detailsOpen ? (
                <>
                  <ChevronDown className="h-3.5 w-3.5" />
                  <span>{t("findings.hideDetails")}</span>
                </>
              ) : (
                <>
                  <ChevronRight className="h-3.5 w-3.5" />
                  <span>{t("findings.showDetails")}</span>
                </>
              )}
            </span>
          )}
        </div>
      </div>

      {detailsOpen && (
        <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2 border-t border-[var(--byakko-border)] pt-3">
          <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
              {t("findings.potentialImpact")}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-secondary)]">
              <InlineCodeText text={localized.potentialImpact} />
            </p>
          </div>

          <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-3">
            <div className="text-[10.5px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-accent)]">
              {t("findings.recommendedAction")}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[var(--byakko-text-secondary)]">
              <InlineCodeText text={localized.recommendedAction} />
            </p>
          </div>
        </div>
      )}

      <div className="mt-3 border-t border-[var(--byakko-border)] pt-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setEvidenceOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)] transition-colors cursor-pointer"
          >
            {evidenceOpen ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
            <Terminal className="h-3.5 w-3.5 text-[var(--byakko-text-muted)]" />
            <span>
              {evidenceOpen
                ? t("findings.hideEvidence")
                : t("findings.showEvidence")}
            </span>
          </button>

          <div className="flex flex-wrap items-center gap-2">
            {canAcceptRisk && !acceptOpen && (
              <button
                type="button"
                disabled={riskBusy}
                onClick={() => setAcceptOpen(true)}
                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-0.5 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] transition-colors cursor-pointer"
              >
                <ShieldOff className="h-3 w-3" />
                <span>{t("findings.acceptRiskButton")}</span>
              </button>
            )}
            {acceptedRisk && isTauriRuntime() && (
              <button
                type="button"
                disabled={riskBusy}
                onClick={() => void handleRevokeRisk()}
                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-0.5 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] transition-colors cursor-pointer"
              >
                <RotateCcw className="h-3 w-3" />
                <span>{t("findings.revokeRiskButton")}</span>
              </button>
            )}
            {evidenceOpen && (
              <button
                type="button"
                onClick={() => void handleCopyEvidence()}
                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-0.5 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] transition-colors cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-[var(--byakko-success)]" />
                    <span>{t("common.copied")}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    <span>{t("common.copy")}</span>
                  </>
                )}
              </button>
            )}
          </div>
        </div>

        {acceptedRisk && acceptedRisk.reason && (
          <div className="mt-2 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-2.5 py-1.5 text-[11.5px] text-[var(--byakko-text-secondary)]">
            <span className="font-semibold text-[var(--byakko-text-muted)]">
              {t("findings.acceptedReasonLabel")}:{" "}
            </span>
            {acceptedRisk.reason}
          </div>
        )}

        {acceptOpen && (
          <div className="mt-2 flex flex-col gap-2 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-2.5 sm:flex-row sm:items-center">
            <input
              type="text"
              maxLength={500}
              value={acceptReason}
              onChange={(e) => setAcceptReason(e.target.value)}
              placeholder={t("findings.acceptRiskPlaceholder")}
              className="flex-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-2.5 py-1.5 text-xs text-[var(--byakko-text-primary)] placeholder:text-[var(--byakko-text-muted)] focus:border-[var(--byakko-accent)] focus:outline-none"
            />
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                disabled={riskBusy}
                onClick={() => void handleConfirmAcceptRisk()}
                className="rounded-[4px] bg-[var(--byakko-accent)] px-2.5 py-1 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-50 cursor-pointer"
              >
                {t("findings.acceptRiskSave")}
              </button>
              <button
                type="button"
                disabled={riskBusy}
                onClick={() => {
                  setAcceptOpen(false);
                  setAcceptReason("");
                }}
                className="rounded-[4px] border border-[var(--byakko-border)] px-2.5 py-1 text-xs text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
              >
                {t("findings.acceptRiskCancel")}
              </button>
            </div>
          </div>
        )}

        {evidenceOpen && (
          <pre className="mt-2 max-h-60 overflow-auto rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-code-bg)] p-2.5 font-mono text-[11px] leading-relaxed text-[var(--byakko-text-primary)] whitespace-pre-wrap break-words">
            {finding.technicalEvidence}
          </pre>
        )}
      </div>

      {isAndroid && finding.status === "inconclusive" && detailsOpen && (
        <div className="mt-3">
          <AndroidSelfCheckPanel
            finding={finding}
            auditId={auditId}
            onAuditUpdated={onAuditUpdated}
            onOptionSelected={(_findingId, optionId) =>
              setOptimisticOptionId(optionId)
            }
          />
        </div>
      )}
    </Card>
  );
}
