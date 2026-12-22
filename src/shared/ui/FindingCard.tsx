import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Lock,
  Terminal,
} from "lucide-react";
import { useI18n } from "@/shared/i18n";
import { localizeFinding } from "@/shared/i18n/findingLocalizer";
import type { Finding } from "@/shared/types";
import { Badge, Card } from "@/shared/ui/Primitives";
import { InlineCodeText } from "@/shared/ui/Controls";
import { findingStatusTone, severityTone } from "@/shared/ui/auditHelpers";

interface FindingCardProps {
  finding: Finding;
  defaultExpanded?: boolean;
  compact?: boolean;
  onInspectInFindings?: (finding: Finding) => void;
}

export function FindingCard({
  finding,
  defaultExpanded = false,
  compact = false,
  onInspectInFindings,
}: FindingCardProps) {
  const { t, locale } = useI18n();
  const localized = localizeFinding(finding, locale);
  const [detailsOpen, setDetailsOpen] = useState(!compact);
  const [evidenceOpen, setEvidenceOpen] = useState(defaultExpanded);
  const [copied, setCopied] = useState(false);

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
      // Clipboard may be unavailable in headless preview; ignore cleanly
    }
  }

  return (
    <Card
      className={`${compact ? "p-4" : "p-5"} ${
        compact ? "transition-colors hover:border-[#2B3E54]" : ""
      }`}
    >
      {/* Header Row — clickable in compact mode to toggle impact & recommendation */}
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
        className={`flex flex-wrap items-start justify-between gap-3 ${
          compact ? "cursor-pointer select-none" : ""
        }`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={severityTone(finding.severity)}>
              {t(`severity.${finding.severity}`)}
            </Badge>
            <Badge tone={findingStatusTone(finding.status)}>
              {t(`findingStatus.${finding.status}`)}
            </Badge>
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

          <h3 className="mt-2.5 text-sm font-semibold text-[#E6EDF3] leading-snug">
            <InlineCodeText text={localized.title} />
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
            <InlineCodeText text={localized.description} />
          </p>
        </div>

        <div className="flex flex-col items-end gap-1.5 text-[11px] font-mono text-[#64748B] shrink-0">
          <span>
            {t("findings.component")}:{" "}
            <span className="text-[#94A3B8]">{finding.component}</span>
          </span>
          <span>
            {t("findings.ruleId")}:{" "}
            <span className="text-[#94A3B8]">{finding.ruleId}</span>
          </span>
          {compact && (
            <span className="mt-1 inline-flex items-center gap-1 font-sans text-xs font-medium text-[#60A5FA]">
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

      {/* Impact & Recommendation */}
      {detailsOpen && (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2 border-t border-[#1F2D3D] pt-4">
          <div className="rounded-lg border border-[#1B2635] bg-[#0E141B] p-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
              {t("findings.potentialImpact")}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#CBD5E1]">
              <InlineCodeText text={localized.potentialImpact} />
            </p>
          </div>

          <div className="rounded-lg border border-[#1B2635] bg-[#0E141B] p-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#60A5FA]">
              {t("findings.recommendedAction")}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#CBD5E1]">
              <InlineCodeText text={localized.recommendedAction} />
            </p>
          </div>
        </div>
      )}

      {/* Collapsible Raw Technical Evidence & Optional Jump to Findings */}
      <div className="mt-3.5 border-t border-[#1F2D3D] pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setEvidenceOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF3] transition-colors cursor-pointer"
          >
            {evidenceOpen ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
            <Terminal className="h-3.5 w-3.5 text-[#64748B]" />
            <span>
              {evidenceOpen
                ? t("findings.hideEvidence")
                : t("findings.showEvidence")}
            </span>
          </button>

          <div className="flex items-center gap-2">
            {evidenceOpen && (
              <button
                type="button"
                onClick={() => void handleCopyEvidence()}
                className="inline-flex items-center gap-1 rounded-md border border-[#223143] bg-[#0E141B] px-2 py-1 text-[11px] text-[#94A3B8] hover:text-[#E6EDF3] transition-colors cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-[#34D399]" />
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

            {onInspectInFindings && (
              <button
                type="button"
                onClick={() => onInspectInFindings(finding)}
                className="inline-flex items-center gap-1 rounded-md border border-[#223143] bg-[#0E141B] px-2.5 py-1 text-[11px] font-medium text-[#60A5FA] hover:border-[#3B82F6]/50 hover:text-[#93C5FD] transition-colors cursor-pointer"
              >
                <span>{t("findings.openInFindings")}</span>
                <ArrowUpRight className="h-3 w-3" />
              </button>
            )}
          </div>
        </div>

        {evidenceOpen && (
          <pre className="mt-2.5 max-h-64 overflow-auto rounded-lg border border-[#1B2635] bg-[#090D12] p-3 font-mono text-[11px] leading-relaxed text-[#CBD5E1] whitespace-pre-wrap break-words">
            {finding.technicalEvidence}
          </pre>
        )}
      </div>
    </Card>
  );
}
