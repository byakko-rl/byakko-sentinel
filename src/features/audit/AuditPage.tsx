import { useState } from "react";
import {
  Activity,
  AlertCircle,
  Check,
  ChevronDown,
  ChevronRight,
  KeyRound,
  Loader2,
  Lock,
  Network,
  Package,
  Play,
  Power,
  Shield,
  SlidersHorizontal,
  UserCheck,
} from "lucide-react";
import { useI18n } from "@/shared/i18n";
import type { AuditRun, ModuleId } from "@/shared/types";
import { Badge, Card, SectionHeader } from "@/shared/ui/Primitives";
import { FindingCard } from "@/shared/ui/FindingCard";
import {
  moduleStatusTone,
  sortFindingsByPriority,
} from "@/shared/ui/auditHelpers";

const AUDIT_MODULES: Array<{
  id: ModuleId;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "firewall", icon: Shield },
  { id: "updates", icon: Activity },
  { id: "ssh", icon: KeyRound },
  { id: "network", icon: Network },
  { id: "startup", icon: Power },
  { id: "permissions", icon: UserCheck },
  { id: "security_config", icon: SlidersHorizontal },
  { id: "applications", icon: Package },
];

interface AuditPageProps {
  latestAudit: AuditRun | null;
  runningAudit: boolean;
  canRunAudit: boolean;
  autoExpandEvidence: boolean;
  onRunAudit: (modules?: ModuleId[]) => void;
  onOpenElevatedAudit: () => void;
}

export function AuditPage({
  latestAudit,
  runningAudit,
  canRunAudit,
  autoExpandEvidence,
  onRunAudit,
  onOpenElevatedAudit,
}: AuditPageProps) {
  const { t } = useI18n();
  const [selectedModules, setSelectedModules] = useState<ModuleId[]>(
    AUDIT_MODULES.map((m) => m.id),
  );
  const [expandedModules, setExpandedModules] = useState<
    Partial<Record<ModuleId, boolean>>
  >({});

  const moduleResults = new Map(
    (latestAudit?.modules ?? []).map((m) => [m.module, m]),
  );

  function toggleModuleSelection(id: ModuleId) {
    setSelectedModules((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  function toggleAllSelection() {
    if (selectedModules.length === AUDIT_MODULES.length) {
      setSelectedModules([]);
    } else {
      setSelectedModules(AUDIT_MODULES.map((m) => m.id));
    }
  }

  function toggleExpanded(id: ModuleId) {
    setExpandedModules((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  const allSelected = selectedModules.length === AUDIT_MODULES.length;

  return (
    <div className="space-y-6">
      <SectionHeader
        title={t("audit.title")}
        subtitle={t("audit.subtitle")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={toggleAllSelection}
              className="rounded-lg border border-[#2B3E54] bg-[#121A24] px-3 py-2 text-xs font-medium text-[#CBD5E1] hover:bg-[#17212E] transition-colors cursor-pointer"
            >
              {t("audit.selectAll")} ({selectedModules.length}/
              {AUDIT_MODULES.length})
            </button>

            {!allSelected && (
              <button
                type="button"
                disabled={
                  runningAudit || !canRunAudit || selectedModules.length === 0
                }
                onClick={() => onRunAudit(selectedModules)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/40 bg-[#17263D] px-3.5 py-2 text-xs font-medium text-[#93C5FD] hover:bg-[#1E3352] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
              >
                {runningAudit ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                <span>{t("audit.runSelected")}</span>
              </button>
            )}

            <button
              type="button"
              disabled={runningAudit || !canRunAudit}
              onClick={onOpenElevatedAudit}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#3B82F6]/40 bg-[#17263D] px-3.5 py-2 text-xs font-medium text-[#93C5FD] hover:bg-[#1E3352] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>{t("privileged.auditButton")}</span>
            </button>

            <button
              type="button"
              disabled={runningAudit || !canRunAudit}
              onClick={() => onRunAudit(undefined)}
              className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
            >
              {runningAudit ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5 fill-current" />
              )}
              <span>
                {runningAudit ? t("audit.running") : t("audit.runFullAudit")}
              </span>
            </button>
          </div>
        }
      />

      {/* Safety Invariant Banner */}
      <Card className="p-4 border-[#1F3A33] bg-[#0F1B18] flex items-start gap-3">
        <Lock className="h-4 w-4 text-[#34D399] mt-0.5 shrink-0" />
        <div>
          <div className="text-xs font-semibold text-[#D1FAE5]">
            {t("audit.safetyBannerTitle")}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
            {t("audit.safetyBannerText")}
          </p>
        </div>
      </Card>

      {/* Module Cards */}
      <div className="space-y-4">
        {AUDIT_MODULES.map(({ id, icon: Icon }) => {
          const result = moduleResults.get(id);
          const isSelected = selectedModules.includes(id);
          const isExpanded = Boolean(expandedModules[id]);
          const sortedFindings = result
            ? sortFindingsByPriority(result.findings)
            : [];

          return (
            <Card key={id} className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="flex items-start gap-3.5 min-w-0 flex-1">
                  <button
                    type="button"
                    role="checkbox"
                    aria-checked={isSelected}
                    aria-label={t(`audit.modules.${id}.name`)}
                    onClick={() => toggleModuleSelection(id)}
                    className={`mt-2 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors cursor-pointer ${
                      isSelected
                        ? "border-[#3B82F6] bg-[#2563EB] text-white"
                        : "border-[#2B3E54] bg-[#0E141B] text-transparent hover:border-[#3B82F6]/60"
                    }`}
                  >
                    <Check className="h-3 w-3" strokeWidth={2.5} />
                  </button>
                  <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#223143] bg-[#0E141B] text-[#60A5FA] shrink-0">
                    <Icon className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-sm font-semibold text-[#E6EDF3]">
                        {t(`audit.modules.${id}.name`)}
                      </h2>
                      {result ? (
                        <Badge tone={moduleStatusTone(result.status)}>
                          {t(`moduleStatus.${result.status}`)}
                        </Badge>
                      ) : (
                        <Badge tone="neutral">
                          {t("moduleStatus.notRun")}
                        </Badge>
                      )}
                      {result && (
                        <span className="font-mono text-[11px] text-[#64748B] tabular-nums">
                          {result.durationMs} {t("common.durationMs")}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                      {result
                        ? result.summary
                        : t(`audit.modules.${id}.description`)}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={runningAudit || !canRunAudit}
                    onClick={() => onRunAudit([id])}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#2B3E54] bg-[#17212E] px-3 py-1.5 text-xs font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
                  >
                    <Play className="h-3 w-3" />
                    <span>{t("audit.runModule")}</span>
                  </button>
                </div>
              </div>

              {/* Limitations */}
              {result && result.limitations.length > 0 && (
                <div className="mt-3.5 rounded-lg border border-[#3B2E1A] bg-[#19150E] px-3.5 py-2.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-[#FBBF24]">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                    <span>{t("audit.limitationsLabel")}</span>
                  </div>
                  <ul className="mt-1 space-y-1 text-xs text-[#CBD5E1]">
                    {result.limitations.map((lim, idx) => (
                      <li key={idx}>• {lim}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Expandable Findings */}
              {result && sortedFindings.length > 0 && (
                <div className="mt-4 border-t border-[#1F2D3D] pt-3">
                  <button
                    type="button"
                    onClick={() => toggleExpanded(id)}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] transition-colors cursor-pointer"
                  >
                    {isExpanded ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    <span>
                      {isExpanded
                        ? t("audit.hideFindings")
                        : t("audit.showFindings")}{" "}
                      ({sortedFindings.length} {t("audit.findingsCount")})
                    </span>
                  </button>

                  {isExpanded && (
                    <div className="mt-3 space-y-3">
                      {sortedFindings.map((finding) => (
                        <FindingCard
                          key={finding.id}
                          finding={finding}
                          defaultExpanded={autoExpandEvidence}
                        />
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
