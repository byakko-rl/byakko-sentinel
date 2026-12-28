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
import { Badge, SectionHeader } from "@/shared/ui/Primitives";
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
  osFamily?: string;
  autoExpandEvidence: boolean;
  onRunAudit: (modules?: ModuleId[]) => void;
  onAuditUpdated?: (audit: AuditRun) => void;
}

export function AuditPage({
  latestAudit,
  runningAudit,
  canRunAudit,
  osFamily,
  autoExpandEvidence,
  onRunAudit,
  onAuditUpdated,
}: AuditPageProps) {
  const { t } = useI18n();
  const isWindows = osFamily === "windows";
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
    <div className="flex flex-1 flex-col min-h-0">
      <SectionHeader
        title={t("audit.title")}
        subtitle={t("audit.subtitle")}
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={toggleAllSelection}
              className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] transition-colors cursor-pointer"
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
                className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-accent)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
              >
                {runningAudit ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                <span>{t("audit.runSelected")}</span>
              </button>
            )}
          </div>
        }
      />

      {/* Read-only Safety Strip */}
      <div className="flex items-start gap-2.5 border-b border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-5 py-2.5 text-xs shrink-0">
        <Lock className="h-3.5 w-3.5 text-[var(--byakko-success)] mt-0.5 shrink-0" />
        <div>
          <span className="font-semibold text-[var(--byakko-text-primary)]">
            {t("audit.safetyBannerTitle")}:
          </span>{" "}
          <span className="text-[var(--byakko-text-secondary)]">
            {t(isWindows ? "audit.winSafetyBannerText" : "audit.safetyBannerText")}
          </span>
        </div>
      </div>

      {/* Hairline Module Rows */}
      <div className="flex-1 overflow-y-auto divide-y divide-[var(--byakko-border)]">
        {AUDIT_MODULES.map(({ id, icon: Icon }) => {
          const result = moduleResults.get(id);
          const isSelected = selectedModules.includes(id);
          const isExpanded = Boolean(expandedModules[id]);
          const sortedFindings = result
            ? sortFindingsByPriority(result.findings)
            : [];

          return (
            <div key={id} className="bg-[var(--byakko-surface)] px-4 sm:px-5 py-3.5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
                <div className="flex items-start gap-3 min-w-0 flex-1">
                  <button
                    type="button"
                    role="checkbox"
                    aria-checked={isSelected}
                    aria-label={t(`audit.modules.${id}.name`)}
                    onClick={() => toggleModuleSelection(id)}
                    className={`mt-1 flex h-4 w-4 shrink-0 items-center justify-center rounded-[3px] border transition-colors cursor-pointer ${
                      isSelected
                        ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent)] text-[var(--byakko-accent-fg)]"
                        : "border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-transparent hover:border-[var(--byakko-accent)]"
                    }`}
                  >
                    <Check className="h-3 w-3" strokeWidth={2.5} />
                  </button>

                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-[var(--byakko-accent)]">
                    <Icon className="h-4 w-4" />
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-[13px] font-semibold text-[var(--byakko-text-primary)]">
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
                        <span className="font-mono text-[11px] text-[var(--byakko-text-muted)] tabular-nums">
                          {result.durationMs} {t("common.durationMs")}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-[var(--byakko-text-secondary)]">
                      {result
                        ? result.summary
                        : t(
                            isWindows
                              ? `audit.winModules.${id}.description`
                              : `audit.modules.${id}.description`,
                          )}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 sm:shrink-0 pl-7 sm:pl-0">
                  {result && sortedFindings.length > 0 && (
                    <button
                      type="button"
                      onClick={() => toggleExpanded(id)}
                      className="inline-flex items-center gap-1 rounded-[5px] border border-transparent px-2.5 py-1.5 text-xs font-medium text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                    >
                      {isExpanded ? (
                        <ChevronDown className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5" />
                      )}
                      <span>
                        {sortedFindings.length} {t("audit.findingsCount")}
                      </span>
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={runningAudit || !canRunAudit}
                    onClick={() => onRunAudit([id])}
                    className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                  >
                    <Play className="h-3 w-3" />
                    <span>{t("audit.runModule")}</span>
                  </button>
                </div>
              </div>

              {result && result.limitations.length > 0 && (
                <div className="mt-3 rounded-[5px] border-l-2 border-[var(--byakko-warning)] bg-[var(--byakko-warning-soft)] px-3 py-2 text-xs">
                  <div className="flex items-center gap-1.5 font-semibold text-[var(--byakko-warning)]">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                    <span>{t("audit.limitationsLabel")}</span>
                  </div>
                  <ul className="mt-1 space-y-0.5 text-[var(--byakko-text-primary)]">
                    {result.limitations.map((lim, idx) => (
                      <li key={idx}>• {lim}</li>
                    ))}
                  </ul>
                </div>
              )}

              {isExpanded && sortedFindings.length > 0 && (
                <div className="mt-3 space-y-2.5 border-t border-[var(--byakko-border)] pt-3">
                  {sortedFindings.map((finding) => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      defaultExpanded={autoExpandEvidence}
                      isAndroid={osFamily === "android"}
                      auditId={latestAudit?.id}
                      onAuditUpdated={onAuditUpdated}
                    />
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
