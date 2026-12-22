import { useEffect, useMemo, useState } from "react";
import { RotateCcw, Search, ShieldAlert } from "lucide-react";
import { useI18n } from "@/shared/i18n";
import type {
  AuditRun,
  FindingStatus,
  FindingsInitialFilter,
  ModuleId,
  Severity,
} from "@/shared/types";
import { Card, EmptyState, SectionHeader } from "@/shared/ui/Primitives";
import { FindingCard } from "@/shared/ui/FindingCard";
import { sortFindingsByPriority } from "@/shared/ui/auditHelpers";

const SEVERITIES: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
];

const MODULES: ModuleId[] = [
  "firewall",
  "updates",
  "ssh",
  "network",
  "startup",
  "permissions",
  "security_config",
];

interface FindingsPageProps {
  latestAudit: AuditRun | null;
  initialFilter: FindingsInitialFilter | null;
  autoExpandEvidence: boolean;
}

export function FindingsPage({
  latestAudit,
  initialFilter,
  autoExpandEvidence,
}: FindingsPageProps) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<
    "all" | "issues" | FindingStatus
  >("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [moduleFilter, setModuleFilter] = useState<"all" | ModuleId>("all");

  useEffect(() => {
    if (!initialFilter) return;
    setStatusFilter(initialFilter.status ?? "all");
    setSeverityFilter(initialFilter.severity ?? "all");
    setModuleFilter(initialFilter.module ?? "all");
  }, [initialFilter]);

  const allFindings = useMemo(() => {
    if (!latestAudit) return [];
    return sortFindingsByPriority(
      latestAudit.modules.flatMap((m) => m.findings),
    );
  }, [latestAudit]);

  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allFindings.filter((f) => {
      if (statusFilter === "issues") {
        if (f.status !== "fail" && f.status !== "warn") return false;
      } else if (statusFilter !== "all" && f.status !== statusFilter) {
        return false;
      }

      if (severityFilter !== "all" && f.severity !== severityFilter) {
        return false;
      }

      if (moduleFilter !== "all" && f.module !== moduleFilter) {
        return false;
      }

      if (q.length > 0) {
        const haystack = [
          f.title,
          f.description,
          f.ruleId,
          f.component,
          f.technicalEvidence,
          f.recommendedAction,
        ]
          .join("\n")
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }

      return true;
    });
  }, [allFindings, query, statusFilter, severityFilter, moduleFilter]);

  const hasActiveFilters =
    query.trim().length > 0 ||
    statusFilter !== "all" ||
    severityFilter !== "all" ||
    moduleFilter !== "all";

  function resetFilters() {
    setQuery("");
    setStatusFilter("all");
    setSeverityFilter("all");
    setModuleFilter("all");
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title={t("findings.title")}
        subtitle={t("findings.subtitle")}
      />

      {!latestAudit || allFindings.length === 0 ? (
        <EmptyState
          icon={<ShieldAlert className="h-5 w-5" />}
          title={t("findings.emptyTitle")}
          description={t("findings.emptyDescription")}
        />
      ) : (
        <>
          {/* Filter Toolbar */}
          <Card className="p-4 space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
              {/* Search */}
              <div className="relative md:col-span-5">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t("findings.searchPlaceholder")}
                  className="w-full rounded-lg border border-[#223143] bg-[#0E141B] py-2 pl-9 pr-3 text-xs text-[#E6EDF3] placeholder:text-[#64748B] outline-none focus:border-[#3B82F6]"
                />
              </div>

              {/* Status Filter */}
              <div className="md:col-span-2">
                <select
                  aria-label={t("findings.filterStatus")}
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(
                      e.target.value as "all" | "issues" | FindingStatus,
                    )
                  }
                  className="w-full rounded-lg border border-[#223143] bg-[#0E141B] px-2.5 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
                >
                  <option value="all">
                    {t("findings.filterStatus")}: {t("common.all")}
                  </option>
                  <option value="issues">{t("findingStatus.issues")}</option>
                  <option value="fail">{t("findingStatus.fail")}</option>
                  <option value="warn">{t("findingStatus.warn")}</option>
                  <option value="inconclusive">
                    {t("findingStatus.inconclusive")}
                  </option>
                  <option value="pass">{t("findingStatus.pass")}</option>
                </select>
              </div>

              {/* Severity Filter */}
              <div className="md:col-span-2">
                <select
                  aria-label={t("findings.filterSeverity")}
                  value={severityFilter}
                  onChange={(e) =>
                    setSeverityFilter(e.target.value as "all" | Severity)
                  }
                  className="w-full rounded-lg border border-[#223143] bg-[#0E141B] px-2.5 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
                >
                  <option value="all">
                    {t("findings.filterSeverity")}: {t("common.all")}
                  </option>
                  {SEVERITIES.map((sev) => (
                    <option key={sev} value={sev}>
                      {t(`severity.${sev}`)}
                    </option>
                  ))}
                </select>
              </div>

              {/* Module Filter */}
              <div className="md:col-span-3">
                <select
                  aria-label={t("findings.filterModule")}
                  value={moduleFilter}
                  onChange={(e) =>
                    setModuleFilter(e.target.value as "all" | ModuleId)
                  }
                  className="w-full rounded-lg border border-[#223143] bg-[#0E141B] px-2.5 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
                >
                  <option value="all">
                    {t("findings.filterModule")}: {t("common.all")}
                  </option>
                  {MODULES.map((mod) => (
                    <option key={mod} value={mod}>
                      {t(`audit.modules.${mod}.name`)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 pt-1 text-xs text-[#64748B]">
              <span className="tabular-nums">
                {t("findings.showingCount")
                  .replace("{shown}", String(filteredFindings.length))
                  .replace("{total}", String(allFindings.length))}
              </span>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] transition-colors cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" />
                  <span>{t("common.clearFilters")}</span>
                </button>
              )}
            </div>
          </Card>

          {/* Findings List */}
          {filteredFindings.length === 0 ? (
            <EmptyState
              icon={<Search className="h-5 w-5" />}
              title={t("findings.noMatchesTitle")}
              description={t("findings.noMatchesDescription")}
            />
          ) : (
            <div className="space-y-3">
              {filteredFindings.map((finding) => (
                <FindingCard
                  key={finding.id}
                  finding={finding}
                  defaultExpanded={autoExpandEvidence}
                />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
