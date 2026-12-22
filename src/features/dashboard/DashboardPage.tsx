import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  HardDrive,
  HelpCircle,
  KeyRound,
  Loader2,
  Network,
  Package,
  Play,
  Power,
  Shield,
  SlidersHorizontal,
  UserCheck,
} from "lucide-react";
import { useI18n } from "@/shared/i18n";
import type {
  AppInfo,
  AuditRun,
  FindingsInitialFilter,
  ModuleId,
  NavigationSection,
  StorageStats,
} from "@/shared/types";
import { Badge, Card, SectionHeader } from "@/shared/ui/Primitives";
import { FindingCard } from "@/shared/ui/FindingCard";
import {
  formatDuration,
  formatTimestamp,
  moduleStatusTone,
  scoreBarColorClass,
  scoreColorClass,
  sortFindingsByPriority,
} from "@/shared/ui/auditHelpers";

const MODULE_LIST: ModuleId[] = [
  "firewall",
  "updates",
  "ssh",
  "network",
  "startup",
  "permissions",
  "security_config",
  "applications",
];

interface DashboardPageProps {
  appInfo: AppInfo | null;
  storageStats: StorageStats | null;
  latestAudit: AuditRun | null;
  runningAudit: boolean;
  canRunAudit: boolean;
  autoExpandEvidence: boolean;
  onRunFullAudit: () => void;
  onNavigate: (section: NavigationSection) => void;
  onNavigateFindings: (filter: FindingsInitialFilter) => void;
}

export function DashboardPage({
  appInfo,
  storageStats,
  latestAudit,
  runningAudit,
  canRunAudit,
  autoExpandEvidence,
  onRunFullAudit,
  onNavigate,
  onNavigateFindings,
}: DashboardPageProps) {
  const { t, locale } = useI18n();
  const sys = latestAudit?.systemInfo ?? appInfo?.systemInfo;
  const score = latestAudit?.score ?? null;

  const allFindings = latestAudit
    ? latestAudit.modules.flatMap((m) => m.findings)
    : [];
  const priorityIssues = sortFindingsByPriority(
    allFindings.filter((f) => f.status === "fail" || f.status === "warn"),
  ).slice(0, 4);

  const moduleMap = new Map(
    (latestAudit?.modules ?? []).map((m) => [m.module, m]),
  );

  const critHigh = score ? score.criticalCount + score.highCount : null;
  const medLow = score ? score.mediumCount + score.lowCount : null;

  return (
    <div className="space-y-6">
      <SectionHeader
        title={t("dashboard.title")}
        subtitle={t("dashboard.subtitle")}
        action={
          <button
            type="button"
            disabled={runningAudit || !canRunAudit}
            onClick={onRunFullAudit}
            className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
          >
            {runningAudit ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>
              {runningAudit
                ? t("dashboard.runningAudit")
                : t("dashboard.runFullAudit")}
            </span>
          </button>
        }
      />

      {/* Top Assessment & KPI Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="p-6 lg:col-span-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium uppercase tracking-wider text-[#94A3B8]">
                {t("dashboard.overallScore")}
              </span>
              {score ? (
                <Badge tone="info">
                  {t("dashboard.coverage")}: {score.coveragePercent}%
                </Badge>
              ) : (
                <Badge tone="neutral">{t("dashboard.noAuditYet")}</Badge>
              )}
            </div>

            <div className="mt-4 flex items-baseline gap-2">
              <span
                className={`text-4xl font-semibold tracking-tight tabular-nums ${scoreColorClass(
                  score?.score ?? null,
                )}`}
              >
                {score?.score !== null && score?.score !== undefined
                  ? score.score
                  : "—"}
              </span>
              <span className="text-sm text-[#64748B]">
                / {score?.maxScore ?? 100}
              </span>
            </div>

            {/* Progress bar */}
            <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-[#1C2634]">
              <div
                className={`h-full transition-all duration-300 ${scoreBarColorClass(
                  score?.score ?? null,
                )}`}
                style={{
                  width: `${score?.score ?? 0}%`,
                }}
              />
            </div>

            <p className="mt-3 text-xs leading-relaxed text-[#94A3B8]">
              {score
                ? t("dashboard.scoreFormulaHint")
                : t("dashboard.noAuditDescription")}
            </p>
          </div>

          <div className="mt-5 space-y-1.5 border-t border-[#1F2D3D] pt-3 text-xs text-[#64748B]">
            <div className="flex items-center justify-between gap-2">
              <span>{t("dashboard.lastAudit")}</span>
              <span className="font-mono text-[#CBD5E1]">
                {latestAudit
                  ? formatTimestamp(latestAudit.completedAt, locale)
                  : t("common.never")}
              </span>
            </div>
            {latestAudit && (
              <div className="flex items-center justify-between gap-2">
                <span>{t("dashboard.duration")}</span>
                <span className="font-mono text-[#94A3B8] tabular-nums">
                  {formatDuration(latestAudit.durationMs)}
                </span>
              </div>
            )}
          </div>
        </Card>

        <div className="grid grid-cols-2 gap-4 lg:col-span-7">
          <KpiButtonCard
            icon={<AlertTriangle className="h-4 w-4 text-[#F87171]" />}
            label={t("dashboard.criticalHighFindings")}
            value={critHigh !== null ? String(critHigh) : "—"}
            valueClass={
              critHigh && critHigh > 0 ? "text-[#F87171]" : "text-[#E6EDF3]"
            }
            disabled={!latestAudit}
            onClick={() => onNavigateFindings({ status: "fail" })}
          />
          <KpiButtonCard
            icon={<AlertTriangle className="h-4 w-4 text-[#FBBF24]" />}
            label={t("dashboard.warnings")}
            value={medLow !== null ? String(medLow) : "—"}
            valueClass={
              medLow && medLow > 0 ? "text-[#FBBF24]" : "text-[#E6EDF3]"
            }
            disabled={!latestAudit}
            onClick={() => onNavigateFindings({ status: "warn" })}
          />
          <KpiButtonCard
            icon={<CheckCircle2 className="h-4 w-4 text-[#34D399]" />}
            label={t("dashboard.passedChecks")}
            value={score ? String(score.passedCount) : "—"}
            valueClass={score ? "text-[#34D399]" : "text-[#64748B]"}
            disabled={!latestAudit}
            onClick={() => onNavigateFindings({ status: "pass" })}
          />
          <KpiButtonCard
            icon={<HelpCircle className="h-4 w-4 text-[#A5B4FC]" />}
            label={t("dashboard.inconclusiveChecks")}
            value={score ? String(score.inconclusiveCount) : "—"}
            valueClass={
              score && score.inconclusiveCount > 0
                ? "text-[#A5B4FC]"
                : "text-[#E6EDF3]"
            }
            disabled={!latestAudit}
            onClick={() => onNavigateFindings({ status: "inconclusive" })}
          />
        </div>
      </div>

      {/* Host Information + Module Health */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="p-6 lg:col-span-5">
          <div className="flex items-center gap-2 pb-4 border-b border-[#1F2D3D]">
            <Cpu className="h-4 w-4 text-[#60A5FA]" />
            <h2 className="text-sm font-semibold text-[#E6EDF3]">
              {t("dashboard.hostInformation")}
            </h2>
          </div>

          <dl className="mt-4 space-y-3 text-xs">
            <InfoRow
              label={t("dashboard.os")}
              value={sys?.osName ?? t("common.notAvailable")}
            />
            <InfoRow
              label={t("dashboard.kernel")}
              value={sys?.kernelVersion ?? t("common.notAvailable")}
              mono
            />
            <InfoRow
              label={t("dashboard.architecture")}
              value={sys?.architecture ?? t("common.notAvailable")}
              mono
            />
            <InfoRow
              label={t("dashboard.hostname")}
              value={sys?.hostname ?? t("common.notAvailable")}
              mono
            />
            <InfoRow
              label={t("dashboard.userContext")}
              value={
                sys
                  ? `${sys.currentUser} (${
                      sys.isPrivileged
                        ? t("common.privileged")
                        : t("common.unprivileged")
                    })`
                  : t("common.notAvailable")
              }
            />
            <div className="flex items-center justify-between gap-4 pt-1">
              <dt className="text-[#64748B]">{t("dashboard.auditSupport")}</dt>
              <dd>
                {sys ? (
                  <Badge tone={sys.supportedForAudit ? "success" : "warning"}>
                    {sys.supportedForAudit
                      ? t("common.supported")
                      : t("common.unsupported")}
                  </Badge>
                ) : (
                  <span className="text-[#64748B]">
                    {t("common.notAvailable")}
                  </span>
                )}
              </dd>
            </div>
            {storageStats && (
              <div className="flex items-center justify-between gap-4 border-t border-[#1F2D3D] pt-3">
                <dt className="flex items-center gap-1.5 text-[#64748B]">
                  <HardDrive className="h-3.5 w-3.5" />
                  <span>{t("reports.storedAudits")}</span>
                </dt>
                <dd className="font-mono text-[#E6EDF3] tabular-nums">
                  {storageStats.auditRunsCount}
                </dd>
              </div>
            )}
          </dl>
        </Card>

        <Card className="p-6 lg:col-span-7">
          <div className="flex items-center justify-between pb-4 border-b border-[#1F2D3D]">
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("dashboard.quickModules")}
              </h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                {t("dashboard.quickModulesSubtitle")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("audit")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2B3E54] bg-[#17212E] px-3 py-1.5 text-xs font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] transition-colors cursor-pointer"
            >
              <span>{t("nav.audit")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {MODULE_LIST.map((mod) => {
              const result = moduleMap.get(mod);
              const issueCount = result
                ? result.findings.filter(
                    (f) => f.status === "fail" || f.status === "warn",
                  ).length
                : 0;

              return (
                <button
                  key={mod}
                  type="button"
                  onClick={() =>
                    result
                      ? onNavigateFindings({ module: mod, status: "all" })
                      : onNavigate("audit")
                  }
                  className="flex items-center justify-between gap-3 rounded-lg border border-[#1F2D3D] bg-[#0E141B] px-3.5 py-2.5 text-left hover:border-[#2B3E54] hover:bg-[#121B26] transition-colors cursor-pointer"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <ModuleIcon module={mod} />
                    <div className="min-w-0">
                      <div
                        className="text-xs font-medium text-[#E6EDF3] leading-snug"
                        title={t(`audit.modules.${mod}.name`)}
                      >
                        {t(`audit.modules.${mod}.name`)}
                      </div>
                      {result && (
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-[11px] text-[#64748B] font-mono tabular-nums">
                          <span className="whitespace-nowrap">
                            {issueCount > 0
                              ? t("dashboard.issuesCount").replace(
                                  "{count}",
                                  String(issueCount),
                                )
                              : t("dashboard.checksCount").replace(
                                  "{count}",
                                  String(result.findings.length),
                                )}
                          </span>
                          <span>·</span>
                          <span className="whitespace-nowrap">
                            {result.durationMs} {t("common.durationMs")}
                          </span>
                        </div>
                      )}
                    </div>
                  </div>
                  {result ? (
                    <Badge tone={moduleStatusTone(result.status)}>
                      {t(`moduleStatus.${result.status}`)}
                    </Badge>
                  ) : (
                    <Badge tone="neutral">{t("moduleStatus.notRun")}</Badge>
                  )}
                </button>
              );
            })}
          </div>
        </Card>
      </div>

      {/* Priority Findings Preview */}
      {latestAudit && (
        <div className="space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#E6EDF3]">
                {t("dashboard.priorityFindings")}
              </h2>
              <p className="text-xs text-[#64748B]">
                {t("dashboard.priorityFindingsSubtitle")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateFindings({ status: "issues" })}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD] transition-colors cursor-pointer"
            >
              <span>{t("dashboard.viewAllFindings")}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {priorityIssues.length > 0 ? (
            <div className="space-y-3">
              {priorityIssues.map((finding) => (
                <FindingCard
                  key={finding.id}
                  finding={finding}
                  defaultExpanded={autoExpandEvidence}
                  compact
                  onInspectInFindings={(f) =>
                    onNavigateFindings({
                      module: f.module,
                      status: "all",
                      query: f.ruleId,
                    })
                  }
                />
              ))}
            </div>
          ) : (
            <Card className="p-5 text-xs text-[#34D399] flex items-center gap-2.5">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{t("dashboard.noPriorityIssues")}</span>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}

function KpiButtonCard({
  icon,
  label,
  value,
  valueClass,
  disabled,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  valueClass: string;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className="rounded-xl border border-[#1F2D3D] bg-[#121A24] p-5 text-left transition-colors hover:border-[#2B3E54] hover:bg-[#15202D] disabled:hover:border-[#1F2D3D] disabled:hover:bg-[#121A24] disabled:cursor-default cursor-pointer flex flex-col justify-between"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-[#94A3B8]">{label}</span>
        {icon}
      </div>
      <span
        className={`mt-4 text-3xl font-semibold tracking-tight tabular-nums ${valueClass}`}
      >
        {value}
      </span>
    </button>
  );
}

function InfoRow({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-4">
      <dt className="text-[#64748B] shrink-0">{label}</dt>
      <dd
        className={`truncate text-right text-[#E6EDF3] ${
          mono ? "font-mono text-[11px]" : ""
        }`}
        title={value}
      >
        {value}
      </dd>
    </div>
  );
}

function ModuleIcon({ module }: { module: ModuleId }) {
  const cls = "h-4 w-4 text-[#64748B] shrink-0";
  switch (module) {
    case "firewall":
      return <Shield className={cls} />;
    case "updates":
      return <Activity className={cls} />;
    case "ssh":
      return <KeyRound className={cls} />;
    case "network":
      return <Network className={cls} />;
    case "startup":
      return <Power className={cls} />;
    case "permissions":
      return <UserCheck className={cls} />;
    case "security_config":
      return <SlidersHorizontal className={cls} />;
    case "applications":
      return <Package className={cls} />;
  }
}
