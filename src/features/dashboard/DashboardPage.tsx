import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldOff,
  X,
} from "lucide-react";
import {
  acceptFindingRisk,
  appendClientLog,
  isTauriRuntime,
  openAndroidSystemSettings,
  recheckSingleModule,
  revokeFindingRisk,
} from "@/shared/api/sentinelApi";
import { useI18n } from "@/shared/i18n";
import { localizeFinding } from "@/shared/i18n/findingLocalizer";
import type {
  AppInfo,
  AuditRun,
  Finding,
  ModuleId,
  Severity,
  StorageStats,
} from "@/shared/types";
import { AndroidSelfCheckPanel } from "@/shared/ui/AndroidSelfCheckPanel";
import {
  formatManualModuleStatus,
  formatManualTelemetryNote,
  resolveManualSelfCheck,
  type ResolvedManualSelfCheck,
} from "@/shared/ui/androidSelfCheck";
import { useBackHandler } from "@/shared/ui/backNavigation";
import { Badge } from "@/shared/ui/Primitives";
import { DarkSelect, InlineCodeText } from "@/shared/ui/Controls";
import {
  findingStatusTone,
  formatDuration,
  formatTimestamp,
  scoreBarColorClass,
  scoreColorClass,
  severityTone,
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
  isTv?: boolean;
  onRunFullAudit: () => void;
  onOpenElevatedAudit: () => void;
  onAuditUpdated?: (audit: AuditRun) => void;
}

function getAcceptedRiskInfo(
  finding: Finding,
): { reason: string } | null {
  const raw = finding.params?.acceptedRisk;
  if (
    raw &&
    typeof raw === "object" &&
    (raw as { accepted?: unknown }).accepted === true
  ) {
    return {
      reason:
        typeof (raw as { reason?: unknown }).reason === "string"
          ? ((raw as { reason: string }).reason ?? "")
          : "",
    };
  }
  return null;
}

function statusDotClass(
  finding: Finding,
  manualCheck?: ResolvedManualSelfCheck | null,
): string {
  if (getAcceptedRiskInfo(finding)) return "bg-[var(--byakko-text-muted)]";
  if (finding.status === "pass") return "bg-[var(--byakko-success)]";
  if (finding.status === "inconclusive") {
    return manualCheck ? manualCheck.dotClass : "bg-[var(--byakko-text-muted)]";
  }
  if (finding.severity === "critical" || finding.severity === "high") {
    return "bg-[var(--byakko-error)]";
  }
  if (finding.severity === "medium") return "bg-[var(--byakko-warning)]";
  return "bg-[var(--byakko-info)]";
}

function moduleDotClass(status: string | undefined): string {
  if (!status) return "bg-[var(--byakko-border)]";
  if (status === "completed") return "bg-[var(--byakko-success)]";
  if (status === "partial") return "bg-[var(--byakko-warning)]";
  if (status === "error") return "bg-[var(--byakko-error)]";
  return "bg-[var(--byakko-text-muted)]";
}

export function DashboardPage({
  appInfo,
  storageStats,
  latestAudit,
  runningAudit,
  canRunAudit,
  isTv = false,
  onRunFullAudit,
  onOpenElevatedAudit,
  onAuditUpdated,
}: DashboardPageProps) {
  const { t, locale } = useI18n();
  const sys = latestAudit?.systemInfo ?? appInfo?.systemInfo;
  const score = latestAudit?.score ?? null;

  const [scope, setScope] = useState<"priority" | "all" | "accepted">("priority");
  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState<"all" | Severity>("all");
  const [moduleFilter, setModuleFilter] = useState<"all" | ModuleId>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [acceptOpen, setAcceptOpen] = useState(false);
  const [acceptReason, setAcceptReason] = useState("");
  const [riskBusy, setRiskBusy] = useState(false);
  const [recheckingModule, setRecheckingModule] = useState<ModuleId | null>(null);
  const [optimisticSelfChecks, setOptimisticSelfChecks] = useState<
    Record<string, string>
  >({});
  const touchStartRef = useRef<{ x: number; y: number } | null>(null);
  const isAndroid = sys?.osFamily === "android";
  const isWindows = sys?.osFamily === "windows";

  useEffect(() => {
    setOptimisticSelfChecks({});
  }, [latestAudit?.id]);

  useBackHandler(mobileDetailOpen, () => setMobileDetailOpen(false));

  function androidSettingsSectionForModule(mod: ModuleId): string {
    switch (mod) {
      case "ssh":
        return "developer";
      case "startup":
        return "accessibility";
      case "firewall":
      case "network":
        return "network";
      case "applications":
        return "apps";
      case "permissions":
      case "security_config":
      case "updates":
      default:
        return "security";
    }
  }

  const allFindings = useMemo(() => {
    if (!latestAudit) return [];
    return sortFindingsByPriority(latestAudit.modules.flatMap((m) => m.findings));
  }, [latestAudit]);

  const acceptedCount = useMemo(
    () => allFindings.filter((f) => getAcceptedRiskInfo(f) !== null).length,
    [allFindings],
  );

  const manualCheckMap = useMemo(() => {
    const map = new Map<string, ResolvedManualSelfCheck>();
    for (const f of allFindings) {
      const resolved = resolveManualSelfCheck(
        f,
        locale,
        optimisticSelfChecks[f.id],
      );
      if (resolved) {
        map.set(f.id, resolved);
      }
    }
    return map;
  }, [allFindings, locale, optimisticSelfChecks]);

  const moduleMap = useMemo(
    () => new Map((latestAudit?.modules ?? []).map((m) => [m.module, m])),
    [latestAudit],
  );

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allFindings.filter((f) => {
      const isAccepted = getAcceptedRiskInfo(f) !== null;
      if (scope === "accepted") {
        if (!isAccepted) return false;
      } else if (scope === "priority") {
        if (isAccepted) return false;
        if (
          moduleFilter === "all" &&
          sevFilter === "all" &&
          !q &&
          f.status === "pass"
        ) {
          return false;
        }
      }
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (moduleFilter !== "all" && f.module !== moduleFilter) return false;
      if (q) {
        const loc = localizeFinding(f, locale);
        const hay = [
          f.ruleId,
          f.component,
          f.module,
          loc.title,
          loc.description,
          f.technicalEvidence,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allFindings, scope, sevFilter, moduleFilter, search, locale]);

  useEffect(() => {
    if (filteredFindings.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !filteredFindings.some((f) => f.id === selectedId)) {
      setSelectedId(filteredFindings[0]?.id ?? null);
    }
  }, [filteredFindings, selectedId]);

  const selectedFinding = useMemo(
    () => filteredFindings.find((f) => f.id === selectedId) ?? null,
    [filteredFindings, selectedId],
  );

  const selectedLocalized = useMemo(
    () => (selectedFinding ? localizeFinding(selectedFinding, locale) : null),
    [selectedFinding, locale],
  );

  const selectedManualCheck = selectedFinding
    ? (manualCheckMap.get(selectedFinding.id) ?? null)
    : null;

  const selectedAcceptedRisk = selectedFinding
    ? getAcceptedRiskInfo(selectedFinding)
    : null;

  useEffect(() => {
    setAcceptOpen(false);
    setAcceptReason("");
  }, [selectedFinding?.id]);

  async function handleConfirmAcceptSelected(finding: Finding) {
    setRiskBusy(true);
    try {
      const updated = await acceptFindingRisk(
        latestAudit?.id,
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

  async function handleRevokeSelected(finding: Finding) {
    setRiskBusy(true);
    try {
      const updated = await revokeFindingRisk(
        latestAudit?.id,
        finding.ruleId,
        finding.component,
      );
      if (updated) onAuditUpdated?.(updated);
    } finally {
      setRiskBusy(false);
    }
  }

  async function handleRecheckModule(finding: Finding) {
    if (!isTauriRuntime() || recheckingModule !== null || runningAudit) return;
    setRecheckingModule(finding.module);
    try {
      const updated = await recheckSingleModule(latestAudit?.id, finding.module);
      onAuditUpdated?.(updated);
      const refreshedMod = updated.modules.find((m) => m.module === finding.module);
      const matching = refreshedMod?.findings.find(
        (f) => f.ruleId === finding.ruleId && f.component === finding.component,
      );
      if (matching) {
        setSelectedId(matching.id);
      }
    } catch (err) {
      void appendClientLog(
        "ERROR",
        "dashboard",
        `recheckSingleModule(${finding.module}) failed: ${String(err)}`,
      );
    } finally {
      setRecheckingModule(null);
    }
  }

  const manualSummary = useMemo(() => {
    let safe = 0;
    let warn = 0;
    let high = 0;
    for (const check of manualCheckMap.values()) {
      if (check.tone === "safe") safe += 1;
      else if (check.tone === "warn") warn += 1;
      else high += 1;
    }
    return { safe, warn, high, total: safe + warn + high };
  }, [manualCheckMap]);

  const critHigh = score
    ? score.criticalCount + score.highCount + manualSummary.high
    : 0;
  const warnCount = score
    ? score.mediumCount + score.lowCount + manualSummary.warn
    : 0;
  const inconclusiveCount = score
    ? Math.max(0, score.inconclusiveCount - manualSummary.total)
    : 0;

  function handleResetFilters() {
    setScope("priority");
    setSearch("");
    setSevFilter("all");
    setModuleFilter("all");
  }

  async function handleCopyEvidence(finding: Finding) {
    try {
      await navigator.clipboard.writeText(finding.technicalEvidence);
      setCopiedId(finding.id);
      window.setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // ignore
    }
  }

  return (
    <div className="flex flex-1 flex-col min-h-0 overflow-y-auto lg:overflow-hidden">
      {/* Horizontal Telemetry Ribbon (1-col portrait mobile, 2-col tablet, 4-col desktop/TV) */}
      <section
        aria-label={t("dashboard.overallScore")}
        className="grid shrink-0 grid-cols-1 sm:grid-cols-2 border-b border-[var(--byakko-border)] bg-[var(--byakko-bg)] lg:grid-cols-4"
      >
        <div className="flex flex-col gap-1.5 border-b border-[var(--byakko-border)] px-4 py-3 sm:border-r lg:border-b-0 lg:px-5">
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium uppercase tracking-[0.04em] text-[var(--byakko-text-muted)]">
            <span className="truncate">{t("dashboard.overallScore")}</span>
            {latestAudit && (
              <span className="shrink-0 font-mono text-[11px] normal-case text-[var(--byakko-text-secondary)]">
                {formatDuration(latestAudit.durationMs)}
              </span>
            )}
          </div>
          <div className="flex items-baseline gap-1.5">
            <span
              className={`text-xl font-semibold tracking-tight tabular-nums ${scoreColorClass(
                score?.score ?? null,
              )}`}
            >
              {score?.score !== null && score?.score !== undefined
                ? score.score
                : "—"}
            </span>
            <span className="text-xs text-[var(--byakko-text-muted)]">
              / {score?.maxScore ?? 100}
            </span>
          </div>
          <div className="mt-0.5 h-[3px] w-full overflow-hidden rounded-full bg-[var(--byakko-border)]">
            <div
              className={`h-full transition-all duration-300 ${scoreBarColorClass(
                score?.score ?? null,
              )}`}
              style={{ width: `${score?.score ?? 0}%` }}
            />
          </div>
        </div>

        <div className="flex flex-col gap-1.5 border-b border-[var(--byakko-border)] px-4 py-3 lg:border-b-0 lg:border-r lg:px-5">
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium uppercase tracking-[0.04em] text-[var(--byakko-text-muted)]">
            <span className="truncate">{t("dashboard.coverage")}</span>
            <span className="shrink-0 font-mono text-[11px] normal-case text-[var(--byakko-text-secondary)]">
              {score ? `${score.passedCount} ${t("findings.goodLabel")}` : "—"}
            </span>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-xl font-semibold tracking-tight tabular-nums text-[var(--byakko-text-primary)]">
              {score ? `${score.coveragePercent}%` : "—"}
            </span>
            <span className="text-xs text-[var(--byakko-text-secondary)]">
              {latestAudit
                ? `${latestAudit.modules.length}/8`
                : t("dashboard.noAuditYet")}
            </span>
          </div>
          <div className="mt-0.5 h-[3px] w-full overflow-hidden rounded-full bg-[var(--byakko-border)]">
            <div
              className="h-full bg-[var(--byakko-accent)] transition-all duration-300"
              style={{ width: `${score?.coveragePercent ?? 0}%` }}
            />
          </div>
        </div>

        <div className="flex flex-col gap-1.5 border-b border-[var(--byakko-border)] px-4 py-3 sm:border-b-0 sm:border-r lg:px-5">
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium uppercase tracking-[0.04em] text-[var(--byakko-text-muted)]">
            <span className="truncate">{t("dashboard.priorityFindings")}</span>
            <span className="shrink-0 font-mono text-[11px] normal-case text-[var(--byakko-text-secondary)]">
              {t("common.localOnly")}
            </span>
          </div>
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 text-xs text-[var(--byakko-text-secondary)]">
            <span className="text-xl font-semibold tabular-nums text-[var(--byakko-error)]">
              {score ? critHigh : "—"}
            </span>
            <span>
              {t("severity.critical")} ·{" "}
              <strong className="tabular-nums text-[var(--byakko-warning)]">
                {score ? warnCount : "—"}
              </strong>{" "}
              {t("dashboard.warnings")} ·{" "}
              <strong className="tabular-nums text-[var(--byakko-text-primary)]">
                {score ? inconclusiveCount : "—"}
              </strong>
              {score && manualSummary.total > 0 && (
                <span className="ml-1.5 font-mono text-[11px] text-[var(--byakko-success)]">
                  {formatManualTelemetryNote(manualSummary.total, locale)}
                </span>
              )}
            </span>
          </div>
        </div>

        <div className="flex flex-col gap-1 px-4 py-3 lg:px-5">
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium uppercase tracking-[0.04em] text-[var(--byakko-text-muted)]">
            <span className="truncate">{t("dashboard.hostInformation")}</span>
            <span className="shrink-0 font-mono text-[11px] normal-case text-[var(--byakko-text-secondary)]">
              {latestAudit
                ? formatTimestamp(latestAudit.completedAt, locale)
                : t("common.never")}
            </span>
          </div>
          <div className="truncate font-mono text-xs font-medium text-[var(--byakko-text-primary)]">
            {sys?.hostname ?? t("common.notAvailable")}
          </div>
          <div className="truncate font-mono text-[11px] text-[var(--byakko-text-muted)]">
            {sys ? `${sys.osName} · ${sys.architecture}` : t("common.notAvailable")}
            {storageStats ? ` · ${storageStats.auditRunsCount} DB` : ""}
          </div>
        </div>
      </section>

      {/* Master-Detail Split Workspace */}
      {!latestAudit ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-md border border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-[var(--byakko-accent)]">
            <Shield className="h-5 w-5" />
          </div>
          <h2 className="text-sm font-semibold text-[var(--byakko-text-primary)]">
            {t("dashboard.noAuditYet")}
          </h2>
          <p className="max-w-md text-xs leading-relaxed text-[var(--byakko-text-secondary)]">
            {t("dashboard.noAuditDescription")}
          </p>
          <button
            type="button"
            disabled={runningAudit || !canRunAudit}
            onClick={onRunFullAudit}
            className="mt-2 inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-2 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 cursor-pointer"
          >
            {runningAudit ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>{t("dashboard.runFullAudit")}</span>
          </button>
        </div>
      ) : (
        <div className="flex flex-1 flex-col lg:grid lg:min-h-0 lg:grid-cols-[1fr_370px]">
          {/* Left Pane: Inline Findings Filters + List + 2x4 Module Matrix */}
          <div className="lg:overflow-y-auto lg:border-r border-[var(--byakko-border)] bg-[var(--byakko-surface)]">
            <div className="sticky top-0 z-10 flex items-center justify-between gap-2 border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-5 py-2.5">
              <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-secondary)]">
                {t("overview.findingsSection")}
              </span>
              <span className="font-mono text-[11px] text-[var(--byakko-text-muted)] tabular-nums">
                {filteredFindings.length} / {allFindings.length}
              </span>
            </div>

            {/* Inline Filter Strip */}
            <div className="flex flex-wrap items-center gap-2 border-b border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-5 py-2">
              <div className="inline-flex overflow-hidden rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)]">
                <button
                  type="button"
                  onClick={() => setScope("priority")}
                  className={`px-2.5 py-1 text-[11.5px] font-medium cursor-pointer transition-colors ${
                    scope === "priority"
                      ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                      : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                  }`}
                >
                  {t("overview.scopePriority")}
                </button>
                <button
                  type="button"
                  onClick={() => setScope("all")}
                  className={`border-l border-[var(--byakko-border)] px-2.5 py-1 text-[11.5px] font-medium cursor-pointer transition-colors ${
                    scope === "all"
                      ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                      : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                  }`}
                >
                  {t("overview.scopeAll")} ({allFindings.length})
                </button>
                <button
                  type="button"
                  onClick={() => setScope("accepted")}
                  className={`border-l border-[var(--byakko-border)] px-2.5 py-1 text-[11.5px] font-medium cursor-pointer transition-colors ${
                    scope === "accepted"
                      ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                      : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                  }`}
                >
                  {t("overview.scopeAccepted")} ({acceptedCount})
                </button>
              </div>

              {!isTv && (
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t("findings.searchShort")}
                  className="min-w-[140px] flex-1 max-w-[220px] rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-2.5 py-1 text-xs text-[var(--byakko-text-primary)] placeholder:text-[var(--byakko-text-muted)] outline-none focus:border-[var(--byakko-accent)]"
                />
              )}

              <DarkSelect
                compact
                ariaLabel={t("findings.filterSeverity")}
                value={sevFilter}
                onChange={(v) => setSevFilter(v as "all" | Severity)}
                className="w-36"
                options={[
                  { value: "all", label: t("findings.allSeverities") },
                  { value: "critical", label: t("severity.critical") },
                  { value: "high", label: t("severity.high") },
                  { value: "medium", label: t("severity.medium") },
                  { value: "low", label: t("severity.low") },
                  { value: "informational", label: t("severity.informational") },
                ]}
              />

              <DarkSelect
                compact
                ariaLabel={t("findings.filterModule")}
                value={moduleFilter}
                onChange={(v) => setModuleFilter(v as "all" | ModuleId)}
                className="w-40"
                options={[
                  { value: "all", label: t("findings.allModules") },
                  ...MODULE_LIST.map((m) => ({
                    value: m,
                    label: t(`audit.modules.${m}.name`),
                  })),
                ]}
              />

              <button
                type="button"
                onClick={handleResetFilters}
                title={t("findings.resetFilters")}
                className="inline-flex items-center gap-1 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-1 text-[11.5px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
              >
                <RotateCcw className="h-3 w-3" />
                <span>{t("findings.resetFilters")}</span>
              </button>
            </div>

            {/* Findings List */}
            {filteredFindings.length === 0 ? (
              <div className="px-5 py-8 text-xs text-[var(--byakko-text-muted)]">
                {t("findings.noMatchingFindings")}
              </div>
            ) : (
              <div>
                {filteredFindings.map((finding) => {
                  const loc = localizeFinding(finding, locale);
                  const isSelected = finding.id === selectedId;
                  const manualCheck = manualCheckMap.get(finding.id) ?? null;
                  const acceptedInfo = getAcceptedRiskInfo(finding);
                  return (
                    <div
                      key={finding.id}
                      role="button"
                      tabIndex={0}
                      onClick={() => {
                        setSelectedId(finding.id);
                        setMobileDetailOpen(true);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelectedId(finding.id);
                          setMobileDetailOpen(true);
                        }
                      }}
                      className={`flex flex-col gap-1.5 sm:grid sm:grid-cols-[minmax(124px,auto)_1fr] xl:grid-cols-[minmax(124px,auto)_1fr_auto] sm:items-center sm:gap-3 border-b border-[var(--byakko-border)] px-4 sm:px-5 py-2.5 cursor-pointer transition-colors ${
                        isSelected
                          ? "bg-[var(--byakko-accent-soft)] shadow-[inset_2px_0_0_var(--byakko-accent)]"
                          : "hover:bg-[var(--byakko-surface-hover)]"
                      } ${acceptedInfo ? "opacity-75" : ""}`}
                    >
                      <div className="flex items-center shrink-0">
                        <Badge
                          tone={
                            acceptedInfo
                              ? "neutral"
                              : finding.status === "pass"
                                ? "success"
                                : finding.status === "inconclusive"
                                  ? manualCheck
                                    ? manualCheck.badgeTone
                                    : "neutral"
                                  : severityTone(finding.severity)
                          }
                        >
                          <span
                            className={`h-[6px] w-[6px] shrink-0 rounded-full ${statusDotClass(finding, manualCheck)}`}
                          />
                          <span>
                            {acceptedInfo
                              ? t("findings.acceptedBadge")
                              : finding.status === "pass"
                                ? t("findingStatus.pass")
                                : finding.status === "inconclusive"
                                  ? manualCheck
                                    ? manualCheck.shortBadge
                                    : t("findingStatus.inconclusive")
                                  : t(`severity.${finding.severity}`)}
                          </span>
                        </Badge>
                      </div>

                      <div className="min-w-0">
                        <div className="text-[13px] font-medium leading-snug text-[var(--byakko-text-primary)] break-words sm:truncate">
                          {loc.title}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--byakko-text-muted)]">
                          {finding.ruleId} · {finding.component}
                        </div>
                      </div>

                      <span className="hidden xl:inline text-right text-[11.5px] text-[var(--byakko-text-secondary)] whitespace-nowrap">
                        {t(`audit.modules.${finding.module}.name`)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}

            {/* 2x4 Hairline Audit Modules Matrix */}
            <div className="flex items-center justify-between border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-5 py-2.5">
              <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-secondary)]">
                {t("dashboard.moduleHealth")} ({MODULE_LIST.length})
              </span>
              <span className="font-mono text-[11px] text-[var(--byakko-text-muted)]">
                {t("overview.clickModuleToFilter")}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2">
              {MODULE_LIST.map((modId, idx) => {
                const mod = moduleMap.get(modId);
                const isActiveFilter = moduleFilter === modId;
                const autoIssueCount = mod
                  ? mod.findings.filter(
                      (f) =>
                        (f.status === "fail" || f.status === "warn") &&
                        getAcceptedRiskInfo(f) === null,
                    ).length
                  : 0;
                const inconclusiveFindings = mod
                  ? mod.findings.filter((f) => f.status === "inconclusive")
                  : [];
                let manualSafe = 0;
                let manualWarn = 0;
                let manualHigh = 0;
                for (const f of inconclusiveFindings) {
                  const mc = manualCheckMap.get(f.id);
                  if (mc?.tone === "safe") manualSafe += 1;
                  else if (mc?.tone === "warn") manualWarn += 1;
                  else if (mc?.tone === "high") manualHigh += 1;
                }
                const manualTotal = manualSafe + manualWarn + manualHigh;
                const remainingInconclusive = Math.max(
                  0,
                  inconclusiveFindings.length - manualTotal,
                );
                const effectiveIssueCount =
                  autoIssueCount + manualHigh + manualWarn;

                const dotClass =
                  manualHigh > 0
                    ? "bg-[var(--byakko-error)]"
                    : manualWarn > 0
                      ? "bg-[var(--byakko-warning)]"
                      : autoIssueCount === 0 &&
                          inconclusiveFindings.length > 0 &&
                          remainingInconclusive === 0 &&
                          manualSafe > 0
                        ? "bg-[var(--byakko-success)]"
                        : moduleDotClass(mod?.status);

                const manualSubtitleClass =
                  manualHigh > 0
                    ? "text-[var(--byakko-error)]"
                    : manualWarn > 0
                      ? "text-[var(--byakko-warning)]"
                      : "text-[var(--byakko-success)]";

                return (
                  <div
                    key={modId}
                    role="button"
                    tabIndex={0}
                    onClick={() =>
                      setModuleFilter((prev) => (prev === modId ? "all" : modId))
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setModuleFilter((prev) =>
                          prev === modId ? "all" : modId,
                        );
                      }
                    }}
                    className={`flex items-center justify-between gap-2.5 border-b border-[var(--byakko-border)] px-5 py-2.5 cursor-pointer transition-colors ${
                      idx % 2 === 0 ? "sm:border-r" : ""
                    } ${
                      isActiveFilter
                        ? "bg-[var(--byakko-accent-soft)] shadow-[inset_2px_0_0_var(--byakko-accent)]"
                        : "hover:bg-[var(--byakko-surface-hover)]"
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span
                        className={`h-[7px] w-[7px] shrink-0 rounded-full ${dotClass}`}
                      />
                      <div className="min-w-0">
                        <div className="truncate text-[12.5px] font-medium text-[var(--byakko-text-primary)]">
                          {t(`audit.modules.${modId}.name`)}
                        </div>
                        <div
                          className={`truncate font-mono text-[11px] ${
                            mod && autoIssueCount === 0 && manualTotal > 0
                              ? manualSubtitleClass
                              : "text-[var(--byakko-text-muted)]"
                          }`}
                        >
                          {mod
                            ? autoIssueCount > 0
                              ? `${effectiveIssueCount} ${t("audit.findingsCount")}`
                              : manualTotal > 0
                                ? formatManualModuleStatus(
                                    {
                                      safe: manualSafe,
                                      warn: manualWarn,
                                      high: manualHigh,
                                      remainingInconclusive,
                                    },
                                    locale,
                                  )
                                : t(`moduleStatus.${mod.status}`)
                            : t("moduleStatus.notRun")}
                        </div>
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-[var(--byakko-text-muted)] whitespace-nowrap">
                      {mod ? `${mod.durationMs} ms` : "—"}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Pane (Desktop/TV lg+) OR Full-Screen Swipeable Detail Sheet (Mobile < lg) */}
          <aside
            data-tv-zone="detail"
            onTouchStart={(e) => {
              const t0 = e.touches[0];
              if (t0) {
                touchStartRef.current = { x: t0.clientX, y: t0.clientY };
              }
            }}
            onTouchEnd={(e) => {
              const start = touchStartRef.current;
              const t1 = e.changedTouches[0];
              touchStartRef.current = null;
              if (!start || !t1) return;
              const dx = t1.clientX - start.x;
              const dy = Math.abs(t1.clientY - start.y);
              if (dx > 70 && dx > dy * 1.5) {
                setMobileDetailOpen(false);
              }
            }}
            className={`${
              mobileDetailOpen
                ? "fixed inset-0 z-50 flex flex-col bg-[var(--byakko-bg)] lg:static lg:z-auto"
                : "hidden lg:flex lg:flex-col"
            } lg:overflow-y-auto lg:bg-[var(--byakko-bg)]`}
          >
            {/* Mobile Full-Screen Sheet Top Bar (Back + Close) */}
            <div className="safe-area-top flex lg:hidden shrink-0 items-center justify-between gap-2 border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-4 py-3">
              <button
                type="button"
                onClick={() => setMobileDetailOpen(false)}
                className="inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] cursor-pointer"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                <span>{t("common.back")}</span>
              </button>
              <button
                type="button"
                aria-label={t("common.close")}
                onClick={() => setMobileDetailOpen(false)}
                className="grid h-8 w-8 place-items-center rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] text-[var(--byakko-text-secondary)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 sm:p-5 safe-area-bottom">
            {!selectedFinding || !selectedLocalized ? (
              <div className="py-10 text-center text-xs text-[var(--byakko-text-muted)]">
                {t("overview.selectFindingHint")}
              </div>
            ) : (
              <div className="flex flex-col gap-4">
                <div className="flex flex-col gap-2 border-b border-[var(--byakko-border)] pb-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[11px] text-[var(--byakko-text-muted)]">
                      {selectedFinding.ruleId}
                    </span>
                    <Badge tone={severityTone(selectedFinding.severity)}>
                      {t(`severity.${selectedFinding.severity}`)}
                    </Badge>
                    {selectedAcceptedRisk ? (
                      <Badge tone="neutral">{t("findings.acceptedBadge")}</Badge>
                    ) : selectedManualCheck ? (
                      <Badge tone={selectedManualCheck.badgeTone}>
                        {selectedManualCheck.shortBadge}
                      </Badge>
                    ) : (
                      <Badge tone={findingStatusTone(selectedFinding.status)}>
                        {t(`findingStatus.${selectedFinding.status}`)}
                      </Badge>
                    )}
                  </div>
                  <h2 className="text-[14px] font-semibold leading-snug text-[var(--byakko-text-primary)]">
                    <InlineCodeText text={selectedLocalized.title} />
                  </h2>

                  {isTauriRuntime() && (
                    <div className="mt-1 flex flex-col gap-2">
                      <button
                        type="button"
                        disabled={
                          recheckingModule !== null ||
                          runningAudit ||
                          !canRunAudit
                        }
                        onClick={() => void handleRecheckModule(selectedFinding)}
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:border-[var(--byakko-accent)] hover:bg-[var(--byakko-accent-soft)] disabled:opacity-50 transition-colors cursor-pointer"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 text-[var(--byakko-accent)] ${
                            recheckingModule === selectedFinding.module
                              ? "animate-spin"
                              : ""
                          }`}
                        />
                        <span>
                          {recheckingModule === selectedFinding.module
                            ? t("findings.recheckingModule")
                            : t("findings.recheckModuleButton")}
                        </span>
                      </button>

                      {(selectedFinding.status === "fail" ||
                        selectedFinding.status === "warn") && (
                        <div>
                          {selectedAcceptedRisk ? (
                            <div className="space-y-2">
                              {selectedAcceptedRisk.reason && (
                                <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-2.5 py-1.5 text-[11.5px] text-[var(--byakko-text-secondary)]">
                                  <span className="font-semibold text-[var(--byakko-text-muted)]">
                                    {t("findings.acceptedReasonLabel")}:{" "}
                                  </span>
                                  {selectedAcceptedRisk.reason}
                                </div>
                              )}
                              <button
                                type="button"
                                disabled={riskBusy}
                                onClick={() =>
                                  void handleRevokeSelected(selectedFinding)
                                }
                                className="inline-flex w-full items-center justify-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-50 cursor-pointer"
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                                <span>{t("findings.revokeRiskButton")}</span>
                              </button>
                            </div>
                          ) : acceptOpen ? (
                            <div className="space-y-2 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] p-2.5">
                              <input
                                type="text"
                                maxLength={500}
                                value={acceptReason}
                                onChange={(e) => setAcceptReason(e.target.value)}
                                placeholder={t("findings.acceptRiskPlaceholder")}
                                className="w-full rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-2.5 py-1.5 text-xs text-[var(--byakko-text-primary)] placeholder:text-[var(--byakko-text-muted)] focus:border-[var(--byakko-accent)] focus:outline-none"
                              />
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={riskBusy}
                                  onClick={() =>
                                    void handleConfirmAcceptSelected(
                                      selectedFinding,
                                    )
                                  }
                                  className="flex-1 rounded-[4px] bg-[var(--byakko-accent)] px-2.5 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-50 cursor-pointer"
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
                                  className="rounded-[4px] border border-[var(--byakko-border)] px-2.5 py-1.5 text-xs text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                                >
                                  {t("findings.acceptRiskCancel")}
                                </button>
                              </div>
                            </div>
                          ) : (
                            <button
                              type="button"
                              disabled={riskBusy}
                              onClick={() => setAcceptOpen(true)}
                              className="inline-flex w-full items-center justify-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:border-[var(--byakko-accent)] hover:bg-[var(--byakko-accent-soft)] disabled:opacity-50 transition-colors cursor-pointer"
                            >
                              <ShieldOff className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                              <span>{t("findings.acceptRiskButton")}</span>
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Uniform Block 1: Description */}
                <div className="flex flex-col gap-1.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                    {t("findings.descriptionLabel")}
                  </span>
                  <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] p-3 text-xs leading-relaxed text-[var(--byakko-text-primary)]">
                    <InlineCodeText text={selectedLocalized.description} />
                  </div>
                </div>

                {/* Uniform Block 2: Potential Impact */}
                <div className="flex flex-col gap-1.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                    {t("findings.potentialImpact")}
                  </span>
                  <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] p-3 text-xs leading-relaxed text-[var(--byakko-text-primary)]">
                    <InlineCodeText text={selectedLocalized.potentialImpact} />
                  </div>
                </div>

                {/* Uniform Block 3: Technical Evidence */}
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                      {t("findings.technicalEvidence")}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyEvidence(selectedFinding)}
                      className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-0.5 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                    >
                      {copiedId === selectedFinding.id ? (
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
                  </div>
                  <pre className="max-h-56 overflow-auto rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-code-bg)] p-3 font-mono text-xs leading-relaxed text-[var(--byakko-text-primary)] whitespace-pre-wrap break-words">
                    {selectedFinding.technicalEvidence}
                  </pre>
                </div>

                {/* Uniform Block 4: Recommended Action */}
                <div className="flex flex-col gap-1.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-accent)]">
                    {t("findings.recommendedAction")}
                  </span>
                  <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] p-3 text-xs leading-relaxed text-[var(--byakko-text-primary)]">
                    <InlineCodeText text={selectedLocalized.recommendedAction} />
                  </div>
                </div>

                {isAndroid ? (
                  selectedFinding.status === "inconclusive" ? (
                    <AndroidSelfCheckPanel
                      finding={selectedFinding}
                      auditId={latestAudit?.id}
                      onAuditUpdated={onAuditUpdated}
                      onOptionSelected={(findingId, optionId) =>
                        setOptimisticSelfChecks((prev) => ({
                          ...prev,
                          [findingId]: optionId,
                        }))
                      }
                    />
                  ) : (
                    selectedFinding.status !== "pass" && (
                      <button
                        type="button"
                        onClick={() =>
                          openAndroidSystemSettings(
                            androidSettingsSectionForModule(
                              selectedFinding.module,
                            ),
                          )
                        }
                        className="inline-flex items-center justify-center gap-2 rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-2 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] cursor-pointer"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>{t("android.openSystemSettings")}</span>
                      </button>
                    )
                  )
                ) : (
                  (selectedFinding.requiresElevation ||
                    selectedFinding.status === "inconclusive") && (
                    <button
                      type="button"
                      disabled={runningAudit || !canRunAudit}
                      onClick={onOpenElevatedAudit}
                      className="inline-flex items-center justify-center gap-2 rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-2 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 cursor-pointer"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      <span>
                        {t(
                          isWindows
                            ? "privileged.winAuditButton"
                            : "privileged.auditButton",
                        )}
                      </span>
                    </button>
                  )
                )}
              </div>
            )}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
