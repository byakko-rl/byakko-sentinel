import { useCallback, useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  FileCode2,
  FileJson,
  FileText,
  GitCompare,
  History,
  Trash2,
  X,
} from "lucide-react";
import {
  compareAudits,
  deleteAudit,
  exportAuditReport,
  getAuditById,
  listAuditHistory,
  listReportExports,
  pickReportSavePath,
} from "@/shared/api/sentinelApi";
import { useI18n } from "@/shared/i18n";
import type {
  AuditComparison,
  AuditRun,
  AuditSummary,
  ReportExportRecord,
  ReportFormat,
  StorageStats,
} from "@/shared/types";
import {
  Badge,
  EmptyState,
  SectionHeader,
  formatBytes,
} from "@/shared/ui/Primitives";
import { FindingCard } from "@/shared/ui/FindingCard";
import { DarkSelect } from "@/shared/ui/Controls";
import {
  formatDuration,
  formatTimestamp,
  scoreColorClass,
  sortFindingsByPriority,
} from "@/shared/ui/auditHelpers";

type ReportsTab = "history" | "compare" | "exports";

interface ReportsPageProps {
  storageStats: StorageStats | null;
  canUseDesktopRuntime: boolean;
  autoExpandEvidence: boolean;
  onDataMutated: () => Promise<void>;
}

function formatErr(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

export function ReportsPage({
  storageStats,
  canUseDesktopRuntime,
  autoExpandEvidence,
  onDataMutated,
}: ReportsPageProps) {
  const { t, locale } = useI18n();
  const [tab, setTab] = useState<ReportsTab>("history");
  const [history, setHistory] = useState<AuditSummary[]>([]);
  const [exportsLog, setExportsLog] = useState<ReportExportRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const [inspectedAudit, setInspectedAudit] = useState<AuditRun | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyAuditId, setBusyAuditId] = useState<string | null>(null);

  const [baseId, setBaseId] = useState<string>("");
  const [targetId, setTargetId] = useState<string>("");
  const [comparison, setComparison] = useState<AuditComparison | null>(null);
  const [comparing, setComparing] = useState(false);
  const [showPersisting, setShowPersisting] = useState(false);

  const loadReportsData = useCallback(async () => {
    if (!canUseDesktopRuntime) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const [audits, exports] = await Promise.all([
        listAuditHistory(100),
        listReportExports(100),
      ]);
      setHistory(audits);
      setExportsLog(exports);
      if (audits.length >= 2) {
        const newest = audits[0];
        const previous = audits[1];
        setTargetId((curr) =>
          curr && audits.some((a) => a.id === curr)
            ? curr
            : (newest?.id ?? ""),
        );
        setBaseId((curr) =>
          curr && audits.some((a) => a.id === curr)
            ? curr
            : (previous?.id ?? ""),
        );
      }
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setLoading(false);
    }
  }, [canUseDesktopRuntime]);

  useEffect(() => {
    void loadReportsData();
  }, [loadReportsData, storageStats?.auditRunsCount]);

  async function handleInspect(auditId: string) {
    setErrorMsg(null);
    setBusyAuditId(auditId);
    try {
      const full = await getAuditById(auditId);
      setInspectedAudit(full);
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyAuditId(null);
    }
  }

  async function handleExport(audit: AuditSummary, format: ReportFormat) {
    setErrorMsg(null);
    setExportNotice(null);
    setBusyAuditId(audit.id);
    try {
      const safeStamp = audit.completedAt
        .replace(/[:.]/g, "-")
        .slice(0, 19);
      const defaultName = `byakko-sentinel-${audit.hostname}-${safeStamp}.${format}`;
      const destination = await pickReportSavePath(defaultName, format);
      if (!destination) return;
      const record = await exportAuditReport(audit.id, format, destination);
      setExportNotice(
        `${t("reports.exportSuccess")} ${record.filePath} (${formatBytes(record.sizeBytes)})`,
      );
      await loadReportsData();
      await onDataMutated();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyAuditId(null);
    }
  }

  async function handleDelete(auditId: string) {
    setErrorMsg(null);
    setBusyAuditId(auditId);
    try {
      await deleteAudit(auditId);
      setConfirmDeleteId(null);
      if (inspectedAudit?.id === auditId) setInspectedAudit(null);
      if (
        comparison &&
        (comparison.baseAuditId === auditId ||
          comparison.targetAuditId === auditId)
      ) {
        setComparison(null);
      }
      await loadReportsData();
      await onDataMutated();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyAuditId(null);
    }
  }

  async function handleCompare() {
    if (!baseId || !targetId) return;
    setComparing(true);
    setErrorMsg(null);
    try {
      const result = await compareAudits(baseId, targetId);
      setComparison(result);
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setComparing(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col min-h-0">
      <SectionHeader
        title={t("reports.title")}
        subtitle={t("reports.subtitle")}
        action={
          storageStats && (
            <div className="flex items-center gap-4 font-mono text-xs text-[var(--byakko-text-secondary)]">
              <span>
                {t("reports.storedAudits")}:{" "}
                <strong className="text-[var(--byakko-text-primary)]">
                  {storageStats.auditRunsCount}
                </strong>
              </span>
              <span>
                {t("reports.exportedReports")}:{" "}
                <strong className="text-[var(--byakko-text-primary)]">
                  {storageStats.exportedReportsCount}
                </strong>
              </span>
            </div>
          )
        }
      />

      {/* Tabs Bar */}
      <div className="flex flex-wrap items-center gap-1 border-b border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-5 shrink-0">
        <TabButton
          active={tab === "history"}
          onClick={() => setTab("history")}
          icon={<History className="h-3.5 w-3.5" />}
          label={`${t("reports.tabHistory")} (${history.length})`}
        />
        <TabButton
          active={tab === "compare"}
          onClick={() => setTab("compare")}
          icon={<GitCompare className="h-3.5 w-3.5" />}
          label={t("reports.tabCompare")}
        />
        <TabButton
          active={tab === "exports"}
          onClick={() => setTab("exports")}
          icon={<Download className="h-3.5 w-3.5" />}
          label={`${t("reports.tabExports")} (${exportsLog.length})`}
        />
      </div>

      {/* Feedback Notices */}
      {errorMsg && (
        <div className="border-b border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-5 py-2.5 text-xs text-[var(--byakko-error)] shrink-0">
          {t("common.errorPrefix")}: {errorMsg}
        </div>
      )}
      {exportNotice && (
        <div className="flex items-center justify-between gap-3 border-b border-[var(--byakko-success-border)] bg-[var(--byakko-success-soft)] px-5 py-2.5 text-xs text-[var(--byakko-success)] shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <Check className="h-4 w-4 shrink-0" />
            <span className="break-all font-mono">{exportNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setExportNotice(null)}
            className="text-[var(--byakko-text-muted)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 overflow-y-auto">
        {loading ? (
          <div className="py-12 text-center text-xs text-[var(--byakko-text-muted)]">
            {t("common.loading")}
          </div>
        ) : (
          <>
            {/* TAB 1: AUDIT HISTORY */}
            {tab === "history" && (
              <div>
                {history.length === 0 ? (
                  <div className="p-6">
                    <EmptyState
                      icon={<FileText className="h-5 w-5" />}
                      title={t("reports.emptyTitle")}
                      description={t("reports.emptyDescription")}
                    />
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--byakko-border)]">
                    {history.map((item) => {
                      const isBusy = busyAuditId === item.id;
                      const isConfirming = confirmDeleteId === item.id;
                      return (
                        <div
                          key={item.id}
                          className={`flex flex-wrap items-center justify-between gap-3 px-5 py-3 transition-colors ${
                            inspectedAudit?.id === item.id
                              ? "bg-[var(--byakko-accent-soft)] shadow-[inset_2px_0_0_var(--byakko-accent)]"
                              : "hover:bg-[var(--byakko-surface-hover)]"
                          }`}
                        >
                          <div className="flex flex-wrap items-center gap-4 min-w-0">
                            <span
                              className={`w-12 font-mono text-base font-semibold tabular-nums ${scoreColorClass(
                                item.score,
                              )}`}
                            >
                              {item.score ?? "—"}
                            </span>
                            <div className="min-w-0">
                              <div className="font-mono text-xs font-medium text-[var(--byakko-text-primary)]">
                                {formatTimestamp(item.completedAt, locale)}
                              </div>
                              <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[var(--byakko-text-muted)]">
                                <span>{item.hostname}</span>
                                <span>·</span>
                                <span>
                                  {t("dashboard.coverage")}:{" "}
                                  {item.coveragePercent}%
                                </span>
                                <span>·</span>
                                <span>{formatDuration(item.durationMs)}</span>
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5">
                              {item.criticalCount + item.highCount > 0 && (
                                <Badge tone="danger">
                                  {item.criticalCount + item.highCount}{" "}
                                  {t("severity.critical")}
                                </Badge>
                              )}
                              {item.mediumCount + item.lowCount > 0 && (
                                <Badge tone="warning">
                                  {item.mediumCount + item.lowCount}{" "}
                                  {t("dashboard.warnings")}
                                </Badge>
                              )}
                              <Badge tone="success">
                                {item.passedCount} {t("findings.goodLabel")}
                              </Badge>
                            </div>
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleInspect(item.id)}
                              className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              <span>{t("reports.inspect")}</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExport(item, "json")}
                              className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-1 text-[11.5px] font-medium text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] disabled:opacity-45 cursor-pointer"
                            >
                              <FileJson className="h-3.5 w-3.5" />
                              <span>{t("reports.exportJson")}</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExport(item, "html")}
                              className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2 py-1 text-[11.5px] font-medium text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] disabled:opacity-45 cursor-pointer"
                            >
                              <FileCode2 className="h-3.5 w-3.5" />
                              <span>{t("reports.exportHtml")}</span>
                            </button>
                            {isConfirming ? (
                              <>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleDelete(item.id)}
                                  className="rounded-[4px] border border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-2 py-1 text-[11.5px] font-semibold text-[var(--byakko-error)] cursor-pointer"
                                >
                                  {t("reports.confirmDelete")}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="rounded-[4px] border border-[var(--byakko-border)] px-2 py-1 text-[11.5px] text-[var(--byakko-text-secondary)] cursor-pointer"
                                >
                                  {t("reports.cancel")}
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmDeleteId(item.id)}
                                aria-label={t("reports.delete")}
                                className="rounded-[4px] border border-transparent p-1.5 text-[var(--byakko-text-muted)] hover:border-[var(--byakko-error-border)] hover:bg-[var(--byakko-error-soft)] hover:text-[var(--byakko-error)] cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* Historical Audit Snapshot Drawer */}
                {inspectedAudit && (
                  <div className="border-t-2 border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--byakko-border)] pb-3">
                      <div>
                        <div className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                          {t("reports.inspectingAudit")}
                        </div>
                        <div className="mt-0.5 font-mono text-xs text-[var(--byakko-text-primary)]">
                          {formatTimestamp(inspectedAudit.completedAt, locale)} ·{" "}
                          {inspectedAudit.systemInfo.hostname} ·{" "}
                          {inspectedAudit.score.score ?? "—"}/100 (
                          {inspectedAudit.score.coveragePercent}%)
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setInspectedAudit(null)}
                        className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1 text-xs text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                        <span>{t("reports.closeInspect")}</span>
                      </button>
                    </div>
                    <div className="space-y-2.5">
                      {sortFindingsByPriority(
                        inspectedAudit.modules.flatMap((m) => m.findings),
                      ).map((finding) => (
                        <FindingCard
                          key={finding.id}
                          finding={finding}
                          defaultExpanded={autoExpandEvidence}
                        />
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 2: COMPARE AUDITS */}
            {tab === "compare" && (
              <div className="p-5 space-y-5">
                {history.length < 2 ? (
                  <EmptyState
                    icon={<GitCompare className="h-5 w-5" />}
                    title={t("reports.tabCompare")}
                    description={t("reports.compareNeedTwo")}
                  />
                ) : (
                  <>
                    <div className="flex flex-wrap items-end gap-3 border-b border-[var(--byakko-border)] pb-4">
                      <div className="flex flex-col gap-1 min-w-[230px]">
                        <label className="text-[11px] font-medium text-[var(--byakko-text-muted)]">
                          {t("reports.baseAuditLabel")}
                        </label>
                        <DarkSelect
                          value={baseId}
                          onChange={setBaseId}
                          options={history.map((a) => ({
                            value: a.id,
                            label: `${formatTimestamp(a.completedAt, locale)} (${a.score ?? "—"}/100)`,
                          }))}
                        />
                      </div>

                      <div className="flex flex-col gap-1 min-w-[230px]">
                        <label className="text-[11px] font-medium text-[var(--byakko-text-muted)]">
                          {t("reports.targetAuditLabel")}
                        </label>
                        <DarkSelect
                          value={targetId}
                          onChange={setTargetId}
                          options={history.map((a) => ({
                            value: a.id,
                            label: `${formatTimestamp(a.completedAt, locale)} (${a.score ?? "—"}/100)`,
                          }))}
                        />
                      </div>

                      <button
                        type="button"
                        disabled={comparing || !baseId || !targetId}
                        onClick={() => void handleCompare()}
                        className="inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 cursor-pointer"
                      >
                        <GitCompare className="h-3.5 w-3.5" />
                        <span>
                          {comparing
                            ? t("reports.comparing")
                            : t("reports.compareButton")}
                        </span>
                      </button>
                    </div>

                    {comparison && (
                      <div className="space-y-5">
                        <div className="grid grid-cols-2 border border-[var(--byakko-border)] rounded-[5px] bg-[var(--byakko-bg)] overflow-hidden">
                          <div className="border-r border-[var(--byakko-border)] px-4 py-3">
                            <div className="text-[10.5px] uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                              {t("reports.scoreDelta")}
                            </div>
                            <div className="mt-1 font-mono text-lg font-semibold text-[var(--byakko-text-primary)]">
                              {comparison.scoreDelta !== null
                                ? `${comparison.scoreDelta > 0 ? "+" : ""}${comparison.scoreDelta}`
                                : "—"}{" "}
                              <span className="text-xs font-normal text-[var(--byakko-text-muted)]">
                                ({comparison.baseScore ?? "—"} →{" "}
                                {comparison.targetScore ?? "—"})
                              </span>
                            </div>
                          </div>
                          <div className="px-4 py-3">
                            <div className="text-[10.5px] uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                              {t("reports.coverageDelta")}
                            </div>
                            <div className="mt-1 font-mono text-lg font-semibold text-[var(--byakko-text-primary)]">
                              {comparison.coverageDelta > 0 ? "+" : ""}
                              {comparison.coverageDelta}%{" "}
                              <span className="text-xs font-normal text-[var(--byakko-text-muted)]">
                                ({comparison.baseCoverage}% →{" "}
                                {comparison.targetCoverage}%)
                              </span>
                            </div>
                          </div>
                        </div>

                        <div className="space-y-2.5">
                          <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[var(--byakko-error)]">
                            {t("reports.newFindings")} (
                            {comparison.newFindings.length})
                          </h3>
                          {comparison.newFindings.length === 0 ? (
                            <p className="text-xs text-[var(--byakko-text-muted)]">
                              {t("reports.noNewFindings")}
                            </p>
                          ) : (
                            comparison.newFindings.map((f) => (
                              <FindingCard
                                key={f.id}
                                finding={f}
                                defaultExpanded={autoExpandEvidence}
                              />
                            ))
                          )}
                        </div>

                        <div className="space-y-2.5">
                          <h3 className="text-xs font-semibold uppercase tracking-[0.05em] text-[var(--byakko-success)]">
                            {t("reports.resolvedFindings")} (
                            {comparison.resolvedFindings.length})
                          </h3>
                          {comparison.resolvedFindings.length === 0 ? (
                            <p className="text-xs text-[var(--byakko-text-muted)]">
                              {t("reports.noResolvedFindings")}
                            </p>
                          ) : (
                            comparison.resolvedFindings.map((f) => (
                              <FindingCard
                                key={f.id}
                                finding={f}
                                defaultExpanded={autoExpandEvidence}
                              />
                            ))
                          )}
                        </div>

                        {comparison.persistingFindings.length > 0 && (
                          <div className="border-t border-[var(--byakko-border)] pt-3">
                            <button
                              type="button"
                              onClick={() => setShowPersisting((p) => !p)}
                              className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                            >
                              {showPersisting ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                              <span>
                                {showPersisting
                                  ? t("reports.hidePersisting")
                                  : t("reports.showPersisting")}{" "}
                                ({comparison.persistingFindings.length})
                              </span>
                            </button>
                            {showPersisting && (
                              <div className="mt-3 space-y-2.5">
                                {comparison.persistingFindings.map((f) => (
                                  <FindingCard
                                    key={f.id}
                                    finding={f}
                                    defaultExpanded={autoExpandEvidence}
                                  />
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {/* TAB 3: EXPORTS LOG */}
            {tab === "exports" && (
              <div>
                {exportsLog.length === 0 ? (
                  <div className="p-6">
                    <EmptyState
                      icon={<Download className="h-5 w-5" />}
                      title={t("reports.emptyExportsTitle")}
                      description={t("reports.emptyExportsDescription")}
                    />
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--byakko-border)]">
                    {exportsLog.map((exp) => (
                      <div
                        key={exp.id}
                        className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <Badge tone="info">{exp.format.toUpperCase()}</Badge>
                          <span className="truncate font-mono text-[var(--byakko-text-primary)]">
                            {exp.filePath}
                          </span>
                        </div>
                        <div className="flex items-center gap-4 font-mono text-[11px] text-[var(--byakko-text-muted)]">
                          <span>{formatBytes(exp.sizeBytes)}</span>
                          <span>{formatTimestamp(exp.exportedAt, locale)}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-medium transition-colors cursor-pointer ${
        active
          ? "border-[var(--byakko-accent)] text-[var(--byakko-text-primary)] font-semibold"
          : "border-transparent text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
      }`}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}
