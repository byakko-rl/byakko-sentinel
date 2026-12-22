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
  Card,
  EmptyState,
  SectionHeader,
  formatBytes,
} from "@/shared/ui/Primitives";
import { FindingCard } from "@/shared/ui/FindingCard";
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

  // Inspect state
  const [inspectedAudit, setInspectedAudit] = useState<AuditRun | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyAuditId, setBusyAuditId] = useState<string | null>(null);

  // Compare state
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
      if (!destination) {
        return;
      }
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
      if (inspectedAudit?.id === auditId) {
        setInspectedAudit(null);
      }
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
    <div className="space-y-6">
      <SectionHeader
        title={t("reports.title")}
        subtitle={t("reports.subtitle")}
      />

      {/* Summary Counters */}
      {storageStats && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Card className="p-5 flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">
              {t("reports.storedAudits")}
            </span>
            <span className="text-2xl font-semibold text-[#E6EDF3] tabular-nums">
              {storageStats.auditRunsCount}
            </span>
          </Card>
          <Card className="p-5 flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">
              {t("reports.exportedReports")}
            </span>
            <span className="text-2xl font-semibold text-[#E6EDF3] tabular-nums">
              {storageStats.exportedReportsCount}
            </span>
          </Card>
        </div>
      )}

      {/* Feedback Banners */}
      {errorMsg && (
        <Card className="border-[#EF4444]/30 bg-[#1D1214] p-4 text-xs text-[#F87171]">
          {t("common.errorPrefix")}: {errorMsg}
        </Card>
      )}
      {exportNotice && (
        <Card className="border-[#10B981]/30 bg-[#0F1E18] p-4 text-xs text-[#34D399] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <Check className="h-4 w-4 shrink-0" />
            <span className="break-all font-mono">{exportNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setExportNotice(null)}
            className="text-[#94A3B8] hover:text-white cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </Card>
      )}

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[#1F2D3D] pb-3">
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

      {loading ? (
        <div className="py-12 text-center text-xs text-[#94A3B8]">
          {t("common.loading")}
        </div>
      ) : (
        <>
          {/* TAB 1: AUDIT HISTORY */}
          {tab === "history" && (
            <div className="space-y-4">
              {history.length === 0 ? (
                <EmptyState
                  icon={<FileText className="h-5 w-5" />}
                  title={t("reports.emptyTitle")}
                  description={t("reports.emptyDescription")}
                />
              ) : (
                <div className="space-y-3">
                  {history.map((item) => {
                    const isBusy = busyAuditId === item.id;
                    const isDeleting = confirmDeleteId === item.id;
                    const critHigh = item.criticalCount + item.highCount;
                    const medLow = item.mediumCount + item.lowCount;

                    return (
                      <Card key={item.id} className="p-4">
                        <div className="flex flex-wrap items-center justify-between gap-4">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`text-lg font-semibold font-mono tabular-nums ${scoreColorClass(
                                  item.score,
                                )}`}
                              >
                                {item.score !== null ? `${item.score}/100` : "—"}
                              </span>
                              <Badge tone="info">
                                {item.coveragePercent}%
                              </Badge>
                              <span className="text-xs font-medium text-[#E6EDF3]">
                                {formatTimestamp(item.completedAt, locale)}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[#64748B]">
                              <span>{item.hostname}</span>
                              <span>·</span>
                              <span>{item.osName}</span>
                              <span>·</span>
                              <span>{formatDuration(item.durationMs)}</span>
                            </div>
                            <div className="flex flex-wrap items-center gap-2 pt-1">
                              <Badge tone={critHigh > 0 ? "danger" : "neutral"}>
                                Crit/High: {critHigh}
                              </Badge>
                              <Badge tone={medLow > 0 ? "warning" : "neutral"}>
                                Med/Low: {medLow}
                              </Badge>
                              <Badge tone="success">
                                Pass: {item.passedCount}
                              </Badge>
                              {item.inconclusiveCount > 0 && (
                                <Badge tone="accent">
                                  Inc: {item.inconclusiveCount}
                                </Badge>
                              )}
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2 shrink-0">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleInspect(item.id)}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2B3E54] bg-[#17212E] px-3 py-1.5 text-xs font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] disabled:opacity-45 cursor-pointer"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              <span>{t("reports.inspect")}</span>
                            </button>

                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExport(item, "json")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-[#223143] bg-[#0E141B] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#3B82F6]/50 hover:text-white disabled:opacity-45 cursor-pointer"
                            >
                              <FileJson className="h-3.5 w-3.5 text-[#60A5FA]" />
                              <span>{t("reports.exportJson")}</span>
                            </button>

                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleExport(item, "html")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-[#223143] bg-[#0E141B] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#3B82F6]/50 hover:text-white disabled:opacity-45 cursor-pointer"
                            >
                              <FileCode2 className="h-3.5 w-3.5 text-[#34D399]" />
                              <span>{t("reports.exportHtml")}</span>
                            </button>

                            {isDeleting ? (
                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleDelete(item.id)}
                                  className="rounded-lg bg-[#DC2626] px-2.5 py-1.5 text-xs font-medium text-white hover:bg-[#B91C1C] cursor-pointer"
                                >
                                  {t("reports.confirmDelete")}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="rounded-lg border border-[#2B3E54] bg-[#121A24] px-2.5 py-1.5 text-xs text-[#94A3B8] hover:text-white cursor-pointer"
                                >
                                  {t("reports.cancel")}
                                </button>
                              </div>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmDeleteId(item.id)}
                                aria-label={t("reports.delete")}
                                className="rounded-lg border border-[#223143] bg-[#0E141B] p-1.5 text-[#64748B] hover:border-[#EF4444]/40 hover:text-[#F87171] disabled:opacity-45 cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </div>
                      </Card>
                    );
                  })}
                </div>
              )}

              {/* Historical Audit Inspector Drawer/Panel */}
              {inspectedAudit && (
                <Card className="p-6 border-[#2B3E54] bg-[#101823] space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1F2D3D] pb-4">
                    <div>
                      <div className="text-xs font-semibold uppercase tracking-wider text-[#60A5FA]">
                        {t("reports.inspectingAudit")}
                      </div>
                      <h3 className="mt-1 text-base font-semibold text-[#E6EDF3]">
                        {formatTimestamp(inspectedAudit.completedAt, locale)} ·{" "}
                        {inspectedAudit.systemInfo.hostname}
                      </h3>
                      <div className="mt-1 text-xs font-mono text-[#94A3B8]">
                        Score:{" "}
                        {inspectedAudit.score.score !== null
                          ? `${inspectedAudit.score.score}/100`
                          : "N/A"}{" "}
                        · Coverage: {inspectedAudit.score.coveragePercent}% ·
                        ID: {inspectedAudit.id}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setInspectedAudit(null)}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#2B3E54] bg-[#17212E] px-3 py-1.5 text-xs text-[#CBD5E1] hover:text-white cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                      <span>{t("reports.closeInspect")}</span>
                    </button>
                  </div>

                  <div className="space-y-3">
                    {sortFindingsByPriority(
                      inspectedAudit.modules.flatMap((m) => m.findings),
                    ).map((f) => (
                      <FindingCard
                        key={f.id}
                        finding={f}
                        defaultExpanded={autoExpandEvidence}
                      />
                    ))}
                  </div>
                </Card>
              )}
            </div>
          )}

          {/* TAB 2: COMPARE AUDITS */}
          {tab === "compare" && (
            <div className="space-y-5">
              {history.length < 2 ? (
                <EmptyState
                  icon={<GitCompare className="h-5 w-5" />}
                  title={t("reports.tabCompare")}
                  description={t("reports.compareNeedTwo")}
                />
              ) : (
                <>
                  <Card className="p-5">
                    <div className="grid grid-cols-1 gap-4 md:grid-cols-12 items-end">
                      <div className="md:col-span-5">
                        <label
                          htmlFor="base-audit-select"
                          className="block text-xs font-medium text-[#94A3B8] mb-1.5"
                        >
                          {t("reports.baseAuditLabel")}
                        </label>
                        <select
                          id="base-audit-select"
                          value={baseId}
                          onChange={(e) => setBaseId(e.target.value)}
                          className="w-full rounded-lg border border-[#223143] bg-[#0E141B] px-3 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
                        >
                          {history.map((h) => (
                            <option key={h.id} value={h.id}>
                              {formatTimestamp(h.completedAt, locale)} —{" "}
                              {h.score !== null ? `${h.score}/100` : "N/A"} (
                              {h.hostname})
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="md:col-span-5">
                        <label
                          htmlFor="target-audit-select"
                          className="block text-xs font-medium text-[#94A3B8] mb-1.5"
                        >
                          {t("reports.targetAuditLabel")}
                        </label>
                        <select
                          id="target-audit-select"
                          value={targetId}
                          onChange={(e) => setTargetId(e.target.value)}
                          className="w-full rounded-lg border border-[#223143] bg-[#0E141B] px-3 py-2 text-xs text-[#E6EDF3] outline-none focus:border-[#3B82F6]"
                        >
                          {history.map((h) => (
                            <option key={h.id} value={h.id}>
                              {formatTimestamp(h.completedAt, locale)} —{" "}
                              {h.score !== null ? `${h.score}/100` : "N/A"} (
                              {h.hostname})
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="md:col-span-2">
                        <button
                          type="button"
                          disabled={
                            comparing ||
                            !baseId ||
                            !targetId ||
                            baseId === targetId
                          }
                          onClick={() => void handleCompare()}
                          className="w-full rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
                        >
                          {comparing
                            ? t("reports.comparing")
                            : t("reports.compareButton")}
                        </button>
                      </div>
                    </div>
                  </Card>

                  {comparison && (
                    <div className="space-y-5">
                      {/* Delta Summary */}
                      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
                        <DeltaCard
                          label={t("reports.scoreDelta")}
                          value={
                            comparison.scoreDelta !== null
                              ? `${comparison.scoreDelta > 0 ? "+" : ""}${comparison.scoreDelta}`
                              : "—"
                          }
                          tone={
                            comparison.scoreDelta === null ||
                            comparison.scoreDelta === 0
                              ? "text-[#E6EDF3]"
                              : comparison.scoreDelta > 0
                                ? "text-[#34D399]"
                                : "text-[#F87171]"
                          }
                        />
                        <DeltaCard
                          label={t("reports.coverageDelta")}
                          value={`${comparison.coverageDelta > 0 ? "+" : ""}${comparison.coverageDelta}%`}
                          tone="text-[#60A5FA]"
                        />
                        <DeltaCard
                          label={t("reports.newFindings")}
                          value={String(comparison.newFindings.length)}
                          tone={
                            comparison.newFindings.length > 0
                              ? "text-[#FBBF24]"
                              : "text-[#E6EDF3]"
                          }
                        />
                        <DeltaCard
                          label={t("reports.resolvedFindings")}
                          value={String(comparison.resolvedFindings.length)}
                          tone={
                            comparison.resolvedFindings.length > 0
                              ? "text-[#34D399]"
                              : "text-[#E6EDF3]"
                          }
                        />
                        <DeltaCard
                          label={t("reports.persistingFindings")}
                          value={String(comparison.persistingFindings.length)}
                          tone="text-[#94A3B8]"
                        />
                      </div>

                      {/* New Findings */}
                      <div className="space-y-2.5">
                        <h3 className="text-sm font-semibold text-[#E6EDF3]">
                          {t("reports.newFindings")} (
                          {comparison.newFindings.length})
                        </h3>
                        {comparison.newFindings.length === 0 ? (
                          <Card className="p-4 text-xs text-[#94A3B8]">
                            {t("reports.noNewFindings")}
                          </Card>
                        ) : (
                          sortFindingsByPriority(comparison.newFindings).map(
                            (f) => (
                              <FindingCard
                                key={f.id}
                                finding={f}
                                defaultExpanded={autoExpandEvidence}
                              />
                            ),
                          )
                        )}
                      </div>

                      {/* Resolved Findings */}
                      <div className="space-y-2.5">
                        <h3 className="text-sm font-semibold text-[#34D399]">
                          {t("reports.resolvedFindings")} (
                          {comparison.resolvedFindings.length})
                        </h3>
                        {comparison.resolvedFindings.length === 0 ? (
                          <Card className="p-4 text-xs text-[#94A3B8]">
                            {t("reports.noResolvedFindings")}
                          </Card>
                        ) : (
                          sortFindingsByPriority(
                            comparison.resolvedFindings,
                          ).map((f) => (
                            <FindingCard
                              key={f.id}
                              finding={f}
                              defaultExpanded={autoExpandEvidence}
                            />
                          ))
                        )}
                      </div>

                      {/* Persisting Findings (collapsible) */}
                      {comparison.persistingFindings.length > 0 && (
                        <div className="space-y-2.5">
                          <button
                            type="button"
                            onClick={() => setShowPersisting((p) => !p)}
                            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF3] cursor-pointer"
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

                          {showPersisting &&
                            sortFindingsByPriority(
                              comparison.persistingFindings,
                            ).map((f) => (
                              <FindingCard
                                key={f.id}
                                finding={f}
                                defaultExpanded={autoExpandEvidence}
                                compact
                              />
                            ))}
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {/* TAB 3: EXPORT LOG */}
          {tab === "exports" && (
            <div className="space-y-3">
              {exportsLog.length === 0 ? (
                <EmptyState
                  icon={<Download className="h-5 w-5" />}
                  title={t("reports.emptyExportsTitle")}
                  description={t("reports.emptyExportsDescription")}
                />
              ) : (
                exportsLog.map((rec) => (
                  <Card key={rec.id} className="p-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2">
                          <Badge
                            tone={rec.format === "html" ? "success" : "info"}
                          >
                            {rec.format.toUpperCase()}
                          </Badge>
                          <span className="text-xs text-[#E6EDF3]">
                            {formatTimestamp(rec.exportedAt, locale)}
                          </span>
                          <span className="font-mono text-xs text-[#64748B]">
                            {formatBytes(rec.sizeBytes)}
                          </span>
                        </div>
                        <div className="break-all font-mono text-[11px] text-[#94A3B8]">
                          {rec.filePath}
                        </div>
                      </div>
                      <span className="font-mono text-[11px] text-[#64748B]">
                        Audit: {rec.auditId.slice(0, 8)}
                      </span>
                    </div>
                  </Card>
                ))
              )}
            </div>
          )}
        </>
      )}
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
      className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors cursor-pointer ${
        active
          ? "bg-[#172333] text-[#E6EDF3] border border-[#2B3E54]"
          : "text-[#94A3B8] border border-transparent hover:bg-[#121A24] hover:text-[#E6EDF3]"
      }`}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}

function DeltaCard({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: string;
}) {
  return (
    <Card className="p-4">
      <div className="text-[11px] font-medium text-[#94A3B8]">{label}</div>
      <div className={`mt-2 text-2xl font-semibold tabular-nums ${tone}`}>
        {value}
      </div>
    </Card>
  );
}
