import { useCallback, useEffect, useRef, useState } from "react";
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
  Laptop,
  MonitorSmartphone,
  Share2,
  Smartphone,
  Trash2,
  Tv,
  Upload,
  X,
} from "lucide-react";
import {
  appendClientLog,
  compareAudits,
  deleteAudit,
  deleteImportedDeviceReport,
  exportAuditReport,
  exportDiagnosticsLog,
  getAndroidBridge,
  getAuditById,
  getDiagnosticsLog,
  getImportedDeviceReport,
  importDeviceReportJson,
  listAuditHistory,
  listImportedDeviceReports,
  listReportExports,
  pickDiagnosticsLogSavePath,
  pickReportSavePath,
  recordExternalReportExport,
  writeRenderedReportFile,
} from "@/shared/api/sentinelApi";
import { renderLocalizedReport } from "@/shared/reporting/localizedReportRenderer";
import { useBackHandler } from "@/shared/ui/backNavigation";
import { useI18n } from "@/shared/i18n";
import type {
  AuditComparison,
  AuditRun,
  AuditSummary,
  ImportedDeviceSummary,
  ReportExportRecord,
  ReportFormat,
  StorageStats,
  SupportedLocale,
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

type ReportsTab = "history" | "devices" | "compare" | "exports";

interface ReportsPageProps {
  storageStats: StorageStats | null;
  latestAudit?: AuditRun | null;
  canUseDesktopRuntime: boolean;
  autoExpandEvidence: boolean;
  osFamily?: string;
  onDataMutated: () => Promise<void>;
}

function devicePlatformMeta(osFamily: string, osName: string): {
  label: string;
  icon: "tv" | "mobile" | "desktop";
} {
  const fam = osFamily.toLowerCase();
  const name = osName.toLowerCase();
  if (fam === "android") {
    if (name.includes("tv")) {
      return { label: "Android TV", icon: "tv" };
    }
    return { label: "Android", icon: "mobile" };
  }
  if (fam === "windows") {
    return { label: "Windows", icon: "desktop" };
  }
  if (fam === "linux") {
    return { label: "Linux", icon: "desktop" };
  }
  return { label: osFamily || "OS", icon: "desktop" };
}

function formatErr(err: unknown): string {
  if (typeof err === "object" && err !== null && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

export function ReportsPage({
  storageStats,
  latestAudit = null,
  canUseDesktopRuntime,
  autoExpandEvidence,
  osFamily,
  onDataMutated,
}: ReportsPageProps) {
  const { t, locale } = useI18n();
  const isAndroid = osFamily === "android";
  const [tab, setTab] = useState<ReportsTab>("history");
  const [history, setHistory] = useState<AuditSummary[]>([]);
  const [exportsLog, setExportsLog] = useState<ReportExportRecord[]>([]);
  const [importedDevices, setImportedDevices] = useState<
    ImportedDeviceSummary[]
  >([]);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const [inspectedAudit, setInspectedAudit] = useState<AuditRun | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [confirmDeleteDeviceId, setConfirmDeleteDeviceId] = useState<
    string | null
  >(null);
  const [exportMenuId, setExportMenuId] = useState<string | null>(null);
  const [exportLocale, setExportLocale] = useState<SupportedLocale>(locale);
  const [busyAuditId, setBusyAuditId] = useState<string | null>(null);
  const [busyDeviceId, setBusyDeviceId] = useState<string | null>(null);
  const [importingDevice, setImportingDevice] = useState(false);
  const [logsBusy, setLogsBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setExportLocale(locale);
  }, [locale]);

  useBackHandler(Boolean(inspectedAudit), () => setInspectedAudit(null));
  useBackHandler(Boolean(exportMenuId || confirmDeleteId), () => {
    setExportMenuId(null);
    setConfirmDeleteId(null);
  });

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
      const [audits, exports, devices] = await Promise.all([
        listAuditHistory(100),
        listReportExports(100),
        listImportedDeviceReports(),
      ]);
      setHistory(audits);
      setExportsLog(exports);
      setImportedDevices(devices);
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
      const fullAudit = await getAuditById(audit.id);
      if (!fullAudit) {
        throw new Error(`Audit not found: ${audit.id}`);
      }
      const content = renderLocalizedReport(fullAudit, format, exportLocale);
      const safeStamp = audit.completedAt
        .replace(/[:.]/g, "-")
        .slice(0, 19);
      const safeHost = audit.hostname.replace(/[^a-zA-Z0-9._-]/g, "_");
      const defaultName = `byakko-sentinel-${safeHost}-${safeStamp}-${exportLocale}.${format}`;

      if (isAndroid) {
        const bridge = getAndroidBridge();
        const mimeType = format === "json" ? "application/json" : "text/html";
        if (bridge?.saveReportToDownloads) {
          const raw = bridge.saveReportToDownloads(defaultName, mimeType, content);
          const parsed = JSON.parse(raw) as { ok: boolean; path?: string; error?: string };
          if (!parsed.ok || !parsed.path) {
            throw new Error(parsed.error ?? "Failed to save report to Downloads");
          }
          const bytes = new TextEncoder().encode(content).length;
          await recordExternalReportExport(audit.id, format, parsed.path, bytes);
          setExportNotice(
            `${t("reports.exportSuccess")} ${parsed.path} (${formatBytes(bytes)})`,
          );
          setExportMenuId(null);
          await loadReportsData();
          await onDataMutated();
          return;
        }
        const record = await exportAuditReport(audit.id, format, "auto");
        setExportNotice(
          `${t("reports.exportSuccess")} ${record.filePath} (${formatBytes(record.sizeBytes)})`,
        );
        setExportMenuId(null);
        await loadReportsData();
        await onDataMutated();
        return;
      }

      const destination = await pickReportSavePath(defaultName, format);
      if (!destination) return;
      const record = await writeRenderedReportFile(
        audit.id,
        format,
        destination,
        content,
      );
      setExportNotice(
        `${t("reports.exportSuccess")} ${record.filePath} (${formatBytes(record.sizeBytes)})`,
      );
      setExportMenuId(null);
      await loadReportsData();
      await onDataMutated();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyAuditId(null);
    }
  }

  async function handleAndroidShare(audit: AuditSummary, format: ReportFormat) {
    setErrorMsg(null);
    setExportNotice(null);
    setBusyAuditId(audit.id);
    try {
      const bridge = getAndroidBridge();
      if (!bridge?.shareReport) {
        throw new Error("Android Share bridge is not available");
      }
      const fullAudit = await getAuditById(audit.id);
      if (!fullAudit) {
        throw new Error(`Audit not found: ${audit.id}`);
      }
      const content = renderLocalizedReport(fullAudit, format, exportLocale);
      const safeStamp = audit.completedAt.replace(/[:.]/g, "-").slice(0, 19);
      const safeHost = audit.hostname.replace(/[^a-zA-Z0-9._-]/g, "_");
      const fileName = `byakko-sentinel-${safeHost}-${safeStamp}-${exportLocale}.${format}`;
      const mimeType = format === "json" ? "application/json" : "text/html";
      const raw = bridge.shareReport(fileName, mimeType, content);
      const parsed = JSON.parse(raw) as { ok: boolean; error?: string };
      if (!parsed.ok) {
        throw new Error(parsed.error ?? "Failed to share report");
      }
      setExportMenuId(null);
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

  function buildDiagnosticsFileName(): string {
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    return `byakko-sentinel-logs-${stamp}.txt`;
  }

  async function handleExportDiagnostics() {
    if (!canUseDesktopRuntime) return;
    setErrorMsg(null);
    setExportNotice(null);
    setLogsBusy(true);
    try {
      const fileName = buildDiagnosticsFileName();
      if (isAndroid) {
        const bridge = getAndroidBridge();
        if (bridge?.saveReportToDownloads) {
          const content = await getDiagnosticsLog();
          const raw = bridge.saveReportToDownloads(fileName, "text/plain", content);
          const parsed = JSON.parse(raw) as { ok: boolean; path?: string; error?: string };
          if (!parsed.ok || !parsed.path) {
            throw new Error(parsed.error ?? "Failed to save diagnostic logs to Downloads");
          }
          const bytes = new TextEncoder().encode(content).length;
          setExportNotice(
            `${t("diagnostics.exportedNotice")}: ${parsed.path} (${formatBytes(bytes)})`,
          );
          return;
        }
        const savedPath = await exportDiagnosticsLog("auto");
        setExportNotice(`${t("diagnostics.exportedNotice")}: ${savedPath}`);
        return;
      }

      const destination = await pickDiagnosticsLogSavePath(fileName);
      if (!destination) return;
      const savedPath = await exportDiagnosticsLog(destination);
      setExportNotice(`${t("diagnostics.exportedNotice")}: ${savedPath}`);
    } catch (err) {
      const details = formatErr(err);
      void appendClientLog("ERROR", "reports", `Diagnostics export failed: ${details}`);
      setErrorMsg(`${t("diagnostics.exportError")}: ${details}`);
    } finally {
      setLogsBusy(false);
    }
  }

  async function handleShareDiagnostics() {
    if (!canUseDesktopRuntime) return;
    setErrorMsg(null);
    setExportNotice(null);
    setLogsBusy(true);
    try {
      const bridge = getAndroidBridge();
      if (!bridge?.shareReport) {
        throw new Error("Android Share bridge is not available");
      }
      const content = await getDiagnosticsLog();
      const fileName = buildDiagnosticsFileName();
      const raw = bridge.shareReport(fileName, "text/plain", content);
      const parsed = JSON.parse(raw) as { ok: boolean; error?: string };
      if (!parsed.ok) {
        throw new Error(parsed.error ?? "Failed to share diagnostic logs");
      }
      setExportNotice(t("diagnostics.sharedNotice"));
    } catch (err) {
      const details = formatErr(err);
      void appendClientLog("ERROR", "reports", `Diagnostics share failed: ${details}`);
      setErrorMsg(`${t("diagnostics.exportError")}: ${details}`);
    } finally {
      setLogsBusy(false);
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

  async function handleImportDeviceFile(
    e: React.ChangeEvent<HTMLInputElement>,
  ) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !canUseDesktopRuntime) return;
    setErrorMsg(null);
    setExportNotice(null);
    setImportingDevice(true);
    try {
      const rawJson = await file.text();
      const imported = await importDeviceReportJson(rawJson, file.name);
      setExportNotice(
        `${t("deviceCenter.importSuccess")}: ${imported.hostname} (${imported.osName})`,
      );
      await loadReportsData();
    } catch (err) {
      const msg = formatErr(err);
      void appendClientLog("WARN", "device-center", `Import failed: ${msg}`);
      setErrorMsg(msg);
    } finally {
      setImportingDevice(false);
    }
  }

  async function handleInspectDevice(reportId: string) {
    setErrorMsg(null);
    setBusyDeviceId(reportId);
    try {
      const full = await getImportedDeviceReport(reportId);
      setInspectedAudit(full);
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyDeviceId(null);
    }
  }

  async function handleDeleteDevice(reportId: string) {
    setErrorMsg(null);
    setBusyDeviceId(reportId);
    try {
      await deleteImportedDeviceReport(reportId);
      setConfirmDeleteDeviceId(null);
      await loadReportsData();
    } catch (err) {
      setErrorMsg(formatErr(err));
    } finally {
      setBusyDeviceId(null);
    }
  }

  const totalDevicesCount = (latestAudit ? 1 : 0) + importedDevices.length;
  const deviceScores: number[] = [];
  if (latestAudit?.score.score !== null && latestAudit?.score.score !== undefined) {
    deviceScores.push(latestAudit.score.score);
  }
  for (const d of importedDevices) {
    if (d.score !== null) deviceScores.push(d.score);
  }
  const averageDeviceScore =
    deviceScores.length > 0
      ? Math.round(
          deviceScores.reduce((acc, s) => acc + s, 0) / deviceScores.length,
        )
      : null;
  const totalDevicesCritHigh =
    (latestAudit
      ? latestAudit.score.criticalCount + latestAudit.score.highCount
      : 0) +
    importedDevices.reduce((acc, d) => acc + d.criticalCount + d.highCount, 0);

  return (
    <div className="flex flex-1 flex-col min-h-0">
      <SectionHeader
        title={t("reports.title")}
        subtitle={t("reports.subtitle")}
        action={
          <div className="flex flex-wrap items-center gap-2 sm:gap-3">
            {storageStats && (
              <div className="flex items-center gap-3 font-mono text-xs text-[var(--byakko-text-secondary)]">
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
            )}
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={logsBusy || !canUseDesktopRuntime}
                onClick={() => void handleExportDiagnostics()}
                className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
              >
                <FileText className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                <span>{t("diagnostics.exportButton")}</span>
              </button>
              {isAndroid && (
                <button
                  type="button"
                  disabled={logsBusy || !canUseDesktopRuntime}
                  onClick={() => void handleShareDiagnostics()}
                  className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-accent)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                >
                  <Share2 className="h-3.5 w-3.5" />
                  <span>{t("diagnostics.shareButton")}</span>
                </button>
              )}
            </div>
          </div>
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
          active={tab === "devices"}
          onClick={() => setTab("devices")}
          icon={<MonitorSmartphone className="h-3.5 w-3.5" />}
          label={`${t("deviceCenter.tabTitle")} (${totalDevicesCount})`}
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
                      const isExportOpen = exportMenuId === item.id;
                      return (
                        <div
                          key={item.id}
                          className={`flex flex-col gap-2.5 px-4 sm:px-5 py-3 transition-colors ${
                            inspectedAudit?.id === item.id
                              ? "bg-[var(--byakko-accent-soft)] shadow-[inset_2px_0_0_var(--byakko-accent)]"
                              : "hover:bg-[var(--byakko-surface-hover)]"
                          }`}
                        >
                          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                            <div className="flex flex-wrap items-center gap-3 sm:gap-4 min-w-0">
                              <span
                                className={`w-10 sm:w-12 font-mono text-base font-semibold tabular-nums ${scoreColorClass(
                                  item.score,
                                )}`}
                              >
                                {item.score ?? "—"}
                              </span>
                              <div className="min-w-0 flex-1">
                                <div className="font-mono text-xs font-medium text-[var(--byakko-text-primary)]">
                                  {formatTimestamp(item.completedAt, locale)}
                                </div>
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-[var(--byakko-text-muted)]">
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
                              <div className="flex flex-wrap items-center gap-1.5">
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

                            {/* Compact 3-button row that always fits cleanly on narrow mobile screens */}
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleInspect(item.id)}
                                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                              >
                                <Eye className="h-3.5 w-3.5" />
                                <span>{t("reports.inspect")}</span>
                              </button>

                              <button
                                type="button"
                                disabled={isBusy}
                                aria-expanded={isExportOpen}
                                onClick={() => {
                                  setConfirmDeleteId(null);
                                  setExportMenuId((prev) =>
                                    prev === item.id ? null : item.id,
                                  );
                                }}
                                className={`inline-flex items-center gap-1 rounded-[4px] border px-2.5 py-1.5 text-[11.5px] font-medium transition-colors disabled:opacity-45 cursor-pointer ${
                                  isExportOpen
                                    ? "border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)]"
                                    : "border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)]"
                                }`}
                              >
                                <Download className="h-3.5 w-3.5" />
                                <span>{t("reports.exportMenu")}</span>
                                <ChevronDown
                                  className={`h-3 w-3 transition-transform ${
                                    isExportOpen ? "rotate-180" : ""
                                  }`}
                                />
                              </button>

                              <button
                                type="button"
                                disabled={isBusy}
                                aria-expanded={isConfirming}
                                aria-label={t("reports.delete")}
                                onClick={() => {
                                  setExportMenuId(null);
                                  setConfirmDeleteId((prev) =>
                                    prev === item.id ? null : item.id,
                                  );
                                }}
                                className={`rounded-[4px] border p-1.5 transition-colors cursor-pointer ${
                                  isConfirming
                                    ? "border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] text-[var(--byakko-error)]"
                                    : "border-transparent text-[var(--byakko-text-muted)] hover:border-[var(--byakko-error-border)] hover:bg-[var(--byakko-error-soft)] hover:text-[var(--byakko-error)]"
                                }`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>

                          {/* Nested Export Panel (Language selector + JSON / HTML + Android Share) */}
                          {isExportOpen && (
                            <div className="flex flex-col gap-2.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-3">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="text-[11.5px] font-medium text-[var(--byakko-text-secondary)]">
                                  {t("reports.exportLanguageLabel")}
                                </span>
                                <div
                                  role="group"
                                  aria-label={t("reports.exportLanguageLabel")}
                                  className="inline-flex overflow-hidden rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)]"
                                >
                                  {(["ru", "en"] as SupportedLocale[]).map(
                                    (lang, i) => (
                                      <button
                                        key={lang}
                                        type="button"
                                        onClick={() => setExportLocale(lang)}
                                        className={`px-2.5 py-1 text-[11px] font-semibold uppercase cursor-pointer transition-colors ${
                                          i > 0
                                            ? "border-l border-[var(--byakko-border)]"
                                            : ""
                                        } ${
                                          exportLocale === lang
                                            ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)]"
                                            : "text-[var(--byakko-text-secondary)] hover:text-[var(--byakko-text-primary)]"
                                        }`}
                                      >
                                        {lang}
                                      </button>
                                    ),
                                  )}
                                </div>
                              </div>

                              <div className="flex flex-wrap items-center gap-2">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleExport(item, "html")}
                                  className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                                >
                                  <FileCode2 className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                                  <span>{t("reports.saveHtml")}</span>
                                </button>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleExport(item, "json")}
                                  className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                                >
                                  <FileJson className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
                                  <span>{t("reports.saveJson")}</span>
                                </button>
                                {isAndroid && (
                                  <>
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() =>
                                        void handleAndroidShare(item, "html")
                                      }
                                      className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-accent)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                                    >
                                      <Share2 className="h-3.5 w-3.5" />
                                      <span>{t("reports.shareHtml")}</span>
                                    </button>
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() =>
                                        void handleAndroidShare(item, "json")
                                      }
                                      className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-accent)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                                    >
                                      <Share2 className="h-3.5 w-3.5" />
                                      <span>{t("reports.shareJson")}</span>
                                    </button>
                                  </>
                                )}
                              </div>
                            </div>
                          )}

                          {/* Nested Delete Confirmation Bar (never overflows horizontally) */}
                          {isConfirming && (
                            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-3 py-2 text-xs">
                              <span className="font-medium text-[var(--byakko-error)]">
                                {t("reports.deleteConfirmPrompt")}
                              </span>
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleDelete(item.id)}
                                  className="rounded-[4px] bg-[var(--byakko-error)] px-3 py-1 text-[11.5px] font-semibold text-white cursor-pointer"
                                >
                                  {t("reports.confirmDelete")}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-3 py-1 text-[11.5px] font-medium text-[var(--byakko-text-primary)] cursor-pointer"
                                >
                                  {t("reports.cancel")}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* TAB 2: OFFLINE DEVICE CENTER */}
            {tab === "devices" && (
              <div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => void handleImportDeviceFile(e)}
                />

                {/* Top Action & Privacy Bar */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-5 py-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--byakko-text-primary)]">
                      {t("deviceCenter.headerTitle")}
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-[var(--byakko-text-secondary)]">
                      {t("deviceCenter.headerSubtitle")}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={importingDevice || !canUseDesktopRuntime}
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 cursor-pointer"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    <span>
                      {importingDevice
                        ? t("deviceCenter.importing")
                        : t("deviceCenter.importButton")}
                    </span>
                  </button>
                </div>

                {/* Multi-Device Summary Ribbon */}
                <div className="grid grid-cols-1 sm:grid-cols-3 border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)]">
                  <div className="border-b sm:border-b-0 sm:border-r border-[var(--byakko-border)] px-5 py-3">
                    <div className="text-[10.5px] uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                      {t("deviceCenter.devicesTracked")}
                    </div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[var(--byakko-text-primary)]">
                      {totalDevicesCount}
                    </div>
                  </div>
                  <div className="border-b sm:border-b-0 sm:border-r border-[var(--byakko-border)] px-5 py-3">
                    <div className="text-[10.5px] uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                      {t("deviceCenter.averageScore")}
                    </div>
                    <div
                      className={`mt-1 font-mono text-lg font-semibold tabular-nums ${scoreColorClass(
                        averageDeviceScore,
                      )}`}
                    >
                      {averageDeviceScore !== null
                        ? `${averageDeviceScore}/100`
                        : "—"}
                    </div>
                  </div>
                  <div className="px-5 py-3">
                    <div className="text-[10.5px] uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                      {t("deviceCenter.totalPriorityIssues")}
                    </div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-[var(--byakko-error)]">
                      {totalDevicesCritHigh}
                    </div>
                  </div>
                </div>

                {totalDevicesCount === 0 ? (
                  <div className="p-6">
                    <EmptyState
                      icon={<MonitorSmartphone className="h-5 w-5" />}
                      title={t("deviceCenter.emptyTitle")}
                      description={t("deviceCenter.emptyDescription")}
                    />
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--byakko-border)]">
                    {/* Local Host Row */}
                    {latestAudit && (() => {
                      const meta = devicePlatformMeta(
                        latestAudit.systemInfo.osFamily,
                        latestAudit.systemInfo.osName,
                      );
                      return (
                        <div
                          className={`flex flex-col gap-2.5 px-4 sm:px-5 py-3.5 transition-colors ${
                            inspectedAudit?.id === latestAudit.id
                              ? "bg-[var(--byakko-accent-soft)] shadow-[inset_2px_0_0_var(--byakko-accent)]"
                              : "hover:bg-[var(--byakko-surface-hover)]"
                          }`}
                        >
                          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                            <div className="flex flex-wrap items-center gap-3 sm:gap-4 min-w-0">
                              <span
                                className={`w-10 sm:w-12 font-mono text-base font-semibold tabular-nums ${scoreColorClass(
                                  latestAudit.score.score,
                                )}`}
                              >
                                {latestAudit.score.score ?? "—"}
                              </span>
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  {meta.icon === "tv" ? (
                                    <Tv className="h-3.5 w-3.5 text-[var(--byakko-accent)] shrink-0" />
                                  ) : meta.icon === "mobile" ? (
                                    <Smartphone className="h-3.5 w-3.5 text-[var(--byakko-accent)] shrink-0" />
                                  ) : (
                                    <Laptop className="h-3.5 w-3.5 text-[var(--byakko-accent)] shrink-0" />
                                  )}
                                  <span className="font-mono text-xs font-semibold text-[var(--byakko-text-primary)]">
                                    {latestAudit.systemInfo.hostname}
                                  </span>
                                  <Badge tone="info">
                                    {t("deviceCenter.thisDeviceBadge")}
                                  </Badge>
                                  <Badge tone="neutral">{meta.label}</Badge>
                                </div>
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-[var(--byakko-text-muted)]">
                                  <span>{latestAudit.systemInfo.osName}</span>
                                  <span>·</span>
                                  <span>{latestAudit.systemInfo.architecture}</span>
                                  <span>·</span>
                                  <span>
                                    {formatTimestamp(
                                      latestAudit.completedAt,
                                      locale,
                                    )}
                                  </span>
                                </div>
                              </div>
                              <div className="flex flex-wrap items-center gap-1.5">
                                {latestAudit.score.criticalCount +
                                  latestAudit.score.highCount >
                                  0 && (
                                  <Badge tone="danger">
                                    {latestAudit.score.criticalCount +
                                      latestAudit.score.highCount}{" "}
                                    {t("severity.critical")}
                                  </Badge>
                                )}
                                {latestAudit.score.mediumCount +
                                  latestAudit.score.lowCount >
                                  0 && (
                                  <Badge tone="warning">
                                    {latestAudit.score.mediumCount +
                                      latestAudit.score.lowCount}{" "}
                                    {t("dashboard.warnings")}
                                  </Badge>
                                )}
                                <Badge tone="success">
                                  {latestAudit.score.passedCount}{" "}
                                  {t("findings.goodLabel")}
                                </Badge>
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => setInspectedAudit(latestAudit)}
                                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] cursor-pointer"
                              >
                                <Eye className="h-3.5 w-3.5" />
                                <span>{t("reports.inspect")}</span>
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })()}

                    {/* Imported External Devices */}
                    {importedDevices.map((dev) => {
                      const meta = devicePlatformMeta(dev.osFamily, dev.osName);
                      const isBusy = busyDeviceId === dev.id;
                      const isConfirming = confirmDeleteDeviceId === dev.id;
                      return (
                        <div
                          key={dev.id}
                          className="flex flex-col gap-2.5 px-4 sm:px-5 py-3.5 hover:bg-[var(--byakko-surface-hover)] transition-colors"
                        >
                          <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                            <div className="flex flex-wrap items-center gap-3 sm:gap-4 min-w-0">
                              <span
                                className={`w-10 sm:w-12 font-mono text-base font-semibold tabular-nums ${scoreColorClass(
                                  dev.score,
                                )}`}
                              >
                                {dev.score ?? "—"}
                              </span>
                              <div className="min-w-0 flex-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  {meta.icon === "tv" ? (
                                    <Tv className="h-3.5 w-3.5 text-[var(--byakko-text-secondary)] shrink-0" />
                                  ) : meta.icon === "mobile" ? (
                                    <Smartphone className="h-3.5 w-3.5 text-[var(--byakko-text-secondary)] shrink-0" />
                                  ) : (
                                    <Laptop className="h-3.5 w-3.5 text-[var(--byakko-text-secondary)] shrink-0" />
                                  )}
                                  <span className="font-mono text-xs font-semibold text-[var(--byakko-text-primary)]">
                                    {dev.hostname}
                                  </span>
                                  <Badge tone="neutral">{meta.label}</Badge>
                                  <span className="font-mono text-[10.5px] text-[var(--byakko-text-muted)]">
                                    v{dev.appVersion}
                                  </span>
                                </div>
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-[var(--byakko-text-muted)]">
                                  <span>{dev.osName}</span>
                                  <span>·</span>
                                  <span>{dev.architecture}</span>
                                  <span>·</span>
                                  <span>
                                    {t("dashboard.coverage")}:{" "}
                                    {dev.coveragePercent}%
                                  </span>
                                  <span>·</span>
                                  <span>
                                    {formatTimestamp(
                                      dev.auditCompletedAt,
                                      locale,
                                    )}
                                  </span>
                                </div>
                              </div>
                              <div className="flex flex-wrap items-center gap-1.5">
                                {dev.criticalCount + dev.highCount > 0 && (
                                  <Badge tone="danger">
                                    {dev.criticalCount + dev.highCount}{" "}
                                    {t("severity.critical")}
                                  </Badge>
                                )}
                                {dev.mediumCount + dev.lowCount > 0 && (
                                  <Badge tone="warning">
                                    {dev.mediumCount + dev.lowCount}{" "}
                                    {t("dashboard.warnings")}
                                  </Badge>
                                )}
                                <Badge tone="success">
                                  {dev.passedCount} {t("findings.goodLabel")}
                                </Badge>
                              </div>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleInspectDevice(dev.id)}
                                className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1.5 text-[11.5px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 cursor-pointer"
                              >
                                <Eye className="h-3.5 w-3.5" />
                                <span>{t("reports.inspect")}</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                aria-expanded={isConfirming}
                                aria-label={t("reports.delete")}
                                onClick={() =>
                                  setConfirmDeleteDeviceId((prev) =>
                                    prev === dev.id ? null : dev.id,
                                  )
                                }
                                className={`rounded-[4px] border p-1.5 transition-colors cursor-pointer ${
                                  isConfirming
                                    ? "border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] text-[var(--byakko-error)]"
                                    : "border-transparent text-[var(--byakko-text-muted)] hover:border-[var(--byakko-error-border)] hover:bg-[var(--byakko-error-soft)] hover:text-[var(--byakko-error)]"
                                }`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>

                          {isConfirming && (
                            <div className="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] px-3 py-2 text-xs">
                              <span className="font-medium text-[var(--byakko-error)]">
                                {t("deviceCenter.deleteConfirmPrompt")}
                              </span>
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleDeleteDevice(dev.id)}
                                  className="rounded-[4px] bg-[var(--byakko-error)] px-3 py-1 text-[11.5px] font-semibold text-white cursor-pointer"
                                >
                                  {t("reports.confirmDelete")}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteDeviceId(null)}
                                  className="rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-3 py-1 text-[11.5px] font-medium text-[var(--byakko-text-primary)] cursor-pointer"
                                >
                                  {t("reports.cancel")}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {importedDevices.length === 0 && latestAudit && (
                  <div className="border-t border-[var(--byakko-border)] px-5 py-4 text-xs text-[var(--byakko-text-secondary)]">
                    {t("deviceCenter.importHint")}
                  </div>
                )}
              </div>
            )}

            {/* Shared Read-Only Audit Snapshot Drawer (History & Device Center) */}
            {(tab === "history" || tab === "devices") && inspectedAudit && (
              <div className="border-t-2 border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--byakko-border)] pb-3">
                  <div>
                    <div className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
                      {t("reports.inspectingAudit")}
                    </div>
                    <div className="mt-0.5 font-mono text-xs text-[var(--byakko-text-primary)]">
                      {formatTimestamp(inspectedAudit.completedAt, locale)} ·{" "}
                      {inspectedAudit.systemInfo.hostname} (
                      {inspectedAudit.systemInfo.osName}) ·{" "}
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
