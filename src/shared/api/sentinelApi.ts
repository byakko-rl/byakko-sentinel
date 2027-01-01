import { invoke } from "@tauri-apps/api/core";
import { save } from "@tauri-apps/plugin-dialog";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import type {
  AcceptedRisk,
  AppInfo,
  AppPreferences,
  AuditComparison,
  AuditRun,
  AuditSummary,
  ImportedDeviceSummary,
  ModuleId,
  PrivilegedAuditPlan,
  ReportExportRecord,
  ReportFormat,
  StorageStats,
} from "@/shared/types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getAppInfo(): Promise<AppInfo> {
  return invoke<AppInfo>("get_app_info");
}

export async function getPreferences(): Promise<AppPreferences> {
  return invoke<AppPreferences>("get_preferences");
}

export async function updatePreferences(
  preferences: AppPreferences,
): Promise<AppPreferences> {
  return invoke<AppPreferences>("update_preferences", { preferences });
}

export async function getStorageStats(): Promise<StorageStats> {
  return invoke<StorageStats>("get_storage_stats");
}

export async function openStorageDirectory(): Promise<void> {
  return invoke<void>("open_storage_directory");
}

export async function checkForAppUpdate(): Promise<Update | null> {
  return check();
}

export async function relaunchApp(): Promise<void> {
  return relaunch();
}

export interface ByakkoAndroidBridgeApi {
  refreshTelemetry?: () => string;
  saveReportToDownloads?: (
    fileName: string,
    mimeType: string,
    content: string,
  ) => string;
  shareReport?: (fileName: string, mimeType: string, content: string) => string;
  openSystemSettings?: (section: string) => boolean;
  startUpdateCheck?: (currentVersion: string, callbackId: string) => void;
  openExternalUrl?: (url: string) => boolean;
}

export type AndroidUpdateCheckResult =
  | {
      status: "available";
      version: string;
      notes: string;
      downloadUrl: string;
    }
  | {
      status: "up_to_date";
      version: string;
    }
  | {
      status: "error";
      error: string;
    };

type AndroidCallbackRegistry = Record<string, (payloadJson: string) => void>;

let androidUpdateCallbackSeq = 0;

export function getAndroidBridge(): ByakkoAndroidBridgeApi | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as { ByakkoAndroid?: ByakkoAndroidBridgeApi };
  return w.ByakkoAndroid ?? null;
}

export function refreshAndroidTelemetry(): void {
  try {
    getAndroidBridge()?.refreshTelemetry?.();
  } catch {
    // ignore if unavailable
  }
}

export function openAndroidSystemSettings(section: string): boolean {
  try {
    return Boolean(getAndroidBridge()?.openSystemSettings?.(section));
  } catch {
    return false;
  }
}

export function openAndroidExternalUrl(url: string): boolean {
  try {
    return Boolean(getAndroidBridge()?.openExternalUrl?.(url));
  } catch {
    return false;
  }
}

export async function openExternalUrl(url: string): Promise<boolean> {
  if (getAndroidBridge()?.openExternalUrl) {
    return openAndroidExternalUrl(url);
  }
  if (isTauriRuntime()) {
    try {
      await invoke<void>("open_external_url", { url });
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

export function checkForAndroidUpdate(
  currentVersion: string,
): Promise<AndroidUpdateCheckResult> {
  if (typeof window === "undefined") {
    return Promise.resolve({
      status: "error",
      error: "Window context is unavailable",
    });
  }
  const bridge = getAndroidBridge();
  if (!bridge?.startUpdateCheck) {
    return Promise.resolve({
      status: "error",
      error: "Android update bridge is not available",
    });
  }

  return new Promise<AndroidUpdateCheckResult>((resolve) => {
    const win = window as unknown as {
      __byakkoAndroidCallbacks?: AndroidCallbackRegistry;
    };
    if (!win.__byakkoAndroidCallbacks) {
      win.__byakkoAndroidCallbacks = {};
    }
    const registry = win.__byakkoAndroidCallbacks;
    androidUpdateCallbackSeq += 1;
    const callbackId = `upd_${Date.now()}_${androidUpdateCallbackSeq}`;
    let settled = false;

    const cleanup = () => {
      delete registry[callbackId];
      window.clearTimeout(timerId);
    };

    const finish = (result: AndroidUpdateCheckResult) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const timerId = window.setTimeout(() => {
      finish({
        status: "error",
        error: "Update check timed out (12s)",
      });
    }, 12_000);

    registry[callbackId] = (payloadJson: string) => {
      try {
        const parsed = JSON.parse(payloadJson) as Partial<
          Record<"status" | "version" | "notes" | "downloadUrl" | "error", unknown>
        >;
        if (
          parsed.status === "available" &&
          typeof parsed.version === "string" &&
          typeof parsed.downloadUrl === "string"
        ) {
          finish({
            status: "available",
            version: parsed.version,
            notes: typeof parsed.notes === "string" ? parsed.notes : "",
            downloadUrl: parsed.downloadUrl,
          });
          return;
        }
        if (
          parsed.status === "up_to_date" &&
          typeof parsed.version === "string"
        ) {
          finish({
            status: "up_to_date",
            version: parsed.version,
          });
          return;
        }
        finish({
          status: "error",
          error:
            typeof parsed.error === "string" && parsed.error.trim().length > 0
              ? parsed.error
              : "Unexpected update response",
        });
      } catch (err) {
        finish({
          status: "error",
          error: err instanceof Error ? err.message : String(err),
        });
      }
    };

    try {
      bridge.startUpdateCheck?.(currentVersion, callbackId);
    } catch (err) {
      finish({
        status: "error",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}

export async function renderAuditReport(
  auditId: string,
  format: ReportFormat,
): Promise<string> {
  return invoke<string>("render_audit_report", { auditId, format });
}

export async function recordExternalReportExport(
  auditId: string,
  format: ReportFormat,
  filePath: string,
  sizeBytes: number,
): Promise<ReportExportRecord> {
  return invoke<ReportExportRecord>("record_external_report_export", {
    auditId,
    format,
    filePath,
    sizeBytes,
  });
}

export async function writeRenderedReportFile(
  auditId: string,
  format: ReportFormat,
  destinationPath: string,
  content: string,
): Promise<ReportExportRecord> {
  return invoke<ReportExportRecord>("write_rendered_report_file", {
    auditId,
    format,
    destinationPath,
    content,
  });
}

export async function saveFindingSelfCheck(
  auditId: string,
  findingId: string,
  optionId: string,
): Promise<AuditRun> {
  return invoke<AuditRun>("save_finding_self_check", {
    auditId,
    findingId,
    optionId,
  });
}

export async function runSecurityAudit(
  modules?: ModuleId[],
): Promise<AuditRun> {
  refreshAndroidTelemetry();
  return invoke<AuditRun>("run_security_audit", {
    modules: modules && modules.length > 0 ? modules : null,
  });
}

export async function getPrivilegedAuditPlan(): Promise<PrivilegedAuditPlan> {
  return invoke<PrivilegedAuditPlan>("get_privileged_audit_plan");
}

export async function runPrivilegedAudit(
  modules: ModuleId[],
): Promise<AuditRun> {
  return invoke<AuditRun>("run_privileged_audit", { modules });
}

export async function getLatestAudit(): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("get_latest_audit");
}

export async function getAuditById(auditId: string): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("get_audit_by_id", { auditId });
}

export async function listAuditHistory(
  limit?: number,
): Promise<AuditSummary[]> {
  return invoke<AuditSummary[]>("list_audit_history", {
    limit: limit ?? 50,
  });
}

export async function deleteAudit(auditId: string): Promise<boolean> {
  return invoke<boolean>("delete_audit", { auditId });
}

export async function compareAudits(
  baseAuditId: string,
  targetAuditId: string,
): Promise<AuditComparison> {
  return invoke<AuditComparison>("compare_audits", {
    baseAuditId,
    targetAuditId,
  });
}

export async function pickReportSavePath(
  defaultFileName: string,
  format: ReportFormat,
): Promise<string | null> {
  try {
    const result = await save({
      defaultPath: defaultFileName,
      filters: [
        format === "json"
          ? { name: "JSON Report", extensions: ["json"] }
          : { name: "HTML Report", extensions: ["html", "htm"] },
      ],
    });
    return typeof result === "string" && result.trim().length > 0
      ? result
      : null;
  } catch {
    // On Android smartphones & Android TV, native desktop save dialogs are unavailable;
    // fall back to backend auto-path inside app private exports directory.
    return "auto";
  }
}

export async function exportAuditReport(
  auditId: string,
  format: ReportFormat,
  destinationPath: string,
): Promise<ReportExportRecord> {
  return invoke<ReportExportRecord>("export_audit_report", {
    auditId,
    format,
    destinationPath,
  });
}

export async function listReportExports(
  limit?: number,
): Promise<ReportExportRecord[]> {
  return invoke<ReportExportRecord[]>("list_report_exports", {
    limit: limit ?? 50,
  });
}

export async function appendClientLog(
  level: "INFO" | "WARN" | "ERROR",
  tag: string,
  message: string,
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke<void>("append_client_log", { level, tag, message });
  } catch {
    // Never let diagnostics logging break UI flows
  }
}

export async function getDiagnosticsLog(): Promise<string> {
  return invoke<string>("get_diagnostics_log");
}

export async function pickDiagnosticsLogSavePath(
  defaultFileName: string,
): Promise<string | null> {
  try {
    const result = await save({
      defaultPath: defaultFileName,
      filters: [{ name: "Diagnostics Log", extensions: ["txt", "log"] }],
    });
    return typeof result === "string" && result.trim().length > 0
      ? result
      : null;
  } catch {
    return "auto";
  }
}

export async function exportDiagnosticsLog(
  destinationPath: string,
): Promise<string> {
  return invoke<string>("export_diagnostics_log", { destinationPath });
}

export async function clearDiagnosticsLog(): Promise<void> {
  return invoke<void>("clear_diagnostics_log");
}

export async function listAcceptedRisks(): Promise<AcceptedRisk[]> {
  return invoke<AcceptedRisk[]>("list_accepted_risks");
}

export async function acceptFindingRisk(
  auditId: string | undefined,
  ruleId: string,
  component: string,
  reason: string,
): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("accept_finding_risk", {
    auditId: auditId ?? null,
    ruleId,
    component,
    reason,
  });
}

export async function revokeFindingRisk(
  auditId: string | undefined,
  ruleId: string,
  component: string,
): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("revoke_finding_risk", {
    auditId: auditId ?? null,
    ruleId,
    component,
  });
}

export async function recalculateLatestAudit(): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("recalculate_latest_audit");
}

export async function recheckSingleModule(
  auditId: string | undefined,
  module: ModuleId,
): Promise<AuditRun> {
  refreshAndroidTelemetry();
  return invoke<AuditRun>("recheck_single_module", {
    auditId: auditId ?? null,
    module,
  });
}

export async function importDeviceReportJson(
  rawJson: string,
  fileName?: string,
): Promise<ImportedDeviceSummary> {
  return invoke<ImportedDeviceSummary>("import_device_report_json", {
    rawJson,
    fileName: fileName ?? null,
  });
}

export async function listImportedDeviceReports(): Promise<
  ImportedDeviceSummary[]
> {
  return invoke<ImportedDeviceSummary[]>("list_imported_device_reports");
}

export async function getImportedDeviceReport(
  reportId: string,
): Promise<AuditRun | null> {
  return invoke<AuditRun | null>("get_imported_device_report", { reportId });
}

export async function deleteImportedDeviceReport(
  reportId: string,
): Promise<boolean> {
  return invoke<boolean>("delete_imported_device_report", { reportId });
}
