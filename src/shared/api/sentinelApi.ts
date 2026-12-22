import { invoke } from "@tauri-apps/api/core";
import type {
  AppInfo,
  AppPreferences,
  AuditRun,
  AuditSummary,
  ModuleId,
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

export async function runSecurityAudit(
  modules?: ModuleId[],
): Promise<AuditRun> {
  return invoke<AuditRun>("run_security_audit", {
    modules: modules && modules.length > 0 ? modules : null,
  });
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
