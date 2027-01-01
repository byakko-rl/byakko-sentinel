export type Severity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export type FindingStatus = "fail" | "warn" | "pass" | "inconclusive";

export type ModuleId =
  | "firewall"
  | "updates"
  | "ssh"
  | "network"
  | "startup"
  | "permissions"
  | "security_config"
  | "applications";

export type ModuleExecutionStatus =
  | "completed"
  | "partial"
  | "unavailable"
  | "error";

export type SupportedLocale = "en" | "ru";

export type ThemeConcept =
  | "soft-graphite"
  | "warm-neutral"
  | "arctic-neutral"
  | "byakko-ink";

export type ThemeMode = "dark" | "light";

export type UiScale = "compact" | "standard" | "comfortable" | "large";
export type AuditProfile = "home" | "public_wifi" | "developer";

export interface AcceptedRisk {
  id: string;
  ruleId: string;
  component: string;
  reason: string;
  createdAt: string;
}

export type NavigationSection = "dashboard" | "audit" | "reports" | "settings";

export interface Finding {
  id: string;
  ruleId: string;
  module: ModuleId;
  severity: Severity;
  status: FindingStatus;
  title: string;
  description: string;
  technicalEvidence: string;
  potentialImpact: string;
  recommendedAction: string;
  component: string;
  requiresElevation: boolean;
  params: Record<string, unknown>;
}

export interface ModuleResult {
  module: ModuleId;
  status: ModuleExecutionStatus;
  durationMs: number;
  summary: string;
  limitations: string[];
  findings: Finding[];
}

export interface ScoreBreakdown {
  score: number | null;
  maxScore: number;
  coveragePercent: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  passedCount: number;
  inconclusiveCount: number;
  acceptedCount?: number;
}

export interface SystemInfo {
  osFamily: string;
  osName: string;
  osVersion: string;
  kernelVersion: string;
  architecture: string;
  hostname: string;
  currentUser: string;
  isPrivileged: boolean;
  supportedForAudit: boolean;
}

export interface AuditRun {
  id: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  appVersion: string;
  systemInfo: SystemInfo;
  score: ScoreBreakdown;
  modules: ModuleResult[];
}

export interface AuditSummary {
  id: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  osName: string;
  hostname: string;
  score: number | null;
  coveragePercent: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  passedCount: number;
  inconclusiveCount: number;
  acceptedCount?: number;
}

export interface AppInfo {
  name: string;
  version: string;
  defaultLanguage: SupportedLocale;
  supportedLanguages: SupportedLocale[];
  systemInfo: SystemInfo;
}

export interface AppPreferences {
  language: SupportedLocale;
  autoExpandEvidence: boolean;
  historyRetentionDays: number;
  autoCheckUpdates: boolean;
  themeConcept: ThemeConcept;
  themeMode: ThemeMode;
  uiScale: UiScale;
  auditProfile: AuditProfile;
}

export interface StorageStats {
  databasePath: string;
  databaseSizeBytes: number;
  schemaVersion: number;
  auditRunsCount: number;
  exportedReportsCount: number;
}

export interface BackendError {
  code: string;
  message: string;
}

export interface FindingsInitialFilter {
  status?: "all" | "issues" | FindingStatus;
  severity?: "all" | Severity;
  module?: "all" | ModuleId;
  query?: string;
}

export type ReportFormat = "json" | "html";

export interface ReportExportRecord {
  id: string;
  auditId: string;
  format: ReportFormat;
  filePath: string;
  exportedAt: string;
  sizeBytes: number;
}

export interface ImportedDeviceSummary {
  id: string;
  sourceFileName: string;
  importedAt: string;
  auditCompletedAt: string;
  hostname: string;
  osFamily: string;
  osName: string;
  architecture: string;
  appVersion: string;
  score: number | null;
  coveragePercent: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  passedCount: number;
  inconclusiveCount: number;
}

export interface AuditComparison {
  baseAuditId: string;
  targetAuditId: string;
  baseCompletedAt: string;
  targetCompletedAt: string;
  baseScore: number | null;
  targetScore: number | null;
  scoreDelta: number | null;
  baseCoverage: number;
  targetCoverage: number;
  coverageDelta: number;
  newFindings: Finding[];
  resolvedFindings: Finding[];
  persistingFindings: Finding[];
}

export interface PrivilegedProbeSpec {
  module: ModuleId;
  defaultSelected: boolean;
  shellPreview: string;
  reasonKey: string;
}

export interface PrivilegedAuditPlan {
  pkexecAvailable: boolean;
  pkexecPath: string | null;
  alreadyPrivileged: boolean;
  elevationMethod?: string;
  probes: PrivilegedProbeSpec[];
}
