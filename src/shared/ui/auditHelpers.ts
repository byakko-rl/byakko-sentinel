import type {
  Finding,
  FindingStatus,
  ModuleExecutionStatus,
  Severity,
} from "@/shared/types";

export type BadgeTone =
  | "neutral"
  | "info"
  | "success"
  | "warning"
  | "danger"
  | "accent";

export function severityTone(severity: Severity): BadgeTone {
  switch (severity) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
      return "info";
    case "informational":
      return "neutral";
  }
}

export function findingStatusTone(status: FindingStatus): BadgeTone {
  switch (status) {
    case "fail":
      return "danger";
    case "warn":
      return "warning";
    case "pass":
      return "success";
    case "inconclusive":
      return "accent";
  }
}

export function moduleStatusTone(status: ModuleExecutionStatus): BadgeTone {
  switch (status) {
    case "completed":
      return "success";
    case "partial":
      return "warning";
    case "unavailable":
      return "neutral";
    case "error":
      return "danger";
  }
}

export function scoreColorClass(score: number | null): string {
  if (score === null) return "text-[var(--byakko-text-muted)]";
  if (score >= 80) return "text-[var(--byakko-success)]";
  if (score >= 55) return "text-[var(--byakko-warning)]";
  return "text-[var(--byakko-error)]";
}

export function scoreBarColorClass(score: number | null): string {
  if (score === null) return "bg-[var(--byakko-border)]";
  if (score >= 80) return "bg-[var(--byakko-success)]";
  if (score >= 55) return "bg-[var(--byakko-warning)]";
  return "bg-[var(--byakko-error)]";
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

const STATUS_RANK: Record<FindingStatus, number> = {
  fail: 0,
  warn: 1,
  inconclusive: 2,
  pass: 3,
};

export function sortFindingsByPriority(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const statusDiff = STATUS_RANK[a.status] - STATUS_RANK[b.status];
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.title.localeCompare(b.title);
  });
}

export function formatTimestamp(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale === "ru" ? "ru-RU" : "en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
