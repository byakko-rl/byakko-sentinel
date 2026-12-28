import { translateForLocale } from "@/shared/i18n";
import { localizeFinding } from "@/shared/i18n/findingLocalizer";
import { getAndroidSelfCheck } from "@/shared/ui/androidSelfCheck";
import type {
  AuditRun,
  Finding,
  FindingStatus,
  ModuleExecutionStatus,
  ReportFormat,
  Severity,
  SupportedLocale,
} from "@/shared/types";

interface ResolvedManualSelfCheck {
  optionId: string;
  checkedAt?: string;
  question: string;
  selectedLabel: string;
  tone: "safe" | "warn" | "high";
  verdictTitle: string;
  potentialImpact: string;
  recommendedAction: string;
}

function resolveManualSelfCheck(
  finding: Finding,
  locale: SupportedLocale,
): ResolvedManualSelfCheck | null {
  const raw = finding.params?.manualSelfCheck;
  if (
    typeof raw !== "object" ||
    raw === null ||
    !("optionId" in raw) ||
    typeof (raw as { optionId: unknown }).optionId !== "string"
  ) {
    return null;
  }
  const optionId = (raw as { optionId: string }).optionId;
  const checkedAt =
    "checkedAt" in raw && typeof (raw as { checkedAt: unknown }).checkedAt === "string"
      ? (raw as { checkedAt: string }).checkedAt
      : undefined;
  const spec = getAndroidSelfCheck(finding.ruleId, finding.module, locale);
  const opt = spec.options.find((o) => o.id === optionId);
  if (!opt) return null;
  return {
    optionId,
    checkedAt,
    question: spec.question,
    selectedLabel: opt.label,
    tone: opt.tone,
    verdictTitle: opt.verdictTitle,
    potentialImpact: opt.impact,
    recommendedAction: opt.action,
  };
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

function severityBadgeClass(sev: Severity): string {
  if (sev === "critical" || sev === "high") return "badge-danger";
  if (sev === "medium") return "badge-warn";
  if (sev === "low") return "badge-info";
  return "badge-neutral";
}

function statusBadgeClass(st: FindingStatus): string {
  if (st === "fail") return "badge-danger";
  if (st === "warn") return "badge-warn";
  if (st === "pass") return "badge-pass";
  return "badge-accent";
}

function moduleStatusBadgeClass(st: ModuleExecutionStatus): string {
  if (st === "completed") return "badge-pass";
  if (st === "partial") return "badge-warn";
  if (st === "error") return "badge-danger";
  return "badge-neutral";
}

export function renderLocalizedJsonReport(
  audit: AuditRun,
  locale: SupportedLocale,
): string {
  const localizedModules = audit.modules.map((mod) => ({
    ...mod,
    moduleName: translateForLocale(locale, `audit.modules.${mod.module}.name`),
    statusLabel: translateForLocale(locale, `moduleStatus.${mod.status}`),
    findings: mod.findings.map((f) => {
      const loc = localizeFinding(f, locale);
      const manualSelfCheck = resolveManualSelfCheck(f, locale);
      return {
        ...f,
        severityLabel: translateForLocale(locale, `severity.${f.severity}`),
        statusLabel: translateForLocale(locale, `findingStatus.${f.status}`),
        title: loc.title,
        description: loc.description,
        potentialImpact: loc.potentialImpact,
        recommendedAction: loc.recommendedAction,
        ...(manualSelfCheck ? { manualSelfCheck } : {}),
      };
    }),
  }));

  const envelope = {
    schemaVersion: "1.0",
    generator: "BYAKKO SENTINEL",
    language: locale,
    exportedAt: new Date().toISOString(),
    audit: {
      ...audit,
      modules: localizedModules,
    },
  };

  return JSON.stringify(envelope, null, 2);
}

export function renderLocalizedHtmlReport(
  audit: AuditRun,
  locale: SupportedLocale,
): string {
  const t = (key: string) => translateForLocale(locale, key);
  const ru = locale === "ru";
  const exportedAt = new Date().toISOString();
  const scoreDisplay =
    audit.score.score !== null
      ? `${audit.score.score} / ${audit.score.maxScore}`
      : t("common.notAvailable");

  const labels = ru
    ? {
        reportTitle: "Отчёт аудита безопасности",
        exportedAt: "Экспортирован",
        auditId: "ID аудита",
        hostSection: "Сведения об устройстве",
        os: "ОС",
        kernel: "Ядро",
        arch: "Архитектура",
        host: "Устройство / Хост",
        user: "Пользователь",
        duration: "Длительность",
        modulesSection: "Результаты модулей аудита",
        limitations: "Ограничения проверки",
        noFindings: "Находок в модуле не зафиксировано.",
        description: "Описание",
        impact: "Потенциальное влияние",
        evidence: "Технические доказательства",
        action: "Рекомендуемое действие",
        component: "Компонент",
        rule: "Правило",
        footer:
          "Сформировано локально приложением Byakko Sentinel в режиме только чтения (без телеметрии и изменений ОС).",
      }
    : {
        reportTitle: "Security Audit Report",
        exportedAt: "Exported",
        auditId: "Audit ID",
        hostSection: "Host Environment",
        os: "Operating System",
        kernel: "Kernel",
        arch: "Architecture",
        host: "Device / Hostname",
        user: "User Context",
        duration: "Duration",
        modulesSection: "Audit Modules Results",
        limitations: "Inspection Limitations",
        noFindings: "No findings recorded in this module.",
        description: "Description",
        impact: "Potential Impact",
        evidence: "Technical Evidence",
        action: "Recommended Action",
        component: "Component",
        rule: "Rule",
        footer:
          "Generated locally by Byakko Sentinel in strict read-only mode (no telemetry or OS modifications).",
      };

  const modulesHtml = audit.modules
    .map((mod) => {
      const modName = escapeHtml(t(`audit.modules.${mod.module}.name`));
      const modStatus = escapeHtml(t(`moduleStatus.${mod.status}`));
      const limHtml =
        mod.limitations.length > 0
          ? `<div class="limitations"><strong>${escapeHtml(labels.limitations)}:</strong><ul>${mod.limitations
              .map((l) => `<li>${escapeHtml(l)}</li>`)
              .join("")}</ul></div>`
          : "";

      const findingsHtml =
        mod.findings.length === 0
          ? `<p class="muted">${escapeHtml(labels.noFindings)}</p>`
          : mod.findings
              .map((f) => {
                const loc = localizeFinding(f, locale);
                const manual = resolveManualSelfCheck(f, locale);
                const manualHtml = manual
                  ? `<div class="self-check self-check-${manual.tone}">
          <div class="field-label accent">${escapeHtml(t("android.selfCheckTitle"))}</div>
          <p><strong>${escapeHtml(manual.selectedLabel)}</strong> — ${escapeHtml(manual.verdictTitle)}</p>
          <div class="field"><span class="field-label">${escapeHtml(labels.impact)}</span><p>${escapeHtml(manual.potentialImpact)}</p></div>
          <div class="field"><span class="field-label accent">${escapeHtml(labels.action)}</span><p>${escapeHtml(manual.recommendedAction)}</p></div>
        </div>`
                  : "";
                return `
      <div class="finding">
        <div class="finding-top">
          <div class="badges">
            <span class="badge ${severityBadgeClass(f.severity)}">${escapeHtml(t(`severity.${f.severity}`))}</span>
            <span class="badge ${statusBadgeClass(f.status)}">${escapeHtml(t(`findingStatus.${f.status}`))}</span>
          </div>
          <div class="mono muted">${escapeHtml(labels.component)}: ${escapeHtml(f.component)} · ${escapeHtml(labels.rule)}: ${escapeHtml(f.ruleId)}</div>
        </div>
        <h3>${escapeHtml(loc.title)}</h3>
        <div class="field"><span class="field-label">${escapeHtml(labels.description)}</span><p>${escapeHtml(loc.description)}</p></div>
        <div class="field"><span class="field-label">${escapeHtml(labels.impact)}</span><p>${escapeHtml(loc.potentialImpact)}</p></div>
        <div class="field"><span class="field-label">${escapeHtml(labels.evidence)}</span><pre>${escapeHtml(f.technicalEvidence)}</pre></div>
        <div class="field"><span class="field-label accent">${escapeHtml(labels.action)}</span><p>${escapeHtml(loc.recommendedAction)}</p></div>
        ${manualHtml}
      </div>`;
              })
              .join("\n");

      return `
    <section class="card">
      <div class="module-header">
        <h2 class="module-title">${modName}</h2>
        <div class="badges">
          <span class="badge ${moduleStatusBadgeClass(mod.status)}">${modStatus}</span>
          <span class="mono muted">${mod.durationMs} ${escapeHtml(t("common.durationMs"))}</span>
        </div>
      </div>
      ${limHtml}
      ${findingsHtml}
    </section>`;
    })
    .join("\n");

  return `<!DOCTYPE html>
<html lang="${locale}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>BYAKKO SENTINEL — ${escapeHtml(labels.reportTitle)} (${escapeHtml(audit.systemInfo.hostname)})</title>
<style>
  :root {
    --bg: #0b0f14;
    --surface: #121a24;
    --elevated: #0e141b;
    --border: #1f2d3d;
    --text: #e6edf3;
    --muted: #94a3b8;
    --accent: #60a5fa;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px 16px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Ubuntu, sans-serif;
    line-height: 1.5;
    font-size: 14px;
  }
  .container { max-width: 980px; margin: 0 auto; }
  header {
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 20px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: 12px;
  }
  .brand { font-size: 12px; letter-spacing: 0.14em; font-weight: 700; color: var(--accent); }
  h1 { margin: 4px 0 0; font-size: 22px; font-weight: 600; }
  h3 { margin: 8px 0 10px; font-size: 15px; font-weight: 600; }
  p { margin: 4px 0 0; }
  .meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--muted); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 20px; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 14px;
  }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .kpi-value { font-size: 24px; font-weight: 600; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .kv-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .kv-table td { padding: 6px 8px; border-bottom: 1px solid var(--border); word-break: break-word; }
  .kv-table td:first-child { color: var(--muted); width: 180px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .muted { color: var(--muted); }
  .module-header { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .module-title { font-size: 16px; font-weight: 600; margin: 0; }
  .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 5px;
    font-size: 11px;
    font-weight: 600;
    border: 1px solid transparent;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .badge-danger { background: rgba(239,68,68,0.14); color: #f87171; border-color: rgba(239,68,68,0.3); }
  .badge-warn { background: rgba(245,158,11,0.14); color: #fbbf24; border-color: rgba(245,158,11,0.3); }
  .badge-info { background: rgba(59,130,246,0.14); color: #60a5fa; border-color: rgba(59,130,246,0.3); }
  .badge-pass { background: rgba(16,185,129,0.14); color: #34d399; border-color: rgba(16,185,129,0.3); }
  .badge-accent { background: rgba(99,102,241,0.14); color: #a5b4fc; border-color: rgba(99,102,241,0.3); }
  .badge-neutral { background: #17212e; color: #94a3b8; border-color: #263548; }
  .finding {
    background: var(--elevated);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    margin-top: 10px;
  }
  .finding-top { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center; }
  .field { margin-top: 10px; }
  .field-label { display: block; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .field-label.accent { color: var(--accent); }
  pre {
    margin: 6px 0 0;
    padding: 10px;
    background: #070a0f;
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    white-space: pre-wrap;
    word-break: break-word;
    overflow-x: auto;
  }
  .limitations {
    margin: 8px 0 10px;
    padding: 10px 12px;
    border-left: 3px solid #f59e0b;
    background: rgba(245,158,11,0.08);
    border-radius: 4px;
    font-size: 12.5px;
  }
  .limitations ul { margin: 6px 0 0 18px; padding: 0; }
  .self-check { margin-top: 12px; padding: 12px; border-radius: 6px; border: 1px solid var(--border); }
  .self-check-safe { background: rgba(16,185,129,0.08); border-color: rgba(16,185,129,0.3); }
  .self-check-warn { background: rgba(245,158,11,0.08); border-color: rgba(245,158,11,0.3); }
  .self-check-high { background: rgba(239,68,68,0.08); border-color: rgba(239,68,68,0.3); }
  footer { margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="brand">BYAKKO SENTINEL v${escapeHtml(audit.appVersion)}</div>
        <h1>${escapeHtml(labels.reportTitle)}</h1>
      </div>
      <div class="meta">
        <div>${escapeHtml(labels.auditId)}: ${escapeHtml(audit.id.slice(0, 8))}</div>
        <div>${escapeHtml(labels.exportedAt)}: ${escapeHtml(exportedAt)}</div>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="kpi-label">${escapeHtml(t("dashboard.overallScore"))}</div>
        <div class="kpi-value">${escapeHtml(scoreDisplay)}</div>
      </div>
      <div class="card">
        <div class="kpi-label">${escapeHtml(t("dashboard.coverage"))}</div>
        <div class="kpi-value">${audit.score.coveragePercent}%</div>
      </div>
      <div class="card">
        <div class="kpi-label">${escapeHtml(t("dashboard.criticalHighFindings"))}</div>
        <div class="kpi-value">${audit.score.criticalCount + audit.score.highCount}</div>
      </div>
      <div class="card">
        <div class="kpi-label">${escapeHtml(t("dashboard.passedChecks"))}</div>
        <div class="kpi-value">${audit.score.passedCount}</div>
      </div>
    </div>

    <section class="card">
      <h2 class="module-title" style="margin-bottom:10px">${escapeHtml(labels.hostSection)}</h2>
      <table class="kv-table">
        <tr><td>${escapeHtml(labels.host)}</td><td class="mono">${escapeHtml(audit.systemInfo.hostname)}</td></tr>
        <tr><td>${escapeHtml(labels.os)}</td><td class="mono">${escapeHtml(audit.systemInfo.osName)} (${escapeHtml(audit.systemInfo.osVersion)})</td></tr>
        <tr><td>${escapeHtml(labels.kernel)}</td><td class="mono">${escapeHtml(audit.systemInfo.kernelVersion)}</td></tr>
        <tr><td>${escapeHtml(labels.arch)}</td><td class="mono">${escapeHtml(audit.systemInfo.architecture)}</td></tr>
        <tr><td>${escapeHtml(labels.user)}</td><td class="mono">${escapeHtml(audit.systemInfo.currentUser)}</td></tr>
        <tr><td>${escapeHtml(labels.duration)}</td><td class="mono">${audit.durationMs} ${escapeHtml(t("common.durationMs"))}</td></tr>
      </table>
    </section>

    <h2 class="module-title" style="margin:20px 0 12px">${escapeHtml(labels.modulesSection)}</h2>
    ${modulesHtml}

    <footer>${escapeHtml(labels.footer)}</footer>
  </div>
</body>
</html>`;
}

export function renderLocalizedReport(
  audit: AuditRun,
  format: ReportFormat,
  locale: SupportedLocale,
): string {
  return format === "json"
    ? renderLocalizedJsonReport(audit, locale)
    : renderLocalizedHtmlReport(audit, locale);
}
