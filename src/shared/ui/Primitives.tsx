import React from "react";

export function Card({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`rounded-md border border-[var(--byakko-border)] bg-[var(--byakko-surface)] ${className}`}
    >
      {children}
    </div>
  );
}

export function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)] px-5 py-3">
      <div className="min-w-0">
        <h1 className="text-[12px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-secondary)]">
          {title}
        </h1>
        {subtitle && (
          <p className="mt-0.5 text-xs text-[var(--byakko-text-muted)]">
            {subtitle}
          </p>
        )}
      </div>
      {action && <div className="flex items-center gap-2">{action}</div>}
    </div>
  );
}

type BadgeTone =
  | "neutral"
  | "info"
  | "success"
  | "warning"
  | "danger"
  | "accent";

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral:
    "bg-[var(--byakko-surface-elevated)] text-[var(--byakko-text-secondary)] border-[var(--byakko-border)]",
  info: "bg-[var(--byakko-info-soft)] text-[var(--byakko-info)] border-[var(--byakko-info-border)]",
  success:
    "bg-[var(--byakko-success-soft)] text-[var(--byakko-success)] border-[var(--byakko-success-border)]",
  warning:
    "bg-[var(--byakko-warning-soft)] text-[var(--byakko-warning)] border-[var(--byakko-warning-border)]",
  danger:
    "bg-[var(--byakko-error-soft)] text-[var(--byakko-error)] border-[var(--byakko-error-border)]",
  accent:
    "bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)] border-[var(--byakko-accent-border)]",
};

export function Badge({
  children,
  tone = "neutral",
  className = "",
}: {
  children: React.ReactNode;
  tone?: BadgeTone;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function EmptyState({
  icon,
  title,
  description,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-md border border-[var(--byakko-border)] bg-[var(--byakko-surface)] p-10 text-center">
      <div className="flex h-10 w-10 items-center justify-center rounded-md border border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-[var(--byakko-text-muted)]">
        {icon}
      </div>
      <h2 className="mt-3.5 text-sm font-semibold text-[var(--byakko-text-primary)]">
        {title}
      </h2>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-[var(--byakko-text-secondary)]">
        {description}
      </p>
    </div>
  );
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}
