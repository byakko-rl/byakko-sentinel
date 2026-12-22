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
      className={`rounded-xl border border-[#1F2D3D] bg-[#121A24] shadow-[0_1px_0_rgba(255,255,255,0.03)_inset] ${className}`}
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
    <div className="flex flex-wrap items-start justify-between gap-4 pb-6 border-b border-[#1F2D3D]">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-[#E6EDF3]">
          {title}
        </h1>
        {subtitle && (
          <p className="mt-1 text-sm text-[#94A3B8] max-w-3xl">{subtitle}</p>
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
  neutral: "bg-[#17212E] text-[#94A3B8] border-[#263548]",
  info: "bg-[#3B82F6]/10 text-[#60A5FA] border-[#3B82F6]/25",
  success: "bg-[#10B981]/10 text-[#34D399] border-[#10B981]/25",
  warning: "bg-[#F59E0B]/10 text-[#FBBF24] border-[#F59E0B]/25",
  danger: "bg-[#EF4444]/10 text-[#F87171] border-[#EF4444]/25",
  accent: "bg-[#6366F1]/10 text-[#A5B4FC] border-[#6366F1]/25",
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
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${TONE_CLASSES[tone]} ${className}`}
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
    <Card className="p-10 text-center flex flex-col items-center justify-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#223143] bg-[#0E141B] text-[#64748B]">
        {icon}
      </div>
      <h2 className="mt-4 text-base font-medium text-[#E6EDF3]">{title}</h2>
      <p className="mt-1.5 max-w-md text-sm text-[#94A3B8] leading-relaxed">
        {description}
      </p>
    </Card>
  );
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  return `${mb.toFixed(2)} MB`;
}
