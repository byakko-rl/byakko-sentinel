import React, { useState } from "react";
import {
  Clock,
  KeyRound,
  LayoutGrid,
  Loader2,
  Menu,
  Play,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { useI18n } from "@/shared/i18n";
import type { NavigationSection } from "@/shared/types";
import byakkoLogo from "@/assets/byakko-logo.png";

interface LayoutProps {
  activeSection: NavigationSection;
  onSelectSection: (section: NavigationSection) => void;
  runningAudit: boolean;
  canRunAudit: boolean;
  osFamily?: string;
  isTv?: boolean;
  onRunFullAudit: () => void;
  onOpenElevatedAudit: () => void;
  children: React.ReactNode;
}

const TOP_NAV_ITEMS: Array<{
  id: NavigationSection;
  labelKey: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}> = [
  { id: "dashboard", labelKey: "nav.dashboard", icon: ShieldCheck },
  { id: "audit", labelKey: "nav.audit", icon: LayoutGrid },
  { id: "reports", labelKey: "nav.reports", icon: Clock },
];

export function Layout({
  activeSection,
  onSelectSection,
  runningAudit,
  canRunAudit,
  osFamily,
  isTv = false,
  onRunFullAudit,
  onOpenElevatedAudit,
  children,
}: LayoutProps) {
  const { t } = useI18n();
  const [navExpanded, setNavExpanded] = useState(false);
  const isAndroid = osFamily === "android";
  const isWindows = osFamily === "windows";

  const activeLabelKey =
    activeSection === "settings"
      ? "nav.settings"
      : (TOP_NAV_ITEMS.find((i) => i.id === activeSection)?.labelKey ??
        "nav.dashboard");

  return (
    <div
      className={`flex h-screen w-screen flex-col overflow-hidden bg-[var(--byakko-bg)] text-[var(--byakko-text-primary)] ${
        isTv ? "p-4" : ""
      }`}
    >
      {/* Top Application Header */}
      <header
        data-tv-zone="header"
        className="safe-area-top flex min-h-[46px] shrink-0 items-center justify-between gap-2 border-b border-[var(--byakko-border)] bg-[var(--byakko-surface)] pr-3 md:pr-4"
      >
        <div className="flex h-[46px] items-center min-w-0">
          {/* Hamburger slot aligned directly above the 56px navigation rail (desktop/tablet/TV) */}
          <div className="hidden md:flex h-full w-[56px] shrink-0 items-center justify-center border-r border-[var(--byakko-border)]">
            <button
              type="button"
              onClick={() => setNavExpanded((prev) => !prev)}
              aria-expanded={navExpanded}
              aria-label={t("overview.toggleMenu")}
              title={t("overview.toggleMenu")}
              className={`grid h-9 w-9 place-items-center rounded-[5px] border transition-colors cursor-pointer ${
                navExpanded
                  ? "border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)]"
                  : "border-transparent text-[var(--byakko-text-secondary)] hover:border-[var(--byakko-border)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)]"
              }`}
            >
              <Menu className="h-5 w-5" strokeWidth={1.9} />
            </button>
          </div>

          <div className="flex items-center gap-2 pl-3 md:pl-4 min-w-0">
            <img
              src={byakkoLogo}
              alt=""
              aria-hidden="true"
              className="h-6 w-6 shrink-0 object-contain select-none"
            />
            <span className="text-[13.5px] font-semibold tracking-[-0.01em] whitespace-nowrap">
              {t("brand.name")}
            </span>
            <span className="hidden sm:inline text-[var(--byakko-border)]">
              /
            </span>
            <span className="hidden sm:inline truncate text-[12.5px] font-medium text-[var(--byakko-text-secondary)]">
              {t(activeLabelKey)}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {!isAndroid && (
            <button
              type="button"
              disabled={runningAudit || !canRunAudit}
              onClick={onOpenElevatedAudit}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
            >
              <KeyRound className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
              <span>
                {t(
                  isWindows
                    ? "privileged.winAuditButton"
                    : "privileged.auditButton",
                )}
              </span>
            </button>
          )}

          <button
            type="button"
            data-tv-primary-action="true"
            disabled={runningAudit || !canRunAudit}
            onClick={onRunFullAudit}
            className="inline-flex items-center gap-1.5 rounded-[5px] bg-[var(--byakko-accent)] px-3 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
          >
            {runningAudit ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5 fill-current" />
            )}
            <span>
              {runningAudit
                ? t("dashboard.runningAudit")
                : t("dashboard.runFullAudit")}
            </span>
          </button>
        </div>
      </header>

      {/* Main Body: Expandable Left Rail (md+) + Active View */}
      <div className="flex flex-1 min-h-0">
        <nav
          data-tv-zone="nav"
          aria-label="Main navigation"
          className={`hidden md:flex shrink-0 flex-col gap-1.5 overflow-hidden border-r border-[var(--byakko-border)] bg-[var(--byakko-bg)] py-2.5 transition-[width] duration-150 ease-out ${
            navExpanded ? "w-[204px] px-2.5" : "w-[56px] px-[7px]"
          }`}
        >
          {TOP_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={t(item.labelKey)}
                onClick={() => onSelectSection(item.id)}
                className={`relative flex h-[42px] w-full items-center rounded-[5px] border text-[13px] font-medium whitespace-nowrap transition-colors cursor-pointer ${
                  navExpanded ? "gap-3 px-2.5" : "justify-center px-0"
                } ${
                  active
                    ? "border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                    : "border-transparent text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)]"
                }`}
              >
                {active && (
                  <span
                    className={`absolute top-[7px] bottom-[7px] w-[3px] rounded-r-[2px] bg-[var(--byakko-accent)] ${
                      navExpanded ? "-left-[11px]" : "-left-[8px]"
                    }`}
                  />
                )}
                <Icon
                  className={`h-5 w-5 shrink-0 ${
                    active ? "text-[var(--byakko-accent)]" : ""
                  }`}
                  strokeWidth={1.8}
                />
                {navExpanded && (
                  <span className="truncate">{t(item.labelKey)}</span>
                )}
              </button>
            );
          })}

          <div className="flex-1" />

          {/* Settings pinned to bottom */}
          <button
            type="button"
            title={t("nav.settings")}
            onClick={() => onSelectSection("settings")}
            className={`relative flex h-[42px] w-full items-center rounded-[5px] border text-[13px] font-medium whitespace-nowrap transition-colors cursor-pointer ${
              navExpanded ? "gap-3 px-2.5" : "justify-center px-0"
            } ${
              activeSection === "settings"
                ? "border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-semibold"
                : "border-transparent text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)]"
            }`}
          >
            {activeSection === "settings" && (
              <span
                className={`absolute top-[7px] bottom-[7px] w-[3px] rounded-r-[2px] bg-[var(--byakko-accent)] ${
                  navExpanded ? "-left-[11px]" : "-left-[8px]"
                }`}
              />
            )}
            <Settings
              className={`h-5 w-5 shrink-0 ${
                activeSection === "settings" ? "text-[var(--byakko-accent)]" : ""
              }`}
              strokeWidth={1.8}
            />
            {navExpanded && (
              <span className="truncate">{t("nav.settings")}</span>
            )}
          </button>
        </nav>

        {/* Active Workspace Pane */}
        <div
          data-tv-zone="content"
          className="flex flex-1 flex-col min-w-0 min-h-0 bg-[var(--byakko-surface)]"
        >
          {children}
        </div>
      </div>

      {/* Compact Bottom Navigation Bar for Smartphones (< md) */}
      <nav
        aria-label="Mobile navigation"
        className="safe-area-bottom grid md:hidden grid-cols-4 shrink-0 border-t border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-1 py-1"
      >
        {[
          ...TOP_NAV_ITEMS,
          { id: "settings" as NavigationSection, labelKey: "nav.settings", icon: Settings },
        ].map((item) => {
          const Icon = item.icon;
          const active = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSection(item.id)}
              className={`flex flex-col items-center justify-center gap-0.5 rounded-[5px] py-1.5 text-[10.5px] font-medium transition-colors cursor-pointer ${
                active
                  ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)] font-semibold"
                  : "text-[var(--byakko-text-secondary)]"
              }`}
            >
              <Icon className="h-4 w-4" strokeWidth={1.9} />
              <span className="truncate max-w-full px-1">
                {t(item.labelKey)}
              </span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
