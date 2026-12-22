import React from "react";
import {
  FileText,
  Globe,
  LayoutDashboard,
  Lock,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { LOCALE_OPTIONS, useI18n } from "@/shared/i18n";
import type {
  AppInfo,
  NavigationSection,
  SupportedLocale,
} from "@/shared/types";
import { Badge } from "@/shared/ui/Primitives";

interface LayoutProps {
  activeSection: NavigationSection;
  onSelectSection: (section: NavigationSection) => void;
  locale: SupportedLocale;
  onChangeLocale: (locale: SupportedLocale) => void;
  appInfo: AppInfo | null;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: NavigationSection;
  labelKey: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: "dashboard", labelKey: "nav.dashboard", icon: LayoutDashboard },
  { id: "audit", labelKey: "nav.audit", icon: ShieldCheck },
  { id: "findings", labelKey: "nav.findings", icon: ShieldAlert },
  { id: "reports", labelKey: "nav.reports", icon: FileText },
  { id: "settings", labelKey: "nav.settings", icon: Settings },
];

export function Layout({
  activeSection,
  onSelectSection,
  locale,
  onChangeLocale,
  appInfo,
  children,
}: LayoutProps) {
  const { t } = useI18n();

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#0B0F14] text-[#E6EDF3]">
      {/* Sidebar */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-[#1F2D3D] bg-[#0E141B]">
        {/* Brand */}
        <div className="flex items-center gap-3 border-b border-[#1F2D3D] px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#2B3E54] bg-[#141E2B] text-[#60A5FA]">
            <Shield className="h-5 w-5" strokeWidth={1.9} />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold tracking-[0.14em] text-[#E6EDF3]">
              {t("brand.name")}
            </div>
            <div className="truncate text-[11px] text-[#64748B]">
              {t("brand.tagline")}
            </div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-[#172333] text-[#E6EDF3] border border-[#2B3E54]"
                    : "text-[#94A3B8] border border-transparent hover:bg-[#131C27] hover:text-[#E6EDF3]"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? "text-[#60A5FA]" : "text-[#64748B]"
                  }`}
                />
                <span className="truncate">{t(item.labelKey)}</span>
              </button>
            );
          })}
        </nav>

        {/* Bottom Host & Security Posture Strip */}
        <div className="border-t border-[#1F2D3D] p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
            <Lock className="h-3.5 w-3.5 text-[#34D399] shrink-0" />
            <span className="truncate">{t("brand.modeReadOnly")}</span>
          </div>
          {appInfo && (
            <div className="flex items-center justify-between text-[11px] text-[#64748B] font-mono">
              <span className="truncate">{appInfo.systemInfo.hostname}</span>
              <span>v{appInfo.version}</span>
            </div>
          )}
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex flex-1 flex-col min-w-0">
        {/* Top Utility Bar */}
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-[#1F2D3D] bg-[#0E141B]/70 px-6 backdrop-blur-sm">
          <div className="flex items-center gap-3 min-w-0">
            <Badge tone="neutral">{t("common.localOnly")}</Badge>
            {appInfo && (
              <span className="hidden sm:inline truncate text-xs text-[#94A3B8] font-mono">
                {appInfo.systemInfo.osName} · {appInfo.systemInfo.architecture}
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            {appInfo && (
              <Badge
                tone={appInfo.systemInfo.isPrivileged ? "warning" : "success"}
              >
                {appInfo.systemInfo.isPrivileged
                  ? t("common.privileged")
                  : t("common.unprivileged")}
              </Badge>
            )}

            <div className="flex items-center gap-1.5 rounded-lg border border-[#1F2D3D] bg-[#121A24] px-2.5 py-1">
              <Globe className="h-3.5 w-3.5 text-[#64748B]" />
              <select
                aria-label={t("settings.languageLabel")}
                value={locale}
                onChange={(e) =>
                  onChangeLocale(e.target.value as SupportedLocale)
                }
                className="bg-transparent text-xs font-medium text-[#E6EDF3] outline-none cursor-pointer"
              >
                {LOCALE_OPTIONS.map((opt) => (
                  <option
                    key={opt.code}
                    value={opt.code}
                    className="bg-[#121A24] text-[#E6EDF3]"
                  >
                    {opt.nativeLabel}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </header>

        {/* Content Scroll Container */}
        <main className="flex-1 overflow-y-auto px-8 py-7">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
