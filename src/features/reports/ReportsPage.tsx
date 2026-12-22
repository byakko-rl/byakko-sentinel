import { FileText, Info } from "lucide-react";
import { useI18n } from "@/shared/i18n";
import type { StorageStats } from "@/shared/types";
import { Card, EmptyState, SectionHeader } from "@/shared/ui/Primitives";

export function ReportsPage({
  storageStats,
}: {
  storageStats: StorageStats | null;
}) {
  const { t } = useI18n();

  return (
    <div className="space-y-6">
      <SectionHeader
        title={t("reports.title")}
        subtitle={t("reports.subtitle")}
      />

      {storageStats && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Card className="p-5 flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">
              {t("reports.storedAudits")}
            </span>
            <span className="text-2xl font-semibold text-[#E6EDF3] tabular-nums">
              {storageStats.auditRunsCount}
            </span>
          </Card>
          <Card className="p-5 flex items-center justify-between">
            <span className="text-xs font-medium text-[#94A3B8]">
              {t("reports.exportedReports")}
            </span>
            <span className="text-2xl font-semibold text-[#E6EDF3] tabular-nums">
              {storageStats.exportedReportsCount}
            </span>
          </Card>
        </div>
      )}

      {storageStats && storageStats.auditRunsCount > 0 ? (
        <Card className="p-5 flex items-start gap-3 bg-[#101720]">
          <Info className="h-4 w-4 text-[#60A5FA] mt-0.5 shrink-0" />
          <p className="text-xs leading-relaxed text-[#94A3B8]">
            {t("reports.phase5Hint")}
          </p>
        </Card>
      ) : (
        <EmptyState
          icon={<FileText className="h-5 w-5" />}
          title={t("reports.emptyTitle")}
          description={t("reports.emptyDescription")}
        />
      )}
    </div>
  );
}
