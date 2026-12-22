import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  RotateCcw,
  Terminal,
  X,
} from "lucide-react";
import { getPrivilegedAuditPlan } from "@/shared/api/sentinelApi";
import { useI18n } from "@/shared/i18n";
import type { ModuleId, PrivilegedAuditPlan } from "@/shared/types";
import { Badge } from "@/shared/ui/Primitives";
import { InlineCodeText } from "@/shared/ui/Controls";

interface ElevatedAuditModalProps {
  open: boolean;
  running: boolean;
  errorMessage: string | null;
  cancelled: boolean;
  onClose: () => void;
  onConfirmRun: (selectedModules: ModuleId[]) => void;
}

export function ElevatedAuditModal({
  open,
  running,
  errorMessage,
  cancelled,
  onClose,
  onConfirmRun,
}: ElevatedAuditModalProps) {
  const { t } = useI18n();
  const [plan, setPlan] = useState<PrivilegedAuditPlan | null>(null);
  const [selected, setSelected] = useState<ModuleId[]>([]);
  const [customCommandText, setCustomCommandText] = useState<string>("");
  const [userEdited, setUserEdited] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    let active = true;
    void getPrivilegedAuditPlan()
      .then((loaded) => {
        if (!active) return;
        setPlan(loaded);
        const defaults = loaded.probes
          .filter((p) => p.defaultSelected)
          .map((p) => p.module);
        setSelected(defaults);
        setUserEdited(false);
      })
      .catch(() => {
        if (active) setPlan(null);
      });

    return () => {
      active = false;
    };
  }, [open]);

  const generatedCommandText = useMemo(() => {
    if (!plan) return "";
    return plan.probes
      .filter((p) => selected.includes(p.module))
      .map((p) => p.shellPreview)
      .join("\n");
  }, [plan, selected]);

  useEffect(() => {
    if (!userEdited) {
      setCustomCommandText(generatedCommandText);
    }
  }, [generatedCommandText, userEdited]);

  useEffect(() => {
    if (!open) return;
    function handleEsc(e: KeyboardEvent) {
      if (e.key === "Escape" && !running) {
        onClose();
      }
    }
    document.addEventListener("keydown", handleEsc);
    return () => document.removeEventListener("keydown", handleEsc);
  }, [open, running, onClose]);

  if (!open) return null;

  function toggleModule(mod: ModuleId) {
    setSelected((prev) =>
      prev.includes(mod) ? prev.filter((x) => x !== mod) : [...prev, mod],
    );
  }

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(customCommandText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore if clipboard unavailable
    }
  }

  const canRunPkexec =
    Boolean(plan?.pkexecAvailable || plan?.alreadyPrivileged) &&
    selected.length > 0 &&
    !running;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="elevated-modal-title"
    >
      <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-[#2B3E54] bg-[#121A24] shadow-[0_24px_64px_rgba(0,0,0,0.65)]">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1F2D3D] px-6 py-4">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#3B82F6]/30 bg-[#142338] text-[#60A5FA]">
              <KeyRound className="h-4 w-4" />
            </div>
            <div>
              <h2
                id="elevated-modal-title"
                className="text-base font-semibold text-[#E6EDF3]"
              >
                {t("privileged.modalTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {t("privileged.modalSubtitle")}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-[#64748B] hover:bg-[#17212E] hover:text-[#E6EDF3] disabled:opacity-40 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {/* Safety Guarantee */}
          <div className="rounded-lg border border-[#1F3A33] bg-[#0F1B18] p-3.5 flex items-start gap-2.5 text-xs text-[#CBD5E1]">
            <Lock className="h-4 w-4 text-[#34D399] mt-0.5 shrink-0" />
            <span className="leading-relaxed">{t("privileged.safetyNote")}</span>
          </div>

          {/* Feedback Notices */}
          {cancelled && (
            <div className="rounded-lg border border-[#3B2E1A] bg-[#19150E] p-3 text-xs text-[#FBBF24] flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{t("privileged.cancelledNotice")}</span>
            </div>
          )}

          {errorMessage && (
            <div className="rounded-lg border border-[#EF4444]/35 bg-[#1D1214] p-3 text-xs text-[#F87171]">
              {t("common.errorPrefix")}: {errorMessage}
            </div>
          )}

          {plan && !plan.pkexecAvailable && !plan.alreadyPrivileged && (
            <div className="rounded-lg border border-[#3B2E1A] bg-[#19150E] p-3 text-xs text-[#FBBF24]">
              {t("privileged.pkexecMissing")}
            </div>
          )}

          {/* Probe Checklist */}
          <div className="space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
              {t("privileged.selectProbesLabel")}
            </div>

            {plan?.probes.map((probe) => {
              const checked = selected.includes(probe.module);
              return (
                <div
                  key={probe.module}
                  onClick={() => !running && toggleModule(probe.module)}
                  className={`rounded-lg border p-3 transition-colors cursor-pointer ${
                    checked
                      ? "border-[#2B4362] bg-[#142030]"
                      : "border-[#1F2D3D] bg-[#0E141B] hover:border-[#2B3E54]"
                  }`}
                >
                  <div className="flex items-start gap-3">
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={checked}
                      disabled={running}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleModule(probe.module);
                      }}
                      className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors cursor-pointer ${
                        checked
                          ? "border-[#3B82F6] bg-[#2563EB] text-white"
                          : "border-[#2B3E54] bg-[#0B0F14] text-transparent"
                      }`}
                    >
                      <Check className="h-3 w-3" strokeWidth={2.5} />
                    </button>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-[#E6EDF3]">
                          {t(`audit.modules.${probe.module}.name`)}
                        </span>
                        <Badge tone="neutral">{probe.module}</Badge>
                      </div>
                      <p className="mt-1 text-xs text-[#94A3B8] leading-relaxed">
                        <InlineCodeText text={t(probe.reasonKey)} />
                      </p>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Editable / Copyable Command Block */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="privileged-commands-editor"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#CBD5E1]"
              >
                <Terminal className="h-3.5 w-3.5 text-[#60A5FA]" />
                <span>{t("privileged.commandsPreviewLabel")}</span>
              </label>

              <div className="flex items-center gap-2">
                {userEdited && (
                  <button
                    type="button"
                    onClick={() => {
                      setUserEdited(false);
                      setCustomCommandText(generatedCommandText);
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-[#223143] bg-[#0E141B] px-2.5 py-1 text-[11px] text-[#94A3B8] hover:text-white cursor-pointer"
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>{t("privileged.resetCommands")}</span>
                  </button>
                )}

                <button
                  type="button"
                  disabled={customCommandText.trim().length === 0}
                  onClick={() => void handleCopy()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#2B3E54] bg-[#17212E] px-2.5 py-1 text-[11px] font-medium text-[#E6EDF3] hover:bg-[#1E2B3B] disabled:opacity-40 cursor-pointer"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-[#34D399]" />
                      <span>{t("common.copied")}</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>{t("common.copy")}</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            <textarea
              id="privileged-commands-editor"
              rows={5}
              value={customCommandText}
              onChange={(e) => {
                setUserEdited(true);
                setCustomCommandText(e.target.value);
              }}
              spellCheck={false}
              className="w-full rounded-lg border border-[#223143] bg-[#090D12] p-3 font-mono text-[11.5px] leading-relaxed text-[#CBD5E1] outline-none focus:border-[#3B82F6] resize-y"
            />

            <p className="text-[11px] leading-relaxed text-[#64748B]">
              {t("privileged.commandsSecurityNote")}
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-[#1F2D3D] bg-[#0E141B] px-6 py-4">
          <button
            type="button"
            disabled={running}
            onClick={onClose}
            className="rounded-lg border border-[#2B3E54] bg-[#121A24] px-4 py-2 text-xs font-medium text-[#CBD5E1] hover:bg-[#17212E] disabled:opacity-40 cursor-pointer"
          >
            {t("reports.cancel")}
          </button>

          <button
            type="button"
            disabled={!canRunPkexec}
            onClick={() => onConfirmRun(selected)}
            className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-medium text-white hover:bg-[#1D4ED8] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
          >
            {running ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <KeyRound className="h-3.5 w-3.5" />
            )}
            <span>
              {running
                ? t("privileged.runningElevated")
                : t("privileged.runViaPkexec")}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}
