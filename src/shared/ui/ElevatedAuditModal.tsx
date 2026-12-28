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
  const { t, locale } = useI18n();
  const [plan, setPlan] = useState<PrivilegedAuditPlan | null>(null);
  const [loadingPlan, setLoadingPlan] = useState(false);
  const [planError, setPlanError] = useState<string | null>(null);
  const [selected, setSelected] = useState<ModuleId[]>([]);
  const [customCommandText, setCustomCommandText] = useState<string>("");
  const [userEdited, setUserEdited] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setLoadingPlan(true);
    setPlanError(null);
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
      .catch((err) => {
        if (!active) return;
        setPlan(null);
        const msg =
          typeof err === "object" && err !== null && "message" in err
            ? String((err as { message: unknown }).message)
            : String(err);
        setPlanError(msg || "Failed to load privileged audit plan");
      })
      .finally(() => {
        if (active) setLoadingPlan(false);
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

  const isWindowsUac = plan?.elevationMethod === "uac";
  const canRunPkexec =
    Boolean(plan?.pkexecAvailable || plan?.alreadyPrivileged) &&
    selected.length > 0 &&
    !running;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="elevated-modal-title"
    >
      <div
        style={{ boxShadow: "var(--byakko-shadow)" }}
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-md border border-[var(--byakko-border)] bg-[var(--byakko-surface)]"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[var(--byakko-border)] px-5 py-3.5">
          <div className="flex items-start gap-3">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[5px] border border-[var(--byakko-accent-border)] bg-[var(--byakko-accent-soft)] text-[var(--byakko-accent)]">
              <KeyRound className="h-4 w-4" />
            </div>
            <div>
              <h2
                id="elevated-modal-title"
                className="text-sm font-semibold text-[var(--byakko-text-primary)]"
              >
                {isWindowsUac
                  ? t("privileged.winModalTitle")
                  : t("privileged.modalTitle")}
              </h2>
              <p className="mt-0.5 text-xs text-[var(--byakko-text-secondary)]">
                {isWindowsUac
                  ? t("privileged.winModalSubtitle")
                  : t("privileged.modalSubtitle")}
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={onClose}
            aria-label="Close"
            className="rounded-[5px] p-1.5 text-[var(--byakko-text-muted)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] disabled:opacity-40 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          <div className="rounded-[5px] border border-[var(--byakko-success-border)] bg-[var(--byakko-success-soft)] p-3 flex items-start gap-2.5 text-xs text-[var(--byakko-text-primary)]">
            <Lock className="h-4 w-4 text-[var(--byakko-success)] mt-0.5 shrink-0" />
            <span className="leading-relaxed">
              {isWindowsUac
                ? t("privileged.winSafetyNote")
                : t("privileged.safetyNote")}
            </span>
          </div>

          {cancelled && (
            <div className="rounded-[5px] border border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)] p-3 text-xs text-[var(--byakko-warning)] flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{t("privileged.cancelledNotice")}</span>
            </div>
          )}

          {(errorMessage || planError) && (
            <div className="rounded-[5px] border border-[var(--byakko-error-border)] bg-[var(--byakko-error-soft)] p-3 text-xs text-[var(--byakko-error)] break-words">
              {t("common.errorPrefix")}: {errorMessage ?? planError}
            </div>
          )}

          {loadingPlan && !plan && !planError && (
            <div className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-bg)] p-3 text-xs text-[var(--byakko-text-secondary)] flex items-center gap-2">
              <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0 text-[var(--byakko-accent)]" />
              <span>{t("common.loading")}</span>
            </div>
          )}

          {plan && !plan.pkexecAvailable && !plan.alreadyPrivileged && (
            <div className="rounded-[5px] border border-[var(--byakko-warning-border)] bg-[var(--byakko-warning-soft)] p-3 text-xs text-[var(--byakko-warning)]">
              {isWindowsUac
                ? locale === "ru"
                  ? "PowerShell (для запуска окна UAC) не найден в System32. Скопируйте команды ниже и выполните их вручную в терминале от имени администратора."
                  : "Windows PowerShell (required to trigger UAC) was not found in System32. Copy the commands below to run them manually in an elevated terminal."
                : t("privileged.pkexecMissing")}
            </div>
          )}

          {/* Probe Checklist */}
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-[0.05em] text-[var(--byakko-text-muted)]">
              {t("privileged.selectProbesLabel")}
            </div>

            <div className="overflow-hidden rounded-[5px] border border-[var(--byakko-border)] divide-y divide-[var(--byakko-border)]">
              {plan?.probes.map((probe) => {
                const checked = selected.includes(probe.module);
                return (
                  <div
                    key={probe.module}
                    onClick={() => !running && toggleModule(probe.module)}
                    className={`p-3 transition-colors cursor-pointer ${
                      checked
                        ? "bg-[var(--byakko-accent-soft)]"
                        : "bg-[var(--byakko-surface)] hover:bg-[var(--byakko-surface-hover)]"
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
                        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-[3px] border transition-colors cursor-pointer ${
                          checked
                            ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent)] text-[var(--byakko-accent-fg)]"
                            : "border-[var(--byakko-border)] bg-[var(--byakko-bg)] text-transparent"
                        }`}
                      >
                        <Check className="h-3 w-3" strokeWidth={2.5} />
                      </button>

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-[var(--byakko-text-primary)]">
                            {t(`audit.modules.${probe.module}.name`)}
                          </span>
                          <Badge tone="neutral">{probe.module}</Badge>
                        </div>
                        <p className="mt-1 text-xs text-[var(--byakko-text-secondary)] leading-relaxed">
                          <InlineCodeText text={t(probe.reasonKey)} />
                        </p>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Editable / Copyable Command Block */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="privileged-commands-editor"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--byakko-text-secondary)]"
              >
                <Terminal className="h-3.5 w-3.5 text-[var(--byakko-accent)]" />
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
                    className="inline-flex items-center gap-1 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1 text-[11px] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] cursor-pointer"
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>{t("privileged.resetCommands")}</span>
                  </button>
                )}

                <button
                  type="button"
                  disabled={customCommandText.trim().length === 0}
                  onClick={() => void handleCopy()}
                  className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-2.5 py-1 text-[11px] font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-40 cursor-pointer"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-[var(--byakko-success)]" />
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
              className="w-full rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-code-bg)] p-3 font-mono text-[11.5px] leading-relaxed text-[var(--byakko-text-primary)] outline-none focus:border-[var(--byakko-accent)] resize-y"
            />

            <p className="text-[11px] leading-relaxed text-[var(--byakko-text-muted)]">
              {t("privileged.commandsSecurityNote")}
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-[var(--byakko-border)] bg-[var(--byakko-bg)] px-5 py-3">
          <button
            type="button"
            disabled={running}
            onClick={onClose}
            className="rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--byakko-text-primary)] hover:bg-[var(--byakko-surface-hover)] disabled:opacity-40 cursor-pointer"
          >
            {t("reports.cancel")}
          </button>

          <button
            type="button"
            disabled={!canRunPkexec}
            onClick={() => onConfirmRun(selected)}
            className="inline-flex items-center gap-2 rounded-[5px] bg-[var(--byakko-accent)] px-3.5 py-1.5 text-xs font-semibold text-[var(--byakko-accent-fg)] hover:bg-[var(--byakko-accent-hover)] disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
          >
            {running ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <KeyRound className="h-3.5 w-3.5" />
            )}
            <span>
              {running
                ? t("privileged.runningElevated")
                : isWindowsUac
                  ? t("privileged.runViaUac")
                  : t("privileged.runViaPkexec")}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}
