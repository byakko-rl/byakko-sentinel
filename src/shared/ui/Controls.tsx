import React, { useEffect, useId, useRef, useState } from "react";
import { Check, ChevronDown, Minus, Plus } from "lucide-react";

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
}

interface DarkSelectProps<T extends string = string> {
  value: T;
  options: Array<SelectOption<T>>;
  onChange: (value: T) => void;
  ariaLabel?: string;
  id?: string;
  className?: string;
  compact?: boolean;
  align?: "left" | "right";
  prefixIcon?: React.ReactNode;
}

/**
 * Theme-aware custom dropdown control that renders identically across WebKitGTK (Linux),
 * WebView2 (Windows), and WebKit (macOS), avoiding native unstyled GTK select popups.
 */
export function DarkSelect<T extends string = string>({
  value,
  options,
  onChange,
  ariaLabel,
  id,
  className = "",
  compact = false,
  align = "left",
  prefixIcon,
}: DarkSelectProps<T>) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const generatedId = useId();
  const buttonId = id ?? generatedId;

  const selected = options.find((o) => o.value === value) ?? options[0];

  useEffect(() => {
    if (!open) return;

    function handleClickOutside(event: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
      }
    }

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  return (
    <div ref={rootRef} className={`relative ${className}`}>
      <button
        id={buttonId}
        type="button"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className={`flex w-full items-center justify-between gap-2 rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface)] text-left text-xs font-medium text-[var(--byakko-text-primary)] transition-colors hover:bg-[var(--byakko-surface-hover)] focus:border-[var(--byakko-accent)] focus:outline-none cursor-pointer ${
          compact ? "px-2.5 py-1" : "px-3 py-1.5"
        }`}
      >
        <span className="flex items-center gap-2 min-w-0">
          {prefixIcon && <span className="shrink-0">{prefixIcon}</span>}
          <span className="truncate">{selected?.label ?? value}</span>
        </span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-[var(--byakko-text-muted)] transition-transform duration-150 ${
            open ? "rotate-180 text-[var(--byakko-text-primary)]" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-labelledby={buttonId}
          style={{ boxShadow: "var(--byakko-shadow)" }}
          className={`absolute z-50 mt-1 max-h-64 min-w-full overflow-y-auto rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] p-1 ${
            align === "right" ? "right-0" : "left-0"
          }`}
        >
          {options.map((opt) => {
            const isSelected = opt.value === value;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSelected}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                }}
                className={`flex w-full items-center justify-between gap-3 rounded-[4px] px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer ${
                  isSelected
                    ? "bg-[var(--byakko-accent-soft)] text-[var(--byakko-text-primary)] font-medium"
                    : "text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)]"
                }`}
              >
                <span className="truncate">{opt.label}</span>
                {isSelected && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-[var(--byakko-accent)]" />
                )}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface DarkSwitchProps {
  id?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel?: string;
}

export function DarkSwitch({
  id,
  checked,
  onChange,
  ariaLabel,
}: DarkSwitchProps) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[18px] w-[34px] shrink-0 items-center rounded-full border transition-colors cursor-pointer focus:outline-none ${
        checked
          ? "border-[var(--byakko-accent)] bg-[var(--byakko-accent)]"
          : "border-[var(--byakko-border)] bg-[var(--byakko-bg)]"
      }`}
    >
      <span
        className={`inline-block h-3 w-3 transform rounded-full transition-transform ${
          checked
            ? "translate-x-[17px] bg-[var(--byakko-accent-fg)]"
            : "translate-x-[2px] bg-[var(--byakko-text-secondary)]"
        }`}
      />
    </button>
  );
}

/**
 * Renders inline backtick-wrapped shell commands (`sudo ufw enable`) as styled monospace chips.
 */
export function InlineCodeText({ text }: { text: string }) {
  const segments = text.split(/(`[^`]+`)/g);
  return (
    <>
      {segments.map((seg, idx) => {
        if (seg.startsWith("`") && seg.endsWith("`") && seg.length >= 2) {
          return (
            <code
              key={idx}
              className="rounded-[3px] border border-[var(--byakko-border)] bg-[var(--byakko-code-bg)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--byakko-text-primary)]"
            >
              {seg.slice(1, -1)}
            </code>
          );
        }
        return <React.Fragment key={idx}>{seg}</React.Fragment>;
      })}
    </>
  );
}

interface NumberStepperProps {
  id?: string;
  value: number;
  min: number;
  max: number;
  onChange: (value: number) => void;
  ariaLabel?: string;
}

/**
 * Large-target numeric stepper with free keyboard typing/erasing and
 * mouse-wheel increment/decrement that locks page scrolling while hovered.
 */
export function NumberStepper({
  id,
  value,
  min,
  max,
  onChange,
  ariaLabel,
}: NumberStepperProps) {
  const [text, setText] = useState<string>(String(value));
  const containerRef = useRef<HTMLDivElement>(null);
  const valueRef = useRef<number>(value);

  useEffect(() => {
    valueRef.current = value;
    setText(String(value));
  }, [value]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    function handleWheel(event: WheelEvent) {
      event.preventDefault();
      event.stopPropagation();

      const step = event.shiftKey ? 10 : 1;
      const direction = event.deltaY < 0 ? 1 : -1;
      const next = Math.min(max, Math.max(min, valueRef.current + direction * step));
      if (next !== valueRef.current) {
        valueRef.current = next;
        setText(String(next));
        onChange(next);
      }
    }

    el.addEventListener("wheel", handleWheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", handleWheel);
    };
  }, [min, max, onChange]);

  function applyClamped(raw: number) {
    const clamped = Math.min(max, Math.max(min, raw));
    valueRef.current = clamped;
    setText(String(clamped));
    onChange(clamped);
  }

  function handleInputChange(rawStr: string) {
    const digitsOnly = rawStr.replace(/[^\d]/g, "");
    setText(digitsOnly);
    if (digitsOnly.length === 0) return;
    const parsed = Number.parseInt(digitsOnly, 10);
    if (!Number.isNaN(parsed)) {
      const clamped = Math.min(max, Math.max(min, parsed));
      valueRef.current = clamped;
      onChange(clamped);
    }
  }

  function handleBlur() {
    if (text.trim().length === 0) {
      setText(String(valueRef.current));
      return;
    }
    const parsed = Number.parseInt(text, 10);
    if (Number.isNaN(parsed)) {
      setText(String(valueRef.current));
    } else {
      applyClamped(parsed);
    }
  }

  return (
    <div
      ref={containerRef}
      className="inline-flex items-center overflow-hidden rounded-[5px] border border-[var(--byakko-border)] bg-[var(--byakko-surface-elevated)] focus-within:border-[var(--byakko-accent)]"
    >
      <button
        type="button"
        aria-label="Decrease value"
        disabled={value <= min}
        onClick={() => applyClamped(value - 1)}
        className="flex h-8 w-9 items-center justify-center border-r border-[var(--byakko-border)] bg-[var(--byakko-surface)] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] disabled:opacity-35 disabled:cursor-not-allowed transition-colors cursor-pointer"
      >
        <Minus className="h-3.5 w-3.5" />
      </button>

      <input
        id={id}
        type="text"
        inputMode="numeric"
        data-tv-skip="true"
        aria-label={ariaLabel}
        value={text}
        onChange={(e) => handleInputChange(e.target.value)}
        onBlur={handleBlur}
        className="h-8 w-16 bg-transparent px-2 text-center font-mono text-xs font-medium text-[var(--byakko-text-primary)] outline-none tabular-nums"
      />

      <button
        type="button"
        aria-label="Increase value"
        disabled={value >= max}
        onClick={() => applyClamped(value + 1)}
        className="flex h-8 w-9 items-center justify-center border-l border-[var(--byakko-border)] bg-[var(--byakko-surface)] text-[var(--byakko-text-secondary)] hover:bg-[var(--byakko-surface-hover)] hover:text-[var(--byakko-text-primary)] disabled:opacity-35 disabled:cursor-not-allowed transition-colors cursor-pointer"
      >
        <Plus className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}
