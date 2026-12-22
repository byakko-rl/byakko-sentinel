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
 * Custom dark dropdown control that renders identically across WebKitGTK (Linux),
 * WebView2 (Windows), and WebKit (macOS), avoiding native white GTK select popups.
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
        className={`flex w-full items-center justify-between gap-2 rounded-lg border border-[#223143] bg-[#0E141B] text-left text-xs font-medium text-[#E6EDF3] transition-colors hover:border-[#334A66] focus:border-[#3B82F6] focus:outline-none cursor-pointer ${
          compact ? "px-2.5 py-1.5" : "px-3 py-2"
        }`}
      >
        <span className="flex items-center gap-2 min-w-0">
          {prefixIcon && <span className="shrink-0">{prefixIcon}</span>}
          <span className="truncate">{selected?.label ?? value}</span>
        </span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-[#64748B] transition-transform duration-150 ${
            open ? "rotate-180 text-[#94A3B8]" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-labelledby={buttonId}
          className={`absolute z-50 mt-1.5 max-h-64 min-w-full overflow-y-auto rounded-lg border border-[#2B3E54] bg-[#121A24] p-1 shadow-[0_12px_32px_rgba(0,0,0,0.55)] ${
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
                className={`flex w-full items-center justify-between gap-3 rounded-md px-2.5 py-2 text-left text-xs transition-colors cursor-pointer ${
                  isSelected
                    ? "bg-[#1B2A3D] text-[#E6EDF3] font-medium"
                    : "text-[#CBD5E1] hover:bg-[#172231] hover:text-white"
                }`}
              >
                <span className="truncate">{opt.label}</span>
                {isSelected && (
                  <Check className="h-3.5 w-3.5 shrink-0 text-[#60A5FA]" />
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
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors cursor-pointer focus:outline-none ${
        checked
          ? "border-[#3B82F6] bg-[#2563EB]"
          : "border-[#2B3E54] bg-[#0E141B]"
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[#E6EDF3] transition-transform ${
          checked ? "translate-x-4" : "translate-x-0.5"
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
              className="rounded border border-[#223143] bg-[#090D12] px-1.5 py-0.5 font-mono text-[11px] text-[#93C5FD]"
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
      // Lock parent page scrolling while adjusting the value with the mouse wheel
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
    // Allow clearing and typing digits freely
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
      className="inline-flex items-center rounded-lg border border-[#2B3E54] bg-[#0E141B] overflow-hidden focus-within:border-[#3B82F6]"
    >
      <button
        type="button"
        aria-label="Decrease value"
        disabled={value <= min}
        onClick={() => applyClamped(value - 1)}
        className="flex h-9 w-10 items-center justify-center border-r border-[#223143] bg-[#121A24] text-[#CBD5E1] hover:bg-[#1B2736] hover:text-white active:bg-[#223143] disabled:opacity-35 disabled:cursor-not-allowed transition-colors cursor-pointer"
      >
        <Minus className="h-4 w-4" />
      </button>

      <input
        id={id}
        type="text"
        inputMode="numeric"
        aria-label={ariaLabel}
        value={text}
        onChange={(e) => handleInputChange(e.target.value)}
        onBlur={handleBlur}
        className="h-9 w-20 bg-transparent px-2 text-center font-mono text-sm font-medium text-[#E6EDF3] outline-none tabular-nums"
      />

      <button
        type="button"
        aria-label="Increase value"
        disabled={value >= max}
        onClick={() => applyClamped(value + 1)}
        className="flex h-9 w-10 items-center justify-center border-l border-[#223143] bg-[#121A24] text-[#CBD5E1] hover:bg-[#1B2736] hover:text-white active:bg-[#223143] disabled:opacity-35 disabled:cursor-not-allowed transition-colors cursor-pointer"
      >
        <Plus className="h-4 w-4" />
      </button>
    </div>
  );
}
