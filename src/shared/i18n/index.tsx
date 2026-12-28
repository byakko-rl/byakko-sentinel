import React, { createContext, useContext, useMemo } from "react";
import type { SupportedLocale } from "@/shared/types";
import en from "./locales/en.json";
import ru from "./locales/ru.json";

export const DEFAULT_LOCALE: SupportedLocale = "en";

export const LOCALE_OPTIONS: Array<{
  code: SupportedLocale;
  nativeLabel: string;
}> = [
  { code: "en", nativeLabel: "English" },
  { code: "ru", nativeLabel: "Русский" },
];

type Dictionary = typeof en;

const DICTIONARIES: Record<SupportedLocale, Dictionary> = {
  en,
  ru,
};

function resolveKey(dict: Dictionary, path: string): string {
  const parts = path.split(".");
  let current: unknown = dict;
  for (const part of parts) {
    if (
      typeof current === "object" &&
      current !== null &&
      part in current
    ) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return path;
    }
  }
  return typeof current === "string" ? current : path;
}

interface I18nContextValue {
  locale: SupportedLocale;
  t: (key: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: DEFAULT_LOCALE,
  t: (key: string) => resolveKey(en, key),
});

export function I18nProvider({
  locale,
  children,
}: {
  locale: SupportedLocale;
  children: React.ReactNode;
}) {
  const value = useMemo<I18nContextValue>(() => {
    const dict = DICTIONARIES[locale] ?? DICTIONARIES[DEFAULT_LOCALE];
    return {
      locale,
      t: (key: string) => resolveKey(dict, key),
    };
  }, [locale]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function translateForLocale(
  locale: SupportedLocale,
  key: string,
): string {
  const dict = DICTIONARIES[locale] ?? DICTIONARIES[DEFAULT_LOCALE];
  return resolveKey(dict, key);
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
