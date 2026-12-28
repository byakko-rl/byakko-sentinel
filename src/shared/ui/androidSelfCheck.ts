import type { Finding, ModuleId, SupportedLocale } from "@/shared/types";

export type SelfCheckTone = "safe" | "warn" | "high";

export interface SelfCheckOption {
  id: string;
  label: string;
  tone: SelfCheckTone;
  verdictTitle: string;
  impact: string;
  action: string;
}

export interface SelfCheckSpec {
  question: string;
  settingsSection: string;
  options: SelfCheckOption[];
}

export interface ResolvedManualSelfCheck {
  optionId: string;
  tone: SelfCheckTone;
  badgeTone: "success" | "warning" | "danger";
  dotClass: string;
  shortBadge: string;
  option: SelfCheckOption;
}

export function readSavedSelfCheckOptionId(finding: Finding): string | null {
  const raw = finding.params?.manualSelfCheck;
  if (
    typeof raw === "object" &&
    raw !== null &&
    "optionId" in raw &&
    typeof (raw as { optionId: unknown }).optionId === "string"
  ) {
    return (raw as { optionId: string }).optionId;
  }
  return null;
}

export function resolveManualSelfCheck(
  finding: Finding,
  locale: SupportedLocale,
  overrideOptionId?: string | null,
): ResolvedManualSelfCheck | null {
  if (finding.status !== "inconclusive") return null;
  const optionId = overrideOptionId ?? readSavedSelfCheckOptionId(finding);
  if (!optionId) return null;

  const spec = getAndroidSelfCheck(finding.ruleId, finding.module, locale);
  const option = spec.options.find((opt) => opt.id === optionId);
  if (!option) return null;

  const ru = locale === "ru";
  switch (option.tone) {
    case "safe":
      return {
        optionId,
        tone: "safe",
        badgeTone: "success",
        dotClass: "bg-[var(--byakko-success)]",
        shortBadge: ru ? "✓ Вручную: OK" : "✓ Manual: OK",
        option,
      };
    case "warn":
      return {
        optionId,
        tone: "warn",
        badgeTone: "warning",
        dotClass: "bg-[var(--byakko-warning)]",
        shortBadge: ru ? "⚠ Вручную: Риск" : "⚠ Manual: Risk",
        option,
      };
    case "high":
      return {
        optionId,
        tone: "high",
        badgeTone: "danger",
        dotClass: "bg-[var(--byakko-error)]",
        shortBadge: ru ? "✕ Вручную: Высокий риск" : "✕ Manual: High risk",
        option,
      };
  }
}

export function formatManualModuleStatus(
  summary: {
    safe: number;
    warn: number;
    high: number;
    remainingInconclusive: number;
  },
  locale: SupportedLocale,
): string {
  const ru = locale === "ru";
  if (summary.high > 0) {
    return ru
      ? summary.high > 1
        ? `✕ Вручную: высокий риск (${summary.high})`
        : "✕ Вручную: высокий риск"
      : summary.high > 1
        ? `✕ Manual: high risk (${summary.high})`
        : "✕ Manual: high risk";
  }
  if (summary.warn > 0) {
    return ru
      ? summary.warn > 1
        ? `⚠ Вручную: риск (${summary.warn})`
        : "⚠ Вручную: риск"
      : summary.warn > 1
        ? `⚠ Manual: risk (${summary.warn})`
        : "⚠ Manual: risk";
  }
  if (summary.safe > 0 && summary.remainingInconclusive === 0) {
    return ru ? "✓ Проверено вручную" : "✓ Manually verified";
  }
  return ru
    ? `✓ Вручную: ${summary.safe}, осталось ${summary.remainingInconclusive}`
    : `✓ Manual: ${summary.safe}, ${summary.remainingInconclusive} left`;
}

export function formatManualTelemetryNote(
  checkedCount: number,
  locale: SupportedLocale,
): string {
  return locale === "ru"
    ? `(вручную: ${checkedCount})`
    : `(${checkedCount} manual)`;
}

export function getAndroidSelfCheck(
  ruleId: string,
  module: ModuleId,
  locale: SupportedLocale,
): SelfCheckSpec {
  const ru = locale === "ru";

  // 1. Remote Debug / ADB
  if (ruleId === "AND_REMOTE_DEBUG_UNAVAILABLE" || module === "ssh") {
    return ru
      ? {
          question: "Что вы видите в разделе «Для разработчиков»?",
          settingsSection: "developer",
          options: [
            {
              id: "adb_off",
              label: "Отладка выключена (или меню скрыто)",
              tone: "safe",
              verdictTitle: "Безопасная конфигурация",
              impact:
                "Удалённый и USB-доступ через ADB закрыт — злоумышленник не сможет подключиться к отладчику устройства.",
              action: "Дополнительных действий не требуется.",
            },
            {
              id: "adb_usb",
              label: "Включена отладка по USB",
              tone: "warn",
              verdictTitle: "Умеренный риск (USB ADB активен)",
              impact:
                "При подключении к чужому компьютеру или общественной зарядке злоумышленник может получить доступ к ADB-сессии и данным устройства.",
              action:
                "Отключите «Отладку по USB» в «Настройки → Для разработчиков», если вы не ведёте разработку прямо сейчас.",
            },
            {
              id: "adb_net",
              label: "Включена беспроводная или сетевая отладка",
              tone: "high",
              verdictTitle: "Высокий риск (ADB доступен по сети)",
              impact:
                "Устройства в той же Wi-Fi / LAN сети могут подключаться к отладчику, устанавливать сторонние APK и выполнять системные команды.",
              action:
                "Немедленно выключите «Беспроводную отладку» / «Отладку по сети» и отзовите старые авторизации отладки.",
            },
          ],
        }
      : {
          question: "What do you see in Developer Options?",
          settingsSection: "developer",
          options: [
            {
              id: "adb_off",
              label: "Debugging is OFF (or menu is hidden)",
              tone: "safe",
              verdictTitle: "Safe configuration",
              impact:
                "USB and network ADB debugging surfaces are disabled, minimizing unauthorized debug access.",
              action: "No further action needed.",
            },
            {
              id: "adb_usb",
              label: "USB Debugging is ON",
              tone: "warn",
              verdictTitle: "Moderate risk (USB ADB enabled)",
              impact:
                "Connecting to untrusted PCs or public USB ports increases exposure to unauthorized ADB pairing.",
              action:
                "Turn off USB Debugging in Settings → Developer Options when not actively developing.",
            },
            {
              id: "adb_net",
              label: "Wireless / Network ADB is ON",
              tone: "high",
              verdictTitle: "High risk (ADB exposed on Wi-Fi/LAN)",
              impact:
                "Devices on the same network may reach the ADB endpoint to install APKs or execute shell commands.",
              action:
                "Disable Wireless / Network Debugging immediately and revoke old ADB authorizations.",
            },
          ],
        };
  }

  // 2. Firewall / VPN / Private DNS / Proxy
  if (
    ruleId === "AND_FIREWALL_UNAVAILABLE" ||
    module === "firewall" ||
    module === "network"
  ) {
    return ru
      ? {
          question: "Что настроено в «Сеть и интернет» (Private DNS и прокси Wi-Fi)?",
          settingsSection: "network",
          options: [
            {
              id: "dns_on",
              label: "Private DNS включён (Авто / Хост), прокси нет",
              tone: "safe",
              verdictTitle: "Сетевая защита настроена корректно",
              impact:
                "DNS-запросы шифруются (DoT), а трафик не перенаправляется через сторонний HTTP-прокси.",
              action: "Оставляйте Private DNS включённым.",
            },
            {
              id: "dns_off",
              label: "Private DNS отключён",
              tone: "warn",
              verdictTitle: "Умеренный риск (незашифрованный DNS)",
              impact:
                "Провайдер или устройства в открытом Wi-Fi могут видеть и подменять ваши DNS-запросы.",
              action:
                "Включите «Персональный DNS-сервер» (Авто или доверенный DoT-хост, например dns.quad9.net или one.one.one.one).",
            },
            {
              id: "proxy_unknown",
              label: "Настроен незнакомый HTTP-прокси",
              tone: "high",
              verdictTitle: "Высокий риск (возможен перехват трафика)",
              impact:
                "Посторонний HTTP-прокси способен перехватывать незашифрованный трафик, подменять ответы и отслеживать активность.",
              action:
                "Откройте настройки текущей Wi-Fi сети → Изменить → Прокси и переключите на «Нет».",
            },
          ],
        }
      : {
          question: "What is configured under Network & Internet (Private DNS & Wi-Fi proxy)?",
          settingsSection: "network",
          options: [
            {
              id: "dns_on",
              label: "Private DNS is ON (Auto/Host), no proxy",
              tone: "safe",
              verdictTitle: "Network protection looks healthy",
              impact:
                "DNS queries use DNS-over-TLS and traffic is not routed through an unexpected HTTP proxy.",
              action: "Keep Private DNS enabled.",
            },
            {
              id: "dns_off",
              label: "Private DNS is OFF",
              tone: "warn",
              verdictTitle: "Moderate risk (plaintext DNS)",
              impact:
                "Local Wi-Fi networks or ISPs can observe or spoof unencrypted DNS lookups.",
              action:
                "Enable Private DNS (Automatic or a trusted DoT resolver such as dns.quad9.net or one.one.one.one).",
            },
            {
              id: "proxy_unknown",
              label: "An unfamiliar HTTP proxy is set",
              tone: "high",
              verdictTitle: "High risk (potential traffic interception)",
              impact:
                "An unauthorized HTTP proxy can inspect or tamper with network traffic.",
              action:
                "Open your Wi-Fi network details → Edit → Proxy and set it back to None.",
            },
          ],
        };
  }

  // 3. Startup / Accessibility & Notification Listeners
  if (ruleId === "AND_STARTUP_UNAVAILABLE" || module === "startup") {
    return ru
      ? {
          question: "Есть ли включённые службы в «Специальные возможности»?",
          settingsSection: "accessibility",
          options: [
            {
              id: "acc_none",
              label: "Ничего стороннего не включено",
              tone: "safe",
              verdictTitle: "Рисков персистентности не обнаружено",
              impact:
                "Ни одно стороннее приложение не имеет права читать экран и имитировать нажатия.",
              action: "Действий не требуется.",
            },
            {
              id: "acc_known",
              label: "Включены только знакомые мне приложения",
              tone: "warn",
              verdictTitle: "Требует периодического контроля",
              impact:
                "Даже легитимные приложения со спецвозможностями видят содержимое экрана и поля ввода.",
              action:
                "Отключите доступ для тех приложений, которым он не нужен постоянно.",
            },
            {
              id: "acc_unknown",
              label: "Есть незнакомые или подозрительные службы",
              tone: "high",
              verdictTitle: "Высокий риск (возможный шпионаж / перехват 2FA)",
              impact:
                "Вредоносные программы используют Accessibility для кражи паролей, банковских кодов и скрытого управления телефоном.",
              action:
                "Немедленно отключите незнакомые службы в «Специальные возможности» и удалите соответствующие приложения.",
            },
          ],
        }
      : {
          question: "Are any third-party services enabled in Accessibility?",
          settingsSection: "accessibility",
          options: [
            {
              id: "acc_none",
              label: "No third-party services enabled",
              tone: "safe",
              verdictTitle: "No persistence risk detected",
              impact:
                "No third-party app can observe screen contents or inject synthetic taps.",
              action: "No action required.",
            },
            {
              id: "acc_known",
              label: "Only trusted apps I recognize",
              tone: "warn",
              verdictTitle: "Worth periodic review",
              impact:
                "Accessibility access grants broad visibility over sensitive screens and inputs.",
              action: "Revoke access for any app that does not strictly need it.",
            },
            {
              id: "acc_unknown",
              label: "Unknown or suspicious services present",
              tone: "high",
              verdictTitle: "High risk (potential spyware / credential theft)",
              impact:
                "Malware frequently abuses Accessibility services to steal passwords, 2FA codes, and perform hidden actions.",
              action:
                "Disable unrecognized services immediately and uninstall the associated apps.",
            },
          ],
        };
  }

  // 4. Applications / Play Protect
  if (ruleId === "AND_APPS_UNAVAILABLE" || module === "applications") {
    return ru
      ? {
          question: "Включена ли Google Play Защита (проверка приложений)?",
          settingsSection: "apps",
          options: [
            {
              id: "pp_on",
              label: "Play Защита включена",
              tone: "safe",
              verdictTitle: "Проверка приложений активна",
              impact:
                "Устанавливаемые и уже установленные APK сканируются на известные угрозы.",
              action: "Оставляйте Play Защиту включённой.",
            },
            {
              id: "pp_off",
              label: "Play Защита отключена",
              tone: "high",
              verdictTitle: "Высокий риск (нет проверки APK)",
              impact:
                "Вредоносные или модифицированные приложения смогут устанавливаться без предупреждений безопасности.",
              action:
                "Откройте Google Play → Профиль → Play Защита → Настройки и включите сканирование приложений.",
            },
          ],
        }
      : {
          question: "Is Google Play Protect (app verification) enabled?",
          settingsSection: "apps",
          options: [
            {
              id: "pp_on",
              label: "Play Protect is ON",
              tone: "safe",
              verdictTitle: "App verification is active",
              impact: "Installed and sideloaded APKs are scanned for known malware.",
              action: "Keep Play Protect enabled.",
            },
            {
              id: "pp_off",
              label: "Play Protect is OFF",
              tone: "high",
              verdictTitle: "High risk (no APK scanning)",
              impact:
                "Potentially harmful apps can be installed without built-in malware screening.",
              action:
                "Open Google Play → Profile → Play Protect → Settings and enable app scanning.",
            },
          ],
        };
  }

  // 5. Fallback for any other inconclusive Android check (Security / Permissions / Updates)
  return ru
    ? {
        question: "Что показывает системный раздел безопасности на устройстве?",
        settingsSection: "security",
        options: [
          {
            id: "sec_ok",
            label: "Защита активна и обновления актуальны",
            tone: "safe",
            verdictTitle: "Состояние подтверждено вручную",
            impact: "Базовые защитные механизмы Android включены.",
            action: "Периодически повторяйте проверку после обновлений ОС.",
          },
          {
            id: "sec_issue",
            label: "Защита отключена или есть предупреждения",
            tone: "high",
            verdictTitle: "Требуется устранение рисков",
            impact:
              "Отключённые параметры безопасности снижают устойчивость устройства к атакам и вредоносному ПО.",
            action:
              "Включите рекомендуемые системные параметры в «Настройки → Безопасность» и установите доступные обновления.",
          },
        ],
      }
    : {
        question: "What does Android Security Settings report?",
        settingsSection: "security",
        options: [
          {
            id: "sec_ok",
            label: "Protections active and up to date",
            tone: "safe",
            verdictTitle: "Manually verified safe",
            impact: "Core Android security protections are enabled.",
            action: "Re-check periodically after OS updates.",
          },
          {
            id: "sec_issue",
            label: "Protections disabled or warnings shown",
            tone: "high",
            verdictTitle: "Remediation recommended",
            impact:
              "Disabled platform controls increase exposure to malware and unauthorized access.",
            action:
              "Enable recommended controls in Settings → Security and apply pending updates.",
          },
        ],
      };
}
