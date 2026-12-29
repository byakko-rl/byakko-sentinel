import type { Finding } from "@/shared/types";
import type { LocalizedFindingText } from "./findingLocalizer";

function numParam(params: Record<string, unknown>, key: string): number {
  const v = params[key];
  return typeof v === "number" ? v : Number(v ?? 0);
}

function strParam(
  params: Record<string, unknown>,
  key: string,
  fallback = "",
): string {
  const v = params[key];
  return typeof v === "string" && v.length > 0 ? v : fallback;
}

/**
 * Russian localization extension for v0.6.0 Windows rules (Scheduled Tasks,
 * HVCI/Core Isolation, TPM 2.0, SMBv1). Owned exclusively by `byakko-windows`.
 */
export function localizeWindowsV6FindingRu(
  finding: Finding,
): LocalizedFindingText | null {
  const p = finding.params ?? {};

  switch (finding.ruleId) {
    // === Scheduled Tasks ===
    case "WIN_STARTUP_SCHEDULED_TASK_SUSPICIOUS": {
      const count = numParam(p, "count");
      return {
        title: `Обнаружены нестандартные задачи Планировщика с подозрительными путями (${count})`,
        description:
          "Одна или несколько активных задач Планировщика Windows вне `\\Microsoft\\Windows\\*` запускают скрипты или исполняемые файлы из каталогов Temp, Downloads, Public, AppData либо используют закодированные команды PowerShell.",
        potentialImpact:
          "Задачи Планировщика, запускаемые из пользовательских каталогов или через `-EncodedCommand`, часто используются нежелательным ПО для закрепления в системе.",
        recommendedAction:
          "Откройте «Планировщик заданий» (`taskschd.msc`), проверьте перечисленные задачи и отключите или удалите незнакомые записи.",
      };
    }

    case "WIN_STARTUP_SCHEDULED_TASKS_INVENTORY": {
      const count = numParam(p, "count");
      return {
        title: `Активных нестандартных задач Планировщика вне \\Microsoft\\Windows\\*: ${count}`,
        description:
          "Инвентаризация (только чтение) активных задач Планировщика Windows за пределами штатной ветки `\\Microsoft\\Windows\\*`.",
        potentialImpact:
          "Позволяет прозрачно контролировать сторонние и пользовательские задачи, запускаемые автоматически.",
        recommendedAction:
          "Периодически просматривайте сторонние задачи в «Планировщике заданий» (`taskschd.msc`).",
      };
    }

    // === HVCI / Core Isolation ===
    case "WIN_SEC_HVCI_ENABLED":
      return {
        title: "Целостность памяти (HVCI / Изоляция ядра) включена",
        description:
          "Защита целостности кода с использованием гипервизора (HVCI) активна и изолирует проверку кода ядра средствами виртуализации (VBS).",
        potentialImpact:
          "Существенно усиливает защиту ядра Windows от неподписанных или вредоносных драйверов и атак внедрения кода в память.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_SEC_HVCI_DISABLED":
      return {
        title: "Целостность памяти (HVCI / Изоляция ядра) отключена",
        description:
          "Защита целостности кода с использованием гипервизора (HVCI) сейчас не запущена на этой системе.",
        potentialImpact:
          "Без HVCI уязвимые или вредоносные драйверы уровня ядра имеют более широкую поверхность для атак на память ядра Windows.",
        recommendedAction:
          "Включите «Целостность памяти» в «Безопасность Windows -> Безопасность устройства -> Сведения об изоляции ядра» (предварительно устранив несовместимые устаревшие драйверы).",
      };

    // === TPM 2.0 ===
    case "WIN_SEC_TPM_READY": {
      const spec = strParam(p, "specVersion", "2.0");
      return {
        title: `Аппаратный модуль TPM присутствует и готов к работе (${spec})`,
        description:
          "Доверенный платформенный модуль (TPM) обнаружен, включён и готов к аппаратному хранению ключей и работе BitLocker.",
        potentialImpact:
          "Обеспечивает аппаратный корень доверия для ключей BitLocker, Windows Hello и безопасной загрузки.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "WIN_SEC_TPM_NOT_READY": {
      const spec = strParam(p, "specVersion", "неизвестно");
      return {
        title: "Модуль TPM обнаружен, но не готов к работе или ниже версии 2.0",
        description: `Модуль безопасности TPM присутствует (спецификация: ${spec}), однако не инициализирован, отключён или использует устаревшую версию ниже 2.0.`,
        potentialImpact:
          "Аппаратная защита ключей BitLocker и современная изоляция учётных данных могут быть ограничены или недоступны.",
        recommendedAction:
          "Проверьте состояние TPM 2.0 (fTPM / PTT) в настройках UEFI/BIOS и в «Безопасность Windows -> Безопасность устройства -> Сведения о процессоре безопасности».",
      };
    }

    case "WIN_SEC_TPM_NOT_PRESENT":
      return {
        title: "Аппаратный модуль TPM 2.0 не обнаружен",
        description:
          "Windows сообщила `TpmPresent=False` (активный аппаратный или встроенный модуль fTPM/PTT не найден).",
        potentialImpact:
          "Без TPM недоступны аппаратное хранение ключей BitLocker, защита PIN-кода Windows Hello и измеренная загрузка.",
        recommendedAction:
          "Проверьте в настройках UEFI/BIOS, можно ли включить встроенный модуль TPM (AMD fTPM / Intel PTT).",
      };

    case "WIN_SEC_TPM_ELEVATION_REQUIRED":
      return {
        title: "Для проверки статуса TPM 2.0 требуются права администратора",
        description:
          "Обычный пользователь Windows не может прочитать состояние TPM через `Get-Tpm` или `Win32_Tpm`.",
        potentialImpact:
          "Готовность аппаратного модуля TPM 2.0 нельзя подтвердить без проверки с повышенными правами.",
        recommendedAction:
          "Запустите «Глубокий аудит (Админ)» или выполните `Get-Tpm` в PowerShell от имени администратора.",
      };

    // === SMBv1 & System SMB/NetBIOS ports ===
    case "WIN_NETWORK_SMBV1_DISABLED":
      return {
        title: "Устаревший протокол SMBv1 отключён",
        description:
          "Устаревший протокол SMBv1 отключён или не установлен на этой системе Windows.",
        potentialImpact:
          "Исключает риск эксплуатации классических уязвимостей SMBv1 (таких как EternalBlue / WannaCry).",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_NETWORK_SMB_PORTS_LISTENING": {
      const ports = Array.isArray(p.ports) ? p.ports.map((item) => String(item)) : [];
      const portsLabel = ports.length > 0 ? ports.join(", ") : "139/TCP, 445/TCP";
      return {
        title: `Системные порты Windows SMB/NetBIOS активны (${portsLabel})`,
        description:
          "Встроенный системный процесс Windows `System` (PID 4) слушает штатные порты SMB/NetBIOS (`139`/`445`). Для Windows это поведение по умолчанию, но входящие подключения должны оставаться закрыты в недоверенных сетях.",
        potentialImpact:
          "Если в брандмауэре разрешены входящие правила «Общий доступ к файлам и принтерам» для профиля «Общедоступная сеть» или виртуальных LAN/VPN-адаптеров (например, Radmin VPN, Hamachi), общие папки могут быть доступны другим участникам сети.",
        recommendedAction:
          "Откройте «Брандмауэр Защитника Windows в режиме повышенной безопасности» (`wf.msc`) и убедитесь, что входящие правила «Общий доступ к файлам и принтерам» отключены для общедоступного профиля (Public) и недоверенных VPN/LAN-адаптеров.",
      };
    }

    default:
      return null;
  }
}
