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

    // === Ransomware Protection (Controlled Folder Access) ===
    case "WIN_SEC_CONTROLLED_FOLDER_ACCESS_ENABLED":
      return {
        title: "Защита от программ-вымогателей (Контролируемый доступ к папкам) включена",
        description:
          "Контролируемый доступ к папкам Защитника Windows активен (`EnableControlledFolderAccess=1`) и блокирует несанкционированные изменения в защищённых пользовательских каталогах.",
        potentialImpact:
          "Помогает предотвратить шифрование документов, фотографий и других защищённых папок программами-вымогателями и недоверенными приложениями.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_SEC_CONTROLLED_FOLDER_ACCESS_AUDIT":
      return {
        title: "Контролируемый доступ к папкам работает только в режиме аудита",
        description:
          "Контролируемый доступ к папкам переведён в режим аудита (`EnableControlledFolderAccess=2`): подозрительные попытки изменения файлов лишь записываются в журнал, но не блокируются.",
        potentialImpact:
          "При атаке программы-вымогателя изменения в защищённых папках будут только зафиксированы в логах без активного предотвращения.",
        recommendedAction:
          "Переключите «Контролируемый доступ к папкам» в активный режим в «Безопасность Windows -> Защита от вирусов и угроз -> Защита от программ-вымогателей».",
      };

    case "WIN_SEC_CONTROLLED_FOLDER_ACCESS_OFF":
      return {
        title: "Защита от программ-вымогателей (Контролируемый доступ к папкам) не включена",
        description:
          "Контролируемый доступ к папкам Защитника Windows отключён или не настроен (`EnableControlledFolderAccess=0` или параметр отсутствует).",
        potentialImpact:
          "Недоверенные приложения и программы-вымогатели могут изменять файлы в стандартных пользовательских папках без блокировки на уровне каталогов.",
        recommendedAction:
          "Включите «Контролируемый доступ к папкам» в «Безопасность Windows -> Защита от вирусов и угроз -> Защита от программ-вымогателей».",
      };

    // === WinRM / PowerShell Remoting ===
    case "WIN_NETWORK_WINRM_LISTENING": {
      const ports = Array.isArray(p.ports) ? p.ports.map((item) => String(item)) : [];
      const portsLabel = ports.length > 0 ? ports.join(", ") : "5985/TCP";
      const hasHttp = Boolean(p.hasHttp);
      return {
        title: `Служба WinRM / PowerShell Remoting слушает сеть (${portsLabel})`,
        description:
          "Служба удалённого управления Windows (WinRM) принимает подключения на портах 5985 (HTTP) и/или 5986 (HTTPS).",
        potentialImpact: hasHttp
          ? "Нешифрованный WinRM по HTTP (порт 5985) и открытые порты удалённого управления повышают риск бокового перемещения по сети без строгих правил брандмауэра."
          : "Активные конечные точки удалённого управления WinRM расширяют поверхность атаки, если удалённый доступ PowerShell не требуется.",
        recommendedAction:
          "Если PowerShell Remoting не используется, отключите его в PowerShell от имени администратора (`Disable-PSRemoting -Force`) либо ограничьте правила WinRM в брандмауэре доверенными подсетями.",
      };
    }

    case "WIN_NETWORK_WINRM_DISABLED":
      return {
        title: "Служба WinRM / PowerShell Remoting не активна",
        description:
          "Прослушивающие сокеты WinRM (5985/5986) не обнаружены, и служба WinRM не настроена на автоматический запуск.",
        potentialImpact:
          "Сокращает поверхность сетевых атак на механизмы удалённого администрирования.",
        recommendedAction: "Действий не требуется.",
      };

    // === DNS-over-HTTPS (DoH) ===
    case "WIN_NETWORK_DOH_ENABLED":
      return {
        title: "Шифрованный DNS (DNS-over-HTTPS / DoH) включён",
        description:
          "Настройки DNS-клиента Windows указывают, что шифрование DNS-запросов по протоколу DoH активно глобально или хотя бы на одном сетевом интерфейсе.",
        potentialImpact:
          "Защищает DNS-запросы от перехвата и подмены в локальных и общедоступных сетях.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_NETWORK_DOH_NOT_ENABLED":
      return {
        title: "Шифрованный DNS (DNS-over-HTTPS / DoH) не включён",
        description:
          "В параметрах DNS-клиента Windows не обнаружено автоматическое использование DoH (`EnableAutoDoh=2`) или активных параметров `DohFlags` на интерфейсах.",
        potentialImpact:
          "Открытые DNS-запросы могут просматриваться или подменяться в недоверенных Wi-Fi сетях и на уровне провайдера.",
        recommendedAction:
          "Настройте шифрованный DNS в «Параметры -> Сеть и Интернет -> Назначение DNS-сервера -> Предпочитать шифрование / DNS через HTTPS (DoH)».",
      };

    // === SSH Private Key ACL Hygiene ===
    case "WIN_SSH_KEY_PERMISSIONS_BROAD": {
      const count = numParam(p, "count");
      return {
        title: `Слишком широкие права доступа (ACL) на закрытые SSH-ключи (${count})`,
        description:
          "Один или несколько закрытых SSH-ключей в каталоге `%USERPROFILE%\\.ssh` предоставляют права на чтение или запись широким группам Windows (`Everyone`, `BUILTIN\\Users` или `Authenticated Users`).",
        potentialImpact:
          "Другие локальные пользователи или процессы с низкими привилегиями на этом компьютере могут прочитать или изменить ваши закрытые SSH-ключи.",
        recommendedAction:
          "Ограничьте ACL закрытых ключей только вашей учётной записью в командной строке или PowerShell: `icacls \"%USERPROFILE%\\.ssh\\<key>\" /inheritance:r /grant:r \"%USERNAME%:R\"`.",
      };
    }

    case "WIN_SSH_KEY_PERMISSIONS_OK": {
      const count = numParam(p, "count");
      return {
        title: `Права доступа (ACL) на закрытые SSH-ключи настроены безопасно (${count})`,
        description:
          "Все обнаруженные закрытые SSH-ключи в `%USERPROFILE%\\.ssh` не предоставляют права на чтение или запись широким группам (`Everyone`, `BUILTIN\\Users`, `Authenticated Users`).",
        potentialImpact:
          "Закрытые SSH-ключи защищены от несанкционированного локального доступа.",
        recommendedAction: "Действий не требуется.",
      };
    }

    default:
      return null;
  }
}
