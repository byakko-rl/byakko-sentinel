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

function boolParam(params: Record<string, unknown>, key: string): boolean {
  return params[key] === true;
}

function strArrayParam(params: Record<string, unknown>, key: string): string[] {
  const v = params[key];
  if (!Array.isArray(v)) return [];
  return v.map((item) => String(item));
}

function formatFirewalldVpnRecommendationRu(vpnInterfaces: string[]): string {
  const primary = vpnInterfaces[0];
  if (primary) {
    return `ВАЖНО ДЛЯ ПОЛЬЗОВАТЕЛЕЙ VPN: обнаружен активный VPN-интерфейс \`${primary}\` (${vpnInterfaces.join(", ")}). Перед включением firewalld или сразу после него добавьте интерфейс VPN в нужную зону или разрешите его трафик (например: \`sudo firewall-cmd --zone=trusted --add-interface=${primary} --permanent && sudo firewall-cmd --reload\`), чтобы не нарушить работу VPN.`;
  }
  return "ВАЖНО ДЛЯ ПОЛЬЗОВАТЕЛЕЙ VPN: если вы используете VPN (TUN / WireGuard / OpenVPN / sing-box), убедитесь, что интерфейс или порт VPN разрешены в firewalld, чтобы включение брандмауэра не разорвало соединение.";
}

/**
 * Russian localization extension for v0.6.0 Linux rules (Fedora/Arch/openSUSE,
 * SELinux, dnf/pacman/zypper, firewalld). Owned exclusively by `byakko-linux`.
 */
export function localizeLinuxV6FindingRu(
  finding: Finding,
): LocalizedFindingText | null {
  const p = finding.params ?? {};

  switch (finding.ruleId) {
    // === UPDATES: DNF (Fedora / RHEL / Rocky / Alma / CentOS) ===
    case "UPDATES_DNF_UP_TO_DATE":
      return {
        title: "В локальном кэше DNF нет ожидающих обновлений пакетов",
        description:
          "Все установленные RPM-пакеты соответствуют последним версиям, известным локальному кэшу DNF.",
        potentialImpact:
          "Установленные пакеты актуальны на момент последнего обновления метаданных DNF.",
        recommendedAction:
          "Продолжайте регулярно обновлять систему командой `sudo dnf upgrade --refresh`.",
      };

    case "UPDATES_DNF_SECURITY_PENDING": {
      const security = numParam(p, "security");
      const total = numParam(p, "total");
      return {
        title: `Доступно обновлений безопасности DNF: ${security} (всего пакетов: ${total})`,
        description:
          "Локальный кэш DNF сообщает об ожидающих исправлениях безопасности (security advisories), которые ещё не установлены.",
        potentialImpact:
          "Известные уязвимости в установленных RPM-пакетах остаются незакрытыми до установки обновлений безопасности.",
        recommendedAction:
          "Проверьте и установите обновления вручную: `sudo dnf upgrade --refresh` (или `sudo dnf upgrade --security`).",
      };
    }

    case "UPDATES_DNF_REGULAR_PENDING": {
      const total = numParam(p, "total");
      return {
        title: `Доступно обновлений пакетов DNF: ${total}`,
        description:
          "В локальном кэше DNF обнаружены доступные обновления установленных RPM-пакетов.",
        potentialImpact:
          "Исправления ошибок, улучшения стабильности или немаркированные патчи безопасности ожидают установки.",
        recommendedAction:
          "Проверьте и установите обновления командой `sudo dnf upgrade --refresh`.",
      };
    }

    case "UPDATES_DNF_AUTOMATIC_ENABLED": {
      const unit = strParam(p, "unit", "dnf-automatic.timer");
      return {
        title: `Автоматические обновления DNF (${unit}) включены`,
        description:
          "В systemd активен или включён таймер dnf-automatic для регулярной проверки или установки обновлений RPM.",
        potentialImpact:
          "Патчи безопасности отслеживаются или устанавливаются автоматически по расписанию.",
        recommendedAction:
          "Действий не требуется; при необходимости проверьте `upgrade_type` и `apply_updates` в `/etc/dnf/automatic.conf`.",
      };
    }

    case "UPDATES_DNF_AUTOMATIC_DISABLED":
      return {
        title: "Автоматические обновления DNF (dnf-automatic) не включены",
        description:
          "Не обнаружено активных или включённых systemd-таймеров `dnf-automatic` / `dnf5-automatic`.",
        potentialImpact:
          "Обновления безопасности будут ожидать ручного запуска `dnf upgrade`.",
        recommendedAction:
          "Рассмотрите установку и включение `dnf-automatic` (или `dnf5-plugin-automatic`) для регулярной установки патчей безопасности.",
      };

    // === UPDATES: ARCH / MANJARO / ENDEAVOUROS / CACHYOS ===
    case "UPDATES_ARCH_PENDING": {
      const count = numParam(p, "count");
      const source = strParam(p, "source", "pacman");
      return {
        title: `Доступно обновлений пакетов Arch Linux: ${count}`,
        description: `Источник \`${source}\` сообщает о доступных обновлениях rolling-release пакетов.`,
        potentialImpact:
          "В rolling-release дистрибутивах длительная задержка обновлений оставляет уязвимости незакрытыми и повышает риск конфликтов при последующем обновлении.",
        recommendedAction:
          "При необходимости просмотрите новости Arch Linux, затем обновите систему командой `sudo pacman -Syu`.",
      };
    }

    case "UPDATES_ARCH_UP_TO_DATE": {
      const localDbOnly = boolParam(p, "localDbOnly");
      return {
        title: localDbOnly
          ? "В локальной базе pacman нет ожидающих обновлений"
          : "Пакеты Arch Linux актуальны",
        description: localDbOnly
          ? "В локальной базе синхронизации pacman не найдено устаревших пакетов. Поскольку аудит строго read-only и не синхронизирует зеркала, установите `pacman-contrib` (`checkupdates`) для проверки свежих зеркал без root."
          : "Все установленные пакеты соответствуют последним версиям репозиториев по данным `checkupdates`.",
        potentialImpact: "Установленные пакеты актуальны.",
        recommendedAction: localDbOnly
          ? "Установите пакет `pacman-contrib` (содержит read-only утилиту `checkupdates`) или периодически обновляйте систему командой `sudo pacman -Syu`."
          : "Продолжайте регулярно обновлять систему командой `sudo pacman -Syu`.",
      };
    }

    // === UPDATES: OPENSUSE / SLES (ZYPPER) ===
    case "UPDATES_ZYPPER_SECURITY_PENDING": {
      const security = numParam(p, "security");
      const total = numParam(p, "total");
      return {
        title: `Доступно патчей безопасности openSUSE: ${security} (всего пакетов: ${total})`,
        description:
          "Локальные метаданные Zypper сообщают об ожидающих патчах безопасности, которые ещё не установлены.",
        potentialImpact:
          "Известные уязвимости остаются незакрытыми до установки патчей безопасности.",
        recommendedAction:
          "Обновите репозитории и установите патчи: `sudo zypper refresh && sudo zypper patch` (или `sudo zypper dup` на Tumbleweed).",
      };
    }

    case "UPDATES_ZYPPER_REGULAR_PENDING": {
      const total = numParam(p, "total");
      return {
        title: `Доступно обновлений пакетов openSUSE: ${total}`,
        description:
          "В локальном кэше Zypper обнаружены ожидающие обновления пакетов.",
        potentialImpact:
          "Исправления ошибок и улучшения стабильности ожидают установки.",
        recommendedAction:
          "Установите обновления командой `sudo zypper refresh && sudo zypper update` (или `sudo zypper dup` на Tumbleweed).",
      };
    }

    case "UPDATES_ZYPPER_UP_TO_DATE":
      return {
        title: "В локальном кэше Zypper нет ожидающих обновлений",
        description:
          "Все установленные пакеты соответствуют последним версиям в локальном кэше Zypper.",
        potentialImpact:
          "Установленные пакеты актуальны на момент последнего обновления кэша Zypper.",
        recommendedAction: "Продолжайте регулярно обновлять пакеты.",
      };

    // === FIREWALL: FIREWALLD ===
    case "FIREWALL_FIREWALLD_ACTIVE": {
      const zone = strParam(p, "zone", "unknown");
      return {
        title: `Брандмауэр firewalld активен (зона: ${zone})`,
        description:
          "Служба firewalld запущена и фильтрует входящий сетевой трафик согласно политике активной зоны.",
        potentialImpact:
          "Входящие подключения ограничиваются правилами активной зоны firewalld.",
        recommendedAction:
          "Периодически проверяйте открытые службы и порты командой `sudo firewall-cmd --list-all`.",
      };
    }

    case "FIREWALL_FIREWALLD_TRUSTED_ZONE":
      return {
        title:
          "firewalld активен, но зона по умолчанию — `trusted` (разрешён весь трафик)",
        description:
          "Служба firewalld запущена, однако зона по умолчанию `trusted` принимает любые входящие сетевые соединения без фильтрации.",
        potentialImpact:
          "Входящий сетевой трафик фактически не ограничивается по умолчанию.",
        recommendedAction:
          "Переключите зону по умолчанию на более строгую (например, `sudo firewall-cmd --set-default-zone=public`), предварительно убедившись, что нужные правила SSH/VPN сохранены.",
      };

    case "FIREWALL_FIREWALLD_DISABLED": {
      const vpns = strArrayParam(p, "vpnInterfaces");
      const vpnHint = formatFirewalldVpnRecommendationRu(vpns);
      return {
        title: "Брандмауэр firewalld отключён",
        description:
          "Пакет firewalld установлен в системе, но демон межсетевого экрана сейчас не запущен.",
        potentialImpact:
          "Любая служба, слушающая нелокальные интерфейсы, напрямую доступна из сети без фильтрации на уровне хоста.",
        recommendedAction: `Включите и запустите firewalld командой \`sudo systemctl enable --now firewalld\`, затем проверьте разрешённые службы через \`sudo firewall-cmd --list-all\`. ${vpnHint}`,
      };
    }

    // === SECURITY CONFIG: SELINUX ===
    case "SEC_SELINUX_ENFORCING":
      return {
        title: "Мандатный контроль доступа SELinux активен (Enforcing)",
        description:
          "SELinux работает в режиме Enforcing, изолируя системные службы и приложения согласно политике безопасности.",
        potentialImpact:
          "Принудительная политика SELinux существенно ограничивает ущерб при компрометации службы или приложения.",
        recommendedAction:
          "Сохраняйте SELinux в режиме Enforcing; подробности можно посмотреть командой `sestatus`.",
      };

    case "SEC_SELINUX_PERMISSIVE":
      return {
        title:
          "SELinux работает в режиме Permissive (только логирование, без блокировки)",
        description:
          "SELinux загружен в режиме Permissive: нарушения политики записываются в журнал, но не блокируются.",
        potentialImpact:
          "Изолированные службы не блокируются при попытке выполнить несанкционированные действия, пока активен режим Permissive.",
        recommendedAction:
          "Переведите SELinux обратно в режим Enforcing (`sudo setenforce 1` и `SELINUX=enforcing` в `/etc/selinux/config`) после разбора отказов политики.",
      };

    case "SEC_SELINUX_DISABLED":
      return {
        title: "Мандатный контроль доступа SELinux отключён",
        description:
          "SELinux отключён, а AppArmor не активен — система работает без активного мандатного контроля доступа (MAC).",
        potentialImpact:
          "Приложения и системные демоны выполняются без дополнительной изоляции на уровне ядра.",
        recommendedAction:
          "Включите SELinux в `/etc/selinux/config` (`SELINUX=enforcing`) и перезагрузите систему для восстановления меток файловой системы.",
      };

    // === APPLICATIONS: RPM / ZYPPER / PACMAN REPOS ===
    case "APPS_RPM_GPGCHECK_DISABLED": {
      const count = numParam(p, "count");
      return {
        title: `Отключена проверка GPG-подписей (gpgcheck=0) в репозиториях RPM/Zypper: ${count}`,
        description:
          "В одном или нескольких включённых `.repo`-файлах указано `gpgcheck=0`, что позволяет устанавливать неподписанные или подменённые RPM-пакеты.",
        potentialImpact:
          "Скомпрометированное зеркало или атака «человек посередине» могут доставить модифицированные пакеты с правами root.",
        recommendedAction:
          "Установите `gpgcheck=1` и укажите корректный `gpgkey=` для каждого включённого репозитория либо отключите недоверенные `.repo`-файлы.",
      };
    }

    case "APPS_RPM_INSECURE_HTTP_REPO": {
      const count = numParam(p, "count");
      return {
        title: `Сторонних RPM/Zypper-репозиториев с незашифрованным HTTP: ${count}`,
        description:
          "Включённые сторонние репозитории настроены через `http://` вместо `https://`.",
        potentialImpact:
          "Метаданные и загрузка пакетов открыты в сети и более уязвимы к перехвату или откату версий.",
        recommendedAction:
          "Переведите адреса сторонних репозиториев на `https://`, если поставщик это поддерживает.",
      };
    }

    case "APPS_RPM_REPOS_OK": {
      const officialCount = numParam(p, "officialCount");
      return {
        title: `Все включённые RPM/Zypper-репозитории (${officialCount}) — официальные`,
        description:
          "В `/etc/yum.repos.d/` и `/etc/zypp/repos.d/` включены только официальные репозитории дистрибутива.",
        potentialImpact:
          "Минимизирует риски цепочки поставок ПО при системных обновлениях.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "APPS_RPM_THIRD_PARTY_REPOS": {
      const count = numParam(p, "count");
      return {
        title: `Подключено сторонних RPM/Zypper-репозиториев: ${count}`,
        description:
          "Сторонние RPM-репозитории могут выполнять установочные скрипты пакетов с правами root. Оставляйте только поставщиков, которым доверяете.",
        potentialImpact:
          "Каждый внешний репозиторий расширяет границу доверия цепочки поставок ПО.",
        recommendedAction:
          "Периодически проверяйте включённые `.repo`-файлы и отключайте репозитории программ, которыми больше не пользуетесь.",
      };
    }

    case "APPS_PACMAN_SIGLEVEL_NEVER": {
      const count = numParam(p, "count");
      return {
        title: `Отключена проверка подписей (SigLevel = Never) в /etc/pacman.conf (секций: ${count})`,
        description:
          "В одной или нескольких секциях `/etc/pacman.conf` задано `SigLevel = Never` (или `PackageNever`), что отключает криптографическую проверку пакетов.",
        potentialImpact:
          "Скомпрометированное зеркало или злоумышленник могут подменить пакеты, устанавливаемые с правами root.",
        recommendedAction:
          "Верните `SigLevel = Required DatabaseOptional` в `[options]` и не используйте `SigLevel = Never` для репозиториев.",
      };
    }

    case "APPS_PACMAN_INSECURE_HTTP_REPO": {
      const count = numParam(p, "count");
      return {
        title: `В /etc/pacman.conf указаны HTTP-серверы репозиториев: ${count}`,
        description:
          "В `/etc/pacman.conf` обнаружены прямые директивы `Server = http://...` без шифрования TLS.",
        potentialImpact:
          "Загрузка пакетов по открытому HTTP раскрывает сетевой трафик и облегчает перехват.",
        recommendedAction:
          "Переключите прямые серверы репозиториев на `https://`-зеркала.",
      };
    }

    case "APPS_PACMAN_REPOS_OK": {
      const repoCount = numParam(p, "repoCount");
      const thirdPartyCount = numParam(p, "thirdPartyCount");
      return {
        title: `Проверка /etc/pacman.conf пройдена (репозиториев: ${repoCount}, сторонних: ${thirdPartyCount})`,
        description:
          "Директив `SigLevel = Never` в `/etc/pacman.conf` не обнаружено.",
        potentialImpact:
          "Криптографическая проверка подписей пакетов pacman остаётся активной.",
        recommendedAction:
          "Поддерживайте `archlinux-keyring` в актуальном состоянии и периодически проверяйте сторонние репозитории в `/etc/pacman.conf`.",
      };
    }

    // === PERMISSIONS: SSH & GPG KEY HYGIENE (v0.7.0) ===
    case "LINUX_SSH_GPG_KEY_PERMISSIONS_BROAD": {
      const count = numParam(p, "count");
      return {
        title: `Слишком широкие права доступа к ключам SSH/GPG (объектов: ${count})`,
        description:
          "Один или несколько каталогов SSH/GPG или файлов закрытых ключей имеют права доступа для группы или остальных пользователей (установлены биты из маски 0077).",
        potentialImpact:
          "Другие локальные пользователи или скомпрометированные процессы могут прочитать или изменить закрытые ключи SSH/GPG, а OpenSSH может отказаться использовать ключи со слабыми правами.",
        recommendedAction:
          "Ограничьте права доступа к каталогам и закрытым ключам: `chmod 700 ~/.ssh ~/.gnupg` (для существующих каталогов) и `chmod 600 ~/.ssh/id_* ~/.ssh/*.pem` (кроме файлов `.pub`).",
      };
    }

    case "LINUX_SSH_GPG_KEY_PERMISSIONS_OK": {
      const checkedCount = numParam(p, "checkedCount");
      return {
        title: `Права доступа к ключам SSH и GPG настроены строго (проверено: ${checkedCount})`,
        description:
          "Все проверенные каталоги SSH/GPG и файлы закрытых ключей ограничивают доступ для группы и остальных пользователей (0700/0600 или строже).",
        potentialImpact:
          "Закрытые ключи SSH и GPG защищены от доступа других локальных пользователей.",
        recommendedAction: "Действий не требуется.",
      };
    }

    // === NETWORK: DNS-OVER-TLS (systemd-resolved, v0.7.0) ===
    case "LINUX_DNS_OVER_TLS_ENABLED":
      return {
        title: "DNS-over-TLS строго включён в systemd-resolved",
        description:
          "В конфигурации systemd-resolved задано `DNSOverTLS=yes`, поэтому DNS-запросы к вышестоящим серверам шифруются по TLS.",
        potentialImpact:
          "Защищает DNS-запросы от пассивного перехвата и подмены в недоверенных сетях.",
        recommendedAction: "Действий не требуется.",
      };

    case "LINUX_DNS_OVER_TLS_OPPORTUNISTIC":
      return {
        title: "DNS-over-TLS включён в режиме opportunistic (systemd-resolved)",
        description:
          "В systemd-resolved задано `DNSOverTLS=opportunistic`: запросы шифруются при поддержке DoT сервером, но при сбое TLS выполняется откат на открытый DNS.",
        potentialImpact:
          "Повышает приватность DNS при наличии поддержки, однако в враждебной сети возможен принудительный откат на незашифрованный DNS.",
        recommendedAction:
          "Для строгого шифрования без отката укажите DNS-серверы с поддержкой DoT и задайте `DNSOverTLS=yes` в `/etc/systemd/resolved.conf.d/`.",
      };

    case "LINUX_DNS_OVER_TLS_DISABLED": {
      const mode = strParam(p, "mode", "unset");
      return {
        title: `DNS-over-TLS не включён в systemd-resolved (режим: ${mode})`,
        description:
          "Служба systemd-resolved настроена или активна, но директива `DNSOverTLS` отключена или не задана: DNS-запросы отправляются в открытом виде.",
        potentialImpact:
          "DNS-запросы могут просматриваться или подменяться в локальной сети, у провайдера или в публичном Wi-Fi.",
        recommendedAction:
          "Создайте drop-in файл в `/etc/systemd/resolved.conf.d/` (например, `10-dot.conf`) с секцией `[Resolve]` и параметром `DNSOverTLS=yes` (для DoT-серверов) или `DNSOverTLS=opportunistic`, затем перезапустите `systemd-resolved`.",
      };
    }

    // === STARTUP: CRON & USER SYSTEMD TIMERS (v0.7.0) ===
    case "LINUX_STARTUP_CRON_SUSPICIOUS": {
      const count = numParam(p, "count");
      return {
        title: `Обнаружены подозрительные команды в задачах cron/таймерах: ${count}`,
        description:
          "Одна или несколько записей в `/etc/crontab`, `/etc/cron.d/*` или пользовательских таймерах systemd содержат загрузку скриптов в оболочку (`curl`/`wget | sh`), запуск из временных каталогов (`/tmp/`, `/dev/shm/`, `/var/tmp/`) или декодирование `base64 -d`.",
        potentialImpact:
          "Планировщик задач может использоваться для скрытого закрепления в системе или автоматического запуска непроверенного кода.",
        recommendedAction:
          "Проверьте каждый указанный файл cron или пользовательский юнит systemd (`.timer`/`.service`) и удалите либо замените непроверенные команды.",
      };
    }

    case "LINUX_STARTUP_CRON_OK": {
      const sourcesCount = numParam(p, "sourcesCount");
      const entriesCount = numParam(p, "entriesCount");
      return {
        title: `Задачи cron и пользовательские таймеры systemd проверены (источников: ${sourcesCount}, команд: ${entriesCount})`,
        description:
          "В доступных для чтения системных файлах cron и пользовательских таймерах systemd не найдено подозрительных шаблонов запуска.",
        potentialImpact:
          "Типовые признаки скрытого закрепления в проверенных задачах планировщика не обнаружены.",
        recommendedAction: "Действий не требуется.",
      };
    }

    default:
      return null;
  }
}
