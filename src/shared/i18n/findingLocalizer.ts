import type { Finding, SupportedLocale } from "@/shared/types";
import { localizeLinuxV6FindingRu } from "./findingLocalizerLinuxV6";
import { localizeWindowsV6FindingRu } from "./findingLocalizerWindowsV6";
import { localizeAndroidV6FindingRu } from "./findingLocalizerAndroidV6";

export interface LocalizedFindingText {
  title: string;
  description: string;
  potentialImpact: string;
  recommendedAction: string;
}

function numParam(params: Record<string, unknown>, key: string): number {
  const v = params[key];
  return typeof v === "number" ? v : Number(v ?? 0);
}

function strParam(params: Record<string, unknown>, key: string, fallback = ""): string {
  const v = params[key];
  return typeof v === "string" && v.length > 0 ? v : fallback;
}

function strArrayParam(params: Record<string, unknown>, key: string): string[] {
  const v = params[key];
  if (!Array.isArray(v)) return [];
  return v.map((item) => String(item));
}

function formatVpnRecommendationRu(vpnInterfaces: string[]): string {
  const primary = vpnInterfaces[0];
  if (primary) {
    return `ВАЖНО ДЛЯ ПОЛЬЗОВАТЕЛЕЙ VPN: обнаружен активный VPN-интерфейс \`${primary}\` (${vpnInterfaces.join(", ")}). Включение UFW со стандартными правилами с высокой вероятностью сломает VPN-соединение, пока брандмауэр не настроен. Сначала разрешите трафик VPN-туннеля (например: \`sudo ufw allow in on ${primary} && sudo ufw allow out on ${primary}\`) и убедитесь, что правила вашего VPN-клиента разрешены.`;
  }
  return "ВАЖНО ДЛЯ ПОЛЬЗОВАТЕЛЕЙ VPN: если вы пользуетесь VPN (TUN / WireGuard / OpenVPN / sing-box), включение UFW со стандартными правилами с высокой вероятностью сломает VPN, пока вы не разрешите трафик VPN-интерфейса (например: `sudo ufw allow in on tun0 && sudo ufw allow out on tun0`).";
}

/**
 * Localizes finding prose dynamically by `ruleId` and `params` while keeping
 * raw `technicalEvidence` untouched as verbatim system output.
 */
export function localizeFinding(
  finding: Finding,
  locale: SupportedLocale,
): LocalizedFindingText {
  if (locale !== "ru") {
    return {
      title: finding.title,
      description: finding.description,
      potentialImpact: finding.potentialImpact,
      recommendedAction: finding.recommendedAction,
    };
  }

  const p = finding.params ?? {};

  switch (finding.ruleId) {
    // === A. FIREWALL ===
    case "FIREWALL_NO_TOOL_DETECTED": {
      const vpns = strArrayParam(p, "vpnInterfaces");
      const vpnHint = formatVpnRecommendationRu(vpns);
      return {
        title: "Средства управления брандмауэром не обнаружены",
        description:
          "В стандартных системных путях не найдено ни одного инструмента фильтрации трафика (ufw, nftables, iptables или firewalld).",
        potentialImpact:
          "Без локального межсетевого экрана любая служба, слушающая нелокальный сетевой интерфейс, может быть доступна из локальной сети или интернета.",
        recommendedAction: `Установите и включите UFW (\`sudo apt install ufw && sudo ufw default deny incoming && sudo ufw enable\`), предварительно проверив правила удалённого доступа. ${vpnHint}`,
      };
    }

    case "FIREWALL_UFW_ACTIVE":
      return {
        title: "Брандмауэр UFW активен и фильтрует трафик",
        description:
          "Uncomplicated Firewall (UFW) активно применяет правила фильтрации пакетов на уровне ядра с ограничивающей политикой для входящих подключений.",
        potentialImpact:
          "Входящий сетевой трафик фильтруется согласно активной политике UFW.",
        recommendedAction:
          "Периодически просматривайте разрешённые правила командой `sudo ufw status numbered`.",
      };

    case "FIREWALL_UFW_DEFAULT_ALLOW":
      return {
        title: "UFW активен, но политика по умолчанию разрешает входящие подключения",
        description:
          "Брандмауэр UFW включён, однако его политика по умолчанию (`allow incoming`) пропускает любые входящие соединения, если они не запрещены явно.",
        potentialImpact:
          "Входящий сетевой трафик не блокируется по умолчанию.",
        recommendedAction:
          "Переведите политику по умолчанию в режим запрета (`sudo ufw default deny incoming`), предварительно убедившись, что нужные правила для VPN/SSH разрешены.",
      };

    case "FIREWALL_UFW_CONFIG_ENABLED":
      return {
        title: "UFW включён в конфигурации",
        description:
          "В файле конфигурации `/etc/ufw/ufw.conf` задан параметр `ENABLED=yes`.",
        potentialImpact:
          "Брандмауэр UFW настроен на фильтрацию сетевого трафика хоста.",
        recommendedAction:
          "Проверьте активные правила и политику по умолчанию командой `sudo ufw status verbose`.",
      };

    case "FIREWALL_LIVE_RULES_UNAVAILABLE":
      return {
        title: "Живые правила брандмауэра не удалось проверить без прав root",
        description:
          "Запуск от обычного пользователя не позволяет прочитать действующие правила фильтрации ядра и файл `/etc/ufw/user.rules`.",
        potentialImpact:
          "Без проверки с повышенными правами нельзя исключить избыточно разрешающие правила или открытую политику по умолчанию.",
        recommendedAction:
          "Выполните `sudo ufw status verbose` в терминале и убедитесь, что для входящих подключений задана политика `deny`.",
      };

    case "FIREWALL_UFW_DISABLED": {
      const vpns = strArrayParam(p, "vpnInterfaces");
      const vpnHint = formatVpnRecommendationRu(vpns);
      return {
        title: "Брандмауэр UFW отключён",
        description:
          "UFW установлен в системе, но фильтрация пакетов сейчас выключена (`ENABLED=no` в `/etc/ufw/ufw.conf`).",
        potentialImpact:
          "Любая служба, слушающая внешние или LAN-интерфейсы, доступна другим устройствам в сети без фильтрации на уровне хоста.",
        recommendedAction: `Убедитесь, какие входящие порты действительно нужны, затем включите UFW: \`sudo ufw default deny incoming && sudo ufw enable\`. ${vpnHint}`,
      };
    }

    case "FIREWALL_STATUS_INCONCLUSIVE":
      return {
        title: "Не удалось достоверно определить состояние брандмауэра",
        description:
          "Инструменты брандмауэра обнаружены, но действующие правила фильтрации недоступны с текущими правами пользователя.",
        potentialImpact:
          "Фактическая защита входящего трафика не подтверждена; не следует считать подключения заблокированными.",
        recommendedAction:
          "Проверьте активные правила вручную с помощью `sudo ufw status verbose` или `sudo nft list ruleset`.",
      };

    // === B. UPDATES ===
    case "UPDATES_CACHE_STALE": {
      const days = numParam(p, "ageDays");
      return {
        title: `Локальный индекс пакетов APT устарел (${days} дн.)`,
        description:
          "Списки пакетов APT давно не обновлялись, поэтому сведения о доступных обновлениях могут быть неактуальны.",
        potentialImpact:
          "Недавно вышедшие исправления безопасности могут не отображаться до обновления индекса пакетов.",
        recommendedAction:
          "Обновите списки пакетов командой `sudo apt update` перед проверкой обновлений безопасности.",
      };
    }

    case "UPDATES_SECURITY_PENDING": {
      const security = numParam(p, "security");
      const total = numParam(p, "total");
      return {
        title: `Доступно обновлений безопасности: ${security} (всего пакетов: ${total})`,
        description:
          "Локальный кэш APT содержит неустановленные обновления пакетов с меткой безопасности.",
        potentialImpact:
          "Известные уязвимости в установленных пакетах остаются незакрытыми до установки обновлений.",
        recommendedAction:
          "Просмотрите и установите обновления вручную: `sudo apt update && sudo apt upgrade`.",
      };
    }

    case "UPDATES_REGULAR_PENDING": {
      const total = numParam(p, "total");
      return {
        title: `Доступно обновлений пакетов: ${total} (обновлений безопасности: 0)`,
        description:
          "В локальном кэше APT есть обычные обновления пакетов; критичных обновлений с меткой безопасности сейчас нет.",
        potentialImpact:
          "Ожидают установки исправления ошибок и улучшения стабильности.",
        recommendedAction:
          "Установите обновления в удобное время командой `sudo apt update && sudo apt upgrade`.",
      };
    }

    case "UPDATES_UP_TO_DATE":
      return {
        title: "Все пакеты актуальны по локальному кэшу APT",
        description:
          "Установленные пакеты соответствуют последним версиям, известным локальному кэшу APT.",
        potentialImpact:
          "Система актуальна на момент последнего обновления списков пакетов.",
        recommendedAction: "Продолжайте регулярно обновлять систему.",
      };

    case "UPDATES_CHECK_UNAVAILABLE":
      return {
        title: "Не удалось проверить доступные обновления APT",
        description:
          "Ни `/usr/lib/update-notifier/apt-check`, ни симуляция `apt-get -s upgrade` не вернули корректных данных.",
        potentialImpact:
          "Актуальность установленных пакетов невозможно проверить автоматически.",
        recommendedAction:
          "Проверьте обновления вручную командой `apt list --upgradable`.",
      };

    case "UPDATES_UNATTENDED_ENABLED":
      return {
        title: "Автоматические обновления безопасности (unattended-upgrades) включены",
        description:
          "Периодическая автоустановка обновлений безопасности настроена в `/etc/apt/apt.conf.d/20auto-upgrades`.",
        potentialImpact:
          "Исправления безопасности устанавливаются автоматически по расписанию.",
        recommendedAction: "Действий не требуется.",
      };

    case "UPDATES_UNATTENDED_DISABLED":
      return {
        title: "Автоматические обновления безопасности отключены",
        description:
          "Параметр `APT::Periodic::Unattended-Upgrade` отключён или не равен `1` в `/etc/apt/apt.conf.d/20auto-upgrades`.",
        potentialImpact:
          "Обновления безопасности не будут устанавливаться до ручного запуска обновления.",
        recommendedAction:
          "Рассмотрите включение автоматических обновлений безопасности: `sudo dpkg-reconfigure -plow unattended-upgrades`.",
      };

    case "UPDATES_UNATTENDED_NOT_CONFIGURED":
      return {
        title: "Конфигурация автоматических обновлений безопасности не найдена",
        description:
          "Файл `/etc/apt/apt.conf.d/20auto-upgrades` отсутствует в системе.",
        potentialImpact:
          "Обновления безопасности могут не устанавливаться автоматически.",
        recommendedAction:
          "Рассмотрите установку и настройку пакета `unattended-upgrades`.",
      };

    // === C. SSH ===
    case "SSH_NOT_INSTALLED":
      return {
        title: "SSH-сервер OpenSSH не установлен",
        description:
          "В системе не найдены бинарник `/usr/sbin/sshd`, активная служба SSH или файл `/etc/ssh/sshd_config`.",
        potentialImpact:
          "Поверхность атаки через удалённый вход по SSH отсутствует.",
        recommendedAction:
          "Действий не требуется, если удалённый доступ по SSH вам не нужен.",
      };

    case "SSH_CONFIG_PARTIALLY_UNREADABLE":
      return {
        title: "Некоторые файлы конфигурации SSH недоступны для чтения",
        description:
          "Ограничения прав доступа не позволили прочитать все файлы конфигурации SSH-сервера.",
        potentialImpact:
          "Директивы в недоступных для чтения файлах могут менять итоговые параметры безопасности SSH.",
        recommendedAction:
          "Проверьте действующую конфигурацию SSH вручную командой `sudo sshd -T`.",
      };

    case "SSH_PERMIT_ROOT_LOGIN_YES":
      return {
        title: "SSH разрешает прямой вход под root по паролю",
        description:
          "Директива `PermitRootLogin` установлена в `yes`, что позволяет напрямую авторизовываться под суперпользователем по SSH.",
        potentialImpact:
          "Существенно повышает риск подбора пароля и прямой компрометации учётной записи root.",
        recommendedAction:
          "Задайте `PermitRootLogin no` в `/etc/ssh/sshd_config.d/99-hardening.conf` и перезагрузите `sshd`, предварительно проверив вход под обычным пользователем с sudo.",
      };

    case "SSH_PERMIT_ROOT_LOGIN_RESTRICTED": {
      const val = strParam(p, "value", "no");
      return {
        title: "Прямой вход под root по паролю через SSH запрещён",
        description: `Действующее значение директивы PermitRootLogin: \`${val}\`.`,
        potentialImpact:
          "Прямой подбор пароля к учётной записи root через SSH заблокирован.",
        recommendedAction:
          "Сохраняйте `PermitRootLogin` в значении `no` или `prohibit-password`.",
      };
    }

    case "SSH_PASSWORD_AUTH_ENABLED":
      return {
        title: "В SSH включена аутентификация по паролю",
        description:
          "Параметр `PasswordAuthentication` разрешает вход по паролю вместо строгого использования SSH-ключей.",
        potentialImpact:
          "Если порт SSH доступен по сети, сервер подвержен автоматизированному перебору паролей.",
        recommendedAction:
          "Настройте вход по SSH-ключам, убедитесь что он работает, затем задайте `PasswordAuthentication no`.",
      };

    case "SSH_PASSWORD_AUTH_DISABLED":
      return {
        title: "Аутентификация по паролю в SSH отключена",
        description:
          "SSH-сервер отклоняет вход по паролю в пользу более стойких методов (например, по открытому ключу).",
        potentialImpact:
          "Исключает атаки перебора паролей против SSH-сервера.",
        recommendedAction: "Действий не требуется.",
      };

    case "SSH_PERMIT_EMPTY_PASSWORDS":
      return {
        title: "SSH разрешает вход с пустыми паролями",
        description: "Директива `PermitEmptyPasswords` установлена в `yes`.",
        potentialImpact:
          "Учётные записи без пароля могут быть доступны удалённо без аутентификации.",
        recommendedAction:
          "Немедленно установите `PermitEmptyPasswords no` и перезагрузите службу `sshd`.",
      };

    case "SSH_X11_FORWARDING_ENABLED":
      return {
        title: "В SSH включена переадресация X11 (X11Forwarding)",
        description:
          "Параметр `X11Forwarding` включён на активном SSH-сервере.",
        potentialImpact:
          "Незначительно расширяет поверхность атаки графической сессии при запуске удалённых GUI-приложений.",
        recommendedAction:
          "Задайте `X11Forwarding no`, если удалённый вывод графических окон не используется.",
      };

    // === D. NETWORK ===
    case "NETWORK_PROCESS_VISIBILITY_LIMITED": {
      const count = numParam(p, "hiddenCount");
      return {
        title: `Имена процессов скрыты для ${count} слушающих сокетов`,
        description:
          "Ядро Linux скрывает имена процессов-владельцев для сокетов других пользователей (включая `root`), когда проверка запускается без повышенных привилегий.",
        potentialImpact:
          "Адреса привязки и порты определены точно, но для идентификации root-процессов требуются права администратора.",
        recommendedAction:
          "Чтобы увидеть все процессы-владельцы сокетов, выполните в терминале `sudo ss -tulnp`.",
      };
    }

    case "NETWORK_SENSITIVE_PORT_EXPOSED": {
      const ports = strArrayParam(p, "ports");
      return {
        title: `Обнаружены чувствительные порты на сетевых интерфейсах (${ports.join(", ")})`,
        description:
          "Службы, обычно предназначенные только для локального или доверенного доступа (БД, кэши, нешифрованные протоколы, Docker API), слушают нелокальные сетевые адреса.",
        potentialImpact:
          "При отсутствии строгих правил брандмауэра эти службы могут быть доступны с других устройств в сети.",
        recommendedAction:
          "Перепривяжите внутренние службы к `127.0.0.1` / `::1`, если удалённый доступ не нужен, и включите брандмауэр.",
      };
    }

    case "NETWORK_EXPOSED_SERVICES": {
      const count = numParam(p, "count");
      return {
        title: `На сетевых интерфейсах слушают ${count} сокет(ов)`,
        description:
          "Один или несколько TCP/UDP-сокетов привязаны ко всем интерфейсам (`0.0.0.0` / `::`) или к LAN-адресу вместо локального loopback.",
        potentialImpact:
          "Службы, слушающие сетевые интерфейсы, увеличивают доступную из сети поверхность атаки (особенно в публичных Wi-Fi сетях).",
        recommendedAction:
          "Проверьте список в технических доказательствах: ограничьте ненужные службы адресом `127.0.0.1` или закройте доступ брандмауэром.",
      };
    }

    case "NETWORK_NO_EXTERNAL_EXPOSURE":
      return {
        title: "Сетевые (внешние) открытые порты не обнаружены",
        description:
          "Все обнаруженные слушающие службы ограничены исключительно локальным интерфейсом loopback.",
        potentialImpact: "Минимальная входящая сетевая поверхность атаки.",
        recommendedAction: "Действий не требуется.",
      };

    case "NETWORK_LOOPBACK_SERVICES": {
      const count = numParam(p, "count");
      return {
        title: `Обнаружено ${count} локальных служб (только loopback)`,
        description:
          "Эти службы слушают только адреса `127.0.0.0/8` или `::1` и недоступны напрямую из внешней сети.",
        potentialImpact: "Изолированы от прямых внешних сетевых подключений.",
        recommendedAction: "Информационный перечень; действий не требуется.",
      };
    }

    // === E. STARTUP ===
    case "STARTUP_UNUSUAL_EXEC_PATH": {
      const count = numParam(p, "count");
      return {
        title: `Записи автозапуска с нетипичными или временными путями (${count})`,
        description:
          "Одна или несколько записей автозапуска запускают файлы из временных каталогов (`/tmp`, `/dev/shm`) или сетевых конвейеров. Это не доказывает вредоносность, но требует ручной проверки.",
        potentialImpact:
          "Неизвестные элементы автозапуска из доступных для записи директорий могут указывать на лишнее фоновое ПО или механизмы закрепления.",
        recommendedAction:
          "Проверьте перечисленные `.desktop`-файлы и убедитесь, что вы доверяете запускаемому файлу.",
      };
    }

    case "STARTUP_HIGH_USER_COUNT": {
      const count = numParam(p, "count");
      return {
        title: `Большое количество пользовательских записей автозапуска (${count})`,
        description:
          "При входе в систему автоматически запускается значительное число приложений.",
        potentialImpact:
          "Увеличивает фоновую поверхность атаки и усложняет обнаружение неожиданных элементов автозапуска.",
        recommendedAction:
          "Проверьте `~/.config/autostart` и отключите приложения, автозапуск которых вам не нужен.",
      };
    }

    case "STARTUP_INVENTORY": {
      const svcs = numParam(p, "systemdServicesCount");
      const apps = numParam(p, "autostartCount");
      return {
        title: `Включено служб systemd: ${svcs}, активных записей автозапуска: ${apps}`,
        description:
          "Инвентаризация включённых системных служб и элементов автозапуска рабочего стола.",
        potentialImpact:
          "Обеспечивает прозрачный обзор ПО, запускаемого автоматически при старте системы и входе пользователя.",
        recommendedAction:
          "Периодически пересматривайте список служб и автозапуска, отключая неиспользуемые.",
      };
    }

    // === F. PERMISSIONS ===
    case "PERMISSIONS_EXTRA_UID_ZERO": {
      const accounts = strArrayParam(p, "accounts").join(", ");
      return {
        title: `Обнаружены сторонние учётные записи с UID 0: ${accounts}`,
        description:
          "Помимо `root`, в `/etc/passwd` найдена учётная запись с UID 0, обладающая полными правами суперпользователя.",
        potentialImpact:
          "Дополнительные аккаунты с UID 0 обходят стандартный аудит `sudo` и снижают контроль над привилегированным доступом.",
        recommendedAction:
          "Немедленно проверьте эти учётные записи и удалите их или измените UID, если они не авторизованы.",
      };
    }

    case "PERMISSIONS_UID_ZERO_OK":
      return {
        title: "Только учётная запись `root` имеет UID 0",
        description:
          "В `/etc/passwd` не обнаружено сторонних учётных записей с правами UID 0.",
        potentialImpact:
          "Идентичность суперпользователя корректно ограничена учётной записью `root`.",
        recommendedAction: "Действий не требуется.",
      };

    case "PERMISSIONS_MANY_ADMIN_USERS": {
      const users = strArrayParam(p, "users");
      return {
        title: `Административные права (sudo/wheel) выданы ${users.length} пользователям`,
        description:
          "Несколько локальных учётных записей входят в административные группы с правом повышения привилегий до root.",
        potentialImpact:
          "Компрометация любой из этих учётных записей позволяет получить полный контроль над системой.",
        recommendedAction:
          "Проверьте состав административных групп и уберите аккаунты, которым права `sudo` не требуются.",
      };
    }

    case "PERMISSIONS_ADMIN_USERS_INVENTORY": {
      const users = strArrayParam(p, "users");
      return {
        title: `Участники административных групп: ${users.length > 0 ? users.join(", ") : "нет"}`,
        description: "Проверен состав групп `sudo` и `wheel`.",
        potentialImpact:
          "Круг учётных записей с административными правами ограничен.",
        recommendedAction:
          "Сохраняйте членство в административных группах только для необходимых учётных записей.",
      };
    }

    case "PERMISSIONS_ROOT_EQUIV_GROUPS":
      return {
        title: "Пользователь состоит в root-эквивалентных группах контейнеров (docker/lxd)",
        description:
          "Членство в группе `docker` или `lxd` позволяет смонтировать файловую систему хоста в привилегированный контейнер, что фактически эквивалентно доступу `root` без пароля.",
        potentialImpact:
          "Любой процесс, запущенный от имени указанного пользователя, может повысить привилегии до `root` без запроса пароля `sudo`.",
        recommendedAction:
          "Оставляйте пользователя в группах `docker`/`lxd` только если это действительно нужно; рассмотрите rootless Docker/Podman или удаление неиспользуемого членства.",
      };

    case "PERMISSIONS_SENSITIVE_FILE_MODE":
      return {
        title: "Избыточные права доступа на критичных файлах безопасности",
        description:
          "Один или несколько критичных файлов аутентификации или ключей имеют более широкие права для группы или остальных пользователей, чем рекомендуется.",
        potentialImpact:
          "Локальные пользователи без прав могут получить доступ к приватным ключам или настройкам аутентификации.",
        recommendedAction:
          "Ограничьте права доступа (например: `chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/id_*`, `chmod 640 /etc/shadow`, `chmod 440 /etc/sudoers`).",
      };

    case "PERMISSIONS_SENSITIVE_FILES_OK":
      return {
        title: "Права доступа к критичным системным файлам и SSH корректны",
        description:
          "Проверенные файлы аутентификации, привилегий и SSH-ключей имеют безопасные права доступа.",
        potentialImpact:
          "Учётные данные и конфигурация привилегий защищены от несанкционированного локального чтения.",
        recommendedAction: "Действий не требуется.",
      };

    case "PERMISSIONS_SUDOERS_NOPASSWD_FOUND": {
      const count = numParam(p, "count");
      return {
        title: `Обнаружены правила беспарольного sudo (NOPASSWD): ${count}`,
        description:
          "В `/etc/sudoers` или `/etc/sudoers.d/` найдены правила, позволяющие выполнять команды с правами root без ввода пароля.",
        potentialImpact:
          "При компрометации сессии пользователя злоумышленник сможет выполнить разрешённые команды от root без повторной аутентификации.",
        recommendedAction:
          "Проверьте каждую запись `NOPASSWD` через `sudo visudo` и удалите те, которые больше не нужны.",
      };
    }

    case "PERMISSIONS_SUDOERS_OK": {
      const filesChecked = numParam(p, "filesChecked");
      return {
        title: "Правила беспарольного sudo (NOPASSWD) не обнаружены",
        description: `С повышенными правами проверено файлов конфигурации sudoers: ${filesChecked}; активных правил \`NOPASSWD\` не найдено.`,
        potentialImpact:
          "Повышение привилегий через `sudo` требует подтверждения паролем.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "PERMISSIONS_SUDOERS_CONTENT_UNREADABLE":
      return {
        title: "Содержимое `/etc/sudoers` не проверено без прав root",
        description:
          "Файл `/etc/sudoers` защищён правами `0440 root:root`, поэтому проверка правил `NOPASSWD` и расширенных разрешений требует повышенных привилегий.",
        potentialImpact:
          "Наличие нестандартных беспарольных правил `sudo` невозможно подтвердить в непривилегированном режиме.",
        recommendedAction:
          "Проверьте правила вручную командой `sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d/`.",
      };

    // === G. SECURITY CONFIG ===
    case "SEC_OS_IDENTIFIED": {
      const osName = strParam(p, "osName", "Linux");
      const kernel = strParam(p, "kernel", "");
      return {
        title: `${osName} (Ядро ${kernel})`,
        description:
          "Версия операционной системы и ядра определены по системным метаданным.",
        potentialImpact:
          "Точное определение ОС гарантирует соответствие проверок возможностям хоста.",
        recommendedAction:
          "Используйте поддерживаемый выпуск ОС с активными обновлениями безопасности.",
      };
    }

    case "SEC_APPARMOR_ENABLED":
      return {
        title: "Мандатный контроль доступа AppArmor включён",
        description:
          "Модуль AppArmor активен в ядре Linux и изолирует приложения с помощью профилей безопасности.",
        potentialImpact:
          "Ограничивает возможный ущерб при компрометации изолированного системного или пользовательского приложения.",
        recommendedAction:
          "Оставляйте AppArmor включённым; список загруженных профилей можно посмотреть командой `sudo aa-status`.",
      };

    case "SEC_APPARMOR_UNAVAILABLE":
      return {
        title: "Не удалось проверить состояние AppArmor (MAC)",
        description:
          "Индикаторы модулей безопасности ядра (LSM) и `aa-status` оказались недоступны.",
        potentialImpact:
          "Состояние мандатной изоляции приложений не подтверждено.",
        recommendedAction:
          "Проверьте состояние AppArmor вручную командой `sudo aa-status`.",
      };

    case "SEC_APPARMOR_DISABLED":
      return {
        title: "Мандатный контроль доступа AppArmor отключён",
        description:
          "Модуль AppArmor не активен в текущем запущенном ядре.",
        potentialImpact:
          "Приложения выполняются без мандатного ограничения профилями AppArmor.",
        recommendedAction:
          "Включите службу AppArmor и проверьте, что параметры загрузки ядра содержат `apparmor=1 security=apparmor`.",
      };

    case "SEC_KERNEL_HARDENING_WEAKENED": {
      const weakened = strArrayParam(p, "weakened");
      return {
        title: `Ослаблены защитные параметры ядра sysctl (${weakened.length})`,
        description:
          "Один или несколько защитных параметров ядра Linux (ASLR, ограничения указателей/dmesg, защита ссылок или SYN cookies) отключены или ослаблены.",
        potentialImpact:
          "Ослабление механизмов защиты ядра упрощает эксплуатацию ошибок памяти и локальное повышение привилегий.",
        recommendedAction:
          "Проверьте пользовательские файлы `/etc/sysctl.d/*.conf` и восстановите рекомендуемые значения (например, `kernel.randomize_va_space=2`, `fs.protected_symlinks=1`).",
      };
    }

    case "SEC_KERNEL_HARDENING_OK": {
      const count = numParam(p, "verifiedCount");
      return {
        title: `Все ${count} проверенных защитных параметров ядра настроены корректно`,
        description:
          "Активны ASLR, ограничения указателей ядра и dmesg, защита символических/жёстких ссылок, ptrace и TCP SYN cookies.",
        potentialImpact:
          "Базовые механизмы защиты ядра от эксплуатации уязвимостей активны.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "SEC_DISK_ENCRYPTION_DETECTED":
      return {
        title: "Обнаружено шифрование диска LUKS / dm-crypt",
        description:
          "На этом компьютере обнаружен зашифрованный блочный том.",
        potentialImpact:
          "Данные на диске защищены при физической потере или краже устройства/накопителя.",
        recommendedAction:
          "Храните резервную копию ключа восстановления в безопасном автономном месте.",
      };

    case "SEC_DISK_ENCRYPTION_NOT_DETECTED":
      return {
        title: "Шифрование диска на уровне ОС (LUKS) не обнаружено",
        description:
          "Через `lsblk` и `/etc/crypttab` не найдено томов `dm-crypt` / `crypto_LUKS`. Аппаратное шифрование накопителя (SED) или шифрование отдельных папок может здесь не отображаться.",
        potentialImpact:
          "Без шифрования диска физический доступ к накопителю позволяет прочитать незашифрованные файлы в обход ОС.",
        recommendedAction:
          "Рассмотрите использование полного шифрования диска (LUKS) на переносных устройствах или шифрование чувствительных каталогов.",
      };

    case "SEC_DISK_ENCRYPTION_UNAVAILABLE":
      return {
        title: "Не удалось определить статус шифрования диска",
        description:
          "Ни `/etc/crypttab`, ни утилита `lsblk` не предоставили однозначных сведений о шифровании разделов.",
        potentialImpact:
          "Статус защиты данных при физическом доступе к диску не подтверждён.",
        recommendedAction:
          "Проверьте наличие шифрования вручную командой `lsblk -f`.",
      };

    // === H. APPLICATIONS & PACKAGES HYGIENE ===
    case "APPS_APT_UNSIGNED_REPO": {
      const count = numParam(p, "count");
      return {
        title: `Отключена проверка GPG-подписи (trusted=yes) в ${count} репозитории(ях) APT`,
        description:
          "Один или несколько APT-репозиториев содержат опцию `trusted=yes`, из-за чего APT принимает пакеты без проверки криптографической подписи.",
        potentialImpact:
          "При компрометации зеркала или MITM-атаке в систему могут быть установлены подменённые пакеты с правами `root`.",
        recommendedAction:
          "Уберите `trusted=yes`, настройте проверку ключом `Signed-By` или удалите ненужный репозиторий из `/etc/apt/sources.list.d/`.",
      };
    }

    case "APPS_APT_INSECURE_HTTP_REPO": {
      const count = numParam(p, "count");
      return {
        title: `Сторонние репозитории APT используют незашифрованный HTTP (${count})`,
        description:
          "Внешние сторонние репозитории пакетов настроены по `http://` вместо `https://`.",
        potentialImpact:
          "Метаданные и запросы на загрузку пакетов передаются открыто по сети и легче поддаются перехвату или подмене.",
        recommendedAction:
          "Переведите адреса сторонних репозиториев на `https://`, если издатель поддерживает HTTPS.",
      };
    }

    case "APPS_APT_OFFICIAL_ONLY":
      return {
        title: "Подключены только официальные репозитории Ubuntu/Debian",
        description:
          "В `/etc/apt/sources.list.d/` не обнаружено сторонних PPA или внешних APT-репозиториев.",
        potentialImpact:
          "Минимальная поверхность риска цепочки поставок при обновлении системных пакетов.",
        recommendedAction: "Действий не требуется.",
      };

    case "APPS_APT_THIRD_PARTY_REPOS": {
      const count = numParam(p, "count");
      return {
        title: `Подключено сторонних APT-репозиториев: ${count}`,
        description:
          "Сторонние APT-источники выполняют установочные скрипты пакетов с правами `root` при обновлениях. Оставляйте только тех издателей, которым доверяете.",
        potentialImpact:
          "Каждый внешний APT-репозиторий расширяет круг доверия цепочки поставок ПО.",
        recommendedAction:
          "Периодически проверяйте `/etc/apt/sources.list.d/` и удаляйте репозитории для программ, которыми уже не пользуетесь.",
      };
    }

    case "APPS_SNAP_DEVMODE": {
      const count = numParam(p, "count");
      return {
        title: `Обнаружены Snap-пакеты в режиме devmode без изоляции (${count})`,
        description:
          "Пакеты Snap, установленные с флагом `--devmode`, полностью обходят песочницу AppArmor.",
        potentialImpact:
          "Приложения в `devmode` работают без изоляции и не получают защитных обновлений песочницы.",
        recommendedAction:
          "Переустановите стабильные релизы без `--devmode` или удалите тестовые пакеты.",
      };
    }

    case "APPS_SNAP_CLASSIC_CONFINEMENT": {
      const names = strArrayParam(p, "names");
      const count = numParam(p, "count");
      return {
        title: `Snap-пакеты без песочницы (classic): ${count} (${names.join(", ")})`,
        description:
          "Snap-приложения в режиме `classic` имеют полный доступ к файлам пользователя и системе, как обычные `.deb`-программы. Для IDE и CLI-инструментов (например, VS Code) это норма, но требует полного доверия издателю.",
        potentialImpact:
          "При компрометации приложение в режиме `classic` не ограничено песочницей Snap/AppArmor.",
        recommendedAction:
          "Убедитесь, что вы доверяете издателю каждого перечисленного пакета (`snap list`).",
      };
    }

    case "APPS_SNAP_CONFINED_OK": {
      const count = numParam(p, "count");
      return {
        title: `Все ${count} установленных Snap-пакетов работают в строгой песочнице`,
        description:
          "Не обнаружено Snap-пакетов в режимах `classic` или `devmode`.",
        potentialImpact:
          "Snap-приложения ограничены политиками изоляции AppArmor.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "APPS_FLATPAK_BROAD_PERMISSIONS": {
      const count = numParam(p, "count");
      return {
        title: `Flatpak-приложения с широкими правами доступа к хосту/домашней папке (${count})`,
        description:
          "Одно или несколько Flatpak-приложений запрашивают доступ ко всей домашней директории (`home`), файловой системе хоста (`host`), системной шине D-Bus или всем устройствам (`devices=all`), что ослабляет песочницу.",
        potentialImpact:
          "При компрометации приложение с такими правами сможет читать или изменять файлы за пределами своей песочницы.",
        recommendedAction:
          "Проверьте и при возможности сузьте лишние права через Flatseal или `flatpak override --user`.",
      };
    }

    case "APPS_FLATPAK_PERMISSIONS_OK": {
      const count = numParam(p, "count");
      return {
        title: `Все ${count} проверенных Flatpak-приложений используют ограниченные права`,
        description:
          "Не обнаружено Flatpak-приложений с полным доступом к `host`/`home` или обходом D-Bus.",
        potentialImpact:
          "Приложения Flatpak изолированы в пределах своей песочницы.",
        recommendedAction: "Действий не требуется.",
      };
    }

    // === WINDOWS 10/11 AUDIT RULES ===
    case "WIN_FIREWALL_ALL_PROFILES_ACTIVE":
      return {
        title: "Брандмауэр Защитника Windows активен для всех профилей (Domain, Private, Public)",
        description:
          "Все сетевые профили Брандмауэра Windows включены и блокируют нежелательные входящие подключения по умолчанию.",
        potentialImpact:
          "Входящий сетевой трафик фильтруется согласно активным правилам Брандмауэра Windows.",
        recommendedAction:
          "Периодически проверяйте пользовательские разрешающие правила в Брандмауэре Защитника Windows (`wf.msc`).",
      };

    case "WIN_FIREWALL_PROFILE_DISABLED": {
      const profiles = strArrayParam(p, "profiles").join(", ");
      const vpns = strArrayParam(p, "vpnAdapters");
      const vpnNote =
        vpns.length > 0
          ? ` ПРИМЕЧАНИЕ ДЛЯ VPN: обнаружены активные VPN-адаптеры (${vpns.join(", ")}); убедитесь, что ваш VPN-клиент разрешён в правилах брандмауэра.`
          : "";
      return {
        title: `Брандмауэр Защитника Windows отключён для профилей: ${profiles}`,
        description:
          "Один или несколько сетевых профилей Брандмауэра Windows сейчас выключены.",
        potentialImpact:
          "Службы, слушающие нелокальные интерфейсы, напрямую доступны из сети на отключённых профилях.",
        recommendedAction: `Включите Брандмауэр Windows для всех профилей в «Безопасности Windows» или в PowerShell от администратора: \`Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True\`.${vpnNote}`,
      };
    }

    case "WIN_FIREWALL_DEFAULT_INBOUND_ALLOW": {
      const profiles = strArrayParam(p, "profiles").join(", ");
      return {
        title: `В Брандмауэре Windows разрешены входящие подключения по умолчанию: ${profiles}`,
        description:
          "Брандмауэр Windows включён, но политика по умолчанию пропускает все входящие соединения, если они не заблокированы явно.",
        potentialImpact:
          "Незапрошенные входящие сетевые подключения разрешены по умолчанию.",
        recommendedAction:
          "Установите блокировку входящих подключений по умолчанию: `Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultInboundAction Block`.",
      };
    }

    case "WIN_FIREWALL_STATUS_UNAVAILABLE":
      return {
        title: "Не удалось определить состояние Брандмауэра Windows",
        description:
          "Ни `Get-NetFirewallProfile`, ни ключи реестра `FirewallPolicy` не вернули читаемого состояния профилей.",
        potentialImpact:
          "Состояние защиты входящего трафика не подтверждено.",
        recommendedAction:
          "Проверьте состояние брандмауэра вручную командой `Get-NetFirewallProfile` или в «Безопасности Windows».",
      };

    case "WIN_UPDATES_SERVICE_DISABLED":
      return {
        title: "Служба Центра обновления Windows (wuauserv) отключена",
        description:
          "Тип запуска службы `wuauserv` установлен в «Отключена» (`Start=4`), что блокирует загрузку и установку обновлений безопасности.",
        potentialImpact:
          "Критические уязвимости ОС и ядра остаются неисправленными.",
        recommendedAction:
          "Включите службу обновлений (`Set-Service -Name wuauserv -StartupType Manual`) и проверьте обновления в «Параметры -> Центр обновления Windows».",
      };

    case "WIN_UPDATES_AUTO_DISABLED_BY_POLICY":
      return {
        title: "Автоматические обновления Windows отключены групповой политикой",
        description:
          "Параметр реестра `NoAutoUpdate` установлен в `1`, что отключает автоматическую загрузку и установку обновлений.",
        potentialImpact:
          "Исправления безопасности не будут устанавливаться до ручной проверки.",
        recommendedAction:
          "Проверьте политики Центра обновления Windows (`gpedit.msc`) или удалите параметр `NoAutoUpdate`.",
      };

    case "WIN_UPDATES_REBOOT_PENDING":
      return {
        title: "Требуется перезагрузка для завершения установки обновлений Windows",
        description:
          "Центр обновления Windows или служба компонентов сообщают об ожидающей перезагрузке.",
        potentialImpact:
          "Подготовленные обновления безопасности не вступают в силу в полной мере до перезапуска ПК.",
        recommendedAction:
          "Сохраните работу и перезагрузите Windows для завершения установки обновлений.",
      };

    case "WIN_UPDATES_STALE": {
      const kb = strParam(p, "kbId", "HotFix");
      const days = numParam(p, "ageDays");
      return {
        title: `Последнее обновление безопасности Windows (${kb}) установлено ${days} дн. назад`,
        description:
          "За последние 45 дней в системе не зафиксировано новых накопительных обновлений или исправлений безопасности.",
        potentialImpact:
          "В системе могут отсутствовать ежемесячные исправления безопасности (Patch Tuesday).",
        recommendedAction:
          "Откройте «Параметры -> Центр обновления Windows» и проверьте наличие накопительных обновлений.",
      };
    }

    case "WIN_UPDATES_HEALTHY": {
      const kb = strParam(p, "kbId", "");
      const days = numParam(p, "ageDays");
      return {
        title:
          kb && kb !== "unknown"
            ? `Центр обновления Windows активен, последнее обновление ${kb} (${days} дн. назад)`
            : "Служба Центра обновления Windows активна",
        description:
          "Служба обновлений включена, ожидающих перезагрузок и блокирующих политик не обнаружено.",
        potentialImpact: "Механизм обновлений ОС работает штатно.",
        recommendedAction: "Продолжайте регулярно устанавливать обновления безопасности Windows.",
      };
    }

    case "WIN_UPDATES_STATUS_UNAVAILABLE":
      return {
        title: "Не удалось проверить состояние Центра обновления Windows",
        description:
          "Запросы к реестру и PowerShell `Get-HotFix` не вернули полных данных об обновлениях.",
        potentialImpact: "Уровень актуальности обновлений ОС не подтверждён.",
        recommendedAction:
          "Проверьте статус обновлений вручную в «Параметры -> Центр обновления Windows».",
      };

    case "WIN_RDP_ENABLED_NO_NLA":
      return {
        title: "Удалённый рабочий стол (RDP) включён без проверки подлинности на уровне сети (NLA)",
        description:
          "Подключения по RDP разрешены (`fDenyTSConnections=0`), при этом Network Level Authentication отключена (`UserAuthentication=0`).",
        potentialImpact:
          "Доступ к экрану входа RDP до аутентификации резко повышает риск перебора паролей и эксплуатации уязвимостей протокола.",
        recommendedAction:
          "Включите NLA в «Свойства системы -> Удалённый доступ» или отключите RDP, если он не используется.",
      };

    case "WIN_RDP_ENABLED_WITH_NLA":
      return {
        title: "Удалённый рабочий стол (RDP) включён (с защитой NLA)",
        description:
          "На этом ПК включён удалённый рабочий стол с обязательной проверкой подлинности на уровне сети (NLA).",
        potentialImpact:
          "Порт TCP 3389 расширяет поверхность атаки при доступности из недоверенных сетей.",
        recommendedAction:
          "Отключите RDP, если он не нужен, либо ограничьте доступ к порту 3389 правилами брандмауэра или VPN.",
      };

    case "WIN_RDP_DISABLED":
      return {
        title: "Удалённый рабочий стол (RDP) отключён",
        description:
          "Входящие подключения к удалённому рабочему столу запрещены (`fDenyTSConnections=1`).",
        potentialImpact: "Поверхность атаки через протокол RDP отсутствует.",
        recommendedAction: "Действий не требуется, если RDP вам не нужен.",
      };

    case "WIN_SSH_NOT_INSTALLED":
      return {
        title: "Сервер OpenSSH не установлен в Windows",
        description:
          "Не обнаружены бинарник `sshd.exe`, служба `sshd` и файл `%ProgramData%\\ssh\\sshd_config`.",
        potentialImpact: "Поверхность атаки через сервер OpenSSH отсутствует.",
        recommendedAction: "Действий не требуется, если SSH-сервер не нужен.",
      };

    case "WIN_SSH_PERMIT_EMPTY_PASSWORDS":
      return {
        title: "OpenSSH Server в Windows разрешает вход с пустыми паролями",
        description: "В `sshd_config` задана директива `PermitEmptyPasswords yes`.",
        potentialImpact:
          "Учётные записи без пароля могут быть доступны удалённо по SSH.",
        recommendedAction:
          "Немедленно задайте `PermitEmptyPasswords no` в `%ProgramData%\\ssh\\sshd_config` и перезапустите службу `sshd`.",
      };

    case "WIN_SSH_PASSWORD_AUTH_ENABLED":
      return {
        title: "В OpenSSH Server на Windows включена аутентификация по паролю",
        description:
          "Параметр `PasswordAuthentication` разрешает вход по паролю в `sshd_config`.",
        potentialImpact:
          "Если порт TCP 22 доступен по сети, учётные записи подвержены перебору паролей.",
        recommendedAction:
          "Настройте вход по SSH-ключам и задайте `PasswordAuthentication no` в `%ProgramData%\\ssh\\sshd_config`.",
      };

    case "WIN_SSH_PASSWORD_AUTH_DISABLED":
      return {
        title: "Аутентификация по паролю в OpenSSH Server на Windows отключена",
        description: "В `sshd_config` явно задано `PasswordAuthentication no`.",
        potentialImpact: "Исключает атаки перебора паролей против OpenSSH Server.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_NETWORK_SMBV1_ENABLED":
      return {
        title: "Включён устаревший протокол SMBv1",
        description:
          "Параметры реестра указывают, что устаревший протокол SMBv1 (`SMB1` / драйвер `mrxsmb10`) активен.",
        potentialImpact:
          "SMBv1 не поддерживает современное шифрование и является основным вектором распространения программ-вымогателей (класса EternalBlue).",
        recommendedAction:
          "Отключите SMBv1 в PowerShell от администратора: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`.",
      };

    case "WIN_STARTUP_UNUSUAL_PATH": {
      const count = numParam(p, "count");
      return {
        title: `Записи автозагрузки Windows с временными или нетипичными путями (${count})`,
        description:
          "Одна или несколько записей автозагрузки запускают файлы из каталогов `Temp`/`Users\\Public` или используют закодированные команды PowerShell. Это не доказывает вредоносность, но требует ручной проверки.",
        potentialImpact:
          "Элементы автозагрузки из временных папок могут указывать на нежелательное ПО или механизмы закрепления.",
        recommendedAction:
          "Проверьте указанные записи в «Диспетчер задач -> Автозагрузка» или Sysinternals Autoruns и удалите неизвестные.",
      };
    }

    case "WIN_STARTUP_HIGH_COUNT": {
      const count = numParam(p, "count");
      return {
        title: `Большое количество записей автозагрузки Windows (${count})`,
        description:
          "При входе в Windows автоматически запускается значительное число программ.",
        potentialImpact:
          "Увеличивает фоновую поверхность атаки и затрудняет выявление неожиданных программ в автозагрузке.",
        recommendedAction:
          "Проверьте «Диспетчер задач -> Автозагрузка» и отключите ненужные приложения.",
      };
    }

    case "WIN_STARTUP_INVENTORY": {
      const count = numParam(p, "count");
      return {
        title: `Проинвентаризировано записей автозагрузки Windows: ${count}`,
        description:
          "Выполнена инвентаризация веток реестра `HKCU`/`HKLM\\...\\Run` и папок автозагрузки (`Startup`).",
        potentialImpact:
          "Обеспечивает прозрачный обзор программ, запускаемых при входе в Windows.",
        recommendedAction:
          "Периодически пересматривайте список автозагрузки и отключайте неиспользуемое ПО.",
      };
    }

    case "WIN_PERMISSIONS_UAC_DISABLED":
      return {
        title: "Контроль учётных записей (UAC) отключён",
        description:
          "Параметр реестра `EnableLUA` установлен в `0`, что полностью отключает разделение привилегий UAC в Windows.",
        potentialImpact:
          "Приложения, запускаемые под учётной записью администратора, незаметно получают полные права без запроса подтверждения.",
        recommendedAction:
          "Включите UAC в «Панель управления -> Изменение параметров контроля учётных записей» (или задайте `EnableLUA=1` и перезагрузите ПК).",
      };

    case "WIN_PERMISSIONS_UAC_NO_PROMPT":
      return {
        title: "UAC настроен на повышение прав администратора без уведомления",
        description:
          "Параметр `ConsentPromptBehaviorAdmin` равен `0` («Никогда не уведомлять»), что разрешает тихое повышение привилегий.",
        potentialImpact:
          "Фоновые процессы и программы могут получать права администратора без диалогового окна UAC.",
        recommendedAction:
          "Поднимите ползунок UAC минимум до стандартного уровня («Уведомлять только при попытках программ внести изменения», `ConsentPromptBehaviorAdmin=5`).",
      };

    case "WIN_PERMISSIONS_UAC_ENABLED":
      return {
        title: "Контроль учётных записей (UAC) включён с запросом подтверждения",
        description:
          "Разделение привилегий UAC (`EnableLUA=1`) и интерактивные запросы подтверждения активны.",
        potentialImpact:
          "Получение прав администратора требует явного подтверждения пользователя.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_PERMISSIONS_GUEST_ENABLED":
      return {
        title: "Встроенная учётная запись «Гость» (Guest) включена",
        description:
          "Локальная учётная запись Guest (SID `*-501`) активна в системе.",
        potentialImpact:
          "Допускает вход в систему под недоверенной гостевой учётной записью.",
        recommendedAction:
          "Отключите учётную запись «Гость» в PowerShell от администратора (независимо от языка Windows, по SID): `Get-LocalUser | Where-Object {$_.SID -like '*-501'} | Disable-LocalUser`.",
      };

    case "WIN_PERMISSIONS_MANY_ADMINS": {
      const users = strArrayParam(p, "users");
      return {
        title: `В локальной группе «Администраторы» состоит ${users.length} учётных записей`,
        description:
          "Несколько учётных записей обладают полными правами локального администратора на этом компьютере.",
        potentialImpact:
          "Компрометация любой из этих учётных записей даёт злоумышленнику полный контроль над Windows.",
        recommendedAction:
          "Проверьте состав локальной группы Администраторы и переведите ненужные учётные записи в обычные пользователи.",
      };
    }

    case "WIN_PERMISSIONS_ADMINS_INVENTORY": {
      const users = strArrayParam(p, "users");
      return {
        title: `Участники локальной группы Администраторы: ${users.length > 0 ? users.join(", ") : "нет"}`,
        description:
          "Проверен состав локальной группы Администраторы (`S-1-5-32-544`).",
        potentialImpact: "Круг учётных записей с правами администратора ограничен.",
        recommendedAction:
          "Оставляйте в группе Администраторы только необходимые учётные записи.",
      };
    }

    case "WIN_SEC_THIRD_PARTY_AV_ACTIVE": {
      const products = strArrayParam(p, "products").join(", ");
      return {
        title: `Активна защита в реальном времени стороннего антивируса (${products})`,
        description:
          "Защита в реальном времени Microsoft Defender уступила управление активному стороннему антивирусу, зарегистрированному в Центре безопасности Windows (`root/SecurityCenter2`).",
        potentialImpact:
          "Активное сканирование стороннего антивируса защищает систему от вредоносного ПО, пока Defender находится в пассивном режиме.",
        recommendedAction:
          "Поддерживайте сторонний антивирус и его базы угроз в актуальном состоянии.",
      };
    }

    case "WIN_SEC_DEFENDER_DISABLED":
      return {
        title: "Защита в реальном времени Microsoft Defender отключена",
        description:
          "Антивирус Windows Defender или сканирование в реальном времени выключены (если только вы осознанно не используете сторонний антивирус).",
        potentialImpact:
          "Без активной антивирусной защиты вредоносные файлы и скрипты могут выполняться беспрепятственно.",
        recommendedAction:
          "Включите защиту в реальном времени в «Безопасность Windows -> Защита от вирусов и угроз» (или убедитесь, что сторонний антивирус активен).",
      };

    case "WIN_SEC_DEFENDER_ACTIVE":
      return {
        title: "Защита в реальном времени Microsoft Defender активна",
        description:
          "Антивирус Microsoft Defender и сканирование в реальном времени включены.",
        potentialImpact:
          "Активное сканирование защищает систему от известного вредоносного ПО и подозрительной активности.",
        recommendedAction:
          "Поддерживайте антивирусные базы Microsoft Defender в актуальном состоянии.",
      };

    case "WIN_SEC_DEFENDER_TAMPER_OFF":
      return {
        title: "Защита от подделки (Tamper Protection) в Microsoft Defender отключена",
        description:
          "Отключена функция Tamper Protection, защищающая настройки антивируса от несанкционированного изменения.",
        potentialImpact:
          "Вредоносные скрипты или программы могут проще отключить защиту Microsoft Defender.",
        recommendedAction:
          "Включите «Защита от подделки» в «Безопасность Windows -> Защита от вирусов и угроз -> Управление настройками».",
      };

    case "WIN_SEC_DEFENDER_SIGNATURES_STALE": {
      const days = numParam(p, "ageDays");
      return {
        title: `Антивирусные базы Microsoft Defender устарели (${days} дн.)`,
        description:
          "Сигнатуры безопасности Microsoft Defender не обновлялись более 7 дней.",
        potentialImpact:
          "Новые угрозы могут не обнаруживаться устаревшими базами.",
        recommendedAction:
          "Обновите базы в «Безопасность Windows -> Обновления защиты от вирусов и угроз» или командой `Update-MpSignature`.",
      };
    }

    case "WIN_SEC_BITLOCKER_ENABLED":
      return {
        title: "Шифрование диска BitLocker включено на системном томе",
        description:
          "Системный раздел Windows защищён шифрованием диска BitLocker.",
        potentialImpact:
          "Данные на накопителе защищены при физической утере или краже устройства.",
        recommendedAction:
          "Убедитесь, что ключ восстановления BitLocker надёжно сохранён в автономном месте или в учётной записи Microsoft.",
      };

    case "WIN_SEC_BITLOCKER_DISABLED":
      return {
        title: "Шифрование диска BitLocker не включено на системном томе",
        description:
          "На системном диске Windows не обнаружено активной защиты BitLocker.",
        potentialImpact:
          "Без шифрования диска при физическом доступе к накопителю файлы можно прочитать в обход ОС.",
        recommendedAction:
          "Рассмотрите включение BitLocker / шифрования устройства в «Параметры -> Конфиденциальность и защита -> Шифрование устройства».",
      };

    case "WIN_SEC_BITLOCKER_ELEVATION_REQUIRED":
      return {
        title: "Для проверки BitLocker требуются права администратора",
        description:
          "Обычный пользователь не может прочитать статус шифрования через `manage-bde -status`.",
        potentialImpact:
          "Статус шифрования диска не подтверждён без проверки с повышенными правами.",
        recommendedAction:
          "Запустите «Глубокий аудит (Администратор)» через UAC или выполните `manage-bde -status` в терминале от администратора.",
      };

    case "WIN_SEC_SECURE_BOOT_ENABLED":
      return {
        title: "Безопасная загрузка UEFI Secure Boot включена",
        description:
          "Аппаратная проверка подписей загрузчика UEFI Secure Boot активна (`UEFISecureBootEnabled=1`).",
        potentialImpact:
          "Помогает предотвратить загрузку неподписанных загрузчиков и буткитов до старта Windows.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_SEC_SECURE_BOOT_DISABLED":
      return {
        title: "Безопасная загрузка UEFI Secure Boot отключена",
        description:
          "UEFI Secure Boot выключен в прошивке (`UEFISecureBootEnabled=0`).",
        potentialImpact:
          "Неподписанные загрузчики и руткиты уровня загрузки не блокируются на этапе старта UEFI.",
        recommendedAction:
          "Включите Secure Boot в настройках UEFI/BIOS, если это совместимо с вашей конфигурацией ОС.",
      };

    case "WIN_SEC_SMARTSCREEN_DISABLED":
      return {
        title: "Защита Microsoft Defender SmartScreen отключена",
        description:
          "Репутационная проверка загружаемых приложений и файлов отключена (`SmartScreenEnabled=Off`).",
        potentialImpact:
          "Система не предупреждает пользователя перед запуском неизвестных или потенциально опасных исполняемых файлов.",
        recommendedAction:
          "Включите SmartScreen в «Безопасность Windows -> Управление приложениями и браузером -> Защита на основе репутации».",
      };

    case "WIN_SEC_LSA_PROTECTION_ENABLED":
      return {
        title: "Защита локальной службы безопасности (LSA / RunAsPPL) включена",
        description:
          "Процесс LSASS работает в защищённом режиме Protected Process Light (`RunAsPPL`), защищая учётные данные в памяти.",
        potentialImpact:
          "Снижает риск извлечения паролей и токенов из памяти процесса LSASS.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_SEC_LSA_PROTECTION_OFF":
      return {
        title: "Защита локальной службы безопасности (LSA / RunAsPPL) не включена",
        description:
          "Параметр `RunAsPPL` равен `0`: процесс LSASS не защищён режимом Protected Process Light.",
        potentialImpact:
          "Повышает риск дампа учётных данных из памяти при компрометации прав локального администратора.",
        recommendedAction:
          "Включите «Защита локальной службы безопасности» в «Безопасность Windows -> Безопасность устройства -> Изоляция ядра».",
      };

    case "WIN_APPS_PS_EXEC_POLICY_PERMISSIVE": {
      const policies = strArrayParam(p, "policies").join(", ");
      return {
        title: `Ослабленная политика выполнения PowerShell (${policies})`,
        description:
          "Для постоянной области PowerShell задана политика `Bypass` или `Unrestricted`, разрешающая запуск неподписанных скриптов без предупреждений.",
        potentialImpact:
          "Повышает риск случайного выполнения скачанных или недоверенных PowerShell-скриптов.",
        recommendedAction:
          "Установите более строгую политику, например `RemoteSigned`: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.",
      };
    }

    case "WIN_APPS_PS_EXEC_POLICY_OK":
      return {
        title: "Политика выполнения PowerShell настроена безопасно",
        description:
          "Постоянных политик `Bypass` или `Unrestricted` для PowerShell не обнаружено.",
        potentialImpact: "Базовые защитные ограничения запуска скриптов PowerShell сохранены.",
        recommendedAction: "Действий не требуется.",
      };

    case "WIN_APPS_DEVELOPER_MODE_ENABLED":
      return {
        title: "Включён «Режим разработчика» Windows",
        description:
          "Параметр `AllowDevelopmentWithoutDevLicense` включён, что разрешает неопубликованную установку (sideloading) неподписанных пакетов приложений.",
        potentialImpact:
          "Немного расширяет поверхность локальной установки приложений по сравнению со стандартным режимом.",
        recommendedAction:
          "Отключите Режим разработчика в «Параметры -> Система -> Для разработчиков», если вы не разрабатываете приложения под Windows.",
      };

    case "WIN_APPS_INVENTORY": {
      const count = numParam(p, "count");
      return {
        title: `Проинвентаризировано установленных приложений Windows: ${count}`,
        description:
          "Выполнена инвентаризация программ из веток реестра `HKLM`/`HKCU\\...\\Uninstall`.",
        potentialImpact:
          "Обеспечивает базовый обзор установленного на компьютере программного обеспечения.",
        recommendedAction:
          "Периодически удаляйте неиспользуемые программы и обновляйте стороннее ПО (например, через `winget upgrade`).",
      };
    }

    // ─── Android (Smartphones & Android TV) ──────────────────────────────────
    case "AND_VPN_ACTIVE": {
      const interfaces = strParam(p, "interfaces");
      return {
        title: "Обнаружен активный VPN-туннель",
        description: `Обнаружены активные интерфейсы VPN: ${interfaces}.`,
        potentialImpact:
          "Трафик направляется через VPN-туннель; убедитесь, что вы доверяете провайдеру VPN.",
        recommendedAction:
          "Действий не требуется, если вы намеренно включили VPN или локальный VPN-файрвол.",
      };
    }

    case "AND_VPN_NONE":
      return {
        title: "Активный VPN-туннель не обнаружен",
        description:
          "Активных VPN-интерфейсов (`tun`/`wg`/`ppp`) на устройстве не найдено.",
        potentialImpact:
          "В незащищённых Wi-Fi сетях защита трафика опирается на TLS приложений и Private DNS.",
        recommendedAction:
          "Используйте Private DNS или доверенный VPN при подключении к публичным Wi-Fi сетям.",
      };

    case "AND_PRIVATE_DNS_STRICT": {
      const host = strParam(p, "host");
      return {
        title: "Включён строгий Private DNS (DNS-over-TLS)",
        description: `На устройстве настроен шифрованный Private DNS: \`${host}\`.`,
        potentialImpact:
          "DNS-запросы шифруются и защищены от перехвата и подмены в локальной сети.",
        recommendedAction:
          "Оставьте Private DNS включённым с доверенным резолвером.",
      };
    }

    case "AND_PRIVATE_DNS_AUTO":
      return {
        title: "Private DNS работает в автоматическом режиме",
        description:
          "Android использует шифрованный DNS автоматически, если его поддерживает текущая сеть.",
        potentialImpact:
          "При подключении к сетям без поддержки DoT запросы откатываются на незашифрованный DNS.",
        recommendedAction:
          "Для максимальной защиты укажите конкретный хост Private DNS в «Настройки -> Сеть и интернет -> Персональный DNS-сервер».",
      };

    case "AND_PRIVATE_DNS_OFF":
      return {
        title: "Private DNS (DNS-over-TLS) отключён",
        description:
          "На устройстве явно отключён Персональный DNS (`private_dns_mode=off`).",
        potentialImpact:
          "Открытые DNS-запросы могут просматриваться или подменяться в локальной Wi-Fi/LAN сети.",
        recommendedAction:
          "Включите Private DNS (Авто или доверенный DoT-сервер) в «Настройки -> Сеть и интернет -> Персональный DNS-сервер».",
      };

    case "AND_HTTP_PROXY_SET": {
      const proxy = strParam(p, "proxy");
      return {
        title: `Настроен глобальный HTTP-прокси (${proxy})`,
        description: `В системе задан общесистемный HTTP-прокси: \`${proxy}\`.`,
        potentialImpact:
          "Сторонний или неожиданный прокси может перехватывать и модифицировать сетевой трафик устройства.",
        recommendedAction:
          "Проверьте настройки Wi-Fi / сети и удалите прокси, если вы не настраивали его намеренно.",
      };
    }

    case "AND_FIREWALL_UNAVAILABLE":
      return {
        title: "Не удалось проверить сетевую защиту Android",
        description:
          "Ограничения песочницы Android не позволили прочитать интерфейсы VPN и настройки Private DNS.",
        potentialImpact:
          "Состояние VPN, Private DNS и прокси не удалось подтвердить автоматически.",
        recommendedAction:
          "Проверьте вручную раздел «Настройки -> Сеть и интернет» (VPN, Private DNS, прокси Wi-Fi).",
      };

    case "AND_PATCH_STALE": {
      const patch = strParam(p, "patch");
      const days = numParam(p, "days");
      return {
        title: `Патч безопасности Android сильно устарел (${patch})`,
        description: `Уровень патча безопасности \`${patch}\` старше примерно на ${days} дн.`,
        potentialImpact:
          "Известные уязвимости Android, медиафреймворка и ядра могут оставаться неисправленными.",
        recommendedAction:
          "Установите доступные обновления в «Настройки -> Система -> Обновление системы» либо изолируйте устаревшую ТВ-приставку в отдельной сети.",
      };
    }

    case "AND_PATCH_AGING": {
      const patch = strParam(p, "patch");
      const days = numParam(p, "days");
      return {
        title: `Патч безопасности Android устаревает (${patch})`,
        description: `Уровень патча безопасности \`${patch}\` вышел ${days} дн. назад (более 90 дней).`,
        potentialImpact:
          "Последние ежемесячные исправления безопасности могут быть ещё не установлены.",
        recommendedAction:
          "Проверьте «Настройки -> Система -> Обновление системы» и обновления системы Google Play.",
      };
    }

    case "AND_PATCH_CURRENT": {
      const patch = strParam(p, "patch");
      const days = numParam(p, "days");
      return {
        title: `Патч безопасности Android актуален (${patch})`,
        description: `Установлен патч безопасности \`${patch}\` (${days} дн. назад).`,
        potentialImpact: "Применены актуальные бюллетени безопасности Android.",
        recommendedAction:
          "Продолжайте устанавливать ежемесячные обновления ОС и Google Play.",
      };
    }

    case "AND_OS_EOL": {
      const release = strParam(p, "release");
      const sdk = numParam(p, "sdk");
      return {
        title: `Версия Android ${release} (API ${sdk}) снята с поддержки`,
        description: `Устройство работает на Android ${release} (API ${sdk}), для которой прекращены исправления безопасности AOSP.`,
        potentialImpact:
          "Накопленные уязвимости платформы повышают риск компрометации, особенно на ТВ-приставках.",
        recommendedAction:
          "Обновите устройство до поддерживаемой версии Android или изолируйте устаревшую ТВ-приставку в гостевом VLAN.",
      };
    }

    case "AND_BUILD_NON_USER": {
      const buildType = strParam(p, "buildType");
      return {
        title: `Обнаружена отладочная сборка прошивки (${buildType})`,
        description: `Прошивка сообщает \`ro.build.type=${buildType}\` вместо релизной \`user\`.`,
        potentialImpact:
          "Сборки `userdebug`/`eng` ослабляют ограничения отладки и изоляцию привилегий.",
        recommendedAction:
          "Используйте официальную стабильную прошивку типа `user` от доверенного производителя.",
      };
    }

    case "AND_BUILD_TEST_KEYS":
      return {
        title: "Прошивка подписана тестовыми ключами AOSP (test-keys)",
        description:
          "Свойство `ro.build.tags` содержит `test-keys` — публично известные тестовые ключи подписи.",
        potentialImpact:
          "Отсутствуют криптографические гарантии подлинности прошивки от производителя.",
        recommendedAction:
          "Проверьте происхождение прошивки; для повседневного использования предпочтительны сборки с `release-keys`.",
      };

    case "AND_ADB_TCP_ENABLED": {
      const port = numParam(p, "port");
      return {
        title: `Включён сетевой ADB по TCP (порт ${port})`,
        description: `Служба отладки Android Debug Bridge принимает подключения по сети на TCP-порту ${port}.`,
        potentialImpact:
          "Любое устройство в вашей Wi-Fi/LAN сети может удалённо устанавливать APK и выполнять команды через ADB (частая критическая уязвимость Android TV-приставок).",
        recommendedAction:
          "Немедленно отключите «Сетевую отладку» / «Отладку по Wi-Fi/TCP» в меню «Для разработчиков».",
      };
    }

    case "AND_ADB_USB_ENABLED":
      return {
        title: "Включена отладка по USB (ADB)",
        description:
          "В настройках разработчика активна отладка по USB (`adb_enabled=1`).",
        potentialImpact:
          "Расширяет поверхность атаки при подключении к недоверенным ПК или зарядным станциям.",
        recommendedAction:
          "Отключите «Отладку по USB» в «Настройки -> Для разработчиков», когда она не нужна.",
      };

    case "AND_ADB_WIFI_ENABLED":
      return {
        title: "Включена беспроводная отладка (ADB over Wi-Fi)",
        description:
          "На устройстве активен режим беспроводной отладки (`adb_wifi_enabled=1`).",
        potentialImpact:
          "Открывает локальную сетевую точку отладки в текущей сети Wi-Fi.",
        recommendedAction:
          "Отключите «Беспроводную отладку» в «Для разработчиков» после завершения работы.",
      };

    case "AND_DEV_OPTIONS_ENABLED":
      return {
        title: "Включён режим «Для разработчиков»",
        description:
          "Меню параметров разработчика разблокировано (`development_settings_enabled=1`).",
        potentialImpact:
          "Упрощает включение отладки и подмены геолокации при физическом доступе к устройству.",
        recommendedAction:
          "Отключите режим разработчика, если не используете его регулярно.",
      };

    case "AND_REMOTE_DEBUG_DISABLED":
      return {
        title: "Удалённая и USB-отладка ADB отключены",
        description:
          "Активных служб USB ADB, Wireless ADB и сетевого TCP ADB не обнаружено.",
        potentialImpact: "Поверхность атаки через интерфейсы отладки сведена к минимуму.",
        recommendedAction: "Держите отладку ADB отключённой при обычном использовании.",
      };

    case "AND_REMOTE_DEBUG_UNAVAILABLE":
      return {
        title: "Не удалось проверить настройки отладки ADB",
        description:
          "Ограничения песочницы Android не позволили прочитать глобальные настройки ADB.",
        potentialImpact:
          "Невозможно автоматически подтвердить, что USB/Wi-Fi отладка выключена.",
        recommendedAction:
          "Проверьте вручную раздел «Настройки -> Система -> Для разработчиков».",
      };

    case "AND_NETWORK_PROC_RESTRICTED":
      return {
        title: "Таблица сокетов защищена песочницей SELinux Android",
        description:
          "Данная версия Android запрещает непривилегированным приложениям чтение системной таблицы `/proc/net/tcp*`.",
        potentialImpact:
          "Это штатный механизм защиты приватности Android: порты других приложений скрыты от песочницы.",
        recommendedAction:
          "Действий не требуется. Проверьте модули «ADB» и «Сетевая защита» для оценки рисков.",
      };

    case "AND_ACCESSIBILITY_SERVICES_ENABLED": {
      const systemOnly = p.systemOnly === true;
      if (systemOnly) {
        const sysCount = numParam(p, "systemCount") || numParam(p, "count");
        return {
          title: `Активны только системные службы специальных возможностей (${sysCount})`,
          description: `Включено системных/OEM-служб Accessibility: ${sysCount}. Сторонних приложений с доступом к специальным возможностям не обнаружено.`,
          potentialImpact:
            "Штатные системные службы производителя являются нормальной частью прошивки Android.",
          recommendedAction:
            "Действий не требуется, если вы пользуетесь стандартными функциями устройства.",
        };
      }
      const tpCount = numParam(p, "thirdPartyCount");
      const count = tpCount > 0 ? tpCount : numParam(p, "count");
      return {
        title: `Активны сторонние службы специальных возможностей (${count})`,
        description: `Включено сторонних служб Accessibility: ${count}. Они имеют право читать содержимое экрана и имитировать нажатия.`,
        potentialImpact:
          "Вредоносные или избыточно привилегированные сторонние приложения часто используют Accessibility для кражи паролей, 2FA и скрытого управления устройством.",
        recommendedAction:
          "Откройте «Настройки -> Специальные возможности» и отключите сторонние службы, которые вам не знакомы или не нужны.",
      };
    }

    case "AND_ACCESSIBILITY_NONE":
      return {
        title: "Сторонние службы специальных возможностей не активны",
        description: "Активных служб Accessibility не обнаружено.",
        potentialImpact:
          "Снижается риск скрытого перехвата экрана и автоматических нажатий.",
        recommendedAction: "Действий не требуется.",
      };

    case "AND_NOTIF_LISTENERS_ENABLED": {
      const count = numParam(p, "count");
      return {
        title: `Активны службы чтения уведомлений (${count})`,
        description: `${count} служб(ы) имеют доступ к чтению входящих уведомлений (включая коды 2FA/SMS).`,
        potentialImpact:
          "Приложения с доступом к уведомлениям могут читать одноразовые коды подтверждения и личные сообщения.",
        recommendedAction:
          "Проверьте «Настройки -> Уведомления -> Доступ к уведомлениям» и отзовите лишние разрешения.",
      };
    }

    case "AND_STARTUP_UNAVAILABLE":
      return {
        title: "Не удалось проверить службы Accessibility и уведомлений",
        description:
          "Ограничения песочницы Android не позволили прочитать настройки `secure`.",
        potentialImpact:
          "Активные службы специальных возможностей не проверены автоматически.",
        recommendedAction:
          "Проверьте вручную разделы «Специальные возможности» и «Доступ к уведомлениям».",
      };

    case "AND_ROOT_DETECTED":
      return {
        title: "Обнаружены признаки Root-доступа (`su` / Magisk)",
        description:
          "В стандартных системных каталогах найдены бинарники `su` или индикаторы Magisk.",
        potentialImpact:
          "Root-доступ обходит изоляцию приложений Android; скомпрометированное приложение с правами root получает полный контроль над устройством.",
        recommendedAction:
          "Убедитесь, что root получен вами осознанно и строго контролируйте выдачу прав суперпользователя.",
      };

    case "AND_NO_ROOT_DETECTED":
      return {
        title: "Признаков Root-доступа (`su`) не обнаружено",
        description:
          "Стандартные бинарники `su` и индикаторы Magisk в системных путях не найдены.",
        potentialImpact: "Базовая изоляция привилегий приложений Android сохранена.",
        recommendedAction: "Действий не требуется.",
      };

    case "AND_LOCKSCREEN_SECURE":
      return {
        title: "Блокировка экрана настроена",
        description:
          "На устройстве включена защита экрана (PIN-код, пароль, графический ключ или биометрия).",
        potentialImpact:
          "Защищает приложения, токены и личные данные при физическом доступе к устройству.",
        recommendedAction: "Действий не требуется.",
      };

    case "AND_LOCKSCREEN_NONE":
      return {
        title: "Не настроена защищённая блокировка экрана",
        description:
          "На устройстве отсутствует PIN-код, пароль или биометрическая блокировка экрана.",
        potentialImpact:
          "Любой человек, взявший телефон в руки, сразу получит доступ ко всем приложениям, сообщениям и кодам 2FA.",
        recommendedAction:
          "Установите PIN-код, пароль или отпечаток пальца в «Настройки -> Безопасность -> Блокировка экрана».",
      };

    case "AND_RO_DEBUGGABLE_ENABLED":
      return {
        title: "Включено свойство `ro.debuggable=1`",
        description:
          "Прошивка разрешает подключение отладчиков к процессам и ослабляет защиту ADB.",
        potentialImpact:
          "Существенно ослабляет изоляцию процессов и облегчает извлечение данных из памяти.",
        recommendedAction: "Используйте релизную прошивку с `ro.debuggable=0`.",
      };

    case "AND_RO_SECURE_DISABLED":
      return {
        title: "Отключено свойство `ro.secure=0` (adbd работает от root)",
        description:
          "Параметр `ro.secure=0` означает, что демон ADB запускается с правами суперпользователя.",
        potentialImpact:
          "Любое подключение по ADB немедленно даёт полный root-доступ к устройству.",
        recommendedAction:
          "Смените небезопасную прошивку (часто встречается на несертифицированных ТВ-приставках) или отключите ADB и изолируйте устройство.",
      };

    case "AND_UNKNOWN_SOURCES_LEGACY":
      return {
        title: "Разрешена установка из неизвестных источников",
        description:
          "Устаревший глобальный флаг `install_non_market_apps=1` разрешает установку APK вне официальных магазинов.",
        potentialImpact: "Повышает риск случайной установки вредоносных APK.",
        recommendedAction:
          "Отключите установку из неизвестных источников, когда не устанавливаете проверенные APK.",
      };

    case "AND_SELINUX_ENFORCING":
      return {
        title: "SELinux работает в режиме Enforcing",
        description:
          "Мандатный контроль доступа SELinux активно блокирует нарушения политик песочницы.",
        potentialImpact:
          "Сдерживает скомпрометированные приложения и системные службы в строгих доменах.",
        recommendedAction: "Сохраняйте режим SELinux Enforcing.",
      };

    case "AND_SELINUX_PERMISSIVE":
      return {
        title: "SELinux переведён в режим Permissive или отключён",
        description:
          "Нарушения политик SELinux не блокируются системой.",
        potentialImpact:
          "Критически ослабляет песочницу приложений и защиту от эксплойтов ядра.",
        recommendedAction:
          "Восстановите официальную прошивку с активным режимом SELinux Enforcing.",
      };

    case "AND_VERIFIED_BOOT_GREEN":
      return {
        title: "Android Verified Boot (AVB) в статусе Green",
        description:
          "Загружен криптографически проверенный образ ОС производителя при заблокированном загрузчике.",
        potentialImpact: "Защищает системные разделы от скрытой подмены.",
        recommendedAction: "Действий не требуется.",
      };

    case "AND_VERIFIED_BOOT_COMPROMISED": {
      const state = strParam(p, "state");
      return {
        title: `Android Verified Boot не в статусе Green (${state})`,
        description: `Состояние Verified Boot: \`${state}\` (ожидается \`green\` на заблокированной официальной прошивке).`,
        potentialImpact:
          "Системные разделы могут быть изменены, не подписаны или загружены с разблокированным загрузчиком.",
        recommendedAction:
          "Убедитесь, что вы сами разблокировали загрузчик или устанавливали кастомную прошивку.",
      };
    }

    case "AND_BOOTLOADER_LOCKED":
      return {
        title: "Загрузчик (Bootloader) заблокирован",
        description: "Устройство сообщает `ro.boot.flash.locked=1`.",
        potentialImpact: "Предотвращает несанкционированную прошивку системных разделов.",
        recommendedAction: "Держите загрузчик заблокированным при повседневной работе.",
      };

    case "AND_BOOTLOADER_UNLOCKED":
      return {
        title: "Загрузчик (Bootloader) разблокирован",
        description: "Устройство сообщает `ro.boot.flash.locked=0`.",
        potentialImpact:
          "Злоумышленник с физическим доступом может прошить модифицированный образ загрузки или recovery.",
        recommendedAction:
          "Заблокируйте загрузчик, если используете официальную подписанную прошивку.",
      };

    case "AND_ENCRYPTION_ENABLED": {
      const type = strParam(p, "type");
      return {
        title: `Шифрование хранилища включено (${type})`,
        description: `Пользовательские данные зашифрованы (\`ro.crypto.state=encrypted\`, тип: \`${type}\`).`,
        potentialImpact: "Защищает данные на накопителе при утере или краже устройства.",
        recommendedAction:
          "На смартфонах используйте надёжный PIN-код или пароль блокировки экрана.",
      };
    }

    case "AND_ENCRYPTION_DISABLED":
      return {
        title: "Шифрование хранилища отключено",
        description:
          "Свойство `ro.crypto.state` указывает, что пользовательский раздел не зашифрован.",
        potentialImpact:
          "Сохранённые токены, аккаунты и личные данные можно прочитать напрямую из флеш-памяти.",
        recommendedAction:
          "Включите шифрование устройства в «Настройки -> Безопасность» и не храните критичные аккаунты на незашифрованных ТВ-приставках.",
      };

    case "AND_PLAY_PROTECT_NO_GMS":
      return {
        title: "Google Play Защита недоступна (нет Google Play Services)",
        description:
          "На устройстве не установлен пакет `com.google.android.gms`, поэтому статус Google Play Protect не может быть проверен.",
        potentialImpact:
          "Проверка устанавливаемых приложений зависит от магазина производителя прошивки или ручного контроля.",
        recommendedAction:
          "Устанавливайте приложения только из доверенных официальных магазинов или проверенных open-source источников (F-Droid, GitHub Releases с проверкой SHA-256).",
      };

    case "AND_PLAY_PROTECT_DISABLED":
      return {
        title: "Проверка приложений (Play Protect) отключена",
        description:
          "Параметр `package_verifier_enable=0` отключает автоматическую проверку устанавливаемых APK.",
        potentialImpact:
          "Потенциально вредоносные приложения не будут проверяться при установке.",
        recommendedAction:
          "Включите Google Play Защиту (Play Protect) в настройках Google Play.",
      };

    case "AND_PLAY_PROTECT_ENABLED":
      return {
        title: "Проверка приложений (Play Protect) включена",
        description:
          "Системная проверка устанавливаемых пакетов Android активна.",
        potentialImpact: "Обеспечивает базовую проверку устанавливаемых приложений на вредоносный код.",
        recommendedAction: "Оставьте Play Protect включённой.",
      };

    case "AND_ADB_VERIFY_DISABLED":
      return {
        title: "Отключена проверка приложений, устанавливаемых через ADB",
        description: "Параметр `verifier_verify_adb_installs=0`.",
        potentialImpact: "APK, передаваемые через ADB, минуют системную проверку безопасности.",
        recommendedAction:
          "Включите «Проверка приложений по USB» в меню «Для разработчиков».",
      };

    case "AND_APPS_INVENTORY": {
      const count = numParam(p, "count");
      return {
        title: `Проинвентаризировано сторонних приложений: ${count}`,
        description: `Обнаружено видимых пользовательских пакетов Android: ${count}.`,
        potentialImpact:
          "Регулярный пересмотр установленных приложений помогает вовремя удалять лишнее или сомнительное ПО.",
        recommendedAction:
          "Удалите приложения, которыми вы не пользуетесь или которым не доверяете.",
      };
    }

    case "AND_APPS_UNAVAILABLE":
      return {
        title: "Не удалось проверить настройки проверки приложений",
        description:
          "Ограничения песочницы Android не позволили прочитать статус Play Protect и список пакетов.",
        potentialImpact: "Гигиена приложений не подтверждена автоматически.",
        recommendedAction:
          "Проверьте вручную Play Protect и список установленных приложений в «Настройки -> Приложения».",
      };

    default: {
      const ext =
        localizeLinuxV6FindingRu(finding) ??
        localizeWindowsV6FindingRu(finding) ??
        localizeAndroidV6FindingRu(finding);
      if (ext) return ext;
      return {
        title: finding.title,
        description: finding.description,
        potentialImpact: finding.potentialImpact,
        recommendedAction: finding.recommendedAction,
      };
    }
  }
}
