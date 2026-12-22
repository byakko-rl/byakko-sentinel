import type { Finding, SupportedLocale } from "@/shared/types";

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

    default:
      return {
        title: finding.title,
        description: finding.description,
        potentialImpact: finding.potentialImpact,
        recommendedAction: finding.recommendedAction,
      };
  }
}
