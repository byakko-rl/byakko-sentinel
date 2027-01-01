<p align="center">
  <img src="src-tauri/icons/icon.png" alt="Byakko Sentinel — Арктическая Лиса" width="120" />
</p>

<h1 align="center">BYAKKO SENTINEL</h1>

<p align="center">
  <strong>Понимай. Обнаруживай. Защищай.</strong><br />
  Локальный, строго read-only аудит безопасности для Linux, Windows и Android / Android TV.
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>Русский</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-49AAB0?style=flat-square" alt="Лицензия: GPLv3" /></a>
  <a href="https://github.com/byakko-rl/byakko-sentinel/releases/latest"><img src="https://img.shields.io/github/v/release/byakko-rl/byakko-sentinel?style=flat-square&color=49AAB0" alt="Последний релиз" /></a>
  <a href="https://github.com/byakko-rl/byakko-sentinel/actions/workflows/ci.yml"><img src="https://github.com/byakko-rl/byakko-sentinel/actions/workflows/ci.yml/badge.svg" alt="Статус CI" /></a>
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20Android%20%26%20TV-172026?style=flat-square" alt="Платформы: Linux, Windows, Android и TV" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local--First-172026?style=flat-square" alt="100% локально" />
  <img src="https://img.shields.io/badge/Audit%20Mode-Strictly%20Read--Only-172026?style=flat-square" alt="Только чтение" />
</p>

---

**Byakko Sentinel** за несколько секунд проверяет настройки безопасности вашего устройства и показывает **реальные технические доказательства** по каждой находке — без облачных аккаунтов, фоновых демонов, телеметрии и скрытых изменений системы.

Сделано на **Tauri 2**, **Rust**, **React**, **TypeScript**, **SQLite** и **Tailwind CSS**.

## Скриншоты

### Десктоп (Linux и Windows)

<p align="center">
  <img src="docs/screenshots/desktop-dashboard.png" alt="Byakko Sentinel — Обзор на десктопе: оценка, табы Приоритет/Все/Принятые, Принять риск и инспектор доказательств" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-modules.png" alt="Аудит безопасности — Строго read-only выполнение и 8 модулей" width="100%" /><br />
      <sub><strong>Аудит безопасности</strong> — Строго read-only проверка по 8 модулям</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/desktop-reports.png" alt="Отчёты и история — Офлайн HTML/JSON-экспорт и диагностические логи" width="100%" /><br />
      <sub><strong>Отчёты и история</strong> — Офлайн HTML/JSON-экспорт, diff и локальные логи</sub>
    </td>
  </tr>
</table>

### Android и Android TV

<table align="center">
  <tr>
    <td align="center">
      <img src="docs/screenshots/android-dashboard.png" alt="Byakko Sentinel — Обзор на Android" width="260" /><br />
      <sub><strong>Обзор на Android</strong> — Оценка, покрытие и модули</sub>
    </td>
    <td align="center">
      <img src="docs/screenshots/android-modules.png" alt="Byakko Sentinel — Модули аудита на Android" width="260" /><br />
      <sub><strong>Модули на Android</strong> — Локальные проверки без root</sub>
    </td>
  </tr>
</table>

## Почему Byakko Sentinel?

- **Строго только чтение (Read-Only)**: никогда не меняет настройки ОС, не ставит пакеты и не применяет «автофиксы» за вашей спиной.
- **100% Local-First и приватность**: работает полностью офлайн с локальной базой SQLite (права `0600` на Unix). Никаких аккаунтов, телеметрии и облачных API.
- **Доказательная база**: каждая находка сопровождается техническими доказательствами, описанием риска и понятной рекомендацией. Недоступные или требующие повышенных прав проверки честно помечаются, а не считаются «безопасными».
- **Локальное «Принять риск»**: отмечайте осознанные настройки кнопкой **Принять риск** прямо на Обзоре (с опциональной причиной в локальной SQLite) — оценка, счётчики и матрица модулей пересчитываются в реальном времени, а исходные доказательства остаются нетронутыми.
- **Автономные отчёты и история**: сравнивайте аудиты между собой (diff) и выгружайте автономные XSS-безопасные HTML-отчёты (со строгим CSP) и JSON на русском или английском языке.
- **Локальная диагностика**: локальные диагностические логи (`diagnostics.log`, права `0600` на Unix), которые можно выгрузить или отправить вручную при сообщении об ошибке — автоматически наружу ничего не уходит.

## Платформы и возможности

| Платформа | Сборки | Режим прав | Что проверяет (8 read-only модулей) |
| :--- | :--- | :--- | :--- |
| **Linux** *(Ubuntu / Debian, Fedora / RHEL, Arch / Manjaro, openSUSE)* | `.deb`, `.rpm`, `.AppImage` | Обычный + опциональный разовый `pkexec` Deep Audit | Файрвол (`ufw` + `firewalld` + учёт VPN-интерфейсов), обновления (`apt`, `dnf`, `pacman`/`checkupdates`, `zypper`), конфиг OpenSSH, открытые порты (`ss`), автозагрузка (`systemd`/XDG), права пользователей и `sudoers`, ядро / `AppArmor` / `SELinux` / LUKS2, репозитории / Snap / Flatpak |
| **Windows 10 / 11** | `.exe` *(NSIS)* | Обычный + опциональный разовый UAC Deep Audit | Брандмауэр Defender, статус Windows Update, OpenSSH / RDP / SMBv1 и прослушиваемые порты, автозагрузка (реестр и **Планировщик задач**), учётные записи администраторов и Гостя (`SID *-501`), **BitLocker / UAC / Defender / HVCI (Изоляция ядра) / TPM 2.0**, установленные приложения |
| **Android и Android TV** | `.apk` *(Universal)* | Локальный аудит без root + **пространственная навигация пультом (D-pad) и ТВ-баннер** | Уровень патчей ОС, шифрование устройства, настройки безопасности и отладки, **Private DNS (DoT)**, **детектор сторонних (sideloaded) APK**, аудит **Device Admin**, сторонние службы Accessibility, сетевые риски, проверка обновлений в приложении, быстрая выгрузка и отправка |

**Общее для всех платформ:**
- Живое переключение интерфейса **English (`en`)** и **Русский (`ru`)** (100% паритет ключей) и локализованные офлайн HTML/JSON-отчёты.
- Локальное **Принять риск** (табы *Приоритет / Все / Принятые* на Обзоре) с живым пересчётом оценки.
- История всех проверок и сравнение двух аудитов (diff).
- Светлая и тёмная темы с фирменными палитрами Arctic Neutral и адаптивным масштабированием UI.
- Опциональные криптографически подписанные автообновления через GitHub Releases (можно полностью отключить для работы в изолированной сети).

## Скачать

Готовые подписанные сборки для всех платформ публикуются в GitHub Releases:

👉 **[Скачать последний релиз](https://github.com/byakko-rl/byakko-sentinel/releases/latest)**

| Платформа | Файл |
| :--- | :--- |
| **Ubuntu / Debian Linux (x64)** | `Byakko.Sentinel_<version>_amd64.deb` |
| **Fedora / RHEL / openSUSE Linux (x64)** | `Byakko.Sentinel-<version>-1.x86_64.rpm` *(начиная с `v0.6.3`)* |
| **Arch / Manjaro / Универсальный Linux (x64)** | `Byakko.Sentinel_<version>_amd64.AppImage` *(начиная с `v0.6.3`)* |
| **Windows 10 / 11 (x64)** | `Byakko.Sentinel_<version>_x64-setup.exe` |
| **Android и Android TV (Universal)** | `Byakko.Sentinel_<version>_universal.apk` |

### Проверка контрольных сумм (`SHA-256`)

Сверьте скачанный файл с опубликованным хешем `SHA-256` на странице [последнего релиза](https://github.com/byakko-rl/byakko-sentinel/releases/latest):

```bash
# Linux / macOS
sha256sum Byakko.Sentinel_*_amd64.deb
```

```powershell
# Windows (PowerShell)
Get-FileHash .\Byakko.Sentinel_*_x64-setup.exe -Algorithm SHA256
```

## Сборка из исходников

Хотите проверить код и собрать приложение самостоятельно?

### Зависимости (Ubuntu / Debian Linux)

- Rust toolchain (`rustc`, `cargo`)
- Node.js 20+ и `npm`
- Системные библиотеки для Tauri 2: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`, `build-essential`

### Команды

```bash
# Установка зависимостей фронтенда (включая локальный @tauri-apps/cli)
npm install

# Проверка типов и сборка фронтенда
npm run build

# Запуск unit- и интеграционных тестов Rust
cargo test --manifest-path src-tauri/Cargo.toml

# Запуск десктоп-приложения в режиме разработки
npm run tauri dev

# Сборка пакетов для Linux
npm run tauri build
```

## Документация проекта

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Мультиплатформенная архитектура, границы IPC/JNI, схема SQLite v2 и безопасный запуск команд.
- [SECURITY.md](./SECURITY.md) — Модель угроз, правила безопасного запуска команд и границы привилегий.
- [ROADMAP.md](./ROADMAP.md) — Выполненные этапы и ближайшие планы развития.
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Локальная сборка и строгие инварианты качества и безопасности.
- [CHANGELOG.md](./CHANGELOG.md) — История изменений по версиям.

## Поддержка и обратная связь

Byakko Sentinel развивается открыто: без телеметрии, рекламы и скрытых подписок.
Если проект оказался вам полезен:
- ⭐ **Поставьте звёздочку** репозиторию на GitHub, это помогает другим людям найти проект.
- 🐛 **Сообщите об ошибке или предложите проверку** в [GitHub Issues](https://github.com/byakko-rl/byakko-sentinel/issues) или через [форму обратной связи без регистрации](https://byakko-rl.github.io/feedback/sentinel/) (при необходимости приложите локальный файл диагностики `diagnostics.log` `.txt`, выгруженный в разделе *Настройки* или *Отчёты*).
- ☕ **Добровольная поддержка** (100% по желанию, все функции остаются бесплатными и открытыми):
  - **Страница поддержки:** [byakko-rl.github.io/support](https://byakko-rl.github.io/support/)
  - **Boosty (карты РФ / СБП / донат):** [boosty.to/byakko.rl](https://boosty.to/byakko.rl)
  - **Криптовалюта (ETH / USDT / USDC: Ethereum, Arbitrum, Polygon, Base, BNB Chain):** `0x633EE50577A4954a72388D4675A90DfF9FBEd82A`

## Лицензия и защита бренда (License & Brand Notice)

- **Исходный код**: распространяется под лицензией **GNU General Public License v3.0 (GPLv3)** — см. [LICENSE](./LICENSE). Любой желающий может изучать, аудировать, собирать и распространять исходный код на условиях GPLv3.
- **Бренд и графика**: название **Byakko Sentinel**, фирменный стиль и графика **Арктической Лисы** (`src-tauri/icons/*`, иконки Android и баннер Android TV) охраняются авторским правом (**All Rights Reserved**) и **не** передаются по лицензии GPLv3. Сторонние форки и сборки обязаны использовать другое название и другую иконку.
