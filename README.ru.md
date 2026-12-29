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
  <img src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20Android%20%26%20TV-172026?style=flat-square" alt="Платформы: Linux, Windows, Android и TV" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local--First-172026?style=flat-square" alt="100% локально" />
  <img src="https://img.shields.io/badge/Audit%20Mode-Strictly%20Read--Only-172026?style=flat-square" alt="Только чтение" />
</p>

---

**Byakko Sentinel** за несколько секунд проверяет настройки безопасности вашего устройства и показывает **реальные технические доказательства** по каждой находке — без облачных аккаунтов, фоновых демонов, телеметрии и скрытых изменений системы.

Сделано на **Tauri 2**, **Rust**, **React**, **TypeScript**, **SQLite** и **Tailwind CSS**.

## Почему Byakko Sentinel?

- **Строго только чтение (Read-Only)**: никогда не меняет настройки ОС, не ставит пакеты и не применяет «автофиксы» за вашей спиной.
- **100% Local-First и приватность**: работает полностью офлайн с локальной базой SQLite (права `0600` на Unix). Никаких аккаунтов, телеметрии и облачных API.
- **Доказательная база**: каждая находка сопровождается техническими доказательствами, описанием риска и понятной рекомендацией. Недоступные или требующие повышенных прав проверки честно помечаются, а не считаются «безопасными».
- **Автономные отчёты и история**: сравнивайте аудиты между собой (diff) и выгружайте автономные XSS-безопасные HTML-отчёты (со строгим CSP) и JSON на русском или английском языке.
- **Локальная диагностика**: локальные диагностические логи (`0600` на Unix), которые можно выгрузить или отправить вручную при сообщении об ошибке — автоматически наружу ничего не уходит.

## Платформы и возможности

| Платформа | Сборка | Режим прав | Что проверяет (8 read-only модулей) |
| :--- | :--- | :--- | :--- |
| **Linux** *(Ubuntu / Debian)* | `.deb` | Обычный + опциональный разовый `pkexec` Deep Audit | Файрвол (UFW + учёт VPN-интерфейсов), обновления APT и `unattended-upgrades`, конфиг OpenSSH, открытые порты (`ss`), автозагрузка (`systemd`/XDG), права пользователей и `sudoers`, ядро/AppArmor/LUKS2, приложения APT/Snap/Flatpak |
| **Windows 10 / 11** | `.exe` *(NSIS)* | Обычный + опциональный разовый UAC Deep Audit | Брандмауэр Defender, статус Windows Update, OpenSSH Server, прослушиваемые порты, автозагрузка (реестр и планировщик), учётные записи администраторов, BitLocker / UAC / Defender, установленные приложения |
| **Android и Android TV** | `.apk` *(Universal)* | Локальный аудит без root + **управление пультом (D-pad) на TV** | Уровень патчей ОС, шифрование устройства, настройки безопасности и отладки, чувствительные разрешения, сетевые риски, установленные приложения, быстрая выгрузка и отправка отчётов и логов |

**Общее для всех платформ:**
- Живое переключение интерфейса **English (`en`)** и **Русский (`ru`)** (100% паритет ключей) и локализованные HTML/JSON-отчёты.
- Прозрачная оценка рисков, история всех проверок и сравнение двух аудитов (diff).
- Светлая и тёмная темы с фирменными палитрами Arctic Neutral.
- Опциональные криптографически подписанные автообновления через GitHub Releases (можно полностью отключить для работы в изолированной сети).

## Скачать

Готовые подписанные сборки для всех платформ публикуются в GitHub Releases:

👉 **[Скачать последний релиз](https://github.com/byakko-rl/byakko-sentinel/releases/latest)**

| Платформа | Файл |
| :--- | :--- |
| **Ubuntu / Debian Linux (x64)** | `Byakko.Sentinel_<version>_amd64.deb` |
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

# Сборка .deb-пакета для Ubuntu / Debian
npm run tauri build
```

## Документация проекта

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Модульная архитектура, границы IPC и схема SQLite.
- [SECURITY.md](./SECURITY.md) — Модель угроз, правила безопасного запуска команд и границы привилегий.
- [CHANGELOG.md](./CHANGELOG.md) — История изменений по версиям.

## Поддержка и обратная связь

Byakko Sentinel развивается открыто — без телеметрии, рекламы и скрытых подписок.
Если проект оказался вам полезен:
- ⭐ **Поставьте звёздочку** репозиторию на GitHub — это помогает другим людям найти проект.
- 🐛 **Сообщите об ошибке или предложите проверку** в [GitHub Issues](https://github.com/byakko-rl/byakko-sentinel/issues) — при необходимости вы можете приложить локальный файл диагностики (`.txt`), выгруженный в разделе *Настройки* или *Отчёты*.

## Лицензия и защита бренда (License & Brand Notice)

- **Исходный код**: распространяется под лицензией **GNU General Public License v3.0 (GPLv3)** — см. [LICENSE](./LICENSE). Любой желающий может изучать, аудировать, собирать и распространять исходный код на условиях GPLv3.
- **Бренд и графика**: название **Byakko Sentinel**, фирменный стиль и графика **Арктической Лисы** (`src-tauri/icons/*`, иконки Android и баннер Android TV) охраняются авторским правом (**All Rights Reserved**) и **не** передаются по лицензии GPLv3. Сторонние форки и сборки обязаны использовать другое название и другую иконку.
