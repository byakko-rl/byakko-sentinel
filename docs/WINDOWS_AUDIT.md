# Byakko Sentinel — Аудит реализации версии для Windows 10/11 (`v0.5.0` → `v0.6.0`)

> **Область аудита**: Windows-версия Byakko Sentinel (`v0.5.0`–`v0.6.0`).  
> **Последнее обновление отчёта**: 2026-12-29 (`byakko-windows`, НАРЯД #7 — `v0.6.0` Волна 1).

---

## 1. Сводка проделанной работы

### Коммиты Windows-версии
| Коммит | Описание |
| :--- | :--- |
| `03426d5` | Реализация 8 read-only модулей аудита Windows 10/11, расширение `command_runner.rs`, одноразовый UAC (`RunAs`), локализация EN/RU (`findingLocalizer.ts`, `en.json`, `ru.json`), `icon.ico`, NSIS в `tauri.conf.json` и матрица CI `windows-latest`. |
| `e165175` | Исправление Windows-специфичных предупреждений Clippy (`unused_variables`, `needless_return`). |
| `ecee619` | Ограничение `use std::env` в `platform/mod.rs` для `#[cfg(not(target_os = "windows"))]`. |
| `24d9dbd` | Включение end-to-end интеграционного теста `tests/engine_integration.rs` на Windows (реальный прогон всех 8 модулей на раннере `windows-latest` + SQLite + экспорт JSON/HTML + diff). |

### Статус проверок
- **TypeScript / Vite**: `npx tsc --noEmit && npm run build` — 0 ошибок.
- **i18n parity**: `252` ключа в `en.json` и `ru.json` — 100% совпадение.
- **Unit-тесты Rust**: **53/53** (включая **16** новых тестов Windows-парсеров, выполняющихся и на Linux, и на Windows).
- **Интеграционный тест**: `runs_real_readonly_platform_audit_and_persists_to_sqlite` — пройден на `ubuntu-24.04` и `windows-latest`.
- **Clippy**: `cargo clippy --all-targets -- -D warnings` — 0 предупреждений на обеих ОС.
- **Сборка и подпись CI**: `publish-release (windows-latest, nsis)` — `success` (22m 09s), `Byakko.Sentinel_0.5.0_x64-setup.exe` и `.exe.sig` опубликованы.

---

## 2. Инвентаризация Windows-компонентов

### 2.1. Восемь read-only модулей (`src-tauri/src/platform/windows/`)

| Модуль | Файл | Что проверяет (read-only) | Правила (`rule_id`) | Права |
| :--- | :--- | :--- | :--- | :--- |
| **Platform Core** | `mod.rs` | Версия/билд ОС (`CurrentVersion`, корректное определение Windows 11 по `CurrentBuildNumber >= 22000`), статус UAC-токена по SID (`S-1-16-12288` / `S-1-16-16384` в `whoami /groups`) | `SystemInfo` | Обычный пользователь |
| **Firewall** | `firewall.rs` | Профили `Domain`, `Private`, `Public` (`Get-NetFirewallProfile` с fallback на реестр `FirewallPolicy`), политика входящих подключений по умолчанию, обнаружение VPN-адаптеров (`Wintun`, `WireGuard`, `TAP-Windows`, `OpenVPN`, `sing-box` и др.) | `WIN_FIREWALL_ALL_PROFILES_ACTIVE`, `WIN_FIREWALL_PROFILE_DISABLED`, `WIN_FIREWALL_DEFAULT_INBOUND_ALLOW`, `WIN_FIREWALL_STATUS_UNAVAILABLE` | Обычный пользователь |
| **Updates** | `updates.rs` | Тип запуска службы `wuauserv` (реестр `Start`), политика `NoAutoUpdate`, маркеры `RebootPending`/`RebootRequired`, дата последнего HotFix (`Get-HotFix`) | `WIN_UPDATES_SERVICE_DISABLED`, `WIN_UPDATES_AUTO_DISABLED_BY_POLICY`, `WIN_UPDATES_REBOOT_PENDING`, `WIN_UPDATES_STALE`, `WIN_UPDATES_HEALTHY`, `WIN_UPDATES_STATUS_UNAVAILABLE` | Обычный пользователь |
| **Remote Access (SSH/RDP)** | `ssh.rs` | Статус RDP (`fDenyTSConnections`), обязательность NLA (`UserAuthentication`), наличие и конфиг OpenSSH Server (`%ProgramData%\ssh\sshd_config` — first-match-wins) | `WIN_RDP_ENABLED_NO_NLA`, `WIN_RDP_ENABLED_WITH_NLA`, `WIN_RDP_DISABLED`, `WIN_SSH_NOT_INSTALLED`, `WIN_SSH_PERMIT_EMPTY_PASSWORDS`, `WIN_SSH_PASSWORD_AUTH_ENABLED`, `WIN_SSH_PASSWORD_AUTH_DISABLED` | Обычный пользователь (чтение защищённого `sshd_config` — опционально Админ) |
| **Network** | `network.rs` | Слушающие TCP/UDP сокеты (`netstat -ano`), сопоставление PID → имя процесса (`tasklist /FO CSV /NH`), разделение loopback vs внешние, чувствительные порты (`445`, `139`, `3389`, `5985`, БД и др.), проверка **SMBv1** (`SMB1` / `mrxsmb10`) | `WIN_NETWORK_SMBV1_ENABLED` + общие `NETWORK_SENSITIVE_PORT_EXPOSED`, `NETWORK_EXPOSED_SERVICES`, `NETWORK_NO_EXTERNAL_EXPOSURE`, `NETWORK_LOOPBACK_SERVICES` | Обычный пользователь |
| **Startup** | `startup.rs` | Ветки реестра `HKCU`/`HKLM` (`Run`, `RunOnce`, `WOW6432Node\...\Run`), папки `Startup` (текущего и всех пользователей), эвристика временных/подозрительных путей (`Temp`, `Users\Public`, `-EncodedCommand`, `mshta`, `certutil`) | `WIN_STARTUP_UNUSUAL_PATH`, `WIN_STARTUP_HIGH_COUNT`, `WIN_STARTUP_INVENTORY` | Обычный пользователь |
| **Permissions** | `permissions.rs` | Политика **UAC** (`EnableLUA`, `ConsentPromptBehaviorAdmin`), встроенная учётная запись **Guest** (по SID `*-501`), состав локальной группы **Администраторы** (по SID `S-1-5-32-544`) | `WIN_PERMISSIONS_UAC_DISABLED`, `WIN_PERMISSIONS_UAC_NO_PROMPT`, `WIN_PERMISSIONS_UAC_ENABLED`, `WIN_PERMISSIONS_GUEST_ENABLED`, `WIN_PERMISSIONS_MANY_ADMINS`, `WIN_PERMISSIONS_ADMINS_INVENTORY` | Обычный пользователь |
| **Security Config** | `security_config.rs` | Версия ОС, **Microsoft Defender** (`Get-MpComputerStatus`: RTP, Tamper Protection, возраст сигнатур), **BitLocker** (`manage-bde -status`), **UEFI Secure Boot**, **SmartScreen**, **LSA Protection** (`RunAsPPL`) | `SEC_OS_IDENTIFIED`, `WIN_SEC_DEFENDER_DISABLED`, `WIN_SEC_DEFENDER_ACTIVE`, `WIN_SEC_DEFENDER_TAMPER_OFF`, `WIN_SEC_DEFENDER_SIGNATURES_STALE`, `WIN_SEC_BITLOCKER_ENABLED`, `WIN_SEC_BITLOCKER_DISABLED`, `WIN_SEC_BITLOCKER_ELEVATION_REQUIRED`, `WIN_SEC_SECURE_BOOT_ENABLED`, `WIN_SEC_SECURE_BOOT_DISABLED`, `WIN_SEC_SMARTSCREEN_DISABLED`, `WIN_SEC_LSA_PROTECTION_ENABLED`, `WIN_SEC_LSA_PROTECTION_OFF` | BitLocker требует UAC (`requires_elevation: true`) |
| **Applications** | `applications.rs` | Политика выполнения PowerShell (`Get-ExecutionPolicy -List`), режим разработчика (`AllowDevelopmentWithoutDevLicense`), инвентаризация установленных программ (`HKLM`/`HKCU\...\Uninstall`) | `WIN_APPS_PS_EXEC_POLICY_PERMISSIVE`, `WIN_APPS_PS_EXEC_POLICY_OK`, `WIN_APPS_DEVELOPER_MODE_ENABLED`, `WIN_APPS_INVENTORY` | Обычный пользователь |

### 2.2. Инфраструктура, UAC, UI и сборка
- **`src-tauri/src/engine/command_runner.rs`**:
  - Allowlist из 12 Windows-бинарников, разрешаемых строго относительно `%SystemRoot%\System32` (без поиска в пользовательском `PATH`).
  - Санитизация окружения (оставляются только системные переменные Windows + безопасный `PATH`).
  - Флаг `CREATE_NO_WINDOW` (`0x0800_0000`) — чёрные окна консоли не всплывают.
  - Хелпер `run_readonly_powershell` с принудительной кодировкой `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`, `-NoProfile -NonInteractive -WindowStyle Hidden`.
  - Одноразовый запуск с UAC (`run_self_windows_elevated_probe`) через `Start-Process -Verb RunAs -Wait` и передачей аргументов через env-переменные (`BYAKKO_PROBE_EXE`, `BYAKKO_PROBE_MODULES`, `BYAKKO_PROBE_OUT`) + детекция отмены UAC (`NativeErrorCode == 1223`).
- **`src-tauri/src/main.rs` & `src-tauri/src/engine/privileged.rs`**:
  - Добавлен CLI-режим `--privileged-probe-file <csv> <output_path>` (нужен, т.к. GUI-процесс Windows с `windows_subsystem = "windows"` не наследует stdout родителя при `RunAs`).
  - В `PrivilegedAuditPlan` добавлено поле `elevationMethod: "uac" | "pkexec"` и нативные Windows-команды для предпросмотра.
- **UI и локализация**:
  - `ElevatedAuditModal.tsx` переключает заголовок, описание, заметку безопасности и кнопку на Windows UAC.
  - `findingLocalizer.ts` переводит на русский все `30+` новых правил `WIN_*`.
- **Упаковка и CI**:
  - Сгенерирована мультиразмерная `src-tauri/icons/icon.ico` (`32×32`, `128×128`, `256×256`).
  - `tauri.conf.json`: добавлен таргет `nsis` с `installMode: "currentUser"` (установка без UAC и корректная работа автообновлений).
  - `.github/workflows/release.yml`: матрица `ubuntu-24.04` + `windows-latest`, загрузка подписанных артефактов и единого `latest.json`.

---

## 3. Аудит безопасности (Security Invariants)

| Инвариант | Статус | Подтверждение |
| :--- | :---: | :--- |
| **Строгий read-only режим** | **PASS** | Ни один из 8 Windows-модулей не вызывает `Set-*`, `reg add/delete`, `netsh ... set`, `sc config` и не изменяет файлы ОС. |
| **Защита от Command Injection** | **PASS** | Везде используется `Command::new(path).args(...)` без `cmd /c`; `modules_csv` валидируется строгим allowlist (`[a-z_,]` + `parse_module_csv`); пути в UAC-лаунчере передаются через env-переменные, а не интерполяцию в строку скрипта. |
| **Защита от PATH Hijacking** | **PASS** | Все Windows-утилиты разрешаются строго от `%SystemRoot%\System32\...` (с проверкой `is_absolute() && is_dir()`). |
| **Изоляция секретов подписи** | **PASS** | Приватный ключ `updater.key` загружен в GitHub Actions Secret через stdin-редирект (`< updater.key`), нигде не печатался и не коммитился. |
| **Локаленезависимость проверок** | **PARTIAL** | Ключевые проверки (`whoami /groups`, `Guest`, `Administrators`, `wuauserv`, `UAC`, `RDP`, `SecureBoot`, `LSA`) опираются на SID и числовые значения реестра; см. замечание по `manage-bde` ниже. |

---

## 4. Выявленные замечания и статус доработок (`v0.5.1`)

### P1 — Выполнено (`2026-12-28`, `byakko-windows`)
1. **[x] Платформенные формулировки в UI на Windows**:
   - `src/app/Layout.tsx` и `src/features/dashboard/DashboardPage.tsx`: кнопка в шапке и в инспекторе находки теперь использует `privileged.winAuditButton` (`Deep Audit (Admin)` / `Глубокий аудит (Админ)`) при `osFamily === "windows"`.
   - `src/features/settings/SettingsPage.tsx`: секция расширенного аудита на Windows использует `settings.winRootAccessTitle`, `settings.winRootAccessDescription`, `settings.winRootAccessAction` (Windows UAC, BitLocker, Windows Defender Firewall, группа Администраторы, OpenSSH).
   - `src/features/audit/AuditPage.tsx`: баннер безопасности использует `audit.winSafetyBannerText`, а описания всех 8 модулей на Windows — `audit.winModules.<id>.description` (без упоминаний `UFW`, `APT`, `systemd`, `UID 0`, `AppArmor`, `Snap`/`Flatpak`).
   - `src/shared/i18n/locales/ru.json`: `findings.requiresElevation` приведён к нейтральной формулировке «Для полной проверки нужны повышенные права».
   - Паритет словарей `en.json` / `ru.json`: **282 / 282** ключей (100%).
2. **[x] Учёт стороннего антивируса (`src-tauri/src/platform/windows/security_config.rs`)**:
   - При выключенном `RealTimeProtectionEnabled` / `AntivirusEnabled` (или недоступном `Get-MpComputerStatus`) выполняется read-only запрос к `root/SecurityCenter2` (`AntiVirusProduct`).
   - Декодируется битовая маска `productState` (`(state >> 12) & 0xF == 0x1`), фильтруется сам Defender, поддерживается как одиночный JSON-объект, так и массив от PowerShell `ConvertTo-Json`.
   - При наличии активного стороннего АВ выдаётся `WIN_SEC_THIRD_PARTY_AV_ACTIVE` (`Informational / Pass`) с именами продуктов вместо ложного `Critical / Fail`; добавлена русская локализация в `src/shared/i18n/findingLocalizer.ts` и unit-тест `parses_third_party_antivirus_from_security_center2`.
3. **[x] Локаль-независимый BitLocker (`src-tauri/src/platform/windows/security_config.rs`)**:
   - Основной источник — `Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint,ProtectionStatus,VolumeStatus,EncryptionPercentage | ConvertTo-Json -Compress` (числовые/enum-поля не зависят от языка Windows).
   - `manage-bde -status` сохранён как fallback для редакций Windows без модуля `BitLocker`.
   - Добавлен unit-тест `parses_bitlocker_powershell_json_locale_independently`.

### P2 — Выполнено частично (`2026-12-28`, `byakko-windows`)
4. **[x] Приватная папка и защита от symlink для UAC-файла (`src-tauri/src/engine/privileged.rs`)**:
   - Временный JSON-файл `--privileged-probe-file` перенесён из `%TEMP%` в `%LOCALAPPDATA%\Byakko Sentinel\probes\` (с безопасным fallback на `temp_dir()`).
   - Перед чтением результата добавлена проверка `std::fs::symlink_metadata`: чтение отклоняется, если путь является symlink/reparse point или не является обычным файлом.
   - Обновлён `shell_preview` для `SecurityConfig` на Windows (`Get-BitLockerVolume -MountPoint $env:SystemDrive`).
5. **[x] Ускорение Windows CI (`.github/workflows/release.yml`)**:
   - В job `publish-release` добавлен шаг `Swatinem/rust-cache@v2` (`workspaces: src-tauri`).
6. **[ ] Расширение Windows-проверок (бэклог `v0.5.2`)**:
   - В `startup.rs`: добавить инспекцию пользовательских/сторонних задач Планировщика (`schtasks` / `Get-ScheduledTask`), не входящих в `\Microsoft\Windows\*`.
   - В `applications.rs`: добавить read-only проверку доступных обновлений через `winget` (если установлен).

### Отчёт об изменениях общих файлов (для `byakko-main`)
- `src/app/Layout.tsx`, `src/features/dashboard/DashboardPage.tsx`, `src/features/settings/SettingsPage.tsx`, `src/features/audit/AuditPage.tsx` — ветвление текстов только при `osFamily === "windows"`, поведение Linux и Android не затронуто.
- `src/shared/i18n/locales/en.json`, `src/shared/i18n/locales/ru.json` — добавлено 14 новых ключей (`268 → 282`), 100% паритет; `findings.requiresElevation` в RU сделан платформенно-нейтральным.
- `src/shared/i18n/findingLocalizer.ts` — добавлен кейс `WIN_SEC_THIRD_PARTY_AV_ACTIVE`.
- `src-tauri/src/engine/privileged.rs` — правки строго внутри `#[cfg(target_os = "windows")]`.
- `.github/workflows/release.yml` — добавлен `Swatinem/rust-cache@v2` в `publish-release`.

### НАРЯД #2 — Единый фирменный ярлык и полировка `v0.5.1` (`2026-12-28`, `byakko-windows`)
1. **[x] Пересобран мультиразмерный `src-tauri/icons/icon.ico`** строго из `src-tauri/icons/master-icon.png` (`1024×1024` RGBA PNG, концепт Арктическая Лиса в щите / `Arctic Neutral`) с помощью `ffmpeg` (`scale=WxH:flags=lanczos,format=rgba`) + детерминированная упаковка в Windows ICO (PNG-encoded 32bpp RGBA):
   - **Размер файла**: `103 032` байт
   - **SHA-256**: `d6e157d2fa33092e329274f236f8ead372ed7467f99d7d6fb71f26e6b3d55bc8`
   - **Слои (6/6 валидны по IHDR и заголовкам `ICONDIRENTRY`)**:
     - `16×16` — 8-bit RGBA PNG, 32bpp (`759` байт)
     - `32×32` — 8-bit RGBA PNG, 32bpp (`2 061` байт)
     - `48×48` — 8-bit RGBA PNG, 32bpp (`3 941` байт)
     - `64×64` — 8-bit RGBA PNG, 32bpp (`6 253` байт)
     - `128×128` — 8-bit RGBA PNG, 32bpp (`19 242` байт)
     - `256×256` — 8-bit RGBA PNG, 32bpp (`70 674` байт, `width=0, height=0` в `ICONDIRENTRY` по спецификации Windows)
   - **`file src-tauri/icons/icon.ico`**: `MS Windows icon resource - 6 icons, 16x16 with PNG image data, 16 x 16, 8-bit/color RGBA, non-interlaced, 32 bits/pixel...`
   - **Конфигурация сборки**: `src-tauri/tauri.conf.json` (`bundle.targets: ["deb", "nsis"]`, `bundle.icon` включает `"icons/icon.ico"`) и `tauri_build` автоматически вшивают обновлённый `icon.ico` в Windows `.exe` и установщик NSIS.
   - **Границы ответственности**: PNG-файлы Linux, `src-tauri/gen/android/` и `docs/SYNC_BOARD.md` не затрагивались.
2. **[x] Полировка Windows-части `v0.5.1` (без новых фич)**:
   - Проверен 100% паритет всех `WIN_*` правил между `src-tauri/src/platform/windows/*.rs` и `src/shared/i18n/findingLocalizer.ts`: **44 / 44** (0 пропущенных, 0 лишних).
   - Исправлен краевой случай в `parse_bitlocker_volume_json` (`src-tauri/src/platform/windows/security_config.rs`): если `ProtectionStatus` явно равен `0` (`Off`, например BitLocker приостановлен / clear key при `VolumeStatus=1 FullyEncrypted`), теперь корректно возвращается `NotProtected`, а не `Protected`. Добавлен unit-тест для приостановленного BitLocker.
   - Уточнена строка `technical_evidence` в `WIN_SEC_BITLOCKER_ELEVATION_REQUIRED` (`Get-BitLockerVolume` / `manage-bde -status`).

### НАРЯД #3 — Критический фикс UAC Deep Audit (`2026-12-28`, `v0.5.2 → v0.5.3`, `byakko-windows`)
1. **[x] Исправлена передача пути с пробелами в `Start-Process -Verb RunAs`** (`src-tauri/src/engine/command_runner.rs`, `src-tauri/src/engine/privileged.rs`, `src-tauri/src/main.rs`):
   - Добавлен хелпер `format_windows_uac_argument_list(modules_csv, output_path)` (валидирует `modules_csv` по строгому allowlist `[a-z_,]`, отклоняет `\0`, `"`, `\r`, `\n` в пути и возвращает предзакавыченную строку `--privileged-probe-file <csv> "<output_path>"`). Строка передаётся в PowerShell через переменную окружения `BYAKKO_PROBE_ARGS` без интерполяции в текст скрипта.
   - В `privileged.rs` подпапка для probe-файлов переведена на `%LOCALAPPDATA%\ByakkoSentinel\probes\` (без пробела в нашем сегменте, при сохранении полной поддержки пробелов в имени профиля пользователя через кавычки).
   - В `main.rs` разбор `--privileged-probe-file` стал устойчивым к лишним пробелам в хвосте аргументов (`args[3..].join(" ")`) и явно завершается с кодом `2` и сообщением в `stderr` при нехватке аргументов вместо запуска второго GUI-окна.
2. **[x] Устранено подавление окна UAC** (`src-tauri/src/engine/command_runner.rs`):
   - Из `run_self_windows_elevated_probe` убраны конфликтующие `-NonInteractive` (у `powershell.exe`), `-WindowStyle Hidden` (у `Start-Process -Verb RunAs`) и `CREATE_NO_WINDOW` на внешнем лаунчере PowerShell. Поскольку `byakko-sentinel.exe` собран с `windows_subsystem = "windows"`, дочерний процесс не открывает консоль, а `Start-Process -Verb RunAs -Wait -PassThru` корректно показывает системный диалог UAC поверх окна приложения.
3. **[x] Устранены тихие сбои и добавлена диагностика** (`src-tauri/src/engine/command_runner.rs`, `src-tauri/src/engine/privileged.rs`, `src/shared/ui/ElevatedAuditModal.tsx`):
   - В PowerShell-скрипте добавлены явные проверки: `$null -eq $p` (`UAC_LAUNCH_FAILED`), `$p.ExitCode -ne 0` (`ELEVATED_PROBE_FAILED`), отсутствие выходного файла (`ELEVATED_PROBE_NO_OUTPUT`), подробный вывод `Win32Exception (NativeErrorCode)` и `UAC_CANCELLED` (`1223`).
   - В `privileged.rs` при ненулевом коде возврата используется fallback на `stdout`, если `stderr` пуст.
   - В `ElevatedAuditModal.tsx` добавлены состояния `loadingPlan` и `planError`: ошибка `getPrivilegedAuditPlan()` больше не проглатывается, а отображается в блоке ошибки; для Windows при отсутствии PowerShell показывается корректная Windows-подсказка вместо `pkexecMissing`.
4. **[x] Новые unit-тесты**:
   - `engine::command_runner::tests::formats_windows_uac_argument_list_with_spaces_safely`
   - `engine::command_runner::tests::rejects_unsafe_windows_uac_arguments_and_quotes`

### НАРЯД #4 — Подробное диагностическое логирование (`2026-12-29`, `v0.5.3`, `byakko-windows`)
1. **[x] Логирование в `src-tauri/src/engine/command_runner.rs`** (без чувствительных аргументов и содержимого файлов):
   - В `run_readonly_command_with_timeout`: при ошибке `spawn`, таймауте (`timed_out`) или ненулевом коде выхода пишется `crate::diagnostics::log_warn("cmd", ...)` с именем `AllowedBinary`, временем выполнения, кодом выхода и кратким `stderr` (до 200 символов через `snippet_for_log`).
   - В `run_self_windows_elevated_probe` (тег `"uac"`): логируются старт (`modules_csv`, путь probe-файла), ошибка `spawn`, таймаут, отмена пользователем (`1223` / `UAC_CANCELLED`), ошибка с кодом и кратким `stderr`, либо успешное завершение с временем выполнения.
   - В `run_self_privileged_probe` на Linux (тег `"pkexec"`): аналогичное логирование старта, `spawn`, таймаута, отмены (`126`/`127`), ошибки или успеха.
2. **[x] Логирование в `src-tauri/src/engine/privileged.rs`** (тег `"privileged"`):
   - В `run_combined_privileged_audit`: логируется старт (`os_family`, `already_privileged`, выбранные модули), все ветки отказов/отмены (UAC/pkexec spawn, timeout, cancel, non-zero exit, `symlink_metadata`, symlink/non-regular file reject, `read_to_string`, `serde_json::from_str`) и успешное завершение (`duration_ms`, количество модулей, `score`, `coverage`).
3. **[x] Точечное логирование в `src-tauri/src/platform/windows/security_config.rs`** (тег `"win-sec"`):
   - Логируются fallback с `Get-MpComputerStatus` на `SecurityCenter2` (при отсутствии данных Defender) и fallback с `Get-BitLockerVolume` на `manage-bde -status` (плюс недоступность `manage-bde`).

### Статус проверок (`2026-12-29`, `v0.5.3` после НАРЯД #4)
- `npx tsc --noEmit && npm run build`: **PASS** (0 ошибок).
- Паритет i18n (`en.json` / `ru.json`): **PASS** (`297 / 297`, 0 расхождений).
- `cargo test`: **PASS** (**74/74** unit-тестов + **1/1** интеграционный тест).
- `cargo clippy --all-targets -- -D warnings`: **PASS** (0 предупреждений).
- `unsafe` в Rust: **0**.

### НАРЯД #7 — Волна 1 `v0.6.0`: Планировщик задач, HVCI / Core Isolation, TPM 2.0 и SMBv1 (`2026-12-29`, `byakko-windows`)
1. **[x] Read-only аудит Планировщика задач (`src-tauri/src/platform/windows/startup.rs`)**:
   - Основной источник — `AllowedBinary::WinSchtasks` (`schtasks /query /fo CSV /v`) с RFC-4180 CSV-парсером `parse_schtasks_csv_output` (поддержка английских и русских заголовков, позиционный fallback, пропуск повторяющихся заголовков между папками, фильтрация штатных `\Microsoft\Windows\*`).
   - Резервный источник — read-only PowerShell `Get-ScheduledTask` (`parse_scheduled_tasks_powershell_json`).
   - Эвристика `is_suspicious_scheduled_task_command` выявляет активные нестандартные задачи, запускающие файлы/скрипты из `%TEMP%`, `%TMP%`, `%APPDATA%`, `\AppData\Roaming\`, `\Downloads\`, `\Users\Public\`, `%PUBLIC%`, скрипты из `\AppData\Local\`, а также `powershell -enc` / `-EncodedCommand`, `mshta`, `certutil`, `bitsadmin`, `wscript`, `cscript`, `regsvr32`.
   - Новые правила: `WIN_STARTUP_SCHEDULED_TASK_SUSPICIOUS` (`Medium / Warn`), `WIN_STARTUP_SCHEDULED_TASKS_INVENTORY` (`Informational / Pass`).
   - Unit-тесты: `parses_schtasks_csv_filters_builtin_and_flags_suspicious`, `parses_schtasks_csv_russian_headers_and_powershell_json`.
2. **[x] Проверка HVCI (Memory Integrity / Core Isolation) и TPM 2.0 (`src-tauri/src/platform/windows/security_config.rs`)**:
   - **HVCI**: read-only чтение `Win32_DeviceGuard` (`VirtualizationBasedSecurityStatus`, `SecurityServicesRunning` с кодом сервиса `2` для HVCI) и реестра `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` (`parse_hvci_state`). Если HVCI настроен в реестре, но не запущен в `Win32_DeviceGuard`, честно фиксируется `Disabled` с пояснением в `technical_evidence`.
     - Новые правила: `WIN_SEC_HVCI_ENABLED` (`Informational / Pass`), `WIN_SEC_HVCI_DISABLED` (`Medium / Warn`).
   - **TPM 2.0**: read-only PowerShell `Get-Tpm` + `Win32_Tpm` (`SpecVersion`) с парсером `parse_tpm_powershell_output` / `parse_tpm_json`. При отказе в доступе (`Access is denied` / `0x80070005` / `Administrator privileges`) без прав администратора честно возвращается `Inconclusive` (`WIN_SEC_TPM_ELEVATION_REQUIRED`, `requires_elevation: true`, `ModuleExecutionStatus::Partial`), без ложного `Fail`.
     - Новые правила: `WIN_SEC_TPM_READY` (`Informational / Pass`), `WIN_SEC_TPM_NOT_READY` (`Low / Warn`), `WIN_SEC_TPM_NOT_PRESENT` (`Low / Warn`), `WIN_SEC_TPM_ELEVATION_REQUIRED` (`Informational / Inconclusive`).
   - Unit-тесты: `parses_hvci_from_device_guard_and_registry`, `parses_tpm_states_including_elevation_required`.
3. **[x] Усиленная проверка устаревшего протокола SMBv1 (`src-tauri/src/platform/windows/network.rs`)**:
   - Объединены read-only проверки реестра (`LanmanServer\Parameters\SMB1`, `Services\mrxsmb10\Start`) и PowerShell `Get-SmbServerConfiguration` (`EnableSMB1Protocol`) через чистые парсеры `parse_smb_server_config_json` и `evaluate_smbv1_state`.
   - При включённом SMBv1 (`1` / `True` / активный драйвер `mrxsmb10`) — `WIN_NETWORK_SMBV1_ENABLED` (`High / Fail`, риск WannaCry / EternalBlue); при отключённом — явный `WIN_NETWORK_SMBV1_DISABLED` (`Informational / Pass`).
   - Unit-тест: `parses_smbv1_config_and_evaluates_states`.
4. **[x] Русская локализация (`src/shared/i18n/findingLocalizerWindowsV6.ts`)**:
   - Добавлены переводы всех 9 новых правил `v0.6.0` (`WIN_STARTUP_SCHEDULED_TASK_SUSPICIOUS`, `WIN_STARTUP_SCHEDULED_TASKS_INVENTORY`, `WIN_SEC_HVCI_ENABLED`, `WIN_SEC_HVCI_DISABLED`, `WIN_SEC_TPM_READY`, `WIN_SEC_TPM_NOT_READY`, `WIN_SEC_TPM_NOT_PRESENT`, `WIN_SEC_TPM_ELEVATION_REQUIRED`, `WIN_NETWORK_SMBV1_DISABLED`).
   - Итоговый паритет всех Windows-правил `WIN_*` (`platform/windows/*.rs` vs `findingLocalizer.ts` + `findingLocalizerWindowsV6.ts`): **53 / 53 (100%, 0 пропусков)**.

### Статус проверок (`2026-12-29`, `v0.6.0` Волна 1 после НАРЯД #7)
- `npx tsc --noEmit && npm run build`: **PASS** (0 ошибок).
- Паритет i18n (`en.json` / `ru.json`): **PASS** (`299 / 299`, 0 расхождений).
- Паритет правил `WIN_*`: **PASS** (`53 / 53`, 0 пропусков).
- `cargo test --lib`: **PASS** (**98/98** unit-тестов, включая **5** новых Windows-тестов).
- `cargo clippy --all-targets -- -D warnings`: **0 предупреждений** в `src-tauri/src/platform/windows/*.rs` (зафиксировано 2 посторонних предупреждения `clippy::collapsible_match` в параллельно изменяемых `src-tauri/src/platform/linux/applications.rs:546` и `security_config.rs:429` — зона `byakko-linux`, не затрагивалась).
- `unsafe` в `src-tauri/src/platform/windows/`: **0**.
- Изменённые файлы (строго в зоне `byakko-windows`): `src-tauri/src/platform/windows/startup.rs`, `src-tauri/src/platform/windows/security_config.rs`, `src-tauri/src/platform/windows/network.rs`, `src/shared/i18n/findingLocalizerWindowsV6.ts`, `docs/WINDOWS_AUDIT.md`. `git commit` не выполнялся.

### P3 — Информационно
7. **Windows SmartScreen при первом запуске `.exe`**:
   - Установщик `Byakko.Sentinel_0.5.0_x64-setup.exe` подписан криптографическим ключом Tauri Updater (для безопасных автообновлений), но не имеет коммерческого Windows Authenticode/EV-сертификата. При первом запуске Windows SmartScreen покажет стандартное предупреждение «Система защитила ваш компьютер» («Подробнее» → «Выполнить в любом случае»).

---

## 5. Чеклист ручной проверки на живой Windows 10/11

- [ ] Установить `Byakko.Sentinel_0.5.0_x64-setup.exe` (должен ставиться в профиль пользователя без запроса UAC).
- [ ] Проверить отображение всех 4 палитр (Light/Dark, горячая клавиша `T`) в WebView2.
- [ ] Запустить **Run Full Audit** от обычного пользователя — убедиться, что не мигают чёрные окна консоли и все 8 модулей возвращают реальные данные.
- [ ] Проверить, что на русской Windows корректно определяются `Administrators`, `Guest`, `Firewall`, `netstat`, `BitLocker`.
- [ ] Запустить **Deep Audit** → подтвердить UAC → убедиться, что `BitLocker` переходит из `Inconclusive` в реальный статус (`Protected` или `NotProtected`), а отмена UAC («Нет») корректно показывает уведомление об отмене без ошибки.
- [ ] Проверить экспорт отчёта в JSON/HTML и кнопку **Browse** (открытие папки SQLite в Проводнике).
