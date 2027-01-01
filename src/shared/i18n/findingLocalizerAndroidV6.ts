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
 * Russian localization extension for v0.6.0 Android / Android TV rules
 * (Private DNS, sideloaded APKs, Device Admin apps). Owned exclusively by `byakko-android`.
 */
export function localizeAndroidV6FindingRu(
  finding: Finding,
): LocalizedFindingText | null {
  const p = finding.params ?? {};

  switch (finding.ruleId) {
    case "AND_SIDELOADED_APPS_DETECTED": {
      const count = numParam(p, "count");
      const packages = strParam(p, "packages", "");
      return {
        title: `Обнаружены сторонние (sideloaded) приложения: ${count}`,
        description: packages
          ? `Найдено пользовательских приложений, установленных вне официальных магазинов: ${count} (${packages}).`
          : `Найдено пользовательских приложений, установленных вне официальных магазинов: ${count}.`,
        potentialImpact:
          "Приложения, установленные вручную из APK-файлов, браузера или сторонних установщиков, минуют проверку официальных магазинов и не получают автоматических обновлений безопасности.",
        recommendedAction:
          "Проверьте происхождение каждого стороннего пакета (официальные GitHub Releases с проверкой SHA-256 или F-Droid) и удалите незнакомые или сомнительные APK.",
      };
    }

    case "AND_NO_SIDELOADED_APPS": {
      const inspected = numParam(p, "inspected");
      return {
        title: "Сторонние (sideloaded) приложения не обнаружены",
        description: `Все проверенные пользовательские пакеты (${inspected}) установлены из доверенных официальных магазинов или системных преинсталлов.`,
        potentialImpact:
          "Снижает риск наличия модифицированных или недоверенных APK-пакетов на устройстве.",
        recommendedAction:
          "Продолжайте устанавливать приложения только из официальных магазинов или проверенных open-source источников.",
      };
    }

    case "AND_DEVICE_ADMIN_THIRD_PARTY": {
      const count = numParam(p, "count");
      const packages = strParam(p, "packages", "");
      return {
        title: `Активны сторонние приложения с правами администратора устройства (${count})`,
        description: packages
          ? `Обнаружены несистемные компоненты с правами Device Admin (${count}): ${packages}.`
          : `Обнаружены несистемные компоненты с правами Device Admin: ${count}.`,
        potentialImpact:
          "Приложения с правами администратора устройства (Device Admin) могут управлять блокировкой экрана, стирать данные и блокировать собственное удаление до отзыва прав.",
        recommendedAction:
          "Откройте «Настройки -> Безопасность -> Администраторы устройства» и отзовите права у приложений, которым вы не доверяете явно или которые не используются для корпоративного MDM.",
      };
    }

    case "AND_DEVICE_ADMIN_NONE_OR_SYSTEM": {
      const systemCount = numParam(p, "systemCount");
      return {
        title: "Сторонние администраторы устройства (Device Admin) не обнаружены",
        description:
          systemCount > 0
            ? `Активны только встроенные системные/GMS-компоненты администратора устройства (${systemCount}); сторонних приложений с правами Device Admin нет.`
            : "На устройстве не обнаружено активных приложений с правами администратора устройства (Device Admin).",
        potentialImpact:
          "Ни одно стороннее приложение не обладает расширенными правами Device Admin на блокировку или сброс устройства.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "AND_PERMISSIONS_NOTIFICATION_LISTENERS": {
      const count = numParam(p, "count");
      const packages = strParam(p, "packages", "");
      return {
        title: `Активны сторонние слушатели уведомлений (${count})`,
        description: packages
          ? `Обнаружены сторонние службы с доступом к чтению уведомлений (${count}): ${packages}.`
          : `Обнаружены сторонние службы с доступом к чтению уведомлений: ${count}.`,
        potentialImpact:
          "Приложения с доступом к уведомлениям могут читать входящие SMS, одноразовые коды 2FA/OTP, банковские оповещения и личные сообщения.",
        recommendedAction:
          "Откройте «Настройки -> Уведомления -> Доступ к уведомлениям» и отзовите разрешение у приложений, которым оно не требуется.",
      };
    }

    case "AND_PERMISSIONS_NOTIFICATION_LISTENERS_OK": {
      const systemCount = numParam(p, "systemCount");
      return {
        title: "Сторонние слушатели уведомлений не обнаружены",
        description:
          systemCount > 0
            ? `Активны только встроенные системные службы уведомлений (${systemCount}); сторонних слушателей уведомлений нет.`
            : "На устройстве не обнаружено активных служб с доступом к чтению уведомлений.",
        potentialImpact:
          "Ни одно стороннее приложение не имеет общего доступа к входящим уведомлениям и кодам 2FA.",
        recommendedAction: "Действий не требуется.",
      };
    }

    case "AND_PERMISSIONS_OVERLAY_APPS": {
      const count = numParam(p, "count");
      const packages = strParam(p, "packages", "");
      return {
        title: `Сторонние приложения с правом показа поверх других окон (${count})`,
        description: packages
          ? `Обнаружены сторонние приложения с активным разрешением SYSTEM_ALERT_WINDOW (${count}): ${packages}.`
          : `Обнаружены сторонние приложения с активным разрешением SYSTEM_ALERT_WINDOW: ${count}.`,
        potentialImpact:
          "Право наложения окон поверх других приложений может использоваться для атак tapjacking, перехвата нажатий или показа поддельных окон входа поверх банковских и системных диалогов.",
        recommendedAction:
          "Откройте «Настройки -> Приложения -> Специальный доступ -> Поверх других приложений» и отключите разрешение для программ, которым оно не нужно.",
      };
    }

    case "AND_PERMISSIONS_OVERLAY_APPS_OK":
      return {
        title: "Сторонние приложения с наложением поверх экрана не обнаружены",
        description:
          "Среди видимых сторонних приложений нет программ с активным разрешением показа поверх других окон (SYSTEM_ALERT_WINDOW).",
        potentialImpact:
          "Снижает риск атак tapjacking и фишинговых наложений для перехвата учетных данных.",
        recommendedAction: "Действий не требуется.",
      };

    case "AND_APPS_UNKNOWN_INSTALLERS": {
      const count = numParam(p, "count");
      const packages = strParam(p, "packages", "");
      return {
        title: `Сторонние приложения с правом установки неизвестных APK (${count})`,
        description: packages
          ? `Обнаружены сторонние приложения с активным разрешением REQUEST_INSTALL_PACKAGES (${count}): ${packages}.`
          : `Обнаружены сторонние приложения с активным разрешением REQUEST_INSTALL_PACKAGES: ${count}.`,
        potentialImpact:
          "Приложения с правом установки неизвестных пакетов могут инициировать установку сторонних или вредоносных APK при переходе по опасным ссылкам или компрометации.",
        recommendedAction:
          "Откройте «Настройки -> Приложения -> Специальный доступ -> Установка неизвестных приложений» и отзовите право у браузеров, мессенджеров и файловых менеджеров, когда оно не используется.",
      };
    }

    case "AND_APPS_UNKNOWN_INSTALLERS_OK":
      return {
        title: "Сторонние приложения с правом установки неизвестных APK не обнаружены",
        description:
          "Среди видимых сторонних приложений нет программ с активным разрешением на установку неизвестных приложений (REQUEST_INSTALL_PACKAGES).",
        potentialImpact:
          "Снижает риск скрытой или случайной установки недоверенных APK из браузеров, мессенджеров и файловых менеджеров.",
        recommendedAction: "Действий не требуется.",
      };

    default:
      return null;
  }
}
