use crate::models::{ModuleId, ModuleResult, SystemInfo};

/// Cross-platform contract for an individual read-only security audit module.
/// Each target platform (Ubuntu/Debian Linux, other Linux distros, Windows, Android)
/// implements these checks using safe, platform-native inspection methods.
pub trait AuditCheck: Send + Sync {
    fn module_id(&self) -> ModuleId;
    fn run(&self) -> ModuleResult;
}

/// Cross-platform abstraction for OS detection and audit module registration.
pub trait PlatformProvider: Send + Sync {
    fn detect_system_info(&self) -> SystemInfo;
    fn audit_checks(&self) -> Vec<Box<dyn AuditCheck>>;
}
