pub mod applications;
pub mod firewall;
pub mod network;
pub mod permissions;
pub mod security_config;
pub mod ssh;
pub mod startup;
pub mod updates;

use crate::engine::traits::{AuditCheck, PlatformProvider};
use crate::models::SystemInfo;
use crate::platform::detect_basic_system_info;

pub struct LinuxPlatformProvider;

impl PlatformProvider for LinuxPlatformProvider {
    fn detect_system_info(&self) -> SystemInfo {
        detect_basic_system_info()
    }

    fn audit_checks(&self) -> Vec<Box<dyn AuditCheck>> {
        vec![
            Box::new(firewall::FirewallAudit),
            Box::new(updates::UpdatesAudit),
            Box::new(ssh::SshAudit),
            Box::new(network::NetworkAudit),
            Box::new(startup::StartupAudit),
            Box::new(permissions::PermissionsAudit),
            Box::new(security_config::SecurityConfigAudit),
            Box::new(applications::ApplicationsAudit),
        ]
    }
}
