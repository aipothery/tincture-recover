use crate::SteamPlatform;
use serde::{Deserialize, Serialize};

/// Per-device macOS SMB (`/usr/sbin/sharing`) and NFS (`/etc/exports`) share commands
/// for exposing `<vault_root>/clients/<device_slug>` on the LAN.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamHostDeviceShareCommand {
    pub device_id: String,
    pub device_slug: String,
    pub display_name: String,
    pub platform: SteamPlatform,
    pub share_name: String,
    pub local_path: String,
    pub smb_add_command: String,
    pub smb_remove_command: String,
    pub nfs_export_line: String,
}

/// Host-side macOS or Linux SMB & NFS share setup commands for a `STEAM_VAULT` space.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamHostShareCommands {
    pub space_slug: String,
    pub space_id: String,
    pub vault_root: String,
    pub tincture_host: String,
    pub lan_ip: String,
    pub lan_subnet: String,
    #[serde(default)]
    pub host_os: String,
    pub device_shares: Vec<SteamHostDeviceShareCommand>,
    pub nfs_exports_lines: Vec<String>,
    pub nfs_enable_commands: Vec<String>,
    pub combined_setup_script: String,
}

/// Generated Windows 11 PowerShell or SteamOS/Steam Deck Bash client onboarding script.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamOnboardingScript {
    pub device_id: String,
    pub device_slug: String,
    pub space_slug: String,
    pub platform: SteamPlatform,
    pub filename: String,
    pub content_type: String,
    pub script: String,
}
