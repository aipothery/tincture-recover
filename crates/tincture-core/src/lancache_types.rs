use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LancacheConfig {
    pub enabled: bool,
    pub max_cache_bytes: i64,
    pub upstream_dns: String,
    pub lan_advertise_ip: Option<String>,
    pub lancache_port: u16,
    pub dns_port: u16,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateLancacheConfigInput {
    pub enabled: Option<bool>,
    pub max_cache_bytes: Option<i64>,
    pub upstream_dns: Option<String>,
    pub lan_advertise_ip: Option<String>,
    pub lancache_port: Option<u16>,
    pub dns_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LancacheChunkRecord {
    pub depot_id: String,
    pub chunk_id: String,
    pub drive_id: String,
    pub relative_disk_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
    pub hit_count: i64,
    pub created_at: i64,
    pub last_accessed_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LancacheStatusReport {
    pub config: LancacheConfig,
    pub cached_chunks: i64,
    pub cached_bytes: i64,
    pub cache_hits: i64,
    pub cache_misses: i64,
    pub hit_rate_percent: f64,
    pub bytes_served_lan: i64,
    pub bytes_fetched_upstream: i64,
    pub evicted_chunks: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LancacheEvictReport {
    pub evicted_chunks: usize,
    pub bytes_freed: i64,
    pub remaining_cached_chunks: i64,
    pub remaining_cached_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PfctlRedirectRules {
    pub interface: String,
    pub lan_ip: String,
    pub lancache_port: u16,
    pub dns_port: u16,
    pub anchor_name: String,
    pub rules_text: String,
    pub apply_command: String,
    pub dry_run_command: String,
    pub unload_command: String,
    pub launchdaemon_plist: String,
    #[serde(default)]
    pub host_os: String,
    #[serde(default)]
    pub linux_nftables_rules: String,
    #[serde(default)]
    pub linux_nftables_apply_command: String,
    #[serde(default)]
    pub linux_nftables_unload_command: String,
    #[serde(default)]
    pub linux_systemd_resolved_hint: String,
    #[serde(default)]
    pub windows_portproxy_apply_command: String,
    #[serde(default)]
    pub windows_portproxy_unload_command: String,
    #[serde(default)]
    pub windows_firewall_hint: String,
}
