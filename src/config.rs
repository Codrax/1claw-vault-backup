// settings.json in the config dir, 0600 on unix. The api key is only kept
// with "remember me". Passphrases are never saved; for age keys only the
// public half (recipients) and the path of the identity file are.

use crate::api::DEFAULT_BASE_URL;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Copy, Debug)]
pub enum LockMode {
    Passphrase,
    Recipients,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub base_url: String,
    pub dark: bool,
    pub seed: [u8; 3],
    pub remember: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    pub backup_dir: String,
    pub all_versions: bool,
    pub write_listing: bool,
    pub lock: LockMode,
    pub recipients: Vec<String>,
    pub identity_path: String,
    pub keep_last: usize,
    pub daily_days: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.into(),
            dark: true,
            seed: [0xC7, 0x8A, 0x00],
            remember: false,
            api_key: String::new(),
            backup_dir: default_backup_dir(),
            all_versions: false,
            write_listing: true,
            lock: LockMode::Passphrase,
            recipients: vec![],
            identity_path: String::new(),
            keep_last: 14,
            daily_days: 30,
        }
    }
}

fn default_backup_dir() -> String {
    directories::UserDirs::new()
        .and_then(|u| u.document_dir().map(|d| d.join("1claw-backups")))
        .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().join("1claw-backups")))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "1claw-backups".into())
}

pub fn dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("co", "1claw", "vault-backup").map(|d| d.config_dir().to_path_buf())
}

/// "~/..." for display, so screenshots and logs don't show the user name
pub fn tilde(p: &str) -> String {
    if let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_string_lossy().to_string())
        && !home.is_empty()
        && let Some(rest) = p.strip_prefix(&home)
    {
        return format!("~{rest}");
    }
    p.to_string()
}

pub fn expand(p: &str) -> PathBuf {
    let p = p.trim();
    if let Some(rest) = p.strip_prefix("~/")
        && let Some(b) = directories::BaseDirs::new()
    {
        return b.home_dir().join(rest);
    }
    PathBuf::from(p)
}

impl Settings {
    pub fn load() -> Self {
        dir()
            .and_then(|d| std::fs::read_to_string(d.join("settings.json")).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn save(&self) {
        let Some(d) = dir() else { return };
        let _ = std::fs::create_dir_all(&d);
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = crate::snapshot::write_private(&d.join("settings.json"), s.as_bytes());
        }
    }

    pub fn base(&self) -> String {
        std::env::var("ONECLAW_BASE_URL").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| self.base_url.trim().to_string())
    }

    pub fn key(&self) -> Option<String> {
        std::env::var("ONECLAW_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
            .or_else(|| (self.remember && !self.api_key.is_empty()).then(|| self.api_key.clone()))
    }
}
