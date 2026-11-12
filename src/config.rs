//! Optional config file (`~/.config/rmshred/config.toml`,
//! `%APPDATA%\rmshred\config.toml`). Unknown keys are errors. Lists only ever
//! add to the built-in defaults.

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Linux: program used to re-run as root when offered (sudo, doas, run0).
    pub elevate: crate::elevate::Tool,
    pub secrets: SecretsConfig,
    pub protect: ProtectConfig,
    pub exclude: ExcludeConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecretsConfig {
    /// Additional secret name patterns.
    pub patterns: Vec<String>,
    pub sniff: bool,
    pub passes: u32,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        SecretsConfig {
            patterns: Vec::new(),
            sniff: true,
            passes: 3,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProtectConfig {
    /// Additional protected paths (they and their ancestors are refused).
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExcludeConfig {
    pub patterns: Vec<String>,
}

/// `explicit` must exist; the default location is optional.
pub fn load(explicit: Option<&Path>, default: Option<PathBuf>) -> Result<Config, String> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => match default {
            Some(p) if p.exists() => p,
            _ => return Ok(Config::default()),
        },
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("invalid config {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_keys() {
        assert!(toml::from_str::<Config>("[secrets]\npatern = []").is_err());
        assert!(toml::from_str::<Config>("[bogus]").is_err());
    }

    #[test]
    fn defaults_and_partial_config() {
        let c: Config = toml::from_str("[secrets]\npatterns = ['*.db']").unwrap();
        assert_eq!(c.secrets.patterns, vec!["*.db"]);
        assert_eq!(c.secrets.passes, 3);
        assert!(c.secrets.sniff);
        assert_eq!(c.elevate, crate::elevate::Tool::Sudo);
    }

    #[test]
    fn elevate_tool() {
        let c: Config = toml::from_str("elevate = 'doas'\n[secrets]\nsniff = false").unwrap();
        assert_eq!(c.elevate, crate::elevate::Tool::Doas);
        assert!(toml::from_str::<Config>("elevate = 'su'").is_err());
    }
}
