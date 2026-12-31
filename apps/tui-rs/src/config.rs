//! Effective configuration from CLI overrides, environment, and an optional TOML file.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::TuiError;

pub const DEFAULT_API_URL: &str = "http://127.0.0.1:8000";
pub const DEFAULT_TOKEN_FILE: &str = ".kairos/api-token";
pub const DEFAULT_CONFIG_FILE: &str = ".kairos/tui.toml";
pub const DEFAULT_LOG_FILE: &str = ".kairos/tui.log";
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_REFRESH_SECS: u64 = 15;

/// Placeholder shipped in `.env`; it is not a real operator token. When the
/// environment contains only this placeholder, fall through to the token file
/// (`.kairos/api-token`) so `uv run kairos` works without any arguments.
pub const PLACEHOLDER_API_TOKEN: &str = "change-me-operator-api-token";

/// A bearer token that cannot leak through `Debug` output.
#[derive(Clone, Default)]
pub struct SecretToken(String);

impl SecretToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into().trim().to_string())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken(<redacted>)")
    }
}

#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub config: Option<PathBuf>,
    pub api_url: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    pub ascii: bool,
    pub no_splash: bool,
    pub check: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct FileConfig {
    api_url: Option<String>,
    token_file: Option<String>,
    timeout_secs: Option<u64>,
    refresh_secs: Option<u64>,
    ascii: Option<bool>,
    log_file: Option<String>,
}

#[derive(Clone)]
pub struct Config {
    pub api_url: String,
    pub token: SecretToken,
    /// Human-readable token origin (never the value itself).
    pub token_source: String,
    pub token_file: PathBuf,
    pub timeout_secs: u64,
    pub refresh_secs: u64,
    pub ascii: bool,
    pub log_file: PathBuf,
    pub no_splash: bool,
    pub check: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("api_url", &self.api_url)
            .field("token", &self.token)
            .field("token_source", &self.token_source)
            .field("token_file", &self.token_file)
            .field("timeout_secs", &self.timeout_secs)
            .field("refresh_secs", &self.refresh_secs)
            .field("ascii", &self.ascii)
            .field("log_file", &self.log_file)
            .field("no_splash", &self.no_splash)
            .field("check", &self.check)
            .finish()
    }
}

fn env_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn validate_api_url(raw: &str) -> Result<String, TuiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TuiError::Config("api_url must not be empty".into()));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TuiError::Config(
            "api_url must not contain whitespace or control characters".into(),
        ));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| TuiError::Config("api_url is not a valid URL".into()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(TuiError::Config(
            "api_url must start with http:// or https://".into(),
        ));
    }
    if url.host_str().is_none() {
        return Err(TuiError::Config("api_url must contain a host".into()));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(TuiError::Config(
            "api_url must not contain a query or fragment".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TuiError::Config(
            "api_url must not contain credentials".into(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

impl Config {
    /// Deterministic configuration for tests and the headless self-check.
    pub fn for_tests(ascii: bool) -> Self {
        Self {
            api_url: DEFAULT_API_URL.to_string(),
            token: SecretToken::default(),
            token_source: "none (tests)".to_string(),
            token_file: PathBuf::from(DEFAULT_TOKEN_FILE),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            refresh_secs: DEFAULT_REFRESH_SECS,
            ascii,
            log_file: PathBuf::from(DEFAULT_LOG_FILE),
            no_splash: true,
            check: false,
        }
    }

    pub fn resolve(
        overrides: &CliOverrides,
        env: &BTreeMap<String, String>,
        cwd: &Path,
    ) -> Result<Self, TuiError> {
        let config_path = overrides
            .config
            .clone()
            .or_else(|| env.get("KAIROS_TUI_CONFIG").map(PathBuf::from))
            .unwrap_or_else(|| cwd.join(DEFAULT_CONFIG_FILE));
        let file_config = if config_path.is_file() {
            let text = std::fs::read_to_string(&config_path).map_err(|_| {
                TuiError::Config(format!(
                    "config file {} could not be read",
                    config_path.display()
                ))
            })?;
            toml::from_str::<FileConfig>(&text).map_err(|error| {
                let message = error.message().to_string();
                TuiError::Config(format!(
                    "invalid config file {}: {message}",
                    config_path.display()
                ))
            })?
        } else if overrides.config.is_some() {
            return Err(TuiError::Config(format!(
                "config file {} does not exist",
                config_path.display()
            )));
        } else {
            FileConfig::default()
        };

        let raw_url = overrides
            .api_url
            .clone()
            .or_else(|| env.get("KAIROS_API_URL").cloned())
            .or_else(|| file_config.api_url.clone())
            .unwrap_or_else(|| DEFAULT_API_URL.to_string());
        let api_url = validate_api_url(&raw_url)?;

        let token_file = overrides
            .token_file
            .clone()
            .or_else(|| env.get("KAIROS_API_TOKEN_FILE").map(PathBuf::from))
            .or_else(|| file_config.token_file.clone().map(PathBuf::from))
            .unwrap_or_else(|| cwd.join(DEFAULT_TOKEN_FILE));

        let (token, token_source) = if let Some(cli_token) = overrides.token.as_deref() {
            let value = cli_token.trim();
            if value.is_empty() {
                (SecretToken::default(), "none (--token empty)".to_string())
            } else {
                (SecretToken::new(value), "cli:--token".to_string())
            }
        } else if let Some(value) = env.get("KAIROS_API_TOKEN") {
            let value = value.trim();
            if value.is_empty() || value == PLACEHOLDER_API_TOKEN {
                (
                    SecretToken::default(),
                    "none (placeholder env token, healthz only)".to_string(),
                )
            } else {
                (SecretToken::new(value), "env:KAIROS_API_TOKEN".to_string())
            }
        } else if token_file.is_file() {
            match std::fs::read_to_string(&token_file) {
                Ok(text) if !text.trim().is_empty() => (
                    SecretToken::new(text.trim()),
                    format!("file:{}", token_file.display()),
                ),
                Ok(_) => (
                    SecretToken::default(),
                    format!("empty file:{}", token_file.display()),
                ),
                Err(_) => (
                    SecretToken::default(),
                    format!("unreadable file:{}", token_file.display()),
                ),
            }
        } else {
            (
                SecretToken::default(),
                format!("none (missing {})", token_file.display()),
            )
        };

        let timeout_secs = file_config.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
        if !(1..=300).contains(&timeout_secs) {
            return Err(TuiError::Config(
                "timeout_secs must be between 1 and 300".into(),
            ));
        }
        let refresh_secs = file_config.refresh_secs.unwrap_or(DEFAULT_REFRESH_SECS);
        if refresh_secs > 3600 {
            return Err(TuiError::Config(
                "refresh_secs must be between 0 and 3600".into(),
            ));
        }
        let ascii = if overrides.ascii {
            true
        } else if let Some(value) = env.get("KAIROS_TUI_ASCII") {
            env_truthy(value)
        } else {
            file_config.ascii.unwrap_or(false)
        };
        let log_file = env
            .get("KAIROS_TUI_LOG")
            .map(PathBuf::from)
            .or_else(|| file_config.log_file.clone().map(PathBuf::from))
            .unwrap_or_else(|| cwd.join(DEFAULT_LOG_FILE));

        Ok(Self {
            api_url,
            token,
            token_source,
            token_file,
            timeout_secs,
            refresh_secs,
            ascii,
            log_file,
            no_splash: overrides.no_splash || overrides.check,
            check: overrides.check,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn defaults_are_safe_and_use_healthz_url() {
        let config = Config::resolve(&CliOverrides::default(), &env(&[]), Path::new("."))
            .expect("defaults resolve");
        assert_eq!(config.api_url, DEFAULT_API_URL);
        assert!(config.token.is_empty());
        assert!(config.token_source.contains("none"));
        assert_eq!(config.timeout_secs, DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn secret_token_debug_is_redacted() {
        let token = SecretToken::new("super-secret-token");
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert_eq!(rendered, "SecretToken(<redacted>)");
        assert_eq!(token.expose(), "super-secret-token");
    }

    #[test]
    fn rejects_unknown_config_fields() {
        let dir = tempdir("unknown-field");
        let path = dir.join("tui.toml");
        std::fs::write(&path, "api_url = \"http://127.0.0.1:8000\"\nbogus = 1\n").unwrap();
        let overrides = CliOverrides {
            config: Some(path),
            ..Default::default()
        };
        let error = Config::resolve(&overrides, &env(&[]), &dir).unwrap_err();
        assert!(error.to_string().contains("invalid config file"));
    }

    #[test]
    fn rejects_invalid_url_and_ranges() {
        let dir = tempdir("invalid-values");
        let overrides = CliOverrides {
            api_url: Some("ftp://example.test".into()),
            ..Default::default()
        };
        assert!(Config::resolve(&overrides, &env(&[]), &dir).is_err());

        let path = dir.join("tui.toml");
        std::fs::write(&path, "timeout_secs = 0\n").unwrap();
        let overrides = CliOverrides {
            config: Some(path),
            ..Default::default()
        };
        assert!(Config::resolve(&overrides, &env(&[]), &dir).is_err());
    }

    #[test]
    fn env_token_wins_over_file() {
        let dir = tempdir("token");
        let token_path = dir.join("token");
        std::fs::write(&token_path, "from-file\n").unwrap();
        let overrides = CliOverrides {
            token_file: Some(token_path.clone()),
            ..Default::default()
        };
        let config =
            Config::resolve(&overrides, &env(&[("KAIROS_API_TOKEN", "from-env")]), &dir).unwrap();
        assert_eq!(config.token.expose(), "from-env");

        let config = Config::resolve(&overrides, &env(&[]), &dir).unwrap();
        assert_eq!(config.token.expose(), "from-file");
        assert!(config.token_source.starts_with("file:"));

        let overrides = CliOverrides {
            token: Some("from-cli".into()),
            token_file: Some(token_path),
            ..Default::default()
        };
        let config =
            Config::resolve(&overrides, &env(&[("KAIROS_API_TOKEN", "from-env")]), &dir).unwrap();
        assert_eq!(config.token.expose(), "from-cli");
        assert_eq!(config.token_source, "cli:--token");
    }

    #[test]
    fn ascii_flag_from_env_and_override() {
        let dir = tempdir("ascii");
        let overrides = CliOverrides {
            ascii: true,
            ..Default::default()
        };
        let config = Config::resolve(&overrides, &env(&[]), &dir).unwrap();
        assert!(config.ascii);
        let config = Config::resolve(
            &CliOverrides::default(),
            &env(&[("KAIROS_TUI_ASCII", "yes")]),
            &dir,
        )
        .unwrap();
        assert!(config.ascii);
    }

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "kairos-tui-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
