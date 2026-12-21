//! Settings from the environment. Anything missing or invalid stops the start.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

pub struct Config {
    /// `host:port` of the tool gateway.
    pub gateway: String,
    pub token: String,
    pub scratch: PathBuf,
    pub tools: PathBuf,
    pub poll: Duration,
    /// This program, started again to enter the sandbox.
    pub program: PathBuf,
}

fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let token = match (
            optional("KAIROS_RUNNER_TOKEN"),
            optional("KAIROS_RUNNER_TOKEN_FILE"),
        ) {
            (Some(token), _) => token,
            (None, Some(path)) => std::fs::read_to_string(path)
                .map_err(|error| format!("KAIROS_RUNNER_TOKEN_FILE: {error}"))?,
            (None, None) => String::new(),
        };
        let token = token.trim().to_owned();
        if token.is_empty() {
            return Err("KAIROS_RUNNER_TOKEN or KAIROS_RUNNER_TOKEN_FILE is required".into());
        }
        let poll = optional("KAIROS_RUNNER_POLL_MS")
            .map_or(Ok(2000), |value| value.trim().parse())
            .map_err(|_| "KAIROS_RUNNER_POLL_MS is not a number")?;
        let folder = |name: &str, default: &str| {
            PathBuf::from(optional(name).unwrap_or_else(|| default.to_owned()))
        };
        Ok(Self {
            gateway: optional("KAIROS_RUNNER_GATEWAY")
                .ok_or("KAIROS_RUNNER_GATEWAY is required")?,
            token,
            scratch: folder("KAIROS_RUNNER_SCRATCH", "/scratch"),
            tools: folder("KAIROS_RUNNER_TOOLS", "/usr/local/bin"),
            poll: Duration::from_millis(poll),
            program: env::current_exe().map_err(|error| error.to_string())?,
        })
    }
}
