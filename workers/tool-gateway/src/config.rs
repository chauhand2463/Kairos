//! Settings from the environment. Anything missing or invalid stops the start.

use std::env;
use std::net::SocketAddr;
use std::str::FromStr;

use ipnet::IpNet;

pub struct Config {
    pub listen: SocketAddr,
    pub control_url: String,
    pub token: String,
    pub dns_upstream: SocketAddr,
    pub denied_networks: Vec<IpNet>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub max_response_bytes: u64,
    pub max_sessions: usize,
}

fn optional(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.trim().is_empty())
}

fn parsed<T: FromStr>(name: &str, default: Option<&str>) -> Result<T, String> {
    let value = optional(name)
        .or_else(|| default.map(str::to_owned))
        .ok_or_else(|| format!("{name} is required"))?;
    value
        .trim()
        .parse()
        .map_err(|_| format!("{name} is not valid"))
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let read = |name: &str| -> Result<Option<Vec<u8>>, String> {
            optional(name)
                .map(|path| std::fs::read(path).map_err(|error| format!("{name}: {error}")))
                .transpose()
        };
        let token = match optional("KAIROS_GATEWAY_TOKEN") {
            Some(token) => token,
            None => read("KAIROS_GATEWAY_TOKEN_FILE")?
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map(|token| token.trim().to_owned())
                .filter(|token| !token.is_empty())
                .ok_or("KAIROS_GATEWAY_TOKEN or KAIROS_GATEWAY_TOKEN_FILE is required")?,
        };
        let denied_networks = optional("KAIROS_GATEWAY_DENY_CIDRS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                entry
                    .parse()
                    .map_err(|_| format!("KAIROS_GATEWAY_DENY_CIDRS: {entry:?} is not a CIDR"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            listen: parsed("KAIROS_GATEWAY_LISTEN", Some("127.0.0.1:8130"))?,
            control_url: parsed("KAIROS_GATEWAY_CONTROL_URL", None)?,
            token,
            dns_upstream: parsed("KAIROS_GATEWAY_DNS_UPSTREAM", None)?,
            denied_networks,
            extra_ca_pem: read("KAIROS_GATEWAY_EXTRA_CA_FILE")?,
            max_response_bytes: parsed("KAIROS_GATEWAY_MAX_RESPONSE_BYTES", Some("10000000"))?,
            max_sessions: parsed("KAIROS_GATEWAY_MAX_SESSIONS", Some("64"))?,
        })
    }
}
