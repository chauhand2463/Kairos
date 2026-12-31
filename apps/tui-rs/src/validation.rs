//! Pure client-side input validation mirroring `contracts/validation.py` and
//! `contracts/authorization_proof.py`. The server re-validates everything.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use chrono::{DateTime, Utc};

use crate::models::DiscoveryScope;

pub const PLACEHOLDERS: &[&str] = &[
    "abc",
    "asdf",
    "dummy",
    "example",
    "fake",
    "foo",
    "foobar",
    "na",
    "no",
    "none",
    "null",
    "ok",
    "pending",
    "placeholder",
    "proof",
    "qwerty",
    "sample",
    "tbd",
    "test",
    "testing",
    "todo",
    "unknown",
    "yes",
];

const DOCUMENT_ENDINGS: &[&str] = &[
    ".doc", ".docx", ".eml", ".html", ".jpeg", ".jpg", ".md", ".msg", ".pdf", ".png", ".txt",
];

const RESERVED_DOMAINS: &[&str] = &[
    "example",
    "example.com",
    "example.net",
    "example.org",
    "invalid",
    "test",
];

pub fn split_list(input: &str) -> Vec<String> {
    input
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_whitespace_or_control(value: &str) -> bool {
    value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validate an origin pattern: `scheme://host:port`, no path/query/fragment/credentials.
pub fn validate_origin(value: &str, allow_wildcard: bool) -> Result<String, String> {
    if value.is_empty() || value != value.trim() {
        return Err("origin must be a non-empty, trimmed scheme://host:port".into());
    }
    if has_whitespace_or_control(value) {
        return Err("origin must not contain whitespace or control characters".into());
    }
    let rest = if let Some(rest) = value.strip_prefix("http://") {
        rest
    } else if let Some(rest) = value.strip_prefix("https://") {
        rest
    } else {
        return Err(
            "origin must start with http:// or https:// and include an explicit port, e.g. https://example.com:443"
                .into(),
        );
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("origin must not contain a path, query or fragment".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err("origin must not contain a path, query or fragment".into());
    }
    if authority.is_empty() {
        return Err("origin must contain a host".into());
    }
    if authority.contains('@') || value.contains('@') {
        return Err("origin must not contain credentials".into());
    }

    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((host_part, after)) = inner.split_once(']') else {
            return Err("origin has an invalid IPv6 host".into());
        };
        if host_part.is_empty() {
            return Err("origin must contain a host".into());
        }
        let Some(port_part) = after.strip_prefix(':') else {
            return Err(
                "origin must include an explicit port, e.g. https://example.test:443".into(),
            );
        };
        (format!("[{host_part}]"), port_part)
    } else {
        let Some((host_part, port_part)) = authority.rsplit_once(':') else {
            return Err(
                "origin must include an explicit port, e.g. https://example.test:443".into(),
            );
        };
        (host_part.to_string(), port_part)
    };

    if host.is_empty() {
        return Err("origin must contain a host".into());
    }
    if port_text.is_empty() || !port_text.chars().all(|c| c.is_ascii_digit()) {
        return Err("origin port is not a valid integer".into());
    }
    let port: u32 = port_text
        .parse()
        .map_err(|_| "origin port is not a valid integer".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("origin port must be between 1 and 65535".into());
    }

    if host.contains('*') {
        if !allow_wildcard {
            return Err("wildcard origins require an explicit opt-in".into());
        }
        if host != "*"
            && !(host.starts_with("*.")
                && host.len() > 2
                && !host.trim_start_matches("*.").contains('*'))
        {
            return Err("wildcard is only allowed as '*' or '*.suffix'".into());
        }
        if host.matches('*').count() != 1 {
            return Err("origin may contain at most one wildcard".into());
        }
    }

    Ok(value.to_string())
}

/// Validate an absolute path used in scope rules.
pub fn validate_path(value: &str) -> Result<String, String> {
    if !value.starts_with('/') {
        return Err("path must be absolute and start with '/'".into());
    }
    if value.contains("://") || value.contains('#') {
        return Err("path must not contain a scheme or fragment".into());
    }
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\t' | ' ')) {
        return Err("path must not contain raw whitespace".into());
    }
    Ok(value.to_string())
}

pub fn validate_id(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err("identifier must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}".into());
    };
    let first_ok = first.is_ascii_alphanumeric();
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'));
    if !first_ok || !rest_ok || value.len() > 128 {
        return Err("identifier must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}".into());
    }
    Ok(())
}

pub fn validate_token(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err("value must be a lowercase snake_case token".into());
    };
    let ok = first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && value.len() <= 64;
    if !ok {
        return Err("value must be a lowercase snake_case token".into());
    }
    Ok(())
}

fn normalize_hostname(value: &str) -> Result<String, String> {
    if !value.is_ascii() {
        return Err("hostname must be ASCII; supply the punycode (xn--) form".into());
    }
    let hostname = value.to_ascii_lowercase();
    let hostname = hostname.strip_suffix('.').unwrap_or(&hostname);
    if hostname.is_empty() || hostname.len() > 253 {
        return Err("hostname must be between 1 and 253 characters".into());
    }
    for label in hostname.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !valid {
            return Err("hostname contains an invalid label".into());
        }
    }
    let last = hostname.rsplit('.').next().unwrap_or(hostname);
    if !last.is_empty() && (last.chars().all(|c| c.is_ascii_digit()) || last.starts_with("0x")) {
        return Err("hostname must not be an IP address or end in a numeric label".into());
    }
    Ok(hostname.to_string())
}

/// Turn a typed host into the explicit `scheme://host:port` the contract requires.
/// Bare hosts default to HTTPS/443. Malformed input is returned unchanged so the
/// validator reports the real error.
pub fn normalize_origin(value: &str) -> String {
    let text = value.trim();
    if text.is_empty() {
        return String::new();
    }
    let candidate = if text.contains("://") {
        text.to_string()
    } else {
        format!("https://{text}")
    };
    let Ok(parsed) = reqwest::Url::parse(&candidate) else {
        return text.to_string();
    };
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return text.to_string();
    }
    let Some(host) = parsed.host_str() else {
        return text.to_string();
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return text.to_string();
    }
    let path = parsed.path();
    if !(path.is_empty() || path == "/") || parsed.query().is_some() || parsed.fragment().is_some()
    {
        return text.to_string();
    }
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{host}:{port}")
}

/// Reduce a typed host or pasted http(s) URL to its lowercase hostname.
pub fn normalize_domain_input(value: &str) -> String {
    let text = value.trim();
    if text.is_empty() {
        return String::new();
    }
    let candidate = if text.contains("://") {
        text.to_string()
    } else {
        format!("https://{text}")
    };
    let Ok(parsed) = reqwest::Url::parse(&candidate) else {
        return text.to_string();
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return text.to_string();
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return text.to_string();
    }
    match parsed.host_str() {
        Some(host) => host.to_ascii_lowercase().trim_end_matches('.').to_string(),
        None => text.to_string(),
    }
}

/// Extract the host from a validated origin, without port or IPv6 brackets removed.
pub fn origin_hostname(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Some(inner) = authority.strip_prefix('[') {
        let host = inner.split(']').next()?;
        if host.is_empty() {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// First explicit (non-wildcard) hostname the operator must type to start.
pub fn expected_hostname(origins: &[String]) -> String {
    for origin in origins {
        if origin.contains('*') {
            continue;
        }
        if let Some(host) = origin_hostname(origin) {
            return host;
        }
    }
    String::new()
}

/// First wildcard origin's typed form, used when no explicit host exists.
pub fn first_origin_text(origins: &[String]) -> String {
    origins
        .first()
        .map(|origin| {
            origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
                .unwrap_or(origin)
                .trim_end_matches('/')
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// Normalize a discovery root domain; a single label such as `com` is too broad.
pub fn validate_root_domain(value: &str) -> Result<String, String> {
    let domain = normalize_hostname(value)?;
    if !domain.contains('.') {
        return Err("root domain must contain at least two labels".into());
    }
    if domain.contains('_') {
        return Err("root domain must not contain underscores".into());
    }
    Ok(domain)
}

pub fn host_in_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Validate discovery roots/exclusions. Returns None when roots are empty.
pub fn validate_discovery(
    root_inputs: &[String],
    excluded_inputs: &[String],
) -> Result<Option<DiscoveryScope>, String> {
    if root_inputs.is_empty() {
        if !excluded_inputs.is_empty() {
            return Err("excluded discovery hosts require at least one root domain".into());
        }
        return Ok(None);
    }
    let mut roots: Vec<String> = Vec::new();
    for raw in root_inputs {
        let root = validate_root_domain(raw)?;
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    let mut excluded: Vec<String> = Vec::new();
    for raw in excluded_inputs {
        let host = normalize_hostname(raw)?;
        if !roots.iter().any(|root| host_in_domain(&host, root)) {
            return Err(format!(
                "excluded host '{host}' is not inside any root domain"
            ));
        }
        if !excluded.contains(&host) {
            excluded.push(host);
        }
    }
    for root in &roots {
        if excluded.iter().any(|host| host_in_domain(root, host)) {
            return Err(format!("root domain '{root}' is completely excluded"));
        }
    }
    Ok(Some(DiscoveryScope {
        root_domains: roots,
        excluded_hosts: excluded,
    }))
}

fn parse_cidr(value: &str) -> Result<(IpAddr, u8), String> {
    let Some((addr_text, prefix_text)) = value.split_once('/') else {
        return Err(format!("invalid CIDR '{value}'"));
    };
    let addr = IpAddr::from_str(addr_text.trim()).map_err(|_| format!("invalid CIDR '{value}'"))?;
    let prefix: u8 = prefix_text
        .trim()
        .parse()
        .map_err(|_| format!("invalid CIDR '{value}'"))?;
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return Err(format!("invalid CIDR '{value}'"));
    }
    Ok((addr, prefix))
}

fn ipv4_in(addr: Ipv4Addr, network: u32, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(addr) & mask) == (network & mask)
}

fn ipv6_in(addr: Ipv6Addr, network: u128, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    (u128::from(addr) & mask) == (network & mask)
}

fn cidr_is_denied(addr: IpAddr, prefix: u8) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            // Check the network itself against forbidden ranges.
            let net = {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                Ipv4Addr::from(u32::from(v4) & mask)
            };
            // loopback / link-local / multicast / reserved / unspecified.
            if prefix == 0 {
                return true;
            }
            ipv4_in(net, 0x7F00_0000, 8)
                || ipv4_in(net, 0xA9FE_0000, 16)
                || ipv4_in(net, 0xE000_0000, 4)
                || ipv4_in(net, 0xF000_0000, 4)
                || (prefix == 32 && net == Ipv4Addr::UNSPECIFIED)
        }
        IpAddr::V6(v6) => {
            let net = {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                Ipv6Addr::from(u128::from(v6) & mask)
            };
            if prefix == 0 {
                return true;
            }
            ipv6_in(net, 1, 128) // ::1
                || ipv6_in(net, 0xFE80_0000_0000_0000_0000_0000_0000_0000, 10)
                || ipv6_in(net, 0xFF00_0000_0000_0000_0000_0000_0000_0000, 8)
                || (prefix == 128 && net == Ipv6Addr::UNSPECIFIED)
        }
    }
}

/// Validate a private CIDR allow-list entry; forbidden ranges are always blocked.
pub fn validate_cidr(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    let (addr, prefix) = parse_cidr(trimmed)?;
    if cidr_is_denied(addr, prefix) {
        return Err(format!(
            "CIDR '{trimmed}' is not allowed; loopback/link-local/multicast/unspecified/reserved ranges are always blocked"
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_expiry_future(now: DateTime<Utc>, raw: &str) -> Result<(), String> {
    let parsed = DateTime::parse_from_rfc3339(raw.trim())
        .map_err(|_| "expires_at must be an RFC3339 timestamp".to_string())?
        .with_timezone(&Utc);
    if parsed <= now {
        return Err("authorization expiry must be in the future".into());
    }
    Ok(())
}

fn is_placeholder(value: &str) -> bool {
    let letters: String = value
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphabetic())
        .collect();
    if PLACEHOLDERS.contains(&letters.as_str()) {
        return true;
    }
    let unique: std::collections::BTreeSet<char> = letters.chars().collect();
    unique.len() < 2
}

fn name_problem(field: &str, value: &str) -> Option<String> {
    let text = value.trim();
    if text.is_empty() {
        return Some(format!("{field} is missing"));
    }
    if text.chars().count() < 3 || is_placeholder(text) {
        return Some(format!("{field} '{text}' is not a real name"));
    }
    None
}

fn validate_absolute_http_url(value: &str) -> Result<String, String> {
    if value.chars().any(|c| c <= ' ' || c == '\u{7f}') {
        return Err("URL must not contain raw whitespace or control characters".into());
    }
    let rest = if let Some(rest) = value.strip_prefix("http://") {
        rest
    } else if let Some(rest) = value.strip_prefix("https://") {
        rest
    } else {
        return Err("URL scheme must be http or https".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL must contain a host".into());
    }
    if authority.contains('@') {
        return Err("URL must not contain credentials".into());
    }
    Ok(value.to_string())
}

fn url_host(value: &str) -> Option<String> {
    let rest = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    Some(host.to_ascii_lowercase())
}

fn reference_problem(field: &str, value: &str) -> Option<String> {
    let text = value.trim();
    if text.is_empty() {
        return Some(format!("{field} is missing"));
    }
    let lower = text.to_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        if let Err(error) = validate_absolute_http_url(text) {
            return Some(format!("{field} is not a valid link: {error}"));
        }
        let host = url_host(text).unwrap_or_default();
        if !host.contains('.')
            || RESERVED_DOMAINS
                .iter()
                .any(|domain| host_in_domain(&host, domain))
        {
            return Some(format!(
                "{field} must link to the real document, not to '{host}'"
            ));
        }
        return None;
    }
    let has_number_or_ending = text.chars().any(|c| c.is_ascii_digit())
        || DOCUMENT_ENDINGS
            .iter()
            .any(|ending| lower.ends_with(ending));
    if text.chars().count() < 6 || is_placeholder(text) || !has_number_or_ending {
        return Some(format!(
            "{field} must be a link (https://...) or a document reference such as 'SEC-1042' or 'signed-scope.pdf'"
        ));
    }
    None
}

/// Everything that stops REAL_WORLD proof fields from being usable permission.
pub fn proof_problems(
    program_name: &str,
    authorization_source: &str,
    evidence_of_authorization: Option<&str>,
    program_policy_reference: Option<&str>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(problem) = name_problem("program_name", program_name) {
        problems.push(problem);
    }
    if let Some(problem) = name_problem("authorization_source", authorization_source) {
        problems.push(problem);
    }
    if let Some(problem) = reference_problem(
        "evidence_of_authorization",
        evidence_of_authorization.unwrap_or(""),
    ) {
        problems.push(problem);
    }
    if let Some(reference) = program_policy_reference
        && !reference.trim().is_empty()
        && let Some(problem) = reference_problem("program_policy_reference", reference)
    {
        problems.push(problem);
    }
    problems
}

pub const ALLOWED_HTTP_METHODS: &[&str] =
    &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

pub fn validate_http_method(value: &str) -> Result<String, String> {
    let method = value.trim().to_ascii_uppercase();
    if ALLOWED_HTTP_METHODS.contains(&method.as_str()) {
        Ok(method)
    } else {
        Err(format!(
            "HTTP method must be one of {}",
            ALLOWED_HTTP_METHODS.join(", ")
        ))
    }
}

pub fn validate_parameter_name(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err("parameter name contains unsupported characters".into());
    };
    let first_ok = first.is_ascii_alphanumeric() || first == '_';
    let rest_ok =
        chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '[' | ']'));
    if !first_ok || !rest_ok || value.len() > 200 {
        return Err("parameter name contains unsupported characters".into());
    }
    Ok(())
}

pub fn validate_header_name(value: &str) -> Result<(), String> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err("header name contains unsupported characters".into());
    };
    let ok = first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
        && value.len() <= 100;
    if !ok {
        return Err("header name contains unsupported characters".into());
    }
    Ok(())
}

pub fn validate_json_path(value: &str) -> Result<(), String> {
    let Some(rest) = value.strip_prefix('$') else {
        return Err("JSON path must start with '$' and contain simple keys or indexes".into());
    };
    let ok = rest
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '[' | ']'));
    if !ok {
        return Err("JSON path must start with '$' and contain simple keys or indexes".into());
    }
    Ok(())
}

pub fn validate_absolute_http_url_checked(value: &str) -> Result<(), String> {
    validate_absolute_http_url(value).map(|_| ())
}

pub fn parse_statuses(input: &str) -> Result<Vec<u16>, String> {
    let mut statuses = Vec::new();
    for part in split_list(input) {
        let code: u16 = part
            .parse()
            .map_err(|_| format!("HTTP status '{part}' is not a number"))?;
        if !(100..=599).contains(&code) {
            return Err("HTTP status codes must be between 100 and 599".into());
        }
        if !statuses.contains(&code) {
            statuses.push(code);
        }
    }
    if statuses.is_empty() {
        return Err("at least one HTTP status code is required".into());
    }
    Ok(statuses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn origin_accepts_explicit_port_and_rejects_bad_forms() {
        assert!(validate_origin("http://aegis-shop:8000", false).is_ok());
        assert!(validate_origin("https://example.com:443", false).is_ok());
        assert_eq!(
            validate_origin("https://example.com", false),
            Err("origin must include an explicit port, e.g. https://example.test:443".into())
        );
        assert!(validate_origin("http://aegis-shop:8000/", false).is_ok());
        assert!(validate_origin("http://aegis-shop:8000/app", false).is_err());
        assert!(validate_origin("http://user:pass@aegis-shop:8000", false).is_err());
        assert!(validate_origin("http://aegis-shop:8000?x=1", false).is_err());
        assert!(validate_origin("ftp://aegis-shop:21", false).is_err());
        assert!(validate_origin("http://aegis-shop:0", false).is_err());
        assert!(validate_origin("http://aegis-shop:70000", false).is_err());
    }

    #[test]
    fn wildcard_origins_need_opt_in_and_valid_pattern() {
        assert!(validate_origin("https://*.example.test:443", false).is_err());
        assert!(validate_origin("https://*.example.test:443", true).is_ok());
        assert!(validate_origin("https://*:443", true).is_ok());
        assert!(validate_origin("https://a*.example.test:443", true).is_err());
        assert!(validate_origin("https://*.*.example.test:443", true).is_err());
    }

    #[test]
    fn origin_normalization_and_hostname_extraction() {
        assert_eq!(
            normalize_origin("aegis-shop:8000"),
            "https://aegis-shop:8000"
        );
        assert_eq!(
            normalize_origin("http://aegis-shop:8000"),
            "http://aegis-shop:8000"
        );
        assert_eq!(
            normalize_origin("https://example.com"),
            "https://example.com:443"
        );
        assert_eq!(
            normalize_origin("http://example.com/app"),
            "http://example.com/app"
        );
        assert_eq!(
            normalize_origin("http://u:p@example.com:80"),
            "http://u:p@example.com:80"
        );
        assert_eq!(normalize_origin(""), "");
        assert_eq!(
            normalize_domain_input("https://Shop.Example.COM./path"),
            "shop.example.com"
        );
        assert_eq!(
            normalize_domain_input("shop.example.com"),
            "shop.example.com"
        );
        assert_eq!(
            origin_hostname("https://Example.COM:443"),
            Some("example.com".into())
        );
        assert_eq!(origin_hostname("http://[::1]:8000"), Some("::1".into()));
        assert_eq!(origin_hostname("ftp://x"), None);
        let origins = vec![
            "https://*.example.test:443".to_string(),
            "http://aegis-shop:8000".to_string(),
        ];
        assert_eq!(expected_hostname(&origins), "aegis-shop");
        assert_eq!(
            expected_hostname(&["https://*.example.test:443".to_string()]),
            ""
        );
        assert_eq!(first_origin_text(&origins), "*.example.test:443");
        assert_eq!(expected_hostname(&[]), "");
    }

    #[test]
    fn paths_and_ids_and_tokens() {
        assert!(validate_path("/").is_ok());
        assert!(validate_path("/api/v1").is_ok());
        assert!(validate_path("api").is_err());
        assert!(validate_path("/a b").is_err());
        assert!(validate_path("/a#b").is_err());
        assert!(validate_id("asmt_001").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id("bad id").is_err());
        assert!(validate_token("anonymous").is_ok());
        assert!(validate_token("Bad").is_err());
    }

    #[test]
    fn cidr_allows_lab_net_and_blocks_forbidden_ranges() {
        assert_eq!(validate_cidr("172.23.0.0/16").unwrap(), "172.23.0.0/16");
        assert!(validate_cidr("10.0.0.0/8").is_ok());
        assert!(validate_cidr("127.0.0.0/8").is_err());
        assert!(validate_cidr("127.0.0.1/32").is_err());
        assert!(validate_cidr("169.254.0.0/16").is_err());
        assert!(validate_cidr("224.0.0.0/4").is_err());
        assert!(validate_cidr("240.0.0.0/4").is_err());
        assert!(validate_cidr("0.0.0.0/32").is_err());
        assert!(validate_cidr("0.0.0.0/0").is_err());
        assert!(validate_cidr("::1/128").is_err());
        assert!(validate_cidr("fe80::/10").is_err());
        assert!(validate_cidr("ff00::/8").is_err());
        assert!(validate_cidr("not-a-cidr").is_err());
    }

    #[test]
    fn discovery_requires_exclusions_inside_roots() {
        let roots = vec!["example.com".into()];
        let excluded = vec!["admin.example.com".into()];
        let scope = validate_discovery(&roots, &excluded).unwrap().unwrap();
        assert_eq!(scope.root_domains, vec!["example.com"]);
        assert_eq!(scope.excluded_hosts, vec!["admin.example.com"]);

        assert!(validate_discovery(&["example.com".into()], &["evil.test".into()]).is_err());
        assert!(validate_discovery(&["com".into()], &[]).is_err());
        assert!(validate_discovery(&[], &["a.example.com".into()]).is_err());
        assert!(validate_discovery(&[], &[]).unwrap().is_none());
    }

    #[test]
    fn proof_validation_matches_contract_rules() {
        assert!(proof_problems("", "", None, None).len() == 3);
        assert!(
            proof_problems(
                "Acme Bug Bounty",
                "Acme Security Team",
                Some("SEC-1042"),
                None
            )
            .is_empty()
        );
        assert!(
            !proof_problems("test", "owner", Some("https://example.com/scope"), None).is_empty()
        );
        assert_eq!(
            proof_problems("Acme", "Acme", Some("https://acme.test/scope"), None).len(),
            1
        );
        assert!(
            proof_problems(
                "Acme",
                "Acme",
                Some("https://acme-security.com/scope"),
                None
            )
            .is_empty()
        );
        assert!(proof_problems("Acme", "Acme", Some("pending"), None).len() == 1);
        assert!(proof_problems("Acme", "Acme", Some("signed.pdf"), Some("todo")).len() == 1);
    }

    #[test]
    fn expiry_must_be_in_the_future() {
        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        assert!(validate_expiry_future(now, "2027-01-01T00:00:00Z").is_ok());
        assert!(validate_expiry_future(now, "2026-01-01T00:00:00Z").is_err());
        assert!(validate_expiry_future(now, "not-a-date").is_err());
    }

    #[test]
    fn statuses_parse_and_dedupe() {
        assert_eq!(parse_statuses("200, 201,200").unwrap(), vec![200, 201]);
        assert!(parse_statuses("").is_err());
        assert!(parse_statuses("99").is_err());
        assert!(parse_statuses("abc").is_err());
    }
}
