//! Reads tool output into records (ADR 018).
//!
//! Every line is either one record or one rejected line; nothing is dropped
//! without being counted. The raw output is reported too, so the control plane
//! can always check a record against the line it came from.

use std::collections::HashSet;
use std::net::IpAddr;

use reqwest::Url;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::contract::{DnsAnswer, FoundHost, Job, Record, WebAnswer, version};

const MAX_RECORDS: usize = 20_000;
const MAX_ADDRESSES: usize = 64;
const MAX_ALIASES: usize = 32;
const MAX_SOURCES: usize = 50;
const MAX_TECHNOLOGIES: usize = 100;
const MAX_TECHNOLOGY: usize = 200;
const MAX_TEXT: usize = 300;

pub struct Parsed {
    pub records: Vec<Record>,
    pub rejected: u64,
}

// Fields that are not listed are ignored on purpose. httpx reports addresses and
// TLS details of the gateway, not of the target.

#[derive(Deserialize)]
struct SubfinderLine {
    host: String,
    #[serde(default)]
    sources: Vec<String>,
}

#[derive(Deserialize)]
struct DnsxLine {
    host: String,
    status_code: String,
    ttl: Option<u32>,
    #[serde(default)]
    a: Vec<String>,
    #[serde(default)]
    aaaa: Vec<String>,
    #[serde(default)]
    cname: Vec<String>,
}

#[derive(Deserialize)]
struct HttpxLine {
    url: String,
    status_code: u16,
    #[serde(default)]
    failed: bool,
    title: Option<String>,
    webserver: Option<String>,
    content_type: Option<String>,
    location: Option<String>,
    #[serde(default)]
    tech: Vec<String>,
}

/// What the job asked about. An answer about anything else is not its result.
enum Asked {
    Domains(Vec<String>),
    Hosts(HashSet<String>),
    Origins(HashSet<String>),
}

impl Asked {
    fn new(job: &Job) -> Option<Self> {
        let hosts = || job.inputs.iter().filter_map(|input| hostname(input));
        Some(match job.tool_id.as_str() {
            "subfinder" => Self::Domains(hosts().collect()),
            "dnsx" => Self::Hosts(hosts().collect()),
            "httpx" => Self::Origins(job.inputs.iter().filter_map(|url| origin(url)).collect()),
            _ => return None,
        })
    }

    fn read(&self, line: &[u8]) -> Option<Part> {
        match self {
            Self::Domains(domains) => found(json(line)?, domains).map(Part::Found),
            Self::Hosts(hosts) => dns(json(line)?, hosts).map(Part::Dns),
            Self::Origins(origins) => web(json(line)?, origins).map(Part::Web),
        }
    }
}

enum Part {
    Found(FoundHost),
    Dns(DnsAnswer),
    Web(WebAnswer),
}

pub fn parse(job: &Job, output: &[u8]) -> Parsed {
    let mut parsed = Parsed {
        records: Vec::new(),
        rejected: 0,
    };
    let asked = Asked::new(job);
    for (index, line) in output.split(|byte| *byte == b'\n').enumerate() {
        if line.trim_ascii().is_empty() {
            continue;
        }
        let part = asked
            .as_ref()
            .filter(|_| parsed.records.len() < MAX_RECORDS)
            .and_then(|asked| asked.read(line));
        let Some(part) = part else {
            parsed.rejected += 1;
            continue;
        };
        let mut record = Record {
            schema_version: version(),
            line: index + 1,
            found: None,
            dns: None,
            web: None,
        };
        match part {
            Part::Found(found) => record.found = Some(found),
            Part::Dns(dns) => record.dns = Some(dns),
            Part::Web(web) => record.web = Some(web),
        }
        parsed.records.push(record);
    }
    parsed
}

fn json<T: DeserializeOwned>(line: &[u8]) -> Option<T> {
    serde_json::from_slice(line).ok()
}

fn found(line: SubfinderLine, domains: &[String]) -> Option<FoundHost> {
    let host = hostname(&line.host)?;
    let asked = domains.iter().any(|domain| {
        host.strip_suffix(domain.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    });
    let known = |source: &String| {
        source.len() <= 64
            && source.starts_with(|first: char| first.is_ascii_lowercase())
            && source
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    (asked && line.sources.len() <= MAX_SOURCES && line.sources.iter().all(known)).then_some(
        FoundHost {
            schema_version: version(),
            host,
            sources: line.sources,
        },
    )
}

fn dns(line: DnsxLine, hosts: &HashSet<String>) -> Option<DnsAnswer> {
    let host = hostname(&line.host).filter(|host| hosts.contains(host))?;
    let addresses = line
        .a
        .iter()
        .chain(&line.aaaa)
        .map(|value| Some(value.parse::<IpAddr>().ok()?.to_canonical().to_string()))
        .collect::<Option<Vec<_>>>()?;
    let aliases = line
        .cname
        .iter()
        .map(|value| hostname(value))
        .collect::<Option<Vec<_>>>()?;
    let status_is_a_code = (1..=20).contains(&line.status_code.len())
        && line
            .status_code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    (status_is_a_code && addresses.len() <= MAX_ADDRESSES && aliases.len() <= MAX_ALIASES).then(
        || DnsAnswer {
            schema_version: version(),
            host,
            status: line.status_code,
            ttl: line.ttl,
            addresses: distinct(addresses),
            aliases: distinct(aliases),
        },
    )
}

fn web(line: HttpxLine, origins: &HashSet<String>) -> Option<WebAnswer> {
    let origin = origin(&line.url).filter(|origin| origins.contains(origin))?;
    if line.failed || !(100..=599).contains(&line.status_code) {
        return None;
    }
    if line.tech.len() > MAX_TECHNOLOGIES {
        return None;
    }
    let technologies = line
        .tech
        .iter()
        .filter_map(|name| text(name, MAX_TECHNOLOGY))
        .collect();
    Some(WebAnswer {
        schema_version: version(),
        origin,
        status_code: line.status_code,
        title: line.title.and_then(|value| text(&value, MAX_TEXT)),
        web_server: line.webserver.and_then(|value| text(&value, MAX_TEXT)),
        content_type: line.content_type.and_then(|value| text(&value, MAX_TEXT)),
        // A redirect may carry a token in its query or fragment.
        location: line.location.and_then(|value| {
            let end = value.find(['?', '#']).unwrap_or(value.len());
            text(value.get(..end)?, MAX_TEXT)
        }),
        technologies: distinct(technologies),
    })
}

/// Target text without control characters, shortened. `None` when nothing is left.
fn text(value: &str, limit: usize) -> Option<String> {
    let clean: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let short: String = clean.trim().chars().take(limit).collect();
    let short = short.trim_end();
    (!short.is_empty()).then(|| short.to_owned())
}

fn distinct(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}

/// The same rules as `normalize_hostname` in `contracts/validation.py`.
pub fn hostname(value: &str) -> Option<String> {
    let host = value.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let label_is_valid = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    if host.len() > 253 || !host.split('.').all(label_is_valid) {
        return None;
    }
    // Resolvers read `127.1` and `a.0x7f` as addresses.
    let last = host.rsplit('.').next()?;
    let numeric = match last.strip_prefix("0x") {
        Some(digits) => digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => last.bytes().all(|byte| byte.is_ascii_digit()),
    };
    (!numeric).then(|| host.to_owned())
}

/// `scheme://host:port` of a URL, or `None` for anything that is not HTTP.
fn origin(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() {
        return None;
    }
    let host = url.host_str()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    Some(format!(
        "{}://{host}:{}",
        url.scheme(),
        url.port_or_known_default()?
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::{Value, json};

    use super::*;

    fn job(tool_id: &str, inputs: &[&str]) -> Job {
        serde_json::from_value(json!({
            "schema_version": "1.0", "tool_run_id": "trn_1", "tool_id": tool_id,
            "inputs": inputs, "requests_per_second": 1, "concurrency": 1,
            "timeout_seconds": 1, "max_output_bytes": 1, "wildcard_zones": [],
        }))
        .unwrap()
    }

    fn one(tool_id: &str, input: &str, line: &str) -> Option<Record> {
        let mut parsed = parse(&job(tool_id, &[input]), line.as_bytes());
        assert_eq!(parsed.records.len() as u64 + parsed.rejected, 1, "{line}");
        parsed.records.pop()
    }

    #[test]
    fn real_tool_output_is_read_completely() {
        let cases = [
            (
                job(
                    "dnsx",
                    &[
                        "app.example.test",
                        "dangling.example.test",
                        "missing.example.test",
                        "WWW.example.test",
                    ],
                ),
                include_str!("../../../tests/fixtures/tools/dnsx.jsonl"),
                include_str!("../../../tests/fixtures/tools/dnsx.records.json"),
            ),
            (
                job(
                    "httpx",
                    &[
                        "http://app.example.test:80",
                        "http://app.example.test:8000",
                        "http://app.example.test:8001",
                        "https://app.example.test:443",
                    ],
                ),
                include_str!("../../../tests/fixtures/tools/httpx.jsonl"),
                include_str!("../../../tests/fixtures/tools/httpx.records.json"),
            ),
            (
                job("subfinder", &["example.test"]),
                include_str!("../../../tests/fixtures/tools/subfinder.jsonl"),
                include_str!("../../../tests/fixtures/tools/subfinder.records.json"),
            ),
        ];
        for (job, output, expected) in cases {
            let parsed = parse(&job, output.as_bytes());
            assert_eq!(parsed.rejected, 0, "{}", job.tool_id);
            let expected: Value = serde_json::from_str(expected).unwrap();
            assert_eq!(serde_json::to_value(&parsed.records).unwrap(), expected);
        }
    }

    #[test]
    fn hostnames_follow_the_python_rules() {
        let cases: HashMap<String, Option<String>> =
            serde_json::from_str(include_str!("../../../tests/fixtures/hostnames.json")).unwrap();
        for (value, expected) in cases {
            assert_eq!(hostname(&value), expected, "{value:?}");
        }
    }

    #[test]
    fn answers_to_questions_nobody_asked_are_rejected() {
        let found = |host: &str| {
            one(
                "subfinder",
                "example.test",
                &json!({"host": host}).to_string(),
            )
        };
        assert!(found("example.test").is_some());
        assert!(found("a.b.example.test").is_some());
        assert!(found("notexample.test").is_none());
        assert!(found("example.test.evil.test").is_none());
        let other = r#"{"host":"other.test","status_code":"NOERROR"}"#;
        assert!(one("dnsx", "app.test", other).is_none());
        for url in [
            "http://app.test:81",
            "https://app.test:80",
            "http://app.test@evil.test:80",
        ] {
            let line = json!({"url": url, "status_code": 200}).to_string();
            assert!(one("httpx", "http://app.test:80", &line).is_none(), "{url}");
        }
        assert!(one("nmap", "app.test", "{}").is_none());
    }

    #[test]
    fn damaged_lines_are_counted_and_keep_their_neighbours() {
        let good = r#"{"host":"app.test","status_code":"NOERROR","a":["::ffff:192.0.2.1"]}"#;
        let mut output = format!("\n{good}\n \r\nnot json\n[1]\n{{\"host\":\"app.test\"}}\n");
        for damage in [
            r#""a":["999.1.1.1"]"#,
            r#""cname":["a b"]"#,
            r#""status_code":"no error""#,
            r#""ttl":-1"#,
        ] {
            output += &format!("{{\"host\":\"app.test\",\"status_code\":\"NOERROR\",{damage}}}\n");
        }
        let mut bytes = output.into_bytes();
        bytes.extend(b"\xff\xfe\n");
        let parsed = parse(&job("dnsx", &["app.test"]), &bytes);
        assert_eq!(parsed.rejected, 8);
        let [record] = &parsed.records[..] else {
            panic!("one record expected");
        };
        assert_eq!(record.line, 2);
        assert_eq!(record.dns.as_ref().unwrap().addresses, ["192.0.2.1"]);
    }

    #[test]
    fn target_text_is_cleaned_and_shortened() {
        let line = json!({
            "url": "http://app.test", "status_code": 200, "title": "\u{0}a\u{1b}[31m\n".to_owned() + &"é".repeat(400),
            "webserver": " \t ", "location": "https://app.test/cb?code=SECRET", "tech": ["A", "\u{7}", "A"],
        });
        let web = one("httpx", "http://app.test:80", &line.to_string())
            .unwrap()
            .web
            .unwrap();
        let title = web.title.unwrap();
        assert!(title.starts_with("a [31m é"), "{title}");
        assert_eq!(title.chars().count(), MAX_TEXT);
        assert_eq!(web.web_server, None);
        assert_eq!(web.location.as_deref(), Some("https://app.test/cb"));
        assert_eq!(web.technologies, ["A"]);
    }

    #[test]
    fn records_have_a_limit_and_the_rest_is_counted() {
        let line = "{\"host\":\"example.test\"}\n";
        let parsed = parse(
            &job("subfinder", &["example.test"]),
            line.repeat(MAX_RECORDS + 5).as_bytes(),
        );
        assert_eq!((parsed.records.len(), parsed.rejected), (MAX_RECORDS, 5));
    }
}
