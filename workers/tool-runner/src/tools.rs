//! The approved tools and the only command lines they are started with.

use std::collections::HashMap;
use std::net::SocketAddr;

use serde::Deserialize;

use crate::contract::{CrawlLimits, Job};
use crate::records::{encoded, origin};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub version: String,
    pub image_digest: String,
}

/// The build that this image contains, or `None` for a tool it does not have.
pub fn build(tool_id: &str) -> Option<Build> {
    serde_json::from_str::<HashMap<String, Build>>(include_str!("../tools.json"))
        .ok()?
        .remove(tool_id)
}

/// Sources that answer over HTTPS without an API key. Subfinder skips the others
/// without a word, which would look like full coverage.
const PASSIVE_SOURCES: &str = "crtsh,hackertarget";

pub struct Files<'a> {
    pub inputs: &'a str,
    /// Holds the proxy address with its credential, which must not be an argument.
    pub config: &'a str,
}

/// Arguments for one run, or `None` when this image cannot run the job.
///
/// Job inputs are never arguments: the tool reads them from a file, one per line.
pub fn arguments(job: &Job, files: &Files, dns: Option<SocketAddr>) -> Option<Vec<String>> {
    let rate = job.requests_per_second.max(1);
    // More workers than requests per second would only wait at the gateway, and
    // could time out there.
    let workers = job.concurrency.clamp(1, rate);
    let Files { inputs, config } = files;
    let mut scope = Vec::new();
    let line = match job.tool_id.as_str() {
        "dnsx" => {
            let resolver = dns?;
            format!(
                "-l {inputs} -r {resolver} -a -aaaa -cname -retry 1 -t {workers} -rl {rate} \
                 -json -omit-raw -silent -no-color -disable-update-check"
            )
        }
        // One probe of the given scheme per origin: trying the other scheme,
        // following redirects or fetching a favicon would leave the inputs.
        "httpx" => format!(
            "-l {inputs} -config {config} -no-stdin -no-fallback-scheme -retries 0 -timeout 60 \
             -t {workers} -rl {rate} -status-code -title -web-server -content-type -location \
             -tech-detect -json -silent -no-color -disable-update-check"
        ),
        "subfinder" => {
            let minutes = job.timeout_seconds.div_ceil(60);
            format!(
                "-dL {inputs} -config {config} -s {PASSIVE_SOURCES} -t {workers} -rl {rate} \
                 -timeout 60 -max-time {minutes} -json -collect-sources -silent -no-color \
                 -disable-update-check"
            )
        }
        // Redirects are followed: without them Katana ends at a front page that
        // redirects, and calls it a success. The gateway refuses those that leave
        // the scope. Katana hides pages with equal content unless told otherwise,
        // and prints cookies unless headers are left out. A job has one origin, so
        // its page limit counts exactly the pages of this job.
        "katana" => {
            let crawl = job.crawl.as_ref()?;
            scope = crawl_scope(job.inputs.first()?, crawl)?;
            let CrawlLimits {
                max_depth,
                max_pages,
                ..
            } = crawl;
            format!(
                "-list {inputs} -config {config} -strategy breadth-first -depth {max_depth} \
                 -max-domain-pages {max_pages} -known-files all -js-crawl -form-extraction \
                 -disable-unique-filter -field-scope fqdn -concurrency {workers} -parallelism 1 \
                 -rate-limit {rate} -retry 0 -timeout 60 -max-response-size 10000000 -jsonl \
                 -omit-raw -omit-body -exclude-output-fields headers,timestamp -silent -no-color \
                 -disable-update-check"
            )
        }
        _ => return None,
    };
    let fixed = line.split_whitespace().map(str::to_owned);
    Some(fixed.chain(scope).collect())
}

/// What the tool reads as its input. A crawler starts at the allowed paths.
pub fn input_lines(job: &Job) -> Option<Vec<String>> {
    let Some(crawl) = &job.crawl else {
        return Some(job.inputs.clone());
    };
    let site = short_origin(job.inputs.first()?)?;
    let starts = crawl.allowed_paths.iter();
    Some(starts.map(|path| site.clone() + &encoded(path)).collect())
}

/// An origin as links write it. With a needless `:443`, Katana would visit every
/// page twice.
fn short_origin(value: &str) -> Option<String> {
    let full = origin(value)?;
    let short = match full.split_once(':')? {
        ("http", _) => full.strip_suffix(":80"),
        _ => full.strip_suffix(":443"),
    };
    Some(short.unwrap_or(&full).to_owned())
}

/// Links that may change something when they are opened, although GET should not.
const DESTRUCTIVE: &str = concat!(
    r"(?i)[/?&=;._-](",
    r"(delete|destroy|remove|purge|erase|cancel|deactivate|unsubscribe|log[_-]?out|sign[_-]?out)",
    r"|(pay|payment|checkout)([/?&=;._-]|$))",
);

/// Keeps the crawler on its origin and paths. The gateway enforces the same, but a
/// link that is never followed is no denied request.
fn crawl_scope(input: &str, crawl: &CrawlLimits) -> Option<Vec<String>> {
    let site = short_origin(input)?;
    let port = match (site.starts_with("https:"), origin(input)? != site) {
        (_, false) => "",
        (true, true) => "(:443)?",
        (false, true) => "(:80)?",
    };
    let pattern = |path: &String| {
        let base = literal(encoded(path).trim_end_matches('/'));
        format!("(?i)^{}{port}{base}([/?#]|$)", literal(&site))
    };
    let allowed = crawl
        .allowed_paths
        .iter()
        .flat_map(|path| ["-crawl-scope".to_owned(), pattern(path)]);
    let excluded = crawl.excluded_paths.iter().map(pattern);
    let excluded = std::iter::once(DESTRUCTIVE.to_owned())
        .chain(excluded)
        .flat_map(|pattern| ["-crawl-out-scope".to_owned(), pattern]);
    Some(allowed.chain(excluded).collect())
}

/// A regular expression for exactly this text. Commas would split the argument.
fn literal(text: &str) -> String {
    let mut pattern = String::new();
    for character in text.chars() {
        if character.is_ascii_alphanumeric() || character == '/' {
            pattern.push(character);
        } else {
            pattern += &format!("\\x{{{:x}}}", u32::from(character));
        }
    }
    pattern
}

/// Repeats the contract's rule: a value that could be read as two is refused.
pub fn inputs_are_plain(inputs: &[String]) -> bool {
    !inputs.is_empty()
        && inputs.iter().all(|input| {
            !input.is_empty()
                && !input.starts_with('-')
                && input.bytes().all(|byte| byte.is_ascii_graphic())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_job_cannot_add_an_argument() {
        let plain = |value: &str| inputs_are_plain(&[value.to_owned()]);
        assert!(plain("https://app.example.test:443"));
        for value in ["", "-o=/etc/x", "a.test\nb.test", "a b", "é.test"] {
            assert!(!plain(value), "{value:?}");
        }
        assert!(!inputs_are_plain(&[]));
    }

    fn crawl_job(input: &str, allowed: &[&str], excluded: &[&str]) -> Job {
        serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "tool_run_id": "trn_1", "tool_id": "katana",
            "inputs": [input], "requests_per_second": 5, "concurrency": 2,
            "timeout_seconds": 60, "max_output_bytes": 1000, "wildcard_zones": [],
            "crawl": {
                "schema_version": "1.0", "allowed_paths": allowed,
                "excluded_paths": excluded, "max_depth": 5, "max_pages": 50,
            },
        }))
        .unwrap()
    }

    #[test]
    fn a_crawl_is_told_its_origin_and_paths() {
        let files = Files {
            inputs: "in",
            config: "cfg",
        };
        let job = crawl_job("https://app.test:443", &["/"], &["/a,b --x", "/caf\u{e9}/"]);
        assert_eq!(input_lines(&job).unwrap(), ["https://app.test/"]);
        let arguments = arguments(&job, &files, None).unwrap();
        let scope = arguments.get(arguments.len() - 8..).unwrap();
        let site = r"(?i)^https\x{3a}//app\x{2e}test(:443)?";
        assert_eq!(
            scope,
            [
                "-crawl-scope".to_owned(),
                format!("{site}([/?#]|$)"),
                "-crawl-out-scope".to_owned(),
                DESTRUCTIVE.to_owned(),
                "-crawl-out-scope".to_owned(),
                format!(r"{site}/a\x{{2c}}b\x{{25}}20\x{{2d}}\x{{2d}}x([/?#]|$)"),
                "-crawl-out-scope".to_owned(),
                format!(r"{site}/caf\x{{25}}C3\x{{25}}A9([/?#]|$)"),
            ]
        );
        let other = crawl_job("http://app.test:8080", &["/shop", "/blog/"], &[]);
        assert_eq!(
            input_lines(&other).unwrap(),
            ["http://app.test:8080/shop", "http://app.test:8080/blog/"]
        );
        let mut aimless = job;
        aimless.crawl = None;
        assert!(super::arguments(&aimless, &files, None).is_none());
    }
}
