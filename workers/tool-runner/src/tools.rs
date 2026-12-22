//! The approved tools and the only command lines they are started with.

use std::collections::HashMap;
use std::net::SocketAddr;

use serde::Deserialize;

use crate::contract::Job;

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
        _ => return None,
    };
    Some(line.split_whitespace().map(str::to_owned).collect())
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
}
