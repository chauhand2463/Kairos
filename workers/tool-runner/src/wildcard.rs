//! Random names that show whether a zone answers for everything (ADR 019).
//!
//! `*.example.com` in DNS makes every guessed name look real. A name nobody can
//! know about gets an answer only from such a zone. The runner makes the names up
//! for each run, so that no target can prepare for them; the control plane decides
//! what the answers mean.

use std::io::{self, Read};

use crate::contract::{Job, WildcardProbe, version};
use crate::records::hostname;

/// Two, because answers that differ show a zone that rotates its addresses.
const PROBES_PER_ZONE: usize = 2;

/// Probes for a job, or none when its tool does not ask DNS.
pub fn probes(job: &Job) -> io::Result<Vec<WildcardProbe>> {
    if job.tool_id != "dnsx" {
        return Ok(Vec::new());
    }
    let mut random = std::fs::File::open("/dev/urandom")?;
    let mut probes = Vec::new();
    for zone in &job.wildcard_zones {
        for _ in 0..PROBES_PER_ZONE {
            let mut bytes = [0_u8; 10];
            random.read_exact(&mut bytes)?;
            let label: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            // A zone whose name leaves no room gets no probe, and so counts as
            // not checked.
            if let Some(host) = hostname(&format!("k{label}.{zone}")) {
                probes.push(WildcardProbe {
                    schema_version: version(),
                    zone: zone.clone(),
                    host,
                });
            }
        }
    }
    Ok(probes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    fn job(tool_id: &str, zones: &[&str]) -> Job {
        serde_json::from_value(json!({
            "schema_version": "1.0", "tool_run_id": "trn_1", "tool_id": tool_id,
            "inputs": ["a.example.test"], "requests_per_second": 1, "concurrency": 1,
            "timeout_seconds": 1, "max_output_bytes": 1, "wildcard_zones": zones,
        }))
        .unwrap()
    }

    #[test]
    fn every_zone_gets_new_names_each_time() {
        let job = job("dnsx", &["example.test", "b.example.test"]);
        let names: Vec<_> = [probes(&job).unwrap(), probes(&job).unwrap()].concat();
        let distinct: HashSet<_> = names.iter().map(|probe| &probe.host).collect();
        assert_eq!(distinct.len(), 8);
        for probe in &names {
            let (label, zone) = probe.host.split_once('.').unwrap();
            assert_eq!((label.len(), zone), (21, probe.zone.as_str()));
        }
    }

    #[test]
    fn only_a_dns_tool_with_a_usable_zone_probes() {
        assert!(probes(&job("httpx", &["example.test"])).unwrap().is_empty());
        let long = ["a"; 120].join(".");
        assert!(probes(&job("dnsx", &[&long])).unwrap().is_empty());
        assert!(probes(&job("dnsx", &["a\nb.test"])).unwrap().is_empty());
    }
}
