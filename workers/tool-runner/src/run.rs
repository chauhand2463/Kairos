//! One tool run: prepare the scratch folder, start the tool, collect what it says.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustix::process::{Pid, Signal, kill_process_group};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

use crate::config::Config;
use crate::contract::{Job, JobResult, Outcome, version};
use crate::gateway::Gateway;
use crate::records;
use crate::tools::{self, Build, Files};
use crate::wildcard;

const MAX_MESSAGES: usize = 4096;
const MAX_DETAIL: usize = 500;

struct Finished {
    outcome: Outcome,
    exit_code: Option<i32>,
    output: Vec<u8>,
    detail: Option<String>,
}

/// Runs the job and returns a report, whatever went wrong.
pub async fn job(config: &Config, gateway: &Gateway, job: &Job, grant: &str) -> JobResult {
    let started = OffsetDateTime::now_utc();
    let build = tools::build(&job.tool_id);
    let mut wildcard_probes = Vec::new();
    // What the tool is asked: the job's inputs and the runner's own random names.
    let mut asked = job.clone();
    let ended = match wildcard::probes(job) {
        Ok(probes) => {
            asked
                .inputs
                .extend(probes.iter().map(|probe| probe.host.clone()));
            wildcard_probes = probes;
            execute(config, gateway, &asked, grant).await
        }
        Err(error) => Err(format!("no random names: {error}")),
    };
    let finished = ended.unwrap_or_else(|detail| Finished {
        outcome: Outcome::NotStarted,
        exit_code: None,
        output: Vec::new(),
        detail: Some(detail),
    });
    // The tool is gone by now, so nothing can still use the session.
    let gateway_report = gateway.close(grant).await;
    let parsed = records::parse(&asked, &finished.output);
    let build = build.unwrap_or(Build {
        version: "0.0.0".to_owned(),
        image_digest: format!("sha256:{}", "0".repeat(64)),
    });
    let stamp = |moment: OffsetDateTime| moment.format(&Rfc3339).unwrap_or_default();
    JobResult {
        schema_version: version(),
        tool_run_id: job.tool_run_id.clone(),
        tool_version: build.version,
        image_digest: build.image_digest,
        outcome: finished.outcome,
        exit_code: finished.exit_code,
        started_at: stamp(started),
        // The clock may be set back during a run; the contract forbids that order.
        finished_at: stamp(OffsetDateTime::now_utc().max(started)),
        output_sha256: Sha256::digest(&finished.output)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        output_base64: STANDARD.encode(&finished.output),
        records: parsed.records,
        records_rejected: parsed.rejected,
        wildcard_probes,
        gateway_report,
        detail: finished.detail.map(|detail| plain(&detail, grant)),
    }
}

/// An error means that the tool never started.
async fn execute(
    config: &Config,
    gateway: &Gateway,
    job: &Job,
    grant: &str,
) -> Result<Finished, String> {
    if !tools::inputs_are_plain(&job.inputs) {
        return Err("the job inputs are not plain values".to_owned());
    }
    let session = gateway
        .open(grant)
        .await
        .map_err(|error| format!("no gateway session: {error}"))?;
    let address = tokio::net::lookup_host(&config.gateway)
        .await
        .map_err(|error| format!("the gateway has no address: {error}"))?
        .next()
        .ok_or("the gateway has no address")?;
    let dns = session
        .dns_port
        .map(|port| SocketAddr::new(address.ip(), port));

    let path = |name: &str| config.scratch.join(name).to_string_lossy().into_owned();
    let (inputs, settings, authority) = (path("inputs"), path("config.yaml"), path("ca.pem"));
    let unusable = |error: io::Error| format!("the scratch folder is not usable: {error}");
    let proxy = format!("proxy: http://run:{grant}@{address}\n");
    let lines = tools::input_lines(job).ok_or("the job inputs are not usable")?;
    if !tools::inputs_are_plain(&lines) {
        return Err("the job inputs are not plain values".to_owned());
    }
    write(&inputs, (lines.join("\n") + "\n").as_bytes()).map_err(unusable)?;
    write(&settings, proxy.as_bytes()).map_err(unusable)?;
    write(&authority, &gateway.authority().await?).map_err(unusable)?;

    let files = Files {
        inputs: &inputs,
        config: &settings,
    };
    let arguments =
        tools::arguments(job, &files, dns).ok_or("this image cannot run the requested tool")?;
    let ports = match dns {
        Some(dns) => format!("{},{}", address.port(), dns.port()),
        None => address.port().to_string(),
    };
    let mut command = Command::new(&config.program);
    command
        .arg("sandbox")
        .arg(&config.scratch)
        .arg(ports)
        .arg(config.tools.join(&job.tool_id))
        .args(arguments)
        // The runner's own environment holds its credential.
        .env_clear()
        .env("HOME", &config.scratch)
        .env("TMPDIR", &config.scratch)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("SSL_CERT_FILE", &authority)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    supervise(command, job)
        .await
        .map_err(|error| format!("the tool could not be started: {error}"))
}

fn write(path: &str, content: &[u8]) -> io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(content)
}

async fn supervise(mut command: Command, job: &Job) -> io::Result<Finished> {
    let mut child = command.spawn()?;
    let group = child
        .id()
        .and_then(|id| Pid::from_raw(i32::try_from(id).ok()?));
    let stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let stderr = child.stderr.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let messages = tokio::spawn(tail(stderr));
    let mut output = Vec::new();

    let ended = timeout(Duration::from_secs(job.timeout_seconds), async {
        if read_to_limit(stdout, &mut output, job.max_output_bytes).await? {
            return Ok(None);
        }
        child.wait().await.map(Some)
    })
    .await;
    // Also ends anything the tool started and left behind.
    if let Some(group) = group {
        let _ = kill_process_group(group, Signal::KILL);
    }
    let _ = child.wait().await;
    let messages = match timeout(Duration::from_secs(1), messages).await {
        Ok(Ok(messages)) => String::from_utf8_lossy(&messages).into_owned(),
        _ => String::new(),
    };

    let (outcome, exit_code, detail) = match ended {
        Err(_) => (
            Outcome::TimedOut,
            None,
            Some(format!("stopped after {} seconds", job.timeout_seconds)),
        ),
        Ok(Ok(None)) => (
            Outcome::OutputLimit,
            None,
            Some(format!("stopped after {} bytes", job.max_output_bytes)),
        ),
        Ok(Ok(Some(status))) => (
            Outcome::Exited,
            status.code(),
            (!status.success()).then_some(messages),
        ),
        Ok(Err(error)) => return Err(error),
    };
    if outcome != Outcome::Exited {
        // The last line may be cut in the middle; the outcome already says so.
        let whole = output.iter().rposition(|byte| *byte == b'\n');
        output.truncate(whole.map_or(0, |end| end + 1));
    }
    Ok(Finished {
        outcome,
        exit_code,
        output,
        detail,
    })
}

/// Returns true when the stream holds more than `limit` bytes.
async fn read_to_limit<R: AsyncRead + Unpin>(
    mut stream: R,
    output: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let length = stream.read(&mut buffer).await?;
        if length == 0 {
            return Ok(false);
        }
        output.extend(buffer.get(..length).unwrap_or_default());
        if output.len() > limit {
            output.truncate(limit);
            return Ok(true);
        }
    }
}

/// Keeps reading so that a chatty tool never blocks, but remembers only the end.
async fn tail<R: AsyncRead + Unpin>(mut stream: R) -> Vec<u8> {
    let mut end = Vec::new();
    let mut buffer = [0_u8; 4096];
    while let Ok(length @ 1..) = stream.read(&mut buffer).await {
        end.extend(buffer.get(..length).unwrap_or_default());
        end.drain(..end.len().saturating_sub(MAX_MESSAGES));
    }
    end
}

/// Tool messages may quote the proxy address, or whatever a target sent.
fn plain(detail: &str, grant: &str) -> String {
    let words = detail
        .replace(grant, "[grant]")
        .split(|character: char| !character.is_ascii_graphic())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let end = words
        .get(words.len().saturating_sub(MAX_DETAIL)..)
        .unwrap_or_default()
        .trim();
    if end.is_empty() {
        "the tool gave no reason".to_owned()
    } else {
        end.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn details_are_short_printable_and_hold_no_grant() {
        let noisy = format!("{}\u{1b}[31mproxy http://run:s3cret@gw\n", "x".repeat(900));
        let detail = plain(&noisy, "s3cret");
        assert!(detail.len() <= MAX_DETAIL);
        assert!(detail.ends_with("http://run:[grant]@gw"), "{detail}");
        assert_eq!(plain("\u{0}\n", "s3cret"), "the tool gave no reason");
    }
}
