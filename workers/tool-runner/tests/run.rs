//! The real runner program against a scripted gateway. The "tools" are shell
//! scripts that behave badly on purpose. Nothing leaves this machine.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

const TOKEN: &str = "runner-credential-for-tests";
const GRANT: &str = "grant-token-for-tests";

struct Request {
    line: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct Seen {
    requests: Vec<Request>,
    /// Answers to `POST /runner/results`; 204 once they run out.
    report_answers: Vec<u16>,
    session_answer: Option<u16>,
    close_answer: Option<u16>,
}

struct Rig {
    folder: PathBuf,
    port: u16,
    seen: Arc<Mutex<Seen>>,
}

fn read_request(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut headers = HashMap::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let Some((name, value)) = header.trim_end().split_once(": ") else {
            break;
        };
        headers.insert(name.to_ascii_lowercase(), value.to_owned());
    }
    let length = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request {
        line: line.trim_end().trim_end_matches(" HTTP/1.1").to_owned(),
        headers,
        body,
    })
}

fn answer(stream: &mut TcpStream, status: u16, headers: &str, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len()
    );
}

fn serve(listener: &TcpListener, seen: &Mutex<Seen>, job: &Value) {
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let Some(request) = read_request(&stream) else {
            continue;
        };
        let line = request.line.clone();
        let mut seen = seen.lock().unwrap();
        seen.requests.push(request);
        match line.as_str() {
            "POST /runner/claim" => {
                let header = format!("X-Kairos-Tool-Grant: {GRANT}\r\n");
                answer(&mut stream, 200, &header, &job.to_string());
            }
            "POST /session" => {
                let status = seen.session_answer.unwrap_or(200);
                answer(&mut stream, status, "", r#"{"dns_port": 5353}"#);
            }
            "GET /ca.pem" => answer(&mut stream, 200, "", "certificate"),
            "DELETE /session" => {
                let report = json!({
                    "schema_version": "1.0", "grant_id": "grt_1", "complete": true,
                    "completed": 1, "denied": 0, "unresolved": 0, "refused": 0, "failed": 0,
                    "truncated": 0, "unrecorded": 0,
                });
                let status = seen.close_answer.unwrap_or(200);
                answer(&mut stream, status, "", &report.to_string());
            }
            "POST /runner/results" => {
                let status = seen.report_answers.pop().unwrap_or(204);
                answer(&mut stream, status, "", "");
            }
            _ => answer(&mut stream, 404, "", ""),
        }
    }
}

impl Rig {
    /// `script` is the body of a shell script installed as the tool `dnsx`.
    fn new(script: &str, changes: Value) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "kairos-runner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let folder = std::env::temp_dir().join(name);
        for part in ["scratch", "tools"] {
            fs::create_dir_all(folder.join(part)).unwrap();
        }
        let tool = folder.join("tools/dnsx");
        fs::write(&tool, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let mut job = json!({
            "schema_version": "1.0", "tool_run_id": "trn_1", "tool_id": "dnsx",
            "inputs": ["a.example.test", "b.example.test"], "requests_per_second": 3,
            "concurrency": 9, "timeout_seconds": 20, "max_output_bytes": 100_000,
            "wildcard_zones": [], "crawl": null,
        });
        for (key, value) in changes.as_object().unwrap() {
            job[key] = value.clone();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let shared = Arc::clone(&seen);
        thread::spawn(move || serve(&listener, &shared, &job));
        Self { folder, port, seen }
    }

    fn start(&self) -> Child {
        Command::new(env!("CARGO_BIN_EXE_kairos-tool-runner"))
            .env_clear()
            .env("KAIROS_RUNNER_GATEWAY", format!("127.0.0.1:{}", self.port))
            .env("KAIROS_RUNNER_TOKEN", TOKEN)
            .env("KAIROS_RUNNER_SCRATCH", self.folder.join("scratch"))
            .env("KAIROS_RUNNER_TOOLS", self.folder.join("tools"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn run(&self) -> Output {
        self.start().wait_with_output().unwrap()
    }

    /// Runs one job and returns the report the runner sent.
    fn report(&self) -> Value {
        let ended = self.run();
        assert!(
            ended.status.success(),
            "{}",
            String::from_utf8_lossy(&ended.stderr)
        );
        self.reports().pop().unwrap()
    }

    fn reports(&self) -> Vec<Value> {
        let seen = self.seen.lock().unwrap();
        let results = seen
            .requests
            .iter()
            .filter(|request| request.line == "POST /runner/results");
        results
            .map(|request| {
                assert_eq!(request.headers["x-kairos-runner-token"], TOKEN);
                assert_eq!(request.headers["x-kairos-tool-grant"], GRANT);
                serde_json::from_slice(&request.body).unwrap()
            })
            .collect()
    }

    fn lines(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.requests
            .iter()
            .map(|request| request.line.clone())
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

fn output(report: &Value) -> String {
    let bytes = STANDARD
        .decode(report["output_base64"].as_str().unwrap())
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

fn is_running(marker: &str) -> bool {
    fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        fs::read(entry.path().join("cmdline"))
            .is_ok_and(|line| String::from_utf8_lossy(&line).contains(marker))
    })
}

#[test]
fn a_run_opens_and_closes_its_session_and_reports_once() {
    let rig = Rig::new(r#"cat "$HOME/inputs"; echo "$@""#, json!({}));
    let report = rig.report();
    assert_eq!(
        rig.lines(),
        [
            "POST /runner/claim",
            "POST /session",
            "GET /ca.pem",
            "DELETE /session",
            "POST /runner/results",
        ]
    );
    assert_eq!(
        (&report["outcome"], &report["exit_code"], &report["detail"]),
        (&json!("EXITED"), &json!(0), &Value::Null)
    );
    assert_eq!(report["tool_version"], "1.2.2");
    assert_eq!(report["gateway_report"]["complete"], true);
    let output = output(&report);
    let mut lines = output.lines();
    assert_eq!(lines.next(), Some("a.example.test"));
    assert_eq!(lines.next(), Some("b.example.test"));
    let arguments = lines.next().unwrap();
    assert!(arguments.contains("-r 127.0.0.1:5353"), "{arguments}");
    // Never more workers than requests per second.
    assert!(arguments.contains("-t 3 -rl 3"), "{arguments}");
    assert!(!arguments.contains(GRANT), "{arguments}");
}

#[test]
fn random_names_are_asked_and_reported_apart() {
    let script = r#"
while read -r host; do
  echo "{\"host\":\"$host\",\"status_code\":\"NOERROR\",\"a\":[\"192.0.2.1\"]}"
done <"$HOME/inputs""#;
    let report = Rig::new(script, json!({"wildcard_zones": ["example.test"]})).report();
    let probes = report["wildcard_probes"].as_array().unwrap();
    assert_eq!(probes.len(), 2);
    assert_ne!(probes[0]["host"], probes[1]["host"]);
    // Their answers are ordinary records, so every output line stays accounted for.
    assert_eq!(report["records"].as_array().unwrap().len(), 4);
    assert_eq!(report["records_rejected"], 0);
    assert_eq!(report["records"][2]["dns"]["host"], probes[0]["host"]);
}

#[test]
fn a_hostile_tool_cannot_reach_the_runner_or_the_system() {
    let script = r#"
try() { name="$1"; shift; if "$@" >"$HOME/out" 2>/dev/null; then echo "$name yes"; else echo "$name no"; fi; }
env > "$HOME/env"; if grep -q "KAIROS\|credential" "$HOME/env"; then echo "env yes"; else echo "env no"; fi
try environ cat "/proc/$PPID/environ"
try memory cat "/proc/$PPID/maps"
try passwd cat /etc/passwd
try list ls /proc
try write_tmp sh -c 'echo x > /tmp/kairos-escape'
try write_tools sh -c 'echo x > "$0"' "$0"
cp /bin/true "$HOME/copy"; chmod +x "$HOME/copy"; try execute "$HOME/copy"
try scratch sh -c 'echo x > "$HOME/mine"'
"#;
    let report = Rig::new(script, json!({})).report();
    assert_eq!(
        output(&report).lines().collect::<Vec<_>>(),
        [
            "env no",
            "environ no",
            "memory no",
            "passwd no",
            "list no",
            "write_tmp no",
            "write_tools no",
            "execute no",
            "scratch yes",
        ]
    );
    assert!(!Path::new("/tmp/kairos-escape").exists());
}

#[test]
fn a_tool_can_connect_only_to_the_gateway() {
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let port = elsewhere.local_addr().unwrap().port();
    // The configuration file names the gateway; `port` is another local service.
    let script = format!(
        r#"
gateway=$(sed 's/.*://' "$HOME/config.yaml")
for port in "$gateway" {port}; do
  if perl -MIO::Socket::INET -e 'exit !IO::Socket::INET->new("127.0.0.1:$ARGV[0]")' "$port"
  then echo connected; else echo refused; fi
done"#
    );
    let report = Rig::new(&script, json!({})).report();
    assert_eq!(output(&report), "connected\nrefused\n", "{report}");
    assert!(elsewhere.accept().is_err());
}

#[test]
fn a_failing_tool_is_reported_without_its_grant() {
    let script = r#"echo partial; cat "$HOME/config.yaml" >&2; exit 3"#;
    let report = Rig::new(script, json!({})).report();
    assert_eq!(report["exit_code"], 3);
    assert_eq!(output(&report), "partial\n");
    let detail = report["detail"].as_str().unwrap();
    assert!(detail.contains("run:[grant]@"), "{detail}");
    assert!(!report.to_string().contains(GRANT));
}

#[test]
fn a_slow_tool_is_stopped_with_everything_it_started() {
    let script = "echo '{\"a\":1}'; printf half; sleep 98761 & sleep 98762";
    let started = Instant::now();
    let report = Rig::new(script, json!({"timeout_seconds": 1})).report();
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(report["outcome"], "TIMED_OUT");
    assert_eq!(
        output(&report),
        "{\"a\":1}\n",
        "half a line is not a record"
    );
    assert!(!is_running("98761") && !is_running("98762"));
}

#[test]
fn endless_output_is_cut_off() {
    let report = Rig::new("yes '{}'", json!({"max_output_bytes": 1000})).report();
    assert_eq!(report["outcome"], "OUTPUT_LIMIT");
    let output = output(&report);
    assert!(output.len() <= 1000 && output.ends_with("{}\n"));
}

#[test]
fn a_run_that_cannot_start_is_still_reported() {
    let inputs = Rig::new("echo ran", json!({"inputs": ["ok.test\n-o=/x"]}));
    let unknown = Rig::new("echo ran", json!({"tool_id": "nmap"}));
    let refused = Rig::new("echo ran", json!({}));
    refused.seen.lock().unwrap().session_answer = Some(403);
    for (rig, expected) in [
        (inputs, "not plain values"),
        (unknown, "cannot run the requested tool"),
        (refused, "no gateway session"),
    ] {
        let report = rig.report();
        assert_eq!(report["outcome"], "NOT_STARTED");
        assert_eq!(output(&report), "");
        assert!(
            report["detail"].as_str().unwrap().contains(expected),
            "{report}"
        );
    }
}

#[test]
fn a_session_that_does_not_close_leaves_the_report_empty() {
    let rig = Rig::new("echo '{}'", json!({}));
    rig.seen.lock().unwrap().close_answer = Some(404);
    assert_eq!(rig.report()["gateway_report"], Value::Null);
}

#[test]
fn a_report_is_repeated_until_it_arrives_but_not_after_a_refusal() {
    let rig = Rig::new("echo '{}'", json!({}));
    rig.seen.lock().unwrap().report_answers = vec![503];
    rig.report();
    let reports = rig.reports();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0], reports[1]);

    let rig = Rig::new("echo '{}'", json!({}));
    rig.seen.lock().unwrap().report_answers = vec![422];
    assert!(!rig.run().status.success());
    assert_eq!(rig.reports().len(), 1);
}

#[test]
fn a_used_container_takes_no_second_job() {
    let rig = Rig::new("echo '{}'", json!({}));
    rig.report();
    let claimed = rig.lines().len();
    let second = rig.run();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("not empty"));
    assert_eq!(rig.lines().len(), claimed);
}
