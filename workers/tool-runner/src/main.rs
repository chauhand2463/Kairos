//! Kairos tool runner (ADR 017): one approved tool run per container life.
//!
//! It takes one job, runs one tool behind the tool gateway, reports and exits.
//! Docker then starts the container again with an empty scratch folder and no
//! left-over process, so no run can leave anything for the next one.

#[cfg(not(target_os = "linux"))]
compile_error!("the tool runner depends on Landlock and builds only for Linux");

mod config;
mod contract;
mod gateway;
mod records;
mod run;
mod sandbox;
mod tools;
mod wildcard;

use std::process::{ExitCode, Stdio};

use tokio::signal::unix::{SignalKind, signal};

use crate::config::Config;
use crate::gateway::Gateway;

async fn serve() -> Result<(), String> {
    let config = Config::from_env()?;
    let mut leftovers = std::fs::read_dir(&config.scratch)
        .map_err(|error| format!("the scratch folder is not usable: {error}"))?;
    if leftovers.next().is_some() {
        return Err("the scratch folder is not empty; this container was used before".into());
    }
    check_sandbox(&config).await?;
    let gateway = Gateway::new(&config.gateway, config.token.clone())?;
    eprintln!("tool runner waiting for a job");
    let (job, grant) = loop {
        match gateway.claim().await {
            Ok(Some(claimed)) => break claimed,
            Ok(None) => {}
            Err(error) => eprintln!("no job: {error}"),
        }
        tokio::time::sleep(config.poll).await;
    };
    eprintln!("running {} as {}", job.tool_id, job.tool_run_id);
    let result = run::job(&config, &gateway, &job, &grant).await;
    gateway.report(&grant, &result).await?;
    eprintln!("{} ended: {:?}", job.tool_run_id, result.outcome);
    Ok(())
}

/// A claimed job cannot be given back, so find a missing sandbox before that.
async fn check_sandbox(config: &Config) -> Result<(), String> {
    let status = tokio::process::Command::new(&config.program)
        .arg("sandbox")
        .arg(&config.scratch)
        .args(["1", "/bin/true"])
        .env_clear()
        .stdin(Stdio::null())
        .status()
        .await
        .map_err(|error| format!("the sandbox did not start: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("the sandbox does not work on this machine".into())
    }
}

/// PID 1 in a container has no default signal handlers.
async fn stopped() {
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            terminate.recv().await;
        }
        Err(_) => std::future::pending().await,
    }
}

#[tokio::main]
async fn work() -> Result<(), String> {
    tokio::select! {
        outcome = serve() => outcome,
        () = stopped() => Err("stopped".into()),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let problem = match arguments.split_first() {
        Some((mode, rest)) if mode == "sandbox" => sandbox::enter(rest).to_string(),
        Some(_) => "the tool runner takes no arguments".to_owned(),
        None => match work() {
            Ok(()) => return ExitCode::SUCCESS,
            Err(problem) => problem,
        },
    };
    eprintln!("tool runner: {problem}");
    ExitCode::FAILURE
}
