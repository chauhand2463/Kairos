//! Kairos tool gateway (ADR 016): the only network path for reconnaissance tools.
//!
//! It enforces decisions and makes none. If the control plane does not answer,
//! nothing is looked up and nothing is contacted.

mod address;
mod config;
mod contract;
mod control;
mod dns;
mod proxy;
mod session;
#[cfg(test)]
mod tests;
mod tls;
mod wire;

use std::collections::HashMap;
use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::address::AddressGuard;
use crate::config::Config;
use crate::control::ControlPlane;
use crate::session::Sessions;
use crate::tls::Authority;

const MAX_CONNECTIONS: usize = 512;

pub struct State {
    config: Config,
    control: ControlPlane,
    guard: AddressGuard,
    authority: Authority,
    connector: TlsConnector,
    sessions: Sessions,
    connections: Arc<Semaphore>,
    /// Until when a host that said "slow down" is left alone.
    /// shortcut: a restart forgets this and the egress proxy does not know it; keep it
    /// in the control plane once mapping and scanning run at the same time.
    paused: Mutex<HashMap<String, Instant>>,
}

impl State {
    fn new(config: Config) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(Self {
            control: ControlPlane::new(&config.control_url, config.token.clone())?,
            guard: AddressGuard::new(config.denied_networks.clone()),
            authority: Authority::generate()?,
            connector: tls::connector(config.extra_ca_pem.as_deref())?,
            sessions: Sessions::default(),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            paused: Mutex::default(),
            config,
        })
    }
}

async fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = Config::from_env()?;
    let listener = TcpListener::bind(config.listen).await?;
    let state = Arc::new(State::new(config)?);
    eprintln!("tool gateway listening on {}", listener.local_addr()?);
    tokio::select! {
        () = proxy::serve(state, listener) => {}
        () = shutdown() => {}
    }
    Ok(())
}

/// PID 1 in a container has no default signal handlers.
async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tool gateway stopped: {error}");
            ExitCode::FAILURE
        }
    }
}
