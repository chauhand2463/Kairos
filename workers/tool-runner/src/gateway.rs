//! Client for the tool gateway, the only service this container can reach.

use std::time::Duration;

use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, redirect};
use serde::Deserialize;

use crate::contract::{GatewayReport, Job, JobResult};

const RUNNER_HEADER: &str = "x-kairos-runner-token";
const GRANT_HEADER: &str = "x-kairos-tool-grant";
const ATTEMPTS: u32 = 6;
/// Saving thousands of records takes the control plane longer than other calls.
const REPORT_TIMEOUT: Duration = Duration::from_secs(150);

#[derive(Deserialize)]
pub struct Session {
    pub dns_port: Option<u16>,
}

pub struct Gateway {
    client: Client,
    base_url: String,
    token: String,
}

fn describe(error: reqwest::Error) -> String {
    error.without_url().to_string()
}

impl Gateway {
    pub fn new(address: &str, token: String) -> Result<Self, String> {
        Ok(Self {
            client: Client::builder()
                .no_proxy()
                .redirect(redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(describe)?,
            base_url: format!("http://{address}"),
            token,
        })
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.base_url))
    }

    /// The next job and its grant, or `None` when there is nothing to do.
    pub async fn claim(&self) -> Result<Option<(Job, String)>, String> {
        let response = self
            .request(Method::POST, "/runner/claim")
            .header(RUNNER_HEADER, &self.token)
            .send()
            .await
            .map_err(describe)?;
        match response.status() {
            StatusCode::NO_CONTENT => Ok(None),
            StatusCode::OK => {
                let grant = response
                    .headers()
                    .get(GRANT_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
                    .ok_or("the job came without a grant")?;
                let job = response.json().await.map_err(describe)?;
                Ok(Some((job, grant)))
            }
            status => Err(format!("claim answered {status}")),
        }
    }

    pub async fn open(&self, grant: &str) -> Result<Session, String> {
        let response = self
            .request(Method::POST, "/session")
            .header(GRANT_HEADER, grant)
            .send()
            .await
            .map_err(describe)?;
        if response.status() != StatusCode::OK {
            return Err(format!("the gateway answered {}", response.status()));
        }
        response.json().await.map_err(describe)
    }

    /// The certificate that signs the gateway's side of a tool's TLS connection.
    pub async fn authority(&self) -> Result<Vec<u8>, String> {
        let response = self
            .request(Method::GET, "/ca.pem")
            .send()
            .await
            .and_then(Response::error_for_status)
            .map_err(describe)?;
        Ok(response.bytes().await.map_err(describe)?.to_vec())
    }

    /// Not retried: a second call finds no session, which already means unknown.
    pub async fn close(&self, grant: &str) -> Option<GatewayReport> {
        let response = self
            .request(Method::DELETE, "/session")
            .header(GRANT_HEADER, grant)
            .send()
            .await
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        response.json().await.ok()
    }

    pub async fn report(&self, grant: &str, result: &JobResult) -> Result<(), String> {
        let mut attempt = 0;
        loop {
            let sent = self
                .request(Method::POST, "/runner/results")
                .header(RUNNER_HEADER, &self.token)
                .header(GRANT_HEADER, grant)
                .timeout(REPORT_TIMEOUT)
                .json(result)
                .send()
                .await;
            let problem = match sent {
                Ok(response) if response.status().is_success() => return Ok(()),
                // Sending the same report again would get the same answer.
                Ok(response) if response.status().is_client_error() => {
                    return Err(format!("the report was refused: {}", response.status()));
                }
                Ok(response) => format!("the report failed: {}", response.status()),
                Err(error) => describe(error),
            };
            attempt += 1;
            if attempt == ATTEMPTS {
                return Err(problem);
            }
            tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
        }
    }
}
