//! Client for the control plane. Every failure here means "do not connect".

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use reqwest::{Client, StatusCode, header, redirect};
use serde::de::DeserializeOwned;

use crate::contract::{Decision, ExchangeResult, Question, SessionInfo, Verdict};

const GATEWAY_HEADER: &str = "x-kairos-gateway-token";
pub const GRANT_HEADER: &str = "x-kairos-tool-grant";
pub const RUNNER_HEADER: &str = "x-kairos-runner-token";
/// A report may bring thousands of records to save.
const RELAY_TIMEOUT: Duration = Duration::from_secs(120);

pub struct Relayed {
    pub status: StatusCode,
    pub grant: Option<header::HeaderValue>,
    pub body: Bytes,
}

#[derive(Debug)]
pub enum ControlError {
    /// The grant is unknown, expired or revoked.
    Rejected,
    Unavailable(String),
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => formatter.write_str("the tool grant was rejected"),
            Self::Unavailable(detail) => write!(formatter, "control plane unavailable: {detail}"),
        }
    }
}

pub struct ControlPlane {
    client: Client,
    base_url: String,
    token: String,
}

impl ControlPlane {
    pub fn new(base_url: &str, token: String) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: Client::builder()
                .no_proxy()
                .redirect(redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
        })
    }

    pub async fn session(&self, grant: &str) -> Result<SessionInfo, ControlError> {
        let request = self
            .client
            .get(format!("{}/gateway/session", self.base_url));
        self.send(request, grant).await
    }

    pub async fn decide(&self, grant: &str, question: &Question) -> Result<Verdict, ControlError> {
        let request = self
            .client
            .post(format!("{}/gateway/decisions", self.base_url))
            .json(question);
        self.send(request, grant).await
    }

    /// Carries one tool-runner call to the control plane, which authenticates it.
    pub async fn relay(
        &self,
        path: &str,
        runner_token: &str,
        grant: Option<&str>,
        body: Bytes,
    ) -> Result<Relayed, ControlError> {
        let unavailable =
            |error: reqwest::Error| ControlError::Unavailable(error.without_url().to_string());
        let mut request = self
            .client
            .post(format!("{}/gateway{path}", self.base_url))
            .header(GATEWAY_HEADER, &self.token)
            .header(RUNNER_HEADER, runner_token)
            .header(header::CONTENT_TYPE, "application/json")
            // The API refuses a call without one, even an empty call.
            .header(header::CONTENT_LENGTH, body.len())
            .timeout(RELAY_TIMEOUT)
            .body(body);
        if let Some(grant) = grant {
            request = request.header(GRANT_HEADER, grant);
        }
        let response = request.send().await.map_err(unavailable)?;
        Ok(Relayed {
            status: response.status(),
            grant: response.headers().get(GRANT_HEADER).cloned(),
            body: response.bytes().await.map_err(unavailable)?,
        })
    }

    /// Retried: losing a result would hide an incomplete answer from the audit.
    pub async fn record(&self, grant: &str, result: &ExchangeResult) -> Result<(), ControlError> {
        let mut attempt = 0;
        loop {
            let outcome = self
                .client
                .post(format!("{}/gateway/results", self.base_url))
                .header(GATEWAY_HEADER, &self.token)
                .header(GRANT_HEADER, grant)
                .json(result)
                .send()
                .await;
            let detail = match outcome {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => format!("status {}", response.status()),
                Err(error) => error.without_url().to_string(),
            };
            attempt += 1;
            if attempt == 3 {
                return Err(ControlError::Unavailable(detail));
            }
            tokio::time::sleep(Duration::from_millis(200 * attempt)).await;
        }
    }

    async fn send<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        grant: &str,
    ) -> Result<T, ControlError> {
        let unavailable =
            |error: reqwest::Error| ControlError::Unavailable(error.without_url().to_string());
        let response = request
            .header(GATEWAY_HEADER, &self.token)
            .header(GRANT_HEADER, grant)
            .send()
            .await
            .map_err(unavailable)?;
        match response.status() {
            StatusCode::OK => response.json().await.map_err(unavailable),
            StatusCode::FORBIDDEN => Err(ControlError::Rejected),
            status => Err(ControlError::Unavailable(format!("status {status}"))),
        }
    }
}

impl Verdict {
    pub fn allows(&self) -> bool {
        self.decision == Decision::Allow
    }
}
