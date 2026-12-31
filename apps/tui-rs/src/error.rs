//! Safe, displayable errors. Messages never include headers, tokens, or bodies.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Config(String),
    Timeout,
    Unreachable,
    Transport(String),
    Http {
        status: u16,
        code: String,
        message: String,
    },
    InvalidJson,
    InvalidResponse(&'static str),
    Stream(String),
}

impl ApiError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        self.status() == Some(401)
    }
}

fn status_code_name(status: u16) -> &'static str {
    match status {
        400 => "BAD_REQUEST",
        401 => "UNAUTHORIZED",
        403 => "FORBIDDEN",
        404 => "NOT_FOUND",
        409 => "CONFLICT",
        422 => "VALIDATION_ERROR",
        429 => "RATE_LIMITED",
        502..=504 => "SERVICE_UNAVAILABLE",
        _ => "API_ERROR",
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "{message}"),
            Self::Timeout => write!(f, "Application API request timed out"),
            Self::Unreachable => {
                write!(
                    f,
                    "Application API is unreachable (connection refused or DNS failure)"
                )
            }
            Self::Transport(kind) => write!(f, "Application API transport error: {kind}"),
            Self::Http {
                status,
                code,
                message,
            } => {
                let code = if code.is_empty() {
                    status_code_name(*status)
                } else {
                    code.as_str()
                };
                if message.is_empty() {
                    write!(f, "{code}: API returned {status}")
                } else {
                    write!(f, "{code}: {message}")
                }
            }
            Self::InvalidJson => write!(f, "Application API returned invalid JSON"),
            Self::InvalidResponse(model) => {
                write!(f, "Application API returned an invalid {model} response")
            }
            Self::Stream(message) => write!(f, "Event stream interrupted: {message}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug)]
pub enum TuiError {
    Config(String),
    Io(std::io::Error),
}

impl fmt::Display for TuiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "{message}"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for TuiError {}

impl From<std::io::Error> for TuiError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_error_uses_safe_code_and_message() {
        let error = ApiError::Http {
            status: 403,
            code: String::new(),
            message: "scope violation".into(),
        };
        assert_eq!(error.to_string(), "FORBIDDEN: scope violation");
        assert_eq!(error.status(), Some(403));
        assert!(!error.is_unauthorized());
    }

    #[test]
    fn unauthorized_is_detected() {
        let error = ApiError::Http {
            status: 401,
            code: String::new(),
            message: String::new(),
        };
        assert_eq!(error.to_string(), "UNAUTHORIZED: API returned 401");
        assert!(error.is_unauthorized());
    }

    #[test]
    fn transport_messages_never_include_inner_detail() {
        let error = ApiError::Transport("TimedOut".into());
        assert_eq!(
            error.to_string(),
            "Application API transport error: TimedOut"
        );
    }
}
