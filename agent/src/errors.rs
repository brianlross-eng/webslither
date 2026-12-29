// Error types for the agent-facing API
// All errors that can occur during browser operations.

/// Primary error enum for WebSlither operations
#[derive(Clone)]
pub enum Error {
    /// HTTP request failed
    Http(String),
    /// DNS resolution failed
    Dns(String),
    /// Network error
    Network(String),
    /// TLS/SSL error
    Tls(String),
    /// HTML parsing failed (consolidated; was also Error::ParseError)
    Parse(String),
    /// JavaScript evaluation failed
    Js(String),
    /// Invalid URL provided
    InvalidUrl(String),
    /// Request timed out
    Timeout,
    /// Redirect limit exceeded
    TooManyRedirects,
    /// Redirect loop detected
    RedirectLoop,
    /// HTTP redirect (caller should follow)
    Redirected { code: u16, url: String },
    /// Cookie error
    Cookie(String),
    /// Selector not found
    SelectorNotFound(String),
    /// Resource not found (404)
    NotFound(String),
    /// Permission denied (403)
    Forbidden(String),
    /// Authentication required (401)
    Unauthorized(String),
    /// Server error
    ServerError(String),
    /// Generic error with message
    Generic(String),
}

impl Error {
    /// Check if this is a client error (4xx)
    pub fn is_client_error(&self) -> bool {
        matches!(self, Error::NotFound(_) | Error::Forbidden(_) | Error::Unauthorized(_) | Error::InvalidUrl(_) | Error::Redirected { .. })
    }

    /// Check if this is a server error (5xx)
    pub fn is_server_error(&self) -> bool {
        matches!(self, Error::ServerError(_))
    }

    /// Check if this is a timeout
    pub fn is_timeout(&self) -> bool {
        matches!(self, Error::Timeout)
    }

    /// Get a human-readable description
    pub fn description(&self) -> String {
        match self {
            Error::Http(msg) => msg.clone(),
            Error::Dns(msg) => msg.clone(),
            Error::Network(msg) => msg.clone(),
            Error::Tls(msg) => msg.clone(),
            Error::Parse(msg) => msg.clone(),
            Error::Js(msg) => msg.clone(),
            Error::InvalidUrl(msg) => msg.clone(),
            Error::Timeout => "Request timed out".to_string(),
            Error::TooManyRedirects => "Too many redirects".to_string(),
            Error::RedirectLoop => "Redirect loop detected".to_string(),
            Error::Redirected { code, url } => format!("Redirected ({}): {}", code, url),
            Error::Cookie(msg) => msg.clone(),
            Error::SelectorNotFound(msg) => msg.clone(),
            Error::NotFound(msg) => msg.clone(),
            Error::Forbidden(msg) => msg.clone(),
            Error::Unauthorized(msg) => msg.clone(),
            Error::ServerError(msg) => msg.clone(),
            Error::Generic(msg) => msg.clone(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.description())
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Error({})", self.description())
    }
}

/// Create an HTTP error from a status code and message
pub fn http_error(code: u16, msg: &str) -> Error {
    match code {
        404 => Error::NotFound(msg.to_string()),
        403 => Error::Forbidden(msg.to_string()),
        401 => Error::Unauthorized(msg.to_string()),
        500..=599 => Error::ServerError(msg.to_string()),
        _ => Error::Http(msg.to_string()),
    }
}

/// Browser-facing error type (alias for Error)
pub type BrowserError = Error;

/// Convert an HTTP status code to an error if it indicates failure
pub fn check_status(code: u16, url: &str) -> Result<(), Error> {
    match code {
        200..=299 => Ok(()),
        301 | 302 | 307 | 308 => Err(Error::Redirected { code, url: url.to_string() }),
        400 => Err(Error::InvalidUrl(format!("Bad request: {}", url))),
        401 => Err(Error::Unauthorized(format!("Unauthorized: {}", url))),
        403 => Err(Error::Forbidden(format!("Forbidden: {}", url))),
        404 => Err(Error::NotFound(format!("Not found: {}", url))),
        500 => Err(Error::ServerError(format!("Server error: {}", url))),
        _ => Err(Error::Generic(format!("Unexpected status: {} for {}", code, url))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_client_error() {
        assert!(Error::NotFound("test".to_string()).is_client_error());
        assert!(!Error::ServerError("test".to_string()).is_client_error());
    }

    #[test]
    fn test_http_error() {
        let err = http_error(404, "Page not found");
        assert!(matches!(err, Error::NotFound(_)));
    }

    #[test]
    fn test_check_status_ok() {
        assert!(check_status(200, "http://example.com").is_ok());
        assert!(check_status(201, "http://example.com").is_ok());
    }

    #[test]
    fn test_check_status_error() {
        assert!(check_status(404, "http://example.com").is_err());
        assert!(check_status(500, "http://example.com").is_err());
    }

    #[test]
    fn test_check_status_redirect() {
        let result = check_status(302, "http://example.com");
        assert!(result.is_err());
        assert!(matches!(result, Err(Error::Redirected { code: 302, .. })));
    }
}
