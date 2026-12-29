// WebSlither agent module — re-exports and library root

extern crate dom;
extern crate js;
extern crate http;
extern crate fingerprint;

pub mod browser;
pub mod page;
pub mod errors;

// Re-export JS engine for testing
pub use js::engine::JsEngine;
pub use js::engine::JsResult;

// Re-export fingerprint profiles for cross-crate access
pub use fingerprint::profiles;

/// Convert HTTP errors to browser errors
impl From<crate::http::HttpError> for crate::errors::Error {
    fn from(err: crate::http::HttpError) -> crate::errors::Error {
        use crate::errors::Error;
        match err {
            crate::http::HttpError::Network(msg) => Error::Network(msg),
            crate::http::HttpError::Timeout(_) => Error::Timeout,
            crate::http::HttpError::RedirectLoop => Error::RedirectLoop,
            crate::http::HttpError::ParseError(msg) => Error::Parse(msg),
        }
    }
}
