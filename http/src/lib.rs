// WebSlither HTTP module — stealth HTTP client
// Re-exports the public API of the HTTP module.

pub mod headers;
pub mod types;
pub mod cookies;
pub mod client;
pub mod tls13;
pub mod h2;
pub mod testserver;

// Re-export fingerprint profiles for cross-crate access
pub use fingerprint::profiles;

// Re-export key types for cross-crate access
pub use crate::types::HttpError;
