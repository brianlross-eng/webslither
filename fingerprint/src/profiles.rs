// TLS ClientHello profile definitions for WebSlither
// This file defines the fingerprint profiles that the browser emits.

use std::sync::LazyLock;

// Re-export CipherSuite from ciphers for use in profile definitions
pub use crate::ciphers::CipherSuite;

/// The type of fingerprint profile
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileType {
    Chrome120Linux,
    Chrome121Linux,
    Firefox121Linux,
    Firefox122Linux,
}

/// A fingerprint profile — defines the TLS ClientHello that this browser sends
#[derive(Debug, Clone)]
pub struct FingerprintProfile {
    pub name: String,
    pub profile_type: ProfileType,
    pub version: String,
    pub ja3_fingerprint: String,
    pub ja4_fingerprint: String,
    pub ciphers: Vec<CipherSuite>,
    pub extensions: Vec<Extension>,
    pub curves: Vec<NamedCurve>,
    pub signature_schemes: Vec<SignatureScheme>,
    // Fields consumed by build_client_hello
    pub point_formats: Vec<u8>,
    pub sig_algs: Vec<u8>,
    pub tls_13_version: u16,
    pub session_ticket: bool,
    pub alpn_protocols: Vec<String>,
    pub key_share_curves: Vec<u16>,
    pub cipher_order: Vec<u16>,
}

/// TLS extension definition
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    pub id: u16,
    pub name: &'static str,
    pub data: &'static [u8],
}

/// Elliptic curve definition
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedCurve {
    pub id: u16,
    pub name: &'static str,
}

/// Signature scheme definition
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureScheme {
    pub id: u16,
    pub name: &'static str,
}

// ============================================================================
// Chrome 120 on Linux fingerprint profile
// ============================================================================

static CHROME_120: LazyLock<FingerprintProfile> = LazyLock::new(chrome_120_impl);

fn chrome_120_impl() -> FingerprintProfile {
    FingerprintProfile {
        name: "Chrome120Linux".to_string(),
        profile_type: ProfileType::Chrome120Linux,
        version: "120.0.0.0".to_string(),
        ja3_fingerprint: "772,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513-27-27-17513,29-23-24".to_string(),
        ja4_fingerprint: "t120_0d7c_a27413a41406".to_string(),
        ciphers: CHROME_120_CIPHERS.iter().map(|c| c.clone()).collect(),
        extensions: CHROME_120_EXTENSIONS.iter().map(|e| e.clone()).collect(),
        curves: CHROME_120_CURVES.iter().map(|c| c.clone()).collect(),
        signature_schemes: CHROME_120_SIGS.iter().map(|s| s.clone()).collect(),
        // build_client_hello fields
        point_formats: vec![0x00], // uncompressed point format
        sig_algs: vec![
            0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x08, 0x06, 0x08, 0x05,
            0x08, 0x09, 0x08, 0x08, 0x02, 0x01, 0x06, 0x03, 0x05, 0x03,
            0x04, 0x01,
        ],
        tls_13_version: 0x0303,
        session_ticket: true,
        alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
        key_share_curves: vec![0x001D, 0x0017, 0x0018, 0x0019],
        cipher_order: CHROME_120_CIPHERS.iter().map(|c| c.id).collect(),
    }
}

/// Get the Chrome 120 Linux fingerprint profile
pub fn chrome_120_linux() -> &'static FingerprintProfile {
    &CHROME_120
}

// Chrome 120 cipher suites
const CHROME_120_CIPHERS: [CipherSuite; 16] = [
    CipherSuite { id: 0x1301, name: "TLS_AES_128_GCM_SHA256", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "AES-128-GCM", mac: "AEAD", tls13: true },
    CipherSuite { id: 0x1302, name: "TLS_AES_256_GCM_SHA384", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "AES-256-GCM", mac: "AEAD", tls13: true },
    CipherSuite { id: 0x1303, name: "TLS_CHACHA20_POLY1305_SHA256", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "CHACHA20-POLY1305", mac: "AEAD", tls13: true },
    CipherSuite { id: 0xC02B, name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-128-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC02F, name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-256-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC02C, name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "CHACHA20-POLY1305", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC02D, name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-128-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC030, name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-256-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC035, name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "CHACHA20-POLY1305", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC013, name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-128-CBC", mac: "SHA256", tls13: false },
    CipherSuite { id: 0xC014, name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-256-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0xC012, name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-128-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0xC015, name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-128-CBC", mac: "SHA256", tls13: false },
    CipherSuite { id: 0xC016, name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-256-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0xC011, name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-128-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0x009C, name: "TLS_RSA_WITH_AES_128_GCM_SHA256", tls_version: "TLS 1.2", key_exchange: "RSA", auth: "RSA", encryption: "AES-128-GCM", mac: "AEAD", tls13: false },
];

// Chrome 120 TLS extensions — IANA registry IDs
const CHROME_120_EXTENSIONS: [Extension; 16] = [
    Extension { id: 0x0000, name: "server_name", data: &[] },
    Extension { id: 0x0017, name: "extended_master_secret", data: &[] },
    Extension { id: 0xFF01, name: "renegotiation_info", data: &[0x01] },
    Extension { id: 0x000A, name: "supported_groups", data: &[0x00, 0x06] },
    Extension { id: 0x000B, name: "ec_point_formats", data: &[0x01, 0x00] },
    Extension { id: 0x0023, name: "session_ticket", data: &[] },
    Extension { id: 0x0010, name: "application_layer_protocol_negotiation", data: &[0x00, 0x06, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2F, 0x31, 0x2E, 0x31] },
    Extension { id: 0x0005, name: "status_request", data: &[0x00, 0x00] },
    Extension { id: 0x000D, name: "signature_algorithms", data: &[0x00, 0x0A, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x08, 0x08, 0x08, 0x09, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x03, 0x06, 0x03] },
    Extension { id: 0x0012, name: "signed_certificate_timestamp", data: &[0x00, 0x00] },
    Extension { id: 0x0033, name: "key_share", data: &[0x00, 0x44, 0x00, 0x1D, 0x00, 0x20] },
    Extension { id: 0x002B, name: "supported_versions", data: &[0x04, 0x03, 0x04, 0x03, 0x03] },
    Extension { id: 0x001C, name: "record_size_limit", data: &[0x40, 0x01] },
    Extension { id: 0x0015, name: "padding", data: &[] },
    Extension { id: 0x002D, name: "signed_certificate_timestamp", data: &[0x00, 0x00] },
    Extension { id: 0x0035, name: "exponentially_timed_random", data: &[0x00, 0x00] },
];

// Chrome 120 supported curves — IANA NamedCurve registry
const CHROME_120_CURVES: [NamedCurve; 5] = [
    NamedCurve { id: 0x001D, name: "X25519" },
    NamedCurve { id: 0x0017, name: "secp256r1" },
    NamedCurve { id: 0x0018, name: "secp384r1" },
    NamedCurve { id: 0x0019, name: "secp521r1" },
    NamedCurve { id: 0x0100, name: "ffdhe2048" },
];

// Chrome 120 signature schemes — IANA SignatureScheme registry
const CHROME_120_SIGS: [SignatureScheme; 14] = [
    SignatureScheme { id: 0x0403, name: "ecdsa_secp256r1_sha256" },
    SignatureScheme { id: 0x0804, name: "rsa_pss_rsae_sha256" },
    SignatureScheme { id: 0x0807, name: "rsa_pkcs1_sha256" },
    SignatureScheme { id: 0x0806, name: "rsa_pss_rsae_sha512" },
    SignatureScheme { id: 0x0805, name: "rsa_pss_rsae_sha384" },
    SignatureScheme { id: 0x0809, name: "rsa_pkcs1_sha512" },
    SignatureScheme { id: 0x0808, name: "rsa_pkcs1_sha384" },
    SignatureScheme { id: 0x0201, name: "rsa_pkcs1_sha1" },
    SignatureScheme { id: 0x0603, name: "ecdsa_secp521r1_sha512" },
    SignatureScheme { id: 0x0503, name: "ecdsa_secp384r1_sha384" },
    SignatureScheme { id: 0x0401, name: "ecdsa_sha1" },
    SignatureScheme { id: 0x0701, name: "ed25519" },
    SignatureScheme { id: 0x0702, name: "ed448" },
    SignatureScheme { id: 0x0203, name: "rsa_pkcs1_sha224" },
];

// ============================================================================
// Chrome 121 on Linux (similar to Chrome 120)
// ============================================================================

static CHROME_121: LazyLock<FingerprintProfile> = LazyLock::new(chrome_121_impl);

fn chrome_121_impl() -> FingerprintProfile {
    let mut base = (*CHROME_120).clone();
    base.name = "Chrome121Linux".to_string();
    base.version = "121.0.0.0".to_string();
    base.ja4_fingerprint = "t121_0d7c_a27413a41406".to_string();
    base.profile_type = ProfileType::Chrome121Linux;
    base
}

pub fn chrome_121_linux() -> &'static FingerprintProfile {
    &CHROME_121
}

// ============================================================================
// Firefox 121 on Linux fingerprint profile
// ============================================================================

static FIREFOX_121: LazyLock<FingerprintProfile> = LazyLock::new(firefox_121_impl);

fn firefox_121_impl() -> FingerprintProfile {
    FingerprintProfile {
        name: "Firefox121Linux".to_string(),
        profile_type: ProfileType::Firefox121Linux,
        version: "121.0".to_string(),
        ja3_fingerprint: "45741089-45741089-52393-49195-49196-49199-49200-49162-49163-49171-49172-156-157-61-62-63-60-53-47-10-159-158-13653-12847-12846-4-3,0-23-10-11-35-16-5-13-45-18-51-43-27-21,29-23-24-25-26-27".to_string(),
        ja4_fingerprint: "t121_0d7c_a27413a41406".to_string(),
        ciphers: FIREFOX_121_CIPHERS.iter().map(|c| c.clone()).collect(),
        extensions: FIREFOX_121_EXTENSIONS.iter().map(|e| e.clone()).collect(),
        curves: FIREFOX_121_CURVES.iter().map(|c| c.clone()).collect(),
        signature_schemes: FIREFOX_121_SIGS.iter().map(|s| s.clone()).collect(),
        // build_client_hello fields
        point_formats: vec![0x00], // uncompressed point format
        sig_algs: vec![
            0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x08, 0x06, 0x08, 0x05,
            0x08, 0x09, 0x08, 0x08, 0x02, 0x01, 0x06, 0x03, 0x05, 0x03,
            0x04, 0x01, 0x03, 0x03,
        ],
        tls_13_version: 0x0303,
        session_ticket: true,
        alpn_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
        key_share_curves: vec![0x001D, 0x0017, 0x0018, 0x0019, 0x001E],
        cipher_order: FIREFOX_121_CIPHERS.iter().map(|c| c.id).collect(),
    }
}

pub fn firefox_121_linux() -> &'static FingerprintProfile {
    &FIREFOX_121
}

const FIREFOX_121_CIPHERS: [CipherSuite; 12] = [
    CipherSuite { id: 0x1301, name: "TLS_AES_128_GCM_SHA256", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "AES-128-GCM", mac: "AEAD", tls13: true },
    CipherSuite { id: 0x1302, name: "TLS_AES_256_GCM_SHA384", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "AES-256-GCM", mac: "AEAD", tls13: true },
    CipherSuite { id: 0x1303, name: "TLS_CHACHA20_POLY1305_SHA256", tls_version: "TLS 1.3", key_exchange: "TLS13", auth: "TLS13", encryption: "CHACHA20-POLY1305", mac: "AEAD", tls13: true },
    CipherSuite { id: 0xC02B, name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-128-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC02F, name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-256-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC02C, name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "CHACHA20-POLY1305", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC030, name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-256-GCM", mac: "AEAD", tls13: false },
    CipherSuite { id: 0xC013, name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-128-CBC", mac: "SHA256", tls13: false },
    CipherSuite { id: 0xC014, name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "ECDSA", encryption: "AES-256-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0xC015, name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-128-CBC", mac: "SHA256", tls13: false },
    CipherSuite { id: 0xC016, name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-256-CBC", mac: "SHA1", tls13: false },
    CipherSuite { id: 0xC02D, name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", tls_version: "TLS 1.2", key_exchange: "ECDHE", auth: "RSA", encryption: "AES-128-GCM", mac: "AEAD", tls13: false },
];

const FIREFOX_121_EXTENSIONS: [Extension; 14] = [
    Extension { id: 0x0000, name: "server_name", data: &[] },
    Extension { id: 0x000A, name: "supported_groups", data: &[0x00, 0x06] },
    Extension { id: 0x000B, name: "ec_point_formats", data: &[0x01, 0x00] },
    Extension { id: 0x0023, name: "session_ticket", data: &[] },
    Extension { id: 0x0010, name: "application_layer_protocol_negotiation", data: &[0x00, 0x06, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2F, 0x31, 0x2E, 0x31] },
    Extension { id: 0x0005, name: "status_request", data: &[0x00, 0x00] },
    Extension { id: 0x000D, name: "signature_algorithms", data: &[0x00, 0x0A, 0x04, 0x03, 0x08, 0x04, 0x08, 0x07, 0x08, 0x08, 0x08, 0x09, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x03, 0x06, 0x03] },
    Extension { id: 0x0033, name: "key_share", data: &[0x00, 0x44, 0x00, 0x1D, 0x00, 0x20] },
    Extension { id: 0x002B, name: "supported_versions", data: &[0x04, 0x03, 0x04, 0x03, 0x03] },
    Extension { id: 0x0017, name: "extended_master_secret", data: &[] },
    Extension { id: 0x001C, name: "record_size_limit", data: &[0x40, 0x01] },
    Extension { id: 0x002C, name: "pre_shared_key", data: &[0x00, 0x00] },
    Extension { id: 0xFF01, name: "renegotiation_info", data: &[0x01] },
    Extension { id: 0x0015, name: "padding", data: &[] },
];

const FIREFOX_121_CURVES: [NamedCurve; 5] = [
    NamedCurve { id: 0x001D, name: "X25519" },
    NamedCurve { id: 0x0017, name: "secp256r1" },
    NamedCurve { id: 0x0018, name: "secp384r1" },
    NamedCurve { id: 0x0019, name: "secp521r1" },
    NamedCurve { id: 0x001E, name: "X448" },
];

const FIREFOX_121_SIGS: [SignatureScheme; 12] = [
    SignatureScheme { id: 0x0403, name: "ecdsa_secp256r1_sha256" },
    SignatureScheme { id: 0x0804, name: "rsa_pss_rsae_sha256" },
    SignatureScheme { id: 0x0807, name: "rsa_pkcs1_sha256" },
    SignatureScheme { id: 0x0806, name: "rsa_pss_rsae_sha512" },
    SignatureScheme { id: 0x0805, name: "rsa_pss_rsae_sha384" },
    SignatureScheme { id: 0x0809, name: "rsa_pkcs1_sha512" },
    SignatureScheme { id: 0x0808, name: "rsa_pkcs1_sha384" },
    SignatureScheme { id: 0x0201, name: "rsa_pkcs1_sha1" },
    SignatureScheme { id: 0x0603, name: "ecdsa_secp521r1_sha512" },
    SignatureScheme { id: 0x0503, name: "ecdsa_secp384r1_sha384" },
    SignatureScheme { id: 0x0401, name: "ecdsa_sha1" },
    SignatureScheme { id: 0x0701, name: "ed25519" },
];

// ============================================================================
// Firefox 122 on Linux (similar to Firefox 121)
// ============================================================================

static FIREFOX_122: LazyLock<FingerprintProfile> = LazyLock::new(firefox_122_impl);

fn firefox_122_impl() -> FingerprintProfile {
    let mut base = (*FIREFOX_121).clone();
    base.name = "Firefox122Linux".to_string();
    base.version = "122.0".to_string();
    base.profile_type = ProfileType::Firefox122Linux;
    base
}

pub fn firefox_122_linux() -> &'static FingerprintProfile {
    &FIREFOX_122
}

// ============================================================================
// Profile lookup
// ============================================================================

/// Get a fingerprint profile by name
pub fn get_profile(name: &str) -> Option<&'static FingerprintProfile> {
    match name {
        "chrome_120" | "Chrome120Linux" => Some(&*CHROME_120),
        "chrome_121" | "Chrome121Linux" => Some(&*CHROME_121),
        "firefox_121" | "Firefox121Linux" => Some(&*FIREFOX_121),
        "firefox_122" | "Firefox122Linux" => Some(&*FIREFOX_122),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chrome_120_profile() {
        let profile = &*CHROME_120;
        assert_eq!(profile.name, "Chrome120Linux");
        assert_eq!(profile.ciphers.len(), 16);
        assert_eq!(profile.curves.len(), 5);
        assert_eq!(profile.ja3_fingerprint.len(), 150);
    }

    #[test]
    fn test_firefox_121_profile() {
        let profile = &*FIREFOX_121;
        assert_eq!(profile.name, "Firefox121Linux");
        assert_eq!(profile.ciphers.len(), 12);
    }

    #[test]
    fn test_get_profile() {
        assert!(get_profile("chrome_120").is_some());
        assert!(get_profile("firefox_121").is_some());
        assert!(get_profile("unknown").is_none());
    }
}
