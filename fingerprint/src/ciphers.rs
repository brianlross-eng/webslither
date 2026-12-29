// Cipher suite definitions for fingerprint module
// Maps cipher suite IDs to human-readable names and properties

/// A cipher suite definition
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuite {
    pub id: u16,
    pub name: &'static str,
    pub tls_version: &'static str,
    pub key_exchange: &'static str,
    pub auth: &'static str,
    pub encryption: &'static str,
    pub mac: &'static str,
    pub tls13: bool,
}

// All IANA registered cipher suites we support
pub fn all_ciphers() -> Vec<CipherSuite> {
    vec![
        CipherSuite {
            id: 0x1301,
            name: "TLS_AES_128_GCM_SHA256",
            tls_version: "TLS 1.3",
            key_exchange: "TLS13",
            auth: "TLS13",
            encryption: "AES-128-GCM",
            mac: "AEAD",
            tls13: true,
        },
        CipherSuite {
            id: 0x1302,
            name: "TLS_AES_256_GCM_SHA384",
            tls_version: "TLS 1.3",
            key_exchange: "TLS13",
            auth: "TLS13",
            encryption: "AES-256-GCM",
            mac: "AEAD",
            tls13: true,
        },
        CipherSuite {
            id: 0x1303,
            name: "TLS_CHACHA20_POLY1305_SHA256",
            tls_version: "TLS 1.3",
            key_exchange: "TLS13",
            auth: "TLS13",
            encryption: "CHACHA20-POLY1305",
            mac: "AEAD",
            tls13: true,
        },
        CipherSuite {
            id: 0xC02B,
            name: "ECDHE-ECDSA-AES128-GCM-SHA256",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "ECDSA",
            encryption: "AES-128-GCM",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xC02F,
            name: "ECDHE-ECDSA-AES256-GCM-SHA384",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "ECDSA",
            encryption: "AES-256-GCM",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xC02C,
            name: "ECDHE-ECDSA-CHACHA20-POLY1305",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "ECDSA",
            encryption: "CHACHA20-POLY1305",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xC02D,
            name: "ECDHE-RSA-AES128-GCM-SHA256",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "RSA",
            encryption: "AES-128-GCM",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xC030,
            name: "ECDHE-RSA-AES256-GCM-SHA384",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "RSA",
            encryption: "AES-256-GCM",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xCCA9,
            name: "ECDHE-ECDSA-CHACHA20-POLY1305",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "ECDSA",
            encryption: "CHACHA20-POLY1305",
            mac: "AEAD",
            tls13: false,
        },
        CipherSuite {
            id: 0xCCA8,
            name: "ECDHE-RSA-CHACHA20-POLY1305",
            tls_version: "TLS 1.2",
            key_exchange: "ECDHE",
            auth: "RSA",
            encryption: "CHACHA20-POLY1305",
            mac: "AEAD",
            tls13: false,
        },
    ]
}

// Look up a cipher by ID
pub fn find_cipher(id: u16) -> Option<CipherSuite> {
    all_ciphers().into_iter().find(|c| c.id == id)
}
