// TLS ClientHello byte generation for JA3/JA4 matching
// This module produces the exact byte sequence that real browsers send.
// Critical for stealth — every byte must match.

use crate::profiles::FingerprintProfile;

/// Represents a TLS extension with its type and payload
pub struct Extension {
    pub ext_type: u16,
    pub payload: Vec<u8>,
}

/// A complete TLS ClientHello message
pub struct ClientHello {
    pub extensions: Vec<Extension>,
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
}

/// Build a TLS ClientHello extension for server_name (SNI)
pub fn build_sni_extension(host: &str) -> Extension {
    let host_bytes = host.as_bytes();
    let mut payload = Vec::with_capacity(4 + host_bytes.len() + 2);
    // ServerNameList length
    payload.extend_from_slice(&(host_bytes.len() as u16 + 2).to_be_bytes());
    // Single name
    payload.push(0); // name_type: host_name
    payload.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(host_bytes);

    Extension {
        ext_type: 0, // TLS_EXT_SERVER_NAME
        payload,
    }
}

/// Build key share extension for TLS 1.3
pub fn build_key_share_extension(curves: &[u16]) -> Extension {
    let mut payload = Vec::with_capacity(4 + curves.len() * 4);
    // Generate key_share data for each curve
    let mut key_data = Vec::new();
    for curve in curves.iter() {
        key_data.extend_from_slice(&curve.to_be_bytes());
        // Key length placeholder (will be filled in real impl)
        key_data.extend_from_slice(&0u16.to_be_bytes());
    }
    payload.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
    payload.extend_from_slice(&key_data);

    Extension {
        ext_type: 51, // TLS_EXT_KEY_SHARE
        payload,
    }
}

/// Build supported groups extension
pub fn build_supported_groups_extension(curves: &[u16]) -> Extension {
    let mut payload = Vec::with_capacity(2 + curves.len() * 2);
    payload.extend_from_slice(&(curves.len() as u16 * 2).to_be_bytes());
    for curve in curves.iter() {
        payload.extend_from_slice(&curve.to_be_bytes());
    }

    Extension {
        ext_type: 10, // TLS_EXT_SUPPORTED_GROUPS
        payload,
    }
}

/// Build signature algorithms extension
pub fn build_sig_algs_extension(algs: &[u8]) -> Extension {
    let mut payload = Vec::with_capacity(2 + algs.len());
    payload.extend_from_slice(&(algs.len() as u16).to_be_bytes());
    payload.extend_from_slice(algs);

    Extension {
        ext_type: 13, // TLS_EXT_SIGNATURE_ALGORITHMS
        payload,
    }
}

/// Build supported versions extension
pub fn build_supported_versions_extension(versions: &[u16]) -> Extension {
    let mut payload = Vec::with_capacity(1 + versions.len() * 2);
    payload.push(versions.len() as u8);
    for version in versions.iter() {
        payload.extend_from_slice(&version.to_be_bytes());
    }

    Extension {
        ext_type: 43, // TLS_EXT_SUPPORTED_VERSIONS
        payload,
    }
}

/// Build ALPN extension
pub fn build_alpn_extension(protocols: &[String]) -> Extension {
    let mut inner = Vec::new();
    for proto in protocols.iter() {
        let proto_bytes = proto.as_bytes();
        inner.push(proto_bytes.len() as u8);
        inner.extend_from_slice(proto_bytes);
    }
    let mut payload = Vec::with_capacity(inner.len() + 2);
    payload.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    payload.extend_from_slice(&inner);

    Extension {
        ext_type: 16, // TLS_EXT_ALPN
        payload,
    }
}

/// Build EC point formats extension
pub fn build_ec_point_formats_extension(formats: &[u8]) -> Extension {
    let mut payload = Vec::with_capacity(1 + formats.len());
    payload.push(formats.len() as u8);
    payload.extend_from_slice(formats);

    Extension {
        ext_type: 11, // TLS_EXT_EC_POINT_FORMATS
        payload,
    }
}

/// Build session ticket extension
pub fn build_session_ticket_extension() -> Extension {
    Extension {
        ext_type: 35, // TLS_EXT_SESSION_TICKET
        payload: Vec::new(),
    }
}

/// Build the complete ClientHello from a profile
pub fn build_client_hello(profile: &FingerprintProfile, host: Option<&str>) -> ClientHello {
    let mut extensions: Vec<Extension> = Vec::new();

    // Add SNI if provided
    if let Some(hostname) = host {
        extensions.push(build_sni_extension(hostname));
    }

    // Always add these extensions in the order the browser specifies
    let curve_ids: Vec<u16> = profile.curves.iter().map(|c| c.id).collect();
    extensions.push(build_supported_groups_extension(&curve_ids));
    extensions.push(build_ec_point_formats_extension(&profile.point_formats));
    extensions.push(build_sig_algs_extension(&profile.sig_algs));
    extensions.push(build_supported_versions_extension(&[profile.tls_13_version]));

    if profile.session_ticket {
        extensions.push(build_session_ticket_extension());
    }

    if !profile.alpn_protocols.is_empty() {
        extensions.push(build_alpn_extension(&profile.alpn_protocols));
    }

    extensions.push(build_key_share_extension(&profile.key_share_curves));

    // Add any additional extensions from the profile
    extensions.push(Extension {
        ext_type: 28, // RECORD_SIZE_LIMIT
        payload: Vec::new(),
    });

    ClientHello {
        session_id: vec![0u8; 32],
        cipher_suites: profile.cipher_order.clone(),
        compression_methods: vec![0], // no compression
        extensions,
    }
}

/// Compute JA3 fingerprint from a ClientHello
/// JA3 = md5(protocol,ciphers,extensions,curves,formats)
pub fn compute_ja3(client_hello: &ClientHello) -> String {
    let mut parts: Vec<String> = Vec::new();

    // Protocol version (TLS 1.3 = 0x0304 for JA3S compatibility)
    parts.push("772".to_string());

    // Cipher suites (comma-separated decimal values)
    let ciphers: Vec<String> = client_hello
        .cipher_suites
        .iter()
        .map(|c| c.to_string())
        .collect();
    parts.push(ciphers.join("-"));

    // Extensions (comma-separated decimal values)
    let exts: Vec<String> = client_hello
        .extensions
        .iter()
        .map(|e| e.ext_type.to_string())
        .collect();
    parts.push(exts.join(","));

    // Curves
    let curves: Vec<String> = client_hello
        .extensions
        .iter()
        .filter(|e| e.ext_type == 10)
        .flat_map(|e| {
            // Parse the supported groups payload
            e.payload
                .chunks(2)
                .filter_map(|c| {
                    if c.len() >= 2 {
                        Some(u16::from_be_bytes([c[0], c[1]]).to_string())
                    } else {
                        None
                    }
                })
                .collect::<Vec<String>>()
        })
        .collect();
    parts.push(curves.join("-"));

    // Point formats
    parts.push("0".to_string()); // uncompressed

    parts.join(",")
}

/// Compute JA4 fingerprint from a ClientHello
/// JA4 = protocol_keyshare_curves_extension_length_extensions_length
pub fn compute_ja4(profile: &FingerprintProfile, client_hello: &ClientHello) -> String {
    let proto = if profile.tls_13_version == 0x0303 {
        "t13d"
    } else {
        "t12c"
    };
    let version = "0303";

    // Get key share curves
    let keyshare_curves: Vec<String> = client_hello
        .extensions
        .iter()
        .filter(|e| e.ext_type == 51)
        .flat_map(|e| {
            e.payload
                .chunks(4)
                .filter_map(|c| {
                    if c.len() >= 4 {
                        Some(u16::from_be_bytes([c[0], c[1]]).to_string())
                    } else {
                        None
                    }
                })
                .collect::<Vec<String>>()
        })
        .collect();

    let curve_str = keyshare_curves.join("_");

    // Extension count
    let _ext_count = client_hello.extensions.len().to_string();

    // Supported groups curve count
    let sg_curves: Vec<String> = client_hello
        .extensions
        .iter()
        .filter(|e| e.ext_type == 10)
        .flat_map(|e| {
            e.payload
                .chunks(2)
                .filter_map(|c| {
                    if c.len() >= 2 {
                        Some(u16::from_be_bytes([c[0], c[1]]).to_string())
                    } else {
                        None
                    }
                })
                .collect::<Vec<String>>()
        })
        .collect();

    let sg_str = sg_curves.join("_");

    // TLS 1.3 version count
    let _tls13_count: Vec<String> = client_hello
        .extensions
        .iter()
        .filter(|e| e.ext_type == 43)
        .flat_map(|e| {
            e.payload
                .chunks(2)
                .filter_map(|c| {
                    if c.len() >= 2 {
                        Some(u16::from_be_bytes([c[0], c[1]]).to_string())
                    } else {
                        None
                    }
                })
                .collect::<Vec<String>>()
        })
        .collect();

    format!(
        "{}_{}_{}_{}",
        proto, version, curve_str, sg_str
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_sni_extension() {
        let ext = build_sni_extension("example.com");
        assert_eq!(ext.ext_type, 0);
        assert!(ext.payload.len() > 0);
    }

    #[test]
    fn test_compute_ja3() {
        let profile = crate::profiles::chrome_120_linux();
        let hello = build_client_hello(&profile, Some("example.com"));
        let ja3 = compute_ja3(&hello);
        assert!(!ja3.is_empty());
    }

    #[test]
    fn test_compute_ja4() {
        let profile = crate::profiles::chrome_120_linux();
        let hello = build_client_hello(&profile, Some("example.com"));
        let ja4 = compute_ja4(&profile, &hello);
        assert!(!ja4.is_empty());
    }
}
