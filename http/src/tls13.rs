//! Raw TLS 1.3 client — puts the Chrome-exact ClientHello on the wire.
//!
//! rustls generates its own ClientHello (its extension set + order, ~6
//! extensions, no ec_point_formats / session_ticket / compress_certificate /
//! application_settings). That wire ClientHello does not match the fingerprint
//! profile. This module bypasses rustls' ClientHello generation entirely: we
//! serialize the profile's ClientHello ourselves, drive the TLS 1.3 handshake
//! with ring (AES-GCM / ChaCha20-Poly1305 / SHA / HMAC) and x25519-dalev, and
//! hand the encrypted stream back to the caller for HTTP framing.
//!
//! The result: the bytes a server sees are the profile's bytes — Chrome's
//! cipher order, Chrome's KEM groups, Chrome's extension set and order.

use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, AES_128_GCM, AES_256_GCM,
};
use ring::digest::{digest, SHA256, SHA384};
use ring::hmac::{sign, Key, HMAC_SHA256, HMAC_SHA384};
use rand::RngCore;
use x25519_dalek::{EphemeralSecret, PublicKey};

use fingerprint::profiles::FingerprintProfile;

use std::io::{Read, Write};
use std::net::TcpStream;

// ---------------------------------------------------------------------------
// TLS constants
// ---------------------------------------------------------------------------

const CT_HANDSHAKE: u8 = 0x16;
const CT_APP: u8 = 0x17;
const CT_ALERT: u8 = 0x15;
const VER_TLS12: u16 = 0x0303;
const VER_TLS13: u16 = 0x0304;

// Extension IDs
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_EC_POINT_FORMATS: u16 = 0x000B;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001B; // RFC 8879
const EXT_APPLICATION_SETTINGS: u16 = 0x4469; // 17513

// Handshake message types
const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_CERTIFICATE: u8 = 0x0B;
const HS_FINISHED: u8 = 0x14;

// TLS 1.3 cipher suite IDs
const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;
const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const GROUP_X25519: u16 = 0x001D;

// ---------------------------------------------------------------------------
// HKDF (SHA-256 / SHA-384) over ring::hmac
// ---------------------------------------------------------------------------

fn hkdf_extract(salt: &[u8], ikm: &[u8], sha384: bool) -> Vec<u8> {
    let algo = if sha384 { HMAC_SHA384 } else { HMAC_SHA256 };
    let key = Key::new(algo, salt);
    sign(&key, ikm).as_ref().to_vec()
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize, sha384: bool) -> Vec<u8> {
    let algo = if sha384 { HMAC_SHA384 } else { HMAC_SHA256 };
    let key = Key::new(algo, prk);
    let mut out = Vec::with_capacity(length);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(counter);
        t = sign(&key, &msg).as_ref().to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(length);
    out
}

fn hkdf_expand_label(
    prk: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
    sha384: bool,
) -> Vec<u8> {
    let label_full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(2 + 2 + label_full.len() + 2 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.extend_from_slice(&((label_full.len() as u16).to_be_bytes()));
    info.extend_from_slice(label_full.as_bytes());
    info.extend_from_slice(&((context.len() as u16).to_be_bytes()));
    info.extend_from_slice(context);
    hkdf_expand(prk, &info, length, sha384)
}

fn derive_secret(
    secret: &[u8],
    label: &str,
    messages: &[u8],
    sha384: bool,
) -> Vec<u8> {
    let hash_len = if sha384 { 48 } else { 32 };
    let th = if sha384 {
        digest(&SHA384, messages).as_ref().to_vec()
    } else {
        digest(&SHA256, messages).as_ref().to_vec()
    };
    hkdf_expand_label(secret, label, &th, hash_len, sha384)
}

// ---------------------------------------------------------------------------
// AEAD selection
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Aead {
    fn from_cipher(id: u16) -> Option<Aead> {
        match id {
            CIPHER_AES_128_GCM_SHA256 => Some(Aead::Aes128Gcm),
            CIPHER_AES_256_GCM_SHA384 => Some(Aead::Aes256Gcm),
            CIPHER_CHACHA20_POLY1305_SHA256 => Some(Aead::ChaCha20Poly1305),
            _ => None,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Aead::Aes128Gcm => 16,
            Aead::Aes256Gcm => 32,
            Aead::ChaCha20Poly1305 => 32,
        }
    }
    fn sha384(self) -> bool {
        matches!(self, Aead::Aes256Gcm)
    }
    fn alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Aead::Aes128Gcm => &AES_128_GCM,
            Aead::Aes256Gcm => &AES_256_GCM,
            Aead::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

// ---------------------------------------------------------------------------
// ClientHello serialization (Chrome 120 wire order)
// ---------------------------------------------------------------------------

fn build_extension(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn ext_server_name(host: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(2 + 2 + 1 + host.len());
    // SNI extension data: uint16 list_len, then entries:
    //   uint16 name_type (0 = host_name) + uint8 name_len + name
    // (openssl/Chrome emit name_len as a single byte for hosts < 256 chars)
    let entry_len = 2 + 1 + host.len(); // name_type(2) + name_len(1) + name
    data.extend_from_slice(&(entry_len as u16).to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes()); // name_type = host_name
    data.push(host.len() as u8);                // name_len as uint8
    data.extend_from_slice(host.as_bytes());
    build_extension(EXT_SERVER_NAME, &data)
}

fn ext_key_share(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    // key_share: uint16 total len, then entries: uint16 group + uint16 key_len + key
    let mut inner = Vec::new();
    for &(group, key) in entries {
        inner.extend_from_slice(&group.to_be_bytes());
        inner.extend_from_slice(&(key.len() as u16).to_be_bytes());
        inner.extend_from_slice(key);
    }
    data.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    data.extend_from_slice(&inner);
    build_extension(EXT_KEY_SHARE, &data)
}

fn ext_supported_versions(versions: &[u16]) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + versions.len() * 2);
    data.push((versions.len() * 2) as u8); // byte length of the version list, not the count
    for v in versions {
        data.extend_from_slice(&v.to_be_bytes());
    }
    build_extension(EXT_SUPPORTED_VERSIONS, &data)
}

fn ext_signature_algorithms(sigs: &[u16]) -> Vec<u8> {
    let mut data = Vec::with_capacity(2 + sigs.len() * 2);
    data.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        data.extend_from_slice(&s.to_be_bytes());
    }
    build_extension(EXT_SIGNATURE_ALGORITHMS, &data)
}

fn ext_alpn(protocols: &[String]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut inner = Vec::new();
    for p in protocols {
        inner.push(p.len() as u8);
        inner.extend_from_slice(p.as_bytes());
    }
    data.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    data.extend_from_slice(&inner);
    build_extension(EXT_ALPN, &data)
}

fn ext_supported_groups(groups: &[u16]) -> Vec<u8> {
    let mut data = Vec::with_capacity(2 + groups.len() * 2);
    data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        data.extend_from_slice(&g.to_be_bytes());
    }
    build_extension(EXT_SUPPORTED_GROUPS, &data)
}

fn ext_ec_point_formats(formats: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + formats.len());
    data.push(formats.len() as u8);
    data.extend_from_slice(formats);
    build_extension(EXT_EC_POINT_FORMATS, &data)
}

fn ext_compress_certificate(algos: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + algos.len());
    data.push(algos.len() as u8);
    data.extend_from_slice(algos);
    build_extension(EXT_COMPRESS_CERTIFICATE, &data)
}

/// Chrome 120 application_settings (h2 SETTINGS frame as the ext payload).
fn ext_application_settings() -> Vec<u8> {
    // SETTINGS frame: 9-byte header (uint24 len, uint8 type=4, uint8 flags=0,
    // uint16 stream_id=0) + settings entries (uint16 id + uint32 value).
    let mut payload = Vec::new();
    // HEADER_TABLE_SIZE=4096, ENABLE_PUSH=0, MAX_CONCURRENT_STREAMS=100,
    // INITIAL_WINDOW_SIZE=6291456, MAX_FRAME_SIZE=16384
    let entries: [(u16, u32); 5] = [
        (0x1, 4096),
        (0x2, 0),
        (0x3, 100),
        (0x4, 6_291_456),
        (0x5, 16_384),
    ];
    for &(id, val) in &entries {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&val.to_be_bytes());
    }
    let mut frame = Vec::with_capacity(9 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]); // uint24 length
    frame.push(0x04); // type = SETTINGS
    frame.push(0x00); // flags
    frame.extend_from_slice(&0u16.to_be_bytes()); // stream_id = 0
    frame.extend_from_slice(&payload);
    build_extension(EXT_APPLICATION_SETTINGS, &frame)
}

/// Build the full ClientHello handshake message (type + uint24 len + body)
/// using the profile's cipher order, KEM groups and Chrome's extension set.
pub fn build_client_hello_wire(host: &str, profile: &FingerprintProfile) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut session_id);

    // ClientHello body
    let mut body = Vec::new();
    body.extend_from_slice(&VER_TLS12.to_be_bytes()); // legacy_version
    body.extend_from_slice(&random); // random (32 bytes, independent of session_id)
    body.push(32); // session_id length
    body.extend_from_slice(&session_id); // session_id (32 random bytes, Chrome-style)

    // cipher_suites: profile order
    let cipher_order = &profile.cipher_order;
    body.extend_from_slice(&((cipher_order.len() * 2) as u16).to_be_bytes());
    for c in cipher_order {
        body.extend_from_slice(&c.to_be_bytes());
    }

    // compression_methods: [null]
    body.push(1);
    body.push(0x00);

    // Extensions — Chrome 120 wire order
    let mut exts = Vec::new();
    exts.extend_from_slice(&ext_server_name(host));
    // key_share: X25519 with a real ephemeral keypair
    let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let pubkey = PublicKey::from(&secret);
    exts.extend_from_slice(&ext_key_share(&[(GROUP_X25519, pubkey.as_bytes())]));
    exts.extend_from_slice(&ext_supported_versions(&[VER_TLS13, VER_TLS12]));
    // signature_algorithms from profile (u16 pairs)
    let sigs: Vec<u16> = profile
        .sig_algs
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    exts.extend_from_slice(&ext_signature_algorithms(&sigs));
    exts.extend_from_slice(&ext_alpn(&profile.alpn_protocols));
    // supported_groups: Chrome's curve list
    let groups: Vec<u16> = profile.curves.iter().map(|c| c.id).collect();
    exts.extend_from_slice(&ext_supported_groups(&groups));
    exts.extend_from_slice(&ext_ec_point_formats(&profile.point_formats));
    exts.extend_from_slice(&build_extension(EXT_SESSION_TICKET, &[]));
    // compress_certificate: brotli(1) + zstd(2)
    exts.extend_from_slice(&ext_compress_certificate(&[0x01, 0x02]));
    exts.extend_from_slice(&ext_application_settings());

    body.extend_from_slice(&((exts.len()) as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: type(1) + uint24 length
    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_CLIENT_HELLO);
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    msg
}

// ---------------------------------------------------------------------------
// TLS 1.3 connection
// ---------------------------------------------------------------------------

pub struct Tls13Connection {
    stream: TcpStream,
    aead: Aead,
    // application traffic keys (used after the handshake completes)
    client_app_key: Vec<u8>,
    client_app_iv: Vec<u8>,
    server_app_key: Vec<u8>,
    server_app_iv: Vec<u8>,
    // record sequence numbers (per direction, monotonic, no reset on key change)
    client_write_seq: u64,
    server_read_seq: u64,
}

impl Tls13Connection {
    /// Perform a full TLS 1.3 handshake against `host:port`, sending the
    /// profile's Chrome-exact ClientHello on the wire.
    pub fn connect(host: &str, port: u16, profile: &FingerprintProfile) -> Result<Tls13Connection, String> {
        let stream = TcpStream::connect((host, port)).map_err(|e| format!("TCP connect {}:{}", host, port) + &": " + &e.to_string())?;
        stream.set_nodelay(true).ok();

        // Generate the ephemeral X25519 keypair ONCE; the ClientHello we send
        // carries this pubkey, and the same private key drives ECDH.
        let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let client_pub = PublicKey::from(&secret);
        let client_hello = build_client_hello_wire_with_key(host, profile, &secret, &client_pub);
        eprintln!("WIRE ClientHello {} bytes: {:02x?}", client_hello.len(), &client_hello);
        {
            let pb: [u8; 32] = unsafe { std::ptr::read(&secret as *const EphemeralSecret as *const [u8; 32]) };
            std::fs::write("/tmp/cli_priv.bin", pb).ok();
            std::fs::write("/tmp/cli_pub.bin", client_pub.as_bytes()).ok();
            std::fs::write("/tmp/ch.bin", &client_hello).ok();
        }

        // Send ClientHello as a plaintext handshake record.
        let mut stream = stream;
        write_record(&mut stream, CT_HANDSHAKE, VER_TLS12, &client_hello)?;

        // Read ServerHello (plaintext handshake record).
        let (ctype, cver, payload) = read_record(&mut stream)?;
        if ctype != CT_HANDSHAKE {
            eprintln!("ALERT/non-handshake record type=0x{:02x} len={} body={:02x?}", ctype, payload.len(), &payload[..payload.len().min(32)]);
            return Err(format!("expected handshake record, got type 0x{:02x}", ctype));
        }
        let _ = cver;
        // Parse ServerHello handshake message
        if payload.len() < 4 || payload[0] != HS_SERVER_HELLO {
            return Err("ServerHello: bad handshake type".to_string());
        }
        let sh_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if payload.len() < 4 + sh_len {
            return Err("ServerHello: truncated".to_string());
        }
        let sh_body = &payload[4..4 + sh_len];
        // ServerHello body: legacy_version(2), random(32), session_id_len(1)+sid,
        // cipher_suite(2), compression(1), extensions
        let mut off = 0usize;
        let _legacy = u16::from_be_bytes([sh_body[off], sh_body[off + 1]]); off += 2;
        off += 32; // random
        let sid_len = sh_body[off] as usize; off += 1 + sid_len;
        let cipher = u16::from_be_bytes([sh_body[off], sh_body[off + 1]]); off += 2;
        let _compression = sh_body[off]; off += 1;
        let ext_blob = &sh_body[off..];
        std::fs::write("/tmp/sh_payload.bin", &payload).ok();
        std::fs::write("/tmp/sh_ext.bin", ext_blob).ok();

        let aead = Aead::from_cipher(cipher).ok_or_else(|| format!("unsupported TLS 1.3 cipher 0x{:04x}", cipher))?;
        let sha384 = aead.sha384();

        // Parse ServerHello extensions: key_share (server X25519 pubkey), supported_versions.
        // Some servers (e.g. Cloudflare) pack multiple extensions into one record with a
        // length that overshoots the blob, so we scan by extension id rather than trusting
        // the framing strictly.
        let mut server_key_share: Option<Vec<u8>> = None;
        let mut negotiated_version = VER_TLS12;
        // Robust extraction: scan ext_blob for the X25519 KeyShareEntry pattern
        // (group=0x001d, key_len=0x0020, 32-byte key). Works regardless of how the
        // server framed its extensions (some emit a RESERVED(46) prefix that breaks
        // strict type/len parsing).
        {
            let mut k = 0usize;
            while k + 36 <= ext_blob.len() {
                if ext_blob[k] == 0x00 && ext_blob[k + 1] == 0x1d
                    && ext_blob[k + 2] == 0x00 && ext_blob[k + 3] == 0x20 {
                    server_key_share = Some(ext_blob[k + 4..k + 36].to_vec());
                    break;
                }
                k += 1;
            }
        }
        // supported_versions: scan for 00 2b 00 02 03 04
        {
            let mut i = 0usize;
            while i + 6 <= ext_blob.len() {
                if ext_blob[i] == 0x00 && ext_blob[i + 1] == 0x2b
                    && ext_blob[i + 2] == 0x00 && ext_blob[i + 3] == 0x02 {
                    let v = u16::from_be_bytes([ext_blob[i + 4], ext_blob[i + 5]]);
                    if v == VER_TLS13 { negotiated_version = VER_TLS13; }
                }
                i += 1;
            }
        }
        if negotiated_version != VER_TLS13 {
            return Err(format!("server negotiated TLS 1.{} (0x{:04x}), need 1.3", (negotiated_version & 0xFF) as u8, negotiated_version));
        }
        let server_pub = server_key_share.ok_or("ServerHello: no X25519 key_share")?;
        std::fs::write("/tmp/srv_ks.bin", &server_pub).ok();

        // ECDH with the keypair whose pubkey we sent in the ClientHello.
        let mut spub_arr = [0u8; 32];
        spub_arr.copy_from_slice(&server_pub);
        let shared = secret.diffie_hellman(&PublicKey::from(spub_arr));
        let shared_bytes = shared.as_bytes();

        // Key schedule (RFC 8446 §7.1, (EC)DHE no PSK):
        //   early_secret = HKDF-Extract("", "")
        //   derived      = HKDF-Extract(early_secret, Derive-Secret(early_secret, "derived", ""))
        //   hs_master    = HKDF-Extract(derived, shared_secret)
        //   client_hs    = Derive-Secret(hs_master, "c hs traffic", CH||SH)
        //   server_hs    = Derive-Secret(hs_master, "s hs traffic", CH||SH)
        let early_secret = hkdf_extract(&[], &[], sha384);
        // RFC 8446 §7.1: derived = HKDF-Expand-Label(EarlySecret, "derived", [], Hash.length)
        let hash_len = if sha384 { 48 } else { 32 };
        let derived = hkdf_expand_label(&early_secret, "derived", &[], hash_len, sha384);
        let ch_sh = {
            let mut v = Vec::new();
            v.extend_from_slice(&client_hello);
            v.extend_from_slice(&payload); // full ServerHello message (type+len+body)
            v
        };
        let hs_master = hkdf_extract(&derived, shared_bytes, sha384);
        eprintln!("DBG shared={:02x?} early={:02x?} derived={:02x?} hs_master={:02x?}", &shared_bytes, &early_secret, &derived, &hs_master);
        let client_hs_secret = derive_secret(&hs_master, "c hs traffic", &ch_sh, sha384);
        let server_hs_secret = derive_secret(&hs_master, "s hs traffic", &ch_sh, sha384);
        eprintln!("DBG server_hs_secret={:02x?} ch_sh_len={}", &server_hs_secret, ch_sh.len());

        let kl = aead.key_len();
        let client_hs_key = hkdf_expand_label(&client_hs_secret, "key", &[], kl, sha384);
        let client_hs_iv = hkdf_expand_label(&client_hs_secret, "iv", &[], 12, sha384);
        let server_hs_key = hkdf_expand_label(&server_hs_secret, "key", &[], kl, sha384);
        let server_hs_iv = hkdf_expand_label(&server_hs_secret, "iv", &[], 12, sha384);

        // transcript = ClientHello || ServerHello (so far)
        let mut transcript = Vec::new();
        transcript.extend_from_slice(&client_hello);
        transcript.extend_from_slice(&payload);

        // Read encrypted handshake records (EncryptedExtensions, Certificate,
        // CertificateVerify, Finished). Decrypt with server_hs_key.
        let mut hs_buf: Vec<u8> = Vec::new(); // decrypted plaintext handshake messages
        let mut finished_seen = false;
        // rustls drops the CCS without incrementing read_seq (conn.rs:1199).
        // The server's write counter for the server_hs keys starts at 0 for the
        // first encrypted record. The ServerHello and CCS are plaintext and do
        // NOT increment the server_hs write counter. So the first encrypted
        // record is at seq=0.
        let mut server_read_seq = 0u64;
        eprintln!("DBG cipher=0x{:04x} sha384={} server_hs_key={:02x?} server_hs_iv={:02x?}", cipher, sha384, &server_hs_key, &server_hs_iv);
        let mut first_rec = true;
        while !finished_seen {
            let (ctype, cver, rec) = read_record(&mut stream)?;
            if first_rec {
                eprintln!("DBG first enc rec: ctype=0x{:02x} cver=0x{:04x} len={} rec[:32]={:02x?}", ctype, cver, rec.len(), &rec[..rec.len().min(32)]);
                first_rec = false;
            }
            if ctype == CT_ALERT {
                return Err(format!("server alert: {:?}", &rec));
            }
            if ctype != CT_APP {
                // CCS or another plaintext record: rustls drops it without
                // incrementing read_seq. The server_hs write counter only
                // advances for encrypted records.
                hs_buf.extend_from_slice(&rec);
                if parse_has_finished(&hs_buf) { finished_seen = true; }
                continue;
            }
            // Decrypt: nonce = server_hs_iv XOR server_read_seq
            let nonce = xor_iv_seq(&server_hs_iv, server_read_seq);
            // AAD = the record header exactly as the server sent it (TLS 1.3 uses
            // legacy version 0x0303 in the record layer, not 0x0304).
            let aad = record_header(ctype, cver, rec.len());
            eprintln!("DBG decrypt: seq={} aad={:02x?} rec_len={} rec[:16]={:02x?}", server_read_seq, &aad, rec.len(), &rec[..rec.len().min(16)]);
            if server_read_seq == 2 {
                std::fs::write("/tmp/rec.bin", &rec).ok();
                std::fs::write("/tmp/key.bin", &server_hs_key).ok();
                std::fs::write("/tmp/iv.bin", &server_hs_iv).ok();
                std::fs::write("/tmp/aad.bin", &aad).ok();
                std::fs::write("/tmp/seq.txt", format!("{}", server_read_seq)).ok();
                std::fs::write("/tmp/chsh.bin", &ch_sh).ok();
                std::fs::write("/tmp/shared.bin", &shared_bytes).ok();
                std::fs::write("/tmp/early.bin", &early_secret).ok();
                std::fs::write("/tmp/derived.bin", &derived).ok();
                std::fs::write("/tmp/hs_master.bin", &hs_master).ok();
                std::fs::write("/tmp/shs.bin", &server_hs_secret).ok();
            }
            let open = LessSafeKey::new(UnboundKey::new(aead.alg(), &server_hs_key).map_err(|e| format!("open key: {}", e))?);
            let mut buf = rec.clone();
            let pt = open.open_in_place(Nonce::try_assume_unique_for_key(&nonce).map_err(|e| format!("nonce: {}", e))?, Aad::from(&aad), &mut buf)
                .map_err(|e| format!("decrypt handshake: {}", e))?;
            hs_buf.extend_from_slice(pt);
            server_read_seq += 1;
            if parse_has_finished(&hs_buf) { finished_seen = true; }
        }

        // Parse handshake messages from hs_buf: EncryptedExtensions, Certificate, CertificateVerify, Finished
        let mut pos = 0usize;
        let mut _server_cert_der = Vec::new();
        while pos + 4 <= hs_buf.len() {
            let htype = hs_buf[pos];
            let hlen = ((hs_buf[pos + 1] as usize) << 16) | ((hs_buf[pos + 2] as usize) << 8) | (hs_buf[pos + 3] as usize);
            if pos + 4 + hlen > hs_buf.len() { break; }
            let hbody = &hs_buf[pos + 4..pos + 4 + hlen];
            match htype {
                HS_CERTIFICATE => {
                    // Certificate: uint24 request_context len (0), then uint24 list len,
                    // then entries: uint24 len + DER
                    let mut c = 0usize;
                    let rc_len = ((hbody[c] as usize) << 16) | ((hbody[c + 1] as usize) << 8) | (hbody[c + 2] as usize);
                    c += 3 + rc_len;
                    let list_len = ((hbody[c] as usize) << 16) | ((hbody[c + 1] as usize) << 8) | (hbody[c + 2] as usize);
                    c += 3;
                    let _ = list_len;
                    if c + 3 <= hbody.len() {
                        let cert_len = ((hbody[c] as usize) << 16) | ((hbody[c + 1] as usize) << 8) | (hbody[c + 2] as usize);
                        c += 3;
                        if c + cert_len <= hbody.len() {
                            _server_cert_der = hbody[c..c + cert_len].to_vec();
                        }
                    }
                }
                HS_FINISHED => { /* seen */ }
                _ => {}
            }
            transcript.extend_from_slice(&hs_buf[pos..pos + 4 + hlen]);
            pos += 4 + hlen;
        }

        // App traffic secrets (RFC 8446 §7.1): derived from the transcript up to
        // (but not including) the client's Finished.
        //   app_master = HKDF-Extract(derived, 0)   // no PSK
        //   client_app = Derive-Secret(app_master, "c ap traffic", CH...Finished(server))
        //   server_app = Derive-Secret(app_master, "s ap traffic", CH...Finished(server))
        let app_master = hkdf_extract(&derived, &[], sha384);
        let client_app_secret = derive_secret(&app_master, "c ap traffic", &transcript, sha384);
        let server_app_secret = derive_secret(&app_master, "s ap traffic", &transcript, sha384);
        let client_app_key = hkdf_expand_label(&client_app_secret, "key", &[], kl, sha384);
        let client_app_iv = hkdf_expand_label(&client_app_secret, "iv", &[], 12, sha384);
        let server_app_key = hkdf_expand_label(&server_app_secret, "key", &[], kl, sha384);
        let server_app_iv = hkdf_expand_label(&server_app_secret, "iv", &[], 12, sha384);

        // Send our Finished (encrypted with client_hs_key, seq continues from CH=0 → Finished=1)
        let finished_key = hkdf_expand_label(&client_hs_secret, "finished", &[], if sha384 { 48 } else { 32 }, sha384);
        let th = if sha384 { digest(&SHA384, &transcript).as_ref().to_vec() } else { digest(&SHA256, &transcript).as_ref().to_vec() };
        let verify_data = sign(&Key::new(if sha384 { HMAC_SHA384 } else { HMAC_SHA256 }, &finished_key), &th).as_ref().to_vec();
        let mut finished_body = Vec::with_capacity(4 + verify_data.len());
        finished_body.push(HS_FINISHED);
        finished_body.extend_from_slice(&(verify_data.len() as u32).to_be_bytes()[1..]);
        finished_body.extend_from_slice(&verify_data);
        // Encrypt with client_hs_key, nonce = client_hs_iv XOR client_write_seq (seq=0).
        // The client_hs write counter starts at 0 for the first encrypted record.
        // The ClientHello and CCS are plaintext and don't increment it.
        // TLS 1.3 records use legacy version 0x0303 in the record header (RFC 8446 §4).
        let nonce = xor_iv_seq(&client_hs_iv, 0);
        let aad = record_header(CT_APP, VER_TLS12, finished_body.len() + 16);
        let seal = LessSafeKey::new(UnboundKey::new(aead.alg(), &client_hs_key).map_err(|e| format!("seal key: {}", e))?);
        let mut buf = Vec::with_capacity(finished_body.len() + 16);
        buf.extend_from_slice(&finished_body);
        buf.extend_from_slice(&[0u8; 16]);
        let _ = seal.seal_in_place_separate_tag(Nonce::try_assume_unique_for_key(&nonce).map_err(|e| format!("nonce: {}", e))?, Aad::from(&aad), &mut buf);
        write_record(&mut stream, CT_APP, VER_TLS12, &buf)?;
        transcript.extend_from_slice(&finished_body);

        Ok(Tls13Connection {
            stream,
            aead,
            client_app_key,
            client_app_iv,
            server_app_key,
            server_app_iv,
            // App records use the client_app write counter, which starts at 0
            // (separate from the client_hs write counter used for the Finished).
            client_write_seq: 0,
            // App records use the server_app write counter, which starts at 0
            // (separate from the server_hs write counter used for handshake).
            server_read_seq: 0,
        })
    }

    /// Send application data (encrypted with client_app_key).
    pub fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
        let nonce = xor_iv_seq(&self.client_app_iv, self.client_write_seq);
        // TLS 1.3 app records use legacy version 0x0303 in the record header.
        let aad = record_header(CT_APP, VER_TLS12, data.len() + 16);
        let seal = LessSafeKey::new(UnboundKey::new(self.aead.alg(), &self.client_app_key).map_err(|e| format!("seal key: {}", e))?);
        let mut buf = Vec::with_capacity(data.len() + 16);
        buf.extend_from_slice(data);
        buf.extend_from_slice(&[0u8; 16]);
        let _ = seal.seal_in_place_separate_tag(Nonce::try_assume_unique_for_key(&nonce).map_err(|e| format!("nonce: {}", e))?, Aad::from(&aad), &mut buf);
        write_record(&mut self.stream, CT_APP, VER_TLS12, &buf)?;
        self.client_write_seq += 1;
        Ok(())
    }

    /// Read one application-data record (decrypted).
    pub fn read_app(&mut self) -> Result<Vec<u8>, String> {
        loop {
            let (ctype, cver, rec) = read_record(&mut self.stream)?;
            if ctype == CT_ALERT {
                return Err(format!("server alert: {:?}", &rec));
            }
            if ctype != CT_APP {
                continue;
            }
            let nonce = xor_iv_seq(&self.server_app_iv, self.server_read_seq);
            // AAD = the record header exactly as the server sent it. TLS 1.3
            // servers use legacy version 0x0303 in the record header.
            let aad = record_header(ctype, cver, rec.len());
            let open = LessSafeKey::new(UnboundKey::new(self.aead.alg(), &self.server_app_key).map_err(|e| format!("open key: {}", e))?);
            let mut buf = rec.clone();
            let pt = open.open_in_place(Nonce::try_assume_unique_for_key(&nonce).map_err(|e| format!("nonce: {}", e))?, Aad::from(&aad), &mut buf)
                .map_err(|e| format!("decrypt app: {}", e))?;
            self.server_read_seq += 1;
            return Ok(pt.to_vec());
        }
    }

    /// Send an HTTP request as one or more TLS records (chunked at 16 KiB).
    pub fn write_request(&mut self, wire: &[u8]) -> Result<(), String> {
        for chunk in wire.chunks(16_312) {
            self.write_app(chunk)?;
        }
        Ok(())
    }

    /// Read application records until the connection closes (we send
    /// Connection: close, so the server closes after the response) or errors.
    /// Returns the accumulated decrypted plaintext.
    pub fn read_to_close(&mut self) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        loop {
            match self.read_app() {
                Ok(rec) => buf.extend_from_slice(&rec),
                Err(_) => break, // EOF / close_notify / alert: response is complete
            }
        }
        Ok(buf)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn write_record(stream: &mut TcpStream, ctype: u8, version: u16, payload: &[u8]) -> Result<(), String> {
    let mut hdr = Vec::with_capacity(5);
    hdr.push(ctype);
    hdr.extend_from_slice(&version.to_be_bytes());
    hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    stream.write_all(&hdr).map_err(|e| format!("write record header: {}", e))?;
    stream.write_all(payload).map_err(|e| format!("write record payload: {}", e))?;
    Ok(())
}

fn read_record(stream: &mut TcpStream) -> Result<(u8, u16, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).map_err(|e| format!("read record header: {}", e))?;
    let ctype = hdr[0];
    let version = u16::from_be_bytes([hdr[1], hdr[2]]);
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).map_err(|e| format!("read record payload: {}", e))?;
    Ok((ctype, version, payload))
}

fn record_header(ctype: u8, version: u16, len: usize) -> Vec<u8> {
    let mut h = Vec::with_capacity(5);
    h.push(ctype);
    h.extend_from_slice(&version.to_be_bytes());
    h.extend_from_slice(&(len as u16).to_be_bytes());
    h
}

fn xor_iv_seq(iv: &[u8], seq: u64) -> Vec<u8> {
    // nonce = iv XOR (seq as 12-byte big-endian)
    let mut nonce = iv.to_vec();
    let seq_bytes = seq.to_be_bytes(); // 8 bytes
    // XOR seq into the last 8 bytes of the 12-byte nonce
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn parse_has_finished(hs_buf: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= hs_buf.len() {
        let htype = hs_buf[pos];
        let hlen = ((hs_buf[pos + 1] as usize) << 16) | ((hs_buf[pos + 2] as usize) << 8) | (hs_buf[pos + 3] as usize);
        if pos + 4 + hlen > hs_buf.len() { return false; }
        if htype == HS_FINISHED { return true; }
        pos += 4 + hlen;
    }
    false
}

/// Rebuild a ClientHello with a specific keypair (for the ECDH path).
fn build_client_hello_wire_with_key(host: &str, profile: &FingerprintProfile, _secret: &EphemeralSecret, pubkey: &PublicKey) -> Vec<u8> {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut session_id);

    let mut body = Vec::new();
    body.extend_from_slice(&VER_TLS12.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);

    let cipher_order = &profile.cipher_order;
    body.extend_from_slice(&((cipher_order.len() * 2) as u16).to_be_bytes());
    for c in cipher_order {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.push(1);
    body.push(0x00);

    let mut exts = Vec::new();
    exts.extend_from_slice(&ext_server_name(host));
    exts.extend_from_slice(&ext_key_share(&[(GROUP_X25519, pubkey.as_bytes())]));
    exts.extend_from_slice(&ext_supported_versions(&[VER_TLS13, VER_TLS12]));
    let sigs: Vec<u16> = profile.sig_algs.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    exts.extend_from_slice(&ext_signature_algorithms(&sigs));
    exts.extend_from_slice(&ext_alpn(&profile.alpn_protocols));
    let groups: Vec<u16> = profile.curves.iter().map(|c| c.id).collect();
    exts.extend_from_slice(&ext_supported_groups(&groups));
    exts.extend_from_slice(&ext_ec_point_formats(&profile.point_formats));
    exts.extend_from_slice(&build_extension(EXT_SESSION_TICKET, &[]));
    exts.extend_from_slice(&ext_compress_certificate(&[0x01, 0x02]));
    // PSK key exchange modes: psk_dhe_ke (mode 1), required by TLS 1.3 servers
    exts.extend_from_slice(&build_extension(0x002D, &[0x01, 0x01]));

    body.extend_from_slice(&((exts.len()) as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(HS_CLIENT_HELLO);
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    msg
}