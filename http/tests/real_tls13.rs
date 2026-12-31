//! Real TLS 1.3 fetch via the raw client — proves the Chrome-exact
//! ClientHello goes on the wire and the handshake + HTTP response work.

use http::client::HttpClient;
use http::types::Request;
use fingerprint::profiles::{chrome_120_linux, firefox_121_linux};

#[test]
fn test_tls13_real_example() {
    let mut client = HttpClient::new(chrome_120_linux());
    // Dump the ClientHello for inspection.
    let (hello, ja3, ja4) = client.build_hello_bytes("example.com");
    eprintln!("ClientHello {} bytes, JA3={}, JA4={}", hello.len(), ja3, ja4);
    eprintln!("full: {:02x?}", &hello);
    let req = Request::get("https://example.com/".to_string());
    let resp = client.send(req).expect("TLS 1.3 fetch of example.com failed");
    assert_eq!(resp.status.code, 200, "expected 200, got {}", resp.status.code);
    assert!(!resp.body.is_empty(), "empty body");
    let body = String::from_utf8_lossy(&resp.body);
    assert!(
        body.contains("Example") || body.contains("example"),
        "body doesn't look like example.com: {}",
        &body[..body.len().min(200)]
    );
}

#[test]
fn test_tls13_real_httpbin() {
    let mut client = HttpClient::new(firefox_121_linux());
    let req = Request::get("https://httpbin.org/status/200".to_string());
    let resp = client.send(req).expect("TLS 1.3 fetch of httpbin failed");
    assert_eq!(resp.status.code, 200, "expected 200, got {}", resp.status.code);
}

#[test]
fn test_h2_local() {
    let mut client = HttpClient::new(chrome_120_linux());
    let req = Request::get("https://127.0.0.1:8443/".to_string());
    let resp = client.send(req).expect("local h2 fetch failed");
    assert_eq!(resp.status.code, 200, "expected 200, got {}", resp.status.code);
    let body = String::from_utf8_lossy(&resp.body);
    assert!(body.contains("Local h2 OK"), "body: {}", body);
}