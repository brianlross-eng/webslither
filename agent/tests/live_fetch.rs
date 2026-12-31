// Fetch tests for the browser layer.
//
// Two suites live here:
//
//   * Hermetic (test_fetch_amazon / test_fetch_reddit): pages served by the
//     local test server (http::testserver) with amazon-shaped and
//     reddit-shaped markup. These pass with no DNS and no outbound network,
//     so they are the hermetic-CI gate.
//
//   * Real network (test_fetch_amazon_real / test_fetch_reddit_real): hit
//     https://www.amazon.com and https://www.reddit.com through the real
//     client. They skip cleanly (pass with a printed notice) when outbound
//     network is unavailable, so an offline CI box does not fail the suite.

use agent::browser::Browser;
use http::testserver::TestServer;

/// True when outbound network looks available: DNS resolves the host and a
/// TCP connect to port 443 succeeds within a short timeout.
fn outbound_network_available(host: &str) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let addrs = match (host, 443u16).to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(_) => return false,
    };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok() {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Hermetic suite — local mock server, no network required
// ---------------------------------------------------------------------------

#[test]
fn test_fetch_amazon() {
    let server = TestServer::start();
    let mut browser = Browser::new();
    let result = browser.fetch(format!("{}/amazon", server.base_url));
    match result {
        Ok(page) => {
            println!("Amazon (hermetic): status={}, html_len={}, title={:?}, links={}",
                page.status,
                page.html.len(),
                page.title,
                page.links.len());
            assert_eq!(page.status, 200, "Amazon returned {}", page.status);
            assert!(page.html.len() > 1000, "Amazon html too small: {}", page.html.len());
            assert!(page.title.is_some(), "Amazon page has no title");
            // The mock title must come back clean — no feed items swallowed
            // into it (the old build_children bug concatenated the whole
            // body text into <title>).
            let title = page.title.unwrap();
            assert!(!title.contains("Item "), "title polluted with body: {}", title);
        }
        Err(e) => {
            println!("Amazon FAILED: {:?}", e);
            panic!("Amazon fetch failed: {:?}", e);
        }
    }
}

#[test]
fn test_fetch_reddit() {
    let server = TestServer::start();
    let mut browser = Browser::new();
    let result = browser.fetch(format!("{}/reddit", server.base_url));
    match result {
        Ok(page) => {
            println!("Reddit (hermetic): status={}, html_len={}, title={:?}, links={}",
                page.status,
                page.html.len(),
                page.title,
                page.links.len());
            assert_eq!(page.status, 200, "Reddit returned {}", page.status);
            assert!(page.html.len() > 1000, "Reddit html too small: {}", page.html.len());
            assert!(page.title.is_some(), "Reddit page has no title");
            let title = page.title.unwrap();
            assert!(!title.contains("Item "), "title polluted with body: {}", title);
        }
        Err(e) => {
            println!("Reddit FAILED: {:?}", e);
            panic!("Reddit fetch failed: {:?}", e);
        }
    }
}

// ---------------------------------------------------------------------------
// Real-network suite — actual amazon.com / reddit.com, skipped when offline
// ---------------------------------------------------------------------------

#[test]
fn test_fetch_amazon_real() {
    if !outbound_network_available("www.amazon.com") {
        println!("SKIPPED test_fetch_amazon_real: no outbound network");
        return;
    }
    let mut browser = Browser::new();
    let page = match browser.fetch("https://www.amazon.com".to_string()) {
        Ok(page) => page,
        Err(e) => panic!("AMAZON real fetch failed: {:?}", e),
    };
    println!(
        "AMAZON real: status={}, html_len={}, title={:?}, links={}",
        page.status,
        page.html.len(),
        page.title.as_ref().map(|t| t.chars().take(80).collect::<String>()),
        page.links.len()
    );
    // Amazon serves headless clients a bot check (200 or 202) instead of the
    // full storefront; what matters is that we got a real document back and
    // the title is not polluted with inline JS source. Amazon's bot page varies
    // between a 202 and a 200 with no <title> at all, so a missing title on a
    // 200 is also a bot page — only assert title content when a title exists.
    assert!(page.status == 200 || page.status == 202, "amazon status {}", page.status);
    assert!(page.html.len() > 1000, "amazon html too small: {}", page.html.len());
    match page.title.as_ref() {
        Some(title) => {
            assert!(title.len() < 500, "title looks like swallowed document text: {}", title);
            assert!(!title.contains("window."), "title contains JS source: {}", title);
            assert!(!title.contains("function"), "title contains JS source: {}", title);
        }
        None => println!("AMAZON real: no title (bot-check page), title-content assertions skipped"),
    }
}

#[test]
fn test_fetch_reddit_real() {
    if !outbound_network_available("www.reddit.com") {
        println!("SKIPPED test_fetch_reddit_real: no outbound network");
        return;
    }
    let mut browser = Browser::new();
    let page = match browser.fetch("https://www.reddit.com".to_string()) {
        Ok(page) => page,
        Err(e) => panic!("REDDIT real fetch failed: {:?}", e),
    };
    println!(
        "REDDIT real: status={}, html_len={}, title={:?}, links={}",
        page.status,
        page.html.len(),
        page.title.as_ref().map(|t| t.chars().take(80).collect::<String>()),
        page.links.len()
    );
    println!("REDDIT real headers: {:?}", page.headers);
    // Reddit's bot wall can serve 403/202 to headless clients, so tolerate
    // the same 200/202 window as the Amazon test; a strict == 200 made the
    // test flaky by construction. Only assert the title when we actually
    // got the page.
    assert!(page.status == 200 || page.status == 202, "reddit status {}", page.status);
    assert!(page.html.len() > 1000, "reddit html too small: {}", page.html.len());
    if page.status == 200 {
        // Regression: the real page's first <meta ... /> used to swallow the
        // whole head (tokenizer bug), so <title>Reddit</title> never existed
        // and title extraction returned None.
        let title = page.title.as_ref().expect("reddit page has no title");
        assert!(title.contains("Reddit"), "reddit title wrong: {:?}", title);
        assert!(title.len() < 100, "reddit title polluted: {:?}", title);
    } else {
        println!("REDDIT real: bot-walled (status {}), title assertions skipped", page.status);
    }
}
