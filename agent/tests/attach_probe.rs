// Staged stack probe for the amazon fetch path: runs the full production
// pipeline (HTTP -> parse -> script extraction -> lex/parse/eval of every
// inline script -> Browser::fetch) on an explicit 8MB thread — the stack size
// the JS depth caps are measured against.
//
// Network-gated like live_fetch.rs: skips cleanly when outbound network is
// unavailable, so an offline `cargo test --workspace` does not fail here
// (CodeQC round 3 WARNING: this file used to fetch amazon.com twice per run
// with bare .unwrap() and no skip guard).
//
// Run with output: STACK_MB=8 cargo test -p agent --test attach_probe -- --nocapture
// Set DUMP_SCRIPTS=1 to write every extracted script to /tmp/ws_scripts.

use agent::browser::Browser;

/// True when outbound network looks available: DNS resolves the host and a
/// TCP connect to port 443 succeeds within a short timeout. (Same probe as
/// live_fetch.rs — integration-test files can't share a module under cargo.)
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

#[test]
fn probe_stack() {
    if !outbound_network_available("www.amazon.com") {
        println!("SKIPPED probe_stack: no outbound network");
        return;
    }
    let stack_mb: usize = std::env::var("STACK_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    let dump_scripts = std::env::var("DUMP_SCRIPTS").is_ok();
    let h = std::thread::Builder::new()
        .stack_size(stack_mb * 1024 * 1024)
        .spawn(move || {
            // Stage 1: raw HTTP client fetch.
            let mut client = http::client::HttpClient::new(fingerprint::profiles::chrome_120_linux());
            let resp = client
                .get("https://www.amazon.com".to_string())
                .unwrap_or_else(|e| panic!("stage 1 (client.get) failed: {:?}", e));
            let html = String::from_utf8_lossy(&resp.body).to_string();

            // Stage 2: parse.
            let mut page = agent::page::Page::from_html(html, "https://www.amazon.com".to_string());

            // Stage 3: extract scripts and run each through the same
            // JsEngine (lex + parse + eval) the production path uses.
            let scripts = js::engine::extract_scripts_from_dom(&page.dom);
            if dump_scripts {
                std::fs::create_dir_all("/tmp/ws_scripts").ok();
                for (i, s) in scripts.iter().enumerate() {
                    std::fs::write(format!("/tmp/ws_scripts/script_{}.js", i), s).ok();
                }
            }
            let injection = js::navigator::full_injection_script("chrome_120");
            let mut engine = js::engine::JsEngine::new();
            let mut ok = 0;
            let mut err = 0;
            for script in scripts.iter() {
                if script.len() > 200_000 {
                    continue;
                }
                let code = format!("{}{}", injection, script);
                match engine.evaluate(&code) {
                    js::engine::JsResult::Ok(_) => ok += 1,
                    js::engine::JsResult::Err(e) => {
                        err += 1;
                        if dump_scripts {
                            eprintln!("script ERR: {}", e);
                        }
                    }
                }
            }

            // Stage 4: production Browser::fetch (includes execute_scripts).
            let mut browser = Browser::new();
            let page2 = browser
                .fetch("https://www.amazon.com".to_string())
                .unwrap_or_else(|e| panic!("stage 4 (browser.fetch) failed: {:?}", e));
            println!(
                "probe_stack ({}MB stack): scripts={} ok={} err={} browser: status={} title={:?} links={}",
                stack_mb,
                scripts.len(),
                ok,
                err,
                page2.status,
                page2.title.as_ref().map(|t| t.chars().take(60).collect::<String>()),
                page2.links.len()
            );
        })
        .unwrap();
    h.join().unwrap();
}