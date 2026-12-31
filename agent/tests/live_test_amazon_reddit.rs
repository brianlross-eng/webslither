// Standalone live test: fetch amazon.com and reddit.com through the WebSlither browser.
// Run: bazel run //agent:live_test_bin

use agent::browser::Browser;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn main() {
    println!("=== WebSlither Amazon + Reddit Live Test ===\n");

    if !network_available("www.amazon.com") {
        println!("SKIPPED: no outbound network");
        return;
    }

    let mut browser = Browser::new();

    for (name, url) in &[("Amazon", "https://www.amazon.com"), ("Reddit", "https://www.reddit.com"), ("httpbin", "https://httpbin.org/get"), ("GitHub", "https://github.com")] {
        println!("--- Fetching {} ({}) ---", name, url);
        match browser.fetch(url.to_string()) {
            Ok(page) => {
                println!("  Status:        {} {}", page.status, page.status_text);
                println!("  Final URL:     {}", page.url);
                println!("  HTML length:   {} bytes", page.html.len());
                println!("  Text length:   {} bytes", page.text.len());
                println!("  Title:         {:?}", page.title.as_ref().map(|t| t.chars().take(100).collect::<String>()));
                println!("  Links found:   {}", page.links.len());
                println!("  Forms found:   {}", page.forms.len());
                println!("  Scripts found:   {}", page.html.matches("<script").count());
                println!("  Cookies:       {} set", page.cookies.len());
                // Print key response headers
                let important = [
                    "content-type", "content-length", "server", "x-amzn-requestid",
                    "x-amz-id-1", "cf-ray", "cf-cache-status", "set-cookie",
                    "strict-transport-security", "permissions-policy",
                ];
                for key in &important {
                    if let Some(val) = page.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                        let short = if val.1.len() > 120 {
                            format!("{}... ({} total)", &val.1[..120], val.1.len())
                        } else {
                            val.1.clone()
                        };
                        println!("  Header {}:  {}", val.0, short);
                    }
                }

                // Diagnostic comparison against curl
                println!("\n  === Diagnostic comparison against curl ===");
                match std::process::Command::new("curl")
                    .args(&["-sL", "-o", "/dev/null", "-w",
                             "%{http_code}|%{size_download}|%{num_redirects}|-",
                             url])
                    .output()
                {
                    Ok(out) if out.status.success() => {
                        let curl_info = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        let parts: Vec<&str> = curl_info.split('|').collect();
                        if parts.len() >= 3 {
                            let curl_status = parts[0];
                            let curl_size = parts[1];
                            let curl_redirects = parts[2];
                            println!("  curl status:   {}", curl_status);
                            println!("  curl size:     {} bytes", curl_size);
                            println!("  curl redirects:{}", curl_redirects);
                            let ws_status = page.status.to_string();
                            let status_match = curl_status == ws_status;
                            println!("  Status match:  {} (curl {} vs WS {})",
                                if status_match { "YES" } else { "NO" }, curl_status, ws_status);
                            if !status_match {
                                println!("  [!] Status codes differ — check TLS fingerprint / headers");
                            }
                        }
                    }
                    Ok(out) => {
                        let err = String::from_utf8_lossy(&out.stderr);
                        println!("  curl error: {}", err.lines().next().unwrap_or("unknown"));
                    }
                    Err(e) => println!("  curl unavailable: {}", e),
                }
            }
            Err(e) => {
                println!("  ERROR: {:?}", e);
            }
        }
        println!();
    }

    println!("=== Test complete ===");
}

fn network_available(host: &str) -> bool {
    match (host, 443u16).to_socket_addrs() {
        Ok(mut addrs) => addrs.any(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).is_ok()),
        Err(_) => false,
    }
}
