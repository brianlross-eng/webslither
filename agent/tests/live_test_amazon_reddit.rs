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

    for (name, url) in &[("Amazon", "https://www.amazon.com"), ("Reddit", "https://www.reddit.com")] {
        println!("--- Fetching {} ---", name);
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
