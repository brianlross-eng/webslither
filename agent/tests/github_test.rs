// Quick GitHub test for gzip decompression fix
use agent::browser::Browser;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn main() {
    let addrs = match ("github.com", 443u16).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(_) => { println!("SKIPPED: no DNS for github.com"); return; }
    };
    if !addrs.iter().any(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).is_ok()) {
        println!("SKIPPED: no outbound network to github.com");
        return;
    }

    let mut browser = Browser::new();
    match browser.fetch("https://github.com".to_string()) {
        Ok(page) => {
            println!("Status: {} {}", page.status, page.status_text);
            println!("Final URL: {}", page.url);
            println!("HTML length: {} bytes", page.html.len());
            println!("Text length: {} bytes", page.text.len());
            println!("Title: {:?}", page.title.as_ref().map(|t| t.chars().take(120).collect::<String>()));
            println!("Links: {}", page.links.len());
            
            // Check if we got a real HTML page (not empty/garbage)
            if page.html.len() > 1000 {
                let has_title = page.title.as_ref().map_or(false, |t| t.contains("GitHub"));
                println!("HTML OK: {} bytes, title contains GitHub: {}", page.html.len(), has_title);
                
                // Check first few chars for HTML content
                if page.html.len() >= 50 {
                    let start = String::from_utf8_lossy(&page.html.as_bytes()[..50]).to_string();
                    println!("HTML start (50 bytes): {:?}", start);
                } else {
                    println!("HTML: {:?}", &page.html[..]);
                }
            } else {
                println!("HTML TOO SMALL ({} bytes)", page.html.len());
            }
            
            // Show content-encoding header
            for (k, v) in &page.headers {
                if k.eq_ignore_ascii_case("content-encoding") {
                    println!("Content-Encoding: {}", v);
                }
                if k.eq_ignore_ascii_case("content-type") {
                    println!("Content-Type: {}", v);
                }
            }
        }
        Err(e) => {
            println!("ERROR: {:?}", e);
        }
    }
}
