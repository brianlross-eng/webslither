// Test WebSlither's ability to shop on Amazon for MCIO PCIe 16x setup.
// This fetches a real Amazon search results page and extracts product info.

use agent::browser::Browser;

fn network_available(host: &str) -> bool {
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
fn test_amazon_search_mcio() {
    if !network_available("www.amazon.com") {
        println!("SKIPPED: no outbound network");
        return;
    }
    
    let mut browser = Browser::new();
    let page = match browser.fetch("https://www.amazon.com/s?k=MCIO+PCIe+16x+to+PCIe+16x+setup+riser+card+cable".to_string()) {
        Ok(p) => p,
        Err(e) => panic!("AMAZON search fetch failed: {:?}", e),
    };
    
    println!("=== AMAZON SEARCH RESULTS ===");
    println!("Status: {}", page.status);
    println!("HTML length: {}", page.html.len());
    println!("Title: {:?}", page.title.as_ref().map(|t| t.chars().take(100).collect::<String>()));
    println!("Links count: {}", page.links.len());
    
    // Extract text and look for prices
    let text = page.html.clone();
    
    // Find dollar amounts (prices)
    let prices: Vec<String> = text
        .split('$')
        .skip(1)
        .filter(|s| s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
        .map(|s| s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect())
        .take(30)
        .collect();
    
    println!("\nPrices found (first 30): {:?}", prices);
    
    // Look for MCIO / PCIe / riser / cable keywords near prices
    let lines: Vec<&str> = text.split('\n').collect();
    let mut found_products = Vec::new();
    
    for (i, line) in lines.iter().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("mcio") || lower.contains("pcie") || lower.contains("riser") || 
            lower.contains("16x") || lower.contains("mpe")) && line.contains('$') {
            // Show context lines around this match
            let start = if i >= 3 { i - 3 } else { 0 };
            let end = std::cmp::min(i + 4, lines.len());
            found_products.push((start, end));
        }
    }
    
    println!("\nProduct candidates (lines near keywords + prices):");
    for (start, end) in &found_products {
        for j in *start..*end {
            if let Some(line) = lines.get(j) {
                if !line.trim().is_empty() {
                    println!("  L{}: {}", j + 1, line.trim().chars().take(200).collect::<String>());
                }
            }
        }
        println!();
    }
    
    // Also look for any h2 titles (product names)
    let h2_titles: Vec<String> = text
        .split("<h2")
        .skip(1)
        .take(15)
        .map(|s| {
            let content = if let Some(end) = s.find('>') {
                s[end+1..].split('<').next().unwrap_or("")
            } else {
                s.split('<').next().unwrap_or("")
            };
            content.trim().chars().take(120).collect()
        })
        .filter(|s: &String| !s.is_empty())
        .collect();
    
    println!("\nH2 titles (product names, first 15):");
    for (i, title) in h2_titles.iter().enumerate() {
        println!("  {}: {}", i + 1, title);
    }
    
    assert!(page.status == 200 || page.status == 202, "amazon status {}", page.status);
    assert!(page.html.len() > 500, "amazon html too small: {}", page.html.len());
}
