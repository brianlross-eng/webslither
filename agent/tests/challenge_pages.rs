// Test JS engine against real challenge pages
use agent::page::Page;
use agent::JsResult;
use std::fs;

fn main() {
    println!("=== Testing WebSlither against real challenge pages ===\n");
    
    // Test 1: Amazon AWS WAF challenge JS
    println!("--- Amazon AWS WAF Challenge ---");
    let amazon_html = fs::read_to_string("/tmp/amazon.html").unwrap_or_default();
    println!("HTML size: {} bytes", amazon_html.len());
    
    let mut page = Page::from_html(amazon_html, "https://www.amazon.com".to_string());
    println!("  Title: {:?}", page.title());
    println!("  Text length: {}", page.text().len());
    println!("  Links: {}", page.links().len());
    
    // Evaluate the page's scripts
    let js_result = page.execute_scripts();
    match &js_result {
        JsResult::Ok(s) => println!("  JS scripts result: {} chars", s.len()),
        JsResult::Err(e) => println!("  JS scripts error: {}", e),
    }
    
    // Test 2: Reddit DOMContentLoaded handler
    println!("\n--- Reddit DOMContentLoaded Handler ---");
    let reddit_html = fs::read_to_string("/tmp/reddit.html").unwrap_or_default();
    println!("HTML size: {} bytes", reddit_html.len());
    
    let mut reddit_page = Page::from_html(reddit_html, "https://www.reddit.com".to_string());
    println!("  Title: {:?}", reddit_page.title());
    println!("  Text length: {}", reddit_page.text().len());
    println!("  Links: {}", reddit_page.links().len());
    
    let js_result2 = reddit_page.execute_scripts();
    match &js_result2 {
        JsResult::Ok(s) => println!("  JS scripts result: {} chars", s.len()),
        JsResult::Err(e) => println!("  JS scripts error: {}", e),
    }
    
    // Test 3: Core challenge patterns (the real test)
    println!("\n--- Core Challenge Patterns ---");
    let mut test_page = Page::from_html(
        "<html><body><div id='test'>hello</div></body></html>".to_string(),
        "https://example.com/test".to_string()
    );
    
    let tests = vec![
        ("document.getElementById('test').textContent", "getElementById"),
        ("document.querySelector('#test').textContent", "querySelector"),
        ("document.createElement('div').tagName", "createElement"),
        ("document.createElement('p').innerHTML='<b>hi</b>'", "innerHTML setter"),
        ("parseInt('123abc')", "parseInt"),
        ("typeof ((x)=>x)", "typeof arrow"),
        ("try{throw 'x'}catch(e){e}", "try/catch"),
        ("document.cookie='a=b'; document.cookie", "document.cookie"),
        ("var x=document.createElement('div'); x.innerHTML='<span>ok</span>'; x.innerHTML", "innerHTML roundtrip"),
        ("[1,2,3].map(x=>x*2)", "array map"),
        ("Object.keys({a:1,b:2})", "Object.keys"),
        ("'hello'.toUpperCase()", "string method"),
    ];
    
    let mut passed = 0;
    let mut failed = 0;
    for (code, desc) in tests {
        let result = test_page.evaluate_str(code);
        let ok = !result.starts_with("Error:") && result.len() > 0;
        if ok { passed += 1; } else { failed += 1; }
        let status = if ok { "[OK]" } else { "[FAIL]" };
        println!("  {} {} -> {}", desc, status, code.chars().take(35).collect::<String>());
        println!("      result: {}", result.chars().take(40).collect::<String>());
    }
    println!("\n  Score: {}/{} passed", passed, passed + failed);
}
