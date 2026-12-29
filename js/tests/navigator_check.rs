extern crate js;
use js::engine::JsEngine;
use js::navigator;

fn main() {
    let injection = navigator::full_injection_script("chrome_120");
    println!("Injection size: {} chars", injection.len());
    
    let script = r#"window.test = 'hello';"#;
    let code = format!("{} {}", injection, script);
    
    let mut engine = JsEngine::new();
    println!("Evaluating {} chars...", code.len());
    let result = engine.evaluate(&code);
    match &result {
        js::engine::JsResult::Ok(s) => println!("  OK: {} chars", s.len()),
        js::engine::JsResult::Err(e) => println!("  ERR: {}", e),
    }
}
