fn main() {
    use webslither_js::engine::JsEngine;
    
    // Test nested index
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("var arr = []; arr[0] = []; arr[0][0] = 42; arr[0][0]");
    println!("nested_index: '{}' (expected '42')", r);
    
    // Test step by step
    let mut engine = JsEngine::new();
    engine.evaluate_str("var arr = []");
    let r1 = engine.evaluate_str("arr[0] = []");
    println!("arr[0] = [] returns: '{}'", r1);
    let r2 = engine.evaluate_str("arr[0][0] = 42");
    println!("arr[0][0] = 42 returns: '{}'", r2);
    let r3 = engine.evaluate_str("arr[0][0]");
    println!("arr[0][0] returns: '{}'", r3);
}
