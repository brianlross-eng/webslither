// Standalone debug for try/catch issue
fn main() {
    use crate::engine::JsEngine;
    
    // Test 1: Simple try/catch (wraps in IIFE)
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("try { var x = 1; x } catch(e) { -1 }");
    println!("test_try_catch_basic: '{}' (expected '1')", r);
    
    // Test 2: try/finally (wraps in IIFE)
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("try { var x = 1; x } finally { var y = 2; y }");
    println!("test_try_finally: '{}' (expected '2')", r);
    
    // Test 3: try/catch/finally with success
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("try { var x = 1; x } catch(e) { -1 } finally { var z = 3; z }");
    println!("test_try_catch_finally: '{}' (expected '3')", r);
    
    // Test 4: try without IIFE (raw)
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("(function(){ try { var x = 1; x } catch(e) { -1 } })()");
    println!("test_try_catch_iife: '{}' (expected '1')", r);
    
    // Test 5: try/catch with error
    let mut engine = JsEngine::new();
    let r = engine.evaluate_str("try { var x = 1/0; x } catch(e) { -1 }");
    println!("test_try_catch_error: '{}' (expected '-1')", r);
}
