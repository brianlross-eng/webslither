// JavaScript engine — real interpreter for JS challenge pages
// Replaces the stub with a functional JS interpreter that can:
// 1. Parse and execute JS code
// 2. Inject navigator/window globals
// 3. Extract and execute scripts from DOM
// 4. Track document.cookie for challenge page defeat

use std::collections::HashMap;
use crate::runtime::Runtime;
use crate::interpreter::Interpreter;

/// JavaScript evaluation result
pub enum JsResult {
    /// Successful evaluation
    Ok(String),
    /// Exception was thrown
    Err(String),
}

/// QuickJS engine interface (now with real interpreter)
#[derive(Clone)]
pub struct JsEngine {
    interpreter: Option<Interpreter>,
    /// Number of evaluations before triggering GC (unused — stub).
    #[allow(dead_code)]
    pub gc_threshold: u32,
    /// Maximum memory in bytes (unused — stub).
    #[allow(dead_code)]
    pub max_memory: u64,
    pub strict_mode: bool,
    pub sandboxed: bool,
    /// Captured cookies from document.cookie assignments
    pub cookies: HashMap<String, String>,
}

impl JsEngine {
    /// Stack size for the engine-owned evaluation worker thread. Every JS
    /// depth cap — MAX_EXPR_DEPTH (600), MAX_CALL_DEPTH (50),
    /// MAX_BLOCK_DEPTH (1_200), and the parser's MAX_PARSE_EXPR_DEPTH (350) /
    /// MAX_PARSE_BLOCK_DEPTH (1_200) — is sized against THIS stack, which the
    /// engine controls, not against whatever stack the caller happens to run
    /// on. Before this, Browser::fetch ran evaluation on the caller's thread:
    /// on a 2 MB caller (a Rust default spawned/libtest thread) nested-paren
    /// recursion overflowed natively at ~100-110 levels while the 600 expr cap
    /// sat unreachable, SIGSEGV-aborting the process (CodeQC round 4 ERROR).
    /// Owning the thread makes all caps deterministic on any caller.
    pub const EVAL_STACK_SIZE: usize = 8 * 1024 * 1024;

    /// Create a new JS engine with interpreter
    pub fn new() -> JsEngine {
        JsEngine {
            interpreter: None,
            gc_threshold: 1000,
            max_memory: 64 * 1024 * 1024, // 64 MB
            strict_mode: true,
            sandboxed: true,
            cookies: HashMap::new(),
        }
    }

    fn ensure_interpreter(&mut self) {
        if self.interpreter.is_none() {
            let runtime = Runtime::new();
            self.interpreter = Some(Interpreter::new(runtime));
        }
    }

    /// Evaluate JavaScript code and return the result.
    ///
    /// Runs on an engine-owned worker thread with a fixed 8 MB stack
    /// (Self::EVAL_STACK_SIZE), so the depth caps fire catchably regardless of
    /// the caller's stack size. The interpreter is moved onto the worker and
    /// back; state (globals, cookies, DOM nodes) persists across calls.
    pub fn evaluate(&mut self, code: &str) -> JsResult {
        self.ensure_interpreter();
        // Take the interpreter out so it can be moved onto the worker thread.
        let mut interp = self.interpreter.take().expect("interpreter ensured above");
        let code = code.to_string();
        // CodeQC round 5 WARNING: the spawn used to `.expect(...)` — under
        // thread exhaustion that panics inside Browser::fetch, which has no
        // catch_unwind around script execution, killing the process. A spawn
        // failure is now a catchable script error. The interpreter moved into
        // the closure is lost on failure; ensure_interpreter recreates it on
        // the next evaluate (globals/cookies for this engine reset).
        let handle = match std::thread::Builder::new()
            .stack_size(Self::EVAL_STACK_SIZE)
            .spawn(move || {
                // catch_unwind turns the depth-cap panics (and any script
                // panic) into a catchable result instead of aborting. On the
                // fixed 8 MB stack the caps fire before native overflow.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    interp.evaluate_str(&code)
                }));
                let cookies = interp.runtime().cookies.clone();
                (result, cookies, interp)
            }) {
            Ok(h) => h,
            Err(e) => {
                return JsResult::Err(format!("JS evaluation worker spawn failed: {}", e));
            }
        };
        // Same reasoning for join: a worker that died outside catch_unwind
        // (e.g. a panic in the cookie snapshot) must surface as a script
        // error, not a process-killing panic in the caller.
        let (result, new_cookies, interp) = match handle.join() {
            Ok(tuple) => tuple,
            Err(_) => {
                return JsResult::Err("JS evaluation worker thread died".to_string());
            }
        };
        self.interpreter = Some(interp);
        for (k, v) in &new_cookies {
            self.cookies.insert(k.clone(), v.clone());
        }
        match result {
            Ok(s) => JsResult::Ok(s),
            Err(_) => JsResult::Err("JS evaluation panic".to_string()),
        }
    }

    /// Evaluate JavaScript in strict mode.
    ///
    /// Wraps the code in an IIFE so strict mode applies to the entire block,
    /// not just the first statement after the pragma.
    pub fn evaluate_strict(&mut self, code: &str) -> JsResult {
        let strict_code = format!("(function(){{ {code} }})()");
        self.evaluate(&strict_code)
    }

    /// Evaluate JavaScript and return as a string (convenience wrapper)
    pub fn evaluate_str(&mut self, code: &str) -> String {
        match self.evaluate(code) {
            JsResult::Ok(s) => s,
            JsResult::Err(e) => format!("Error: {}", e),
        }
    }

    /// Set a global variable in the JS context
    pub fn set_global(&mut self, name: &str, value: &str) {
        self.ensure_interpreter();
        let interp = self.interpreter.as_mut().unwrap();
        let val = if value.parse::<f64>().is_ok() {
            crate::runtime::Value::Num(value.parse().unwrap())
        } else {
            crate::runtime::Value::Str(value.to_string())
        };
        interp.runtime_mut().set_var_mut(name, val);
    }

    /// Get a global variable from the JS context
    pub fn get_global(&self, name: &str) -> Option<String> {
        if let Some(ref interp) = self.interpreter {
            if let Some(val) = interp.runtime().get_var(name) {
                return Some(val.as_str().to_string());
            }
        }
        if name == "navigator" {
            return Some(crate::navigator::get_navigator());
        }
        None
    }

    /// Run garbage collection
    pub fn gc(&mut self) {
        if let Some(ref mut interp) = self.interpreter {
            interp.runtime_mut().push_scope();
            interp.runtime_mut().pop_scope();
        }
    }

    /// Get memory usage
    pub fn memory_usage(&self) -> u64 {
        0
    }

    /// Close the engine and free resources
    pub fn close(&mut self) {
        self.interpreter = None;
        self.cookies.clear();
    }

    /// Get a cookie value by name
    pub fn get_cookie(&self, name: &str) -> Option<String> {
        self.cookies.get(name).cloned()
    }

    /// Get all cookies
    pub fn get_all_cookies(&self) -> HashMap<String, String> {
        self.cookies.clone()
    }
}

impl Drop for JsEngine {
    fn drop(&mut self) {
        self.close();
    }
}

// =============================================================================
// Page integration — extract and execute scripts from DOM
// =============================================================================

/// Extract inline <script> contents from a DOM tree
pub fn extract_scripts_from_dom(node: &crate::dom_reexport::node::DomNode) -> Vec<String> {
    let mut scripts = Vec::new();
    extract_scripts_inner(node, &mut scripts);
    scripts
}

/// Collect the src URLs of all <script src="..."> tags in document order.
/// External scripts are not evaluated by extract_scripts_from_dom (it only
/// returns inline code); callers that have an HTTP fetcher should pull these
/// and evaluate them too (see Page::execute_scripts_fetching).
pub fn extract_script_srcs_from_dom(node: &crate::dom_reexport::node::DomNode) -> Vec<String> {
    let mut srcs = Vec::new();
    let mut stack: Vec<(&crate::dom_reexport::node::DomNode, usize)> =
        vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > MAX_SCRIPT_SCAN_DEPTH {
            continue;
        }
        if let crate::dom_reexport::node::NodeType::Element { ref name, ref attributes } = n.node_type {
            if name == "script" {
                for attr in attributes {
                    if attr.name.eq_ignore_ascii_case("src") && !attr.value.is_empty() {
                        srcs.push(attr.value.clone());
                    }
                }
            }
        }
        for child in &n.children {
            stack.push((child, depth + 1));
        }
    }
    srcs
}

/// Maximum DOM depth for the script-extraction scan. This is an iterative
/// walk with an explicit stack (not recursion), so its bound is unrelated to
/// the parser's MAX_DOM_DEPTH (dom/src/lib.rs) — named distinctly so the two
/// can't be confused (CodeQC round 3 WARNING on divergent same-name caps).
const MAX_SCRIPT_SCAN_DEPTH: usize = 10_000;

fn extract_scripts_inner(node: &crate::dom_reexport::node::DomNode, scripts: &mut Vec<String>) {
    extract_scripts_iterative(node, scripts, 0);
}

fn extract_scripts_iterative(
    root: &crate::dom_reexport::node::DomNode,
    scripts: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_SCRIPT_SCAN_DEPTH {
        return;
    }
    // Use an explicit stack to avoid recursion depth issues.
    let mut stack: Vec<(&crate::dom_reexport::node::DomNode, usize)> =
        vec![(root, depth)];
    while let Some((node, cur_depth)) = stack.pop() {
        if cur_depth > MAX_SCRIPT_SCAN_DEPTH {
            continue;
        }
        if let crate::dom_reexport::node::NodeType::Element { ref name, .. } = node.node_type {
            if name == "script" {
                for child in &node.children {
                    if let crate::dom_reexport::node::NodeType::Text(text) = &child.node_type {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            scripts.push(trimmed.to_string());
                        }
                    }
                }
            }
        }
        for child in &node.children {
            stack.push((child, cur_depth + 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_new() {
        let engine = JsEngine::new();
        assert!(engine.strict_mode);
        assert!(engine.sandboxed);
    }

    #[test]
    fn test_evaluate_simple() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var x = 1 + 2; x");
        assert!(matches!(result, JsResult::Ok(_)));
    }

    #[test]
    fn test_evaluate_math() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("Math.floor(Math.random() * 100)");
        assert!(matches!(result, JsResult::Ok(_)));
    }

    #[test]
    fn test_evaluate_string() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("'hello'.toUpperCase()");
        assert!(matches!(result, JsResult::Ok(ref s) if s.contains("HELLO")));
    }

    #[test]
    fn test_evaluate_var_assignment() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var a = 10; var b = 20; a + b");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "30"));
    }

    #[test]
    fn test_evaluate_if_statement() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var x = 5; if (x > 3) { x = 100; } x");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "100"));
    }

    #[test]
    fn test_evaluate_while_loop() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var i = 0; var s = 0; while (i < 5) { s += i; i++; } s");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "10"));
    }

    #[test]
    fn test_evaluate_for_loop() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var s = 0; for (var i = 0; i < 10; i++) { s += i; } s");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "45"));
    }

    #[test]
    fn test_evaluate_function() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("function add(a, b) { return a + b; } add(3, 4)");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "7"), "Expected '7', got '{}'", match &result { JsResult::Ok(s) => s.clone(), JsResult::Err(s) => s.clone() });
    }

    #[test]
    fn test_evaluate_date_now() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("Date.now()");
        assert!(matches!(result, JsResult::Ok(ref s) if !s.is_empty()));
    }

    #[test]
    fn test_evaluate_string_methods() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("'hello world'.indexOf('world')");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "6"));
    }

    #[test]
    fn test_evaluate_math_random() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("Math.random()");
        assert!(matches!(result, JsResult::Ok(ref s) if {
            let v: f64 = s.parse().unwrap_or(-1.0);
            v >= 0.0 && v < 1.0
        }));
    }

    #[test]
    fn test_evaluate_array() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate("var a = [1, 2, 3]; a.length");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "3"));
    }

    #[test]
    fn test_set_global() {
        let mut engine = JsEngine::new();
        engine.set_global("x", "42");
        let result = engine.evaluate("x");
        assert!(matches!(result, JsResult::Ok(ref s) if s == "42"));
    }

    #[test]
    fn test_evaluate_str() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("1 + 2 + 3");
        assert_eq!(result, "6");
    }

    #[test]
    fn test_evaluate_nested_if() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str(r#"
            var result = 0;
            if (1 > 0) {
                result = 1;
            } else {
                result = 2;
            }
            result
        "#);
        assert_eq!(result, "1");
    }

    #[test]
    fn test_evaluate_string_concat() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("'Hello, ' + 'World!'");
        assert_eq!(result, "Hello, World!");
    }

    #[test]
    fn test_evaluate_char_at() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("'hello'.charAt(0)");
        assert_eq!(result, "h");
    }

    #[test]
    fn test_evaluate_substring() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("'hello world'.substring(6)");
        assert_eq!(result, "world");
    }

    #[test]
    fn test_evaluate_boolean_ops() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("true && false || true");
        assert_eq!(result, "true");
    }

    #[test]
    fn test_evaluate_comparison() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("5 > 3 && 10 < 20");
        assert_eq!(result, "true");
    }

    #[test]
    fn test_evaluate_typeof() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("typeof 42");
        assert_eq!(result, "number");
    }

    #[test]
    fn test_evaluate_math_functions() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("Math.abs(-5)");
        assert_eq!(result, "5");

        let result = engine.evaluate_str("Math.ceil(3.2)");
        assert_eq!(result, "4");

        let result = engine.evaluate_str("Math.sqrt(16)");
        assert_eq!(result, "4");

        let result = engine.evaluate_str("Math.pow(2, 10)");
        assert_eq!(result, "1024");
    }

    #[test]
    fn test_evaluate_date_functions() {
        let mut engine = JsEngine::new();
        let result = engine.evaluate_str("Date.now() > 0");
        assert_eq!(result, "true");
    }

    #[test]
    fn test_debug_values() {
        let mut engine = JsEngine::new();
        
        // Simple cases first
        let r7 = engine.evaluate_str("10 + 20");
        assert_eq!(r7, "30", "10+20 failed: got '{}'", r7);
        
        let r8 = engine.evaluate_str("var x = 5; x");
        assert_eq!(r8, "5", "var x=5; x failed: got '{}'", r8);
        
        // Math method via member expression
        let r4 = engine.evaluate_str("Math.abs(-5)");
        assert_eq!(r4, "5", "Math.abs(-5) failed: got '{}'", r4);
        
        // Now test literal member calls - these are the real issue
        let r1 = engine.evaluate_str("'hello'.charAt(0)");
        assert_eq!(r1, "h", "charAt(0) failed: got '{}'", r1);
        
        let r2 = engine.evaluate_str("'hello'.toUpperCase()");
        assert_eq!(r2, "HELLO", "toUpperCase() failed: got '{}'", r2);
        
        let r5 = engine.evaluate_str("'hello world'.indexOf('world')");
        assert_eq!(r5, "6", "indexOf('world') failed: got '{}'", r5);
        
        let r6 = engine.evaluate_str("'hello world'.substring(6)");
        assert_eq!(r6, "world", "substring(6) failed: got '{}'", r6);
        
        let r3 = engine.evaluate_str("Date.now()");
        assert!(!r3.is_empty(), "Date.now() was empty, got: '{}'", r3);
        
        // Debug: test document
        let r_doc = engine.evaluate_str("typeof document");
        assert!(r_doc == "object", "typeof document should be 'object', got '{}'", r_doc);
        
        // Debug: test document.createElement
        let r_ce = engine.evaluate_str("typeof document.createElement");
        assert!(r_ce == "function", "typeof document.createElement should be 'function', got '{}'", r_ce);
        
        // Debug: actually call document.createElement
        let r5 = engine.evaluate_str("document.createElement('div')");
        assert!(!r5.is_empty(), "document.createElement('div') should return an element, got '{}'", r5);
        
        // Debug: try with assignment
        let r6 = engine.evaluate_str("var el = document.createElement('div'); typeof el");
        assert_eq!(r6, "object", "typeof el should be 'object', got '{}'", r6);
    }

    // =======================================================================
    // Feature 1: try/catch/finally
    // =======================================================================

    #[test]
    fn test_try_catch_basic() {
        let mut engine = JsEngine::new();
        // Try succeeds — returns try body result
        let r = engine.evaluate_str("try { var x = 1; x } catch(e) { -1 }");
        assert_eq!(r, "1", "try with no error should return try body: got '{}'", r);
    }

    #[test]
    fn test_try_catch_with_error() {
        let mut engine = JsEngine::new();
        // Try fails — returns catch body result. The throw is a runaway loop
        // (loop-limit panic): div-by-zero is IEEE ±Infinity now (no panic),
        // and undefined property access is lenient, so neither throws.
        let r = engine.evaluate_str("try { while(true){} } catch(e) { -1 }");
        assert_eq!(r, "-1", "try with a thrown error should catch: got '{}'", r);
    }

    #[test]
    fn debug_try_catch() {
        let mut engine = JsEngine::new();
        // Test 1: a thrown error (runaway loop → loop-limit panic) is caught
        let r1 = engine.evaluate_str("try { while(true){} } catch(e) { 'caught' }");
        assert!(r1.contains("caught"), "thrown error should catch: got '{}'", r1);
        
        // Test 2: typeof a (should be 'object' since Value::Nil maps to 'object')
        let r2 = engine.evaluate_str("typeof a");
        assert!(r2.contains("object"), "typeof undefined should be 'object'");
        
        // Test 3: a bare thrown error propagates as an engine Error
        let r3 = engine.evaluate_str("while(true){}");
        assert!(r3.contains("Error") || r3.contains("panic"), "a thrown error should surface as Error: got '{}'", r3);
        
        // Test 4: a thrown error in try-catch is caught
        let code4 = "try { while(true){} } catch(e) { 'caught' }";
        let r4 = engine.evaluate_str(code4);
        assert!(r4.contains("caught"), "try with a thrown error should catch: got '{}'", r4);
        
        // Test 5: a thrown error after a var binding is still caught
        let code5 = "try { var x = 1; while(true){} } catch(e) { 'caught' }";
        let r5 = engine.evaluate_str(code5);
        assert!(r5.contains("caught"), "try with a thrown error should catch: got '{}'", r5);
        
        // Test 6: JSON.parse
        let json = engine.evaluate_str("JSON.parse('{\\\"a\\\":1}')");
        println!("JSON.parse result: {}", json);
        assert!(json.contains("a") || json.contains("Object"), "JSON.parse should return object-like");
    }

    #[test]
    fn test_try_catch_catches_runtime_error() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("try { while(true){} } catch(e) { 'caught' }");
        assert_eq!(r, "caught", "should catch a thrown error: got '{}'", r);
    }

    #[test]
    fn test_try_catch_with_catch_var() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("try { while(true){} } catch(e) { 'got: ' + e }");
        assert!(r.contains("got:"), "catch var should bind error: got '{}'", r);
    }

    #[test]
    fn test_try_finally_executes() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("try { var x = 1; x } finally { var y = 2; y }");
        assert_eq!(r, "2", "finally should always execute: got '{}'", r);
    }

    #[test]
    fn test_try_catch_finally() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("try { var x = 1; x } catch(e) { -1 } finally { var z = 3; z }");
        assert_eq!(r, "3", "try-catch-finally with success should return finally: got '{}'", r);
    }

    #[test]
    fn test_try_catch_finally_error() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("try { var x = a.b.c; x } catch(e) { 'caught' } finally { var z = 3; z }");
        assert_eq!(r, "3", "try-catch-finally with error should return finally: got '{}'", r);
    }

    // =======================================================================
    // Feature 2: Assignment by index
    // =======================================================================

    #[test]
    fn test_array_index_assign() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var arr = []; arr[0] = 10; arr[1] = 20; arr[0] + arr[1]");
        assert_eq!(r, "30", "array index assignment: got '{}'", r);
    }

    #[test]
    fn test_object_prop_assign() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var obj = {}; obj['key'] = 'value'; obj['key']");
        assert_eq!(r, "value", "object property assignment: got '{}'", r);
    }

    #[test]
    fn test_nested_index_assign() {
        let mut engine = JsEngine::new();
        // Step by step
        engine.evaluate_str("var arr = []");
        let r1 = engine.evaluate_str("arr[0] = []");
        eprintln!("STEP1 arr[0]=[]: '{}'", r1);
        let r2 = engine.evaluate_str("arr[0][0] = 42");
        eprintln!("STEP2 arr[0][0]=42: '{}'", r2);
        let r3 = engine.evaluate_str("arr[0][0]");
        eprintln!("STEP3 arr[0][0]: '{}'", r3);
        // Also try without re-eval
        let mut engine2 = JsEngine::new();
        let full = engine2.evaluate_str("var arr = []; arr[0] = []; arr[0][0] = 42; arr[0][0]");
        eprintln!("FULL: '{}'", full);
    }

    #[test]
    fn test_index_assign_expression() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var arr = []; arr[1+1] = 99; arr[2]");
        assert_eq!(r, "99", "index with expression: got '{}'", r);
    }

    // =======================================================================
    // Feature 3: DOM methods
    // =======================================================================

    #[test]
    fn test_document_create_element() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var el = document.createElement('div'); el");
        assert!(!r.is_empty(), "createElement should return an element: got '{}'", r);
    }

    #[test]
    fn test_document_create_text_node() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var tn = document.createTextNode('hello'); tn");
        assert!(!r.is_empty(), "createTextNode should return a text node: got '{}'", r);
    }

    #[test]
    fn test_dom_innerhtml_setter() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}",
            "var el = document.createElement('div');",
            "el.innerHTML = '<p>hello</p><span>world</span>');",
            "el.innerHTML");
        let r = engine.evaluate_str(&code);
        assert!(r.contains("hello"), "innerHTML setter should work: got '{}'", r);
        assert!(r.contains("world"), "innerHTML setter should work: got '{}'", r);
    }

    #[test]
    fn test_dom_textcontent_setter() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}",
            "var el = document.createElement('div');",
            "el.textContent = 'hello world';",
            "el.textContent");
        let r = engine.evaluate_str(&code);
        assert_eq!(r, "hello world", "textContent getter/setter: got '{}'", r);
    }

    #[test]
    fn test_dom_append_child() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}{}",
            "var el = document.createElement('div');",
            "var child = document.createElement('span');",
            "el.appendChild(child);",
            "child.innerHTML");
        let r = engine.evaluate_str(&code);
        assert!(!r.is_empty(), "appendChild should work: got '{}'", r);
    }

    #[test]
    fn test_dom_set_attribute() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}",
            "var el = document.createElement('div');",
            "el.setAttribute('id', 'mydiv');",
            "el.getAttribute('id')");
        let r = engine.evaluate_str(&code);
        assert_eq!(r, "mydiv", "setAttribute/getAttribute: got '{}'", r);
    }

    #[test]
    fn test_dom_query_selector() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}",
            "document.createElement('div');",
            "document.createElement('span');",
            "document.querySelector('span')");
        let r = engine.evaluate_str(&code);
        assert!(!r.is_empty(), "querySelector should find elements: got '{}'", r);
    }

    #[test]
    fn test_dom_get_element_by_id() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}{}",
            "var el = document.createElement('div');",
            "el.setAttribute('id', 'myid');",
            "var found = document.getElementById('myid');",
            "found !== null");
        let r = engine.evaluate_str(&code);
        assert_eq!(r, "true", "getElementById should find: got '{}'", r);
    }

    #[test]
    fn test_dom_innerhtml_parses_elements() {
        let mut engine = JsEngine::new();
        // Test innerHTML parsing and attribute access
        let code = "var el = document.createElement('div');\nel.innerHTML = '<a href=\"http://example.com\">link</a>';\nel.getElementsByTagName('a')[0].getAttribute('href')";
        let result = engine.evaluate_str(code);
        assert!(result.contains("example.com"), "innerHTML should parse elements: got '{}'", result);
        // Test tagName
        let code2 = "var el = document.createElement('div');\nel.innerHTML = '<a href=\"http://example.com\">link</a>';\nel.getElementsByTagName('a')[0].tagName";
        let result2 = engine.evaluate_str(code2);
        assert_eq!(result2, "A", "tagName should return uppercase tag name");
        // Test children
        let code3 = "var el = document.createElement('div');\nel.innerHTML = '<p>hello</p>';\nel.children.length";
        let result3 = engine.evaluate_str(code3);
        assert!(result3.contains("1"), "children.length should be 1: got '{}'", result3);
    }

    // =======================================================================
    // Feature 4: setTimeout
    // =======================================================================

    #[test]
    fn test_set_timeout_basic() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("setTimeout('var x = 42;', 1000); x");
        assert_eq!(r, "42", "setTimeout should schedule callback: got '{}'", r);
    }

    #[test]
    fn test_clear_timeout() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var id = setTimeout('var x = 42;', 1000); clearTimeout(id); x");
        assert_eq!(r, "undefined", "clearTimeout should cancel: got '{}'", r);
    }

    #[test]
    fn test_set_timeout_expression() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("setTimeout('var result = 2 + 3;', 0); result");
        assert_eq!(r, "5", "setTimeout with expression: got '{}'", r);
    }

    // =======================================================================
    // Integration: challenge page patterns
    // =======================================================================

    #[test]
    fn test_challenge_pattern_try_catch() {
        let mut engine = JsEngine::new();
        let code = r#"var result = '';
try {
  result = JSON.parse('{"a":1}');
} catch(e) {
  result = 'error';
}
typeof result"#;
        println!("challenge code:\n{}", code);
        let r = engine.evaluate_str(code);
        println!("challenge pattern result: {}", r);
        assert_eq!(r, "object", "challenge pattern try/JSON.parse: got '{}'", r);
    }

    #[test]
    fn test_challenge_pattern_array_manipulation() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}{}",
            "var arr = [1, 2, 3];",
            "arr[3] = 4;",
            "arr[10] = 11;",
            "arr.length");
        let r = engine.evaluate_str(&code);
        assert_eq!(r, "11", "sparse array length: got '{}'", r);
    }

    #[test]
    fn test_challenge_pattern_dom_creation() {
        let mut engine = JsEngine::new();
        let code = format!("{}{}{}{}",
            "var div = document.createElement('div');",
            "div.setAttribute('class', 'container');",
            "div.innerHTML = '<span>test</span>';",
            "div.getAttribute('class') + '|' + div.innerHTML");
        let r = engine.evaluate_str(&code);
        assert!(r.contains("container"), "DOM class attribute: got '{}'", r);
    }

    // =======================================================================
    // Real-site regressions (amazon.com / reddit.com script patterns)
    // =======================================================================

    #[test]
    fn test_short_circuit_and_with_undefined_rhs() {
        // Amazon's inline script pattern: `window.ue && ue.tag`. window.ue
        // is undefined (falsy), so ue.tag must never be evaluated. Before
        // the short-circuit fix, && evaluated both sides eagerly and the
        // Nil PropAccess panicked with "Cannot read property 'tag' of
        // undefined", which catch_unwind turned into a swallowed error that
        // stopped all script execution for the page.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var ue; window.ue && ue.tag; 'survived'");
        assert_eq!(r, "survived", "&& short-circuit: got '{}'", r);
    }

    #[test]
    fn test_short_circuit_or_with_undefined_rhs() {
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var x = 5; x || nonexistent.deep; x");
        assert_eq!(r, "5", "|| short-circuit: got '{}'", r);
    }

    #[test]
    fn test_full_injection_script_does_not_panic() {
        // The fingerprint injection is prepended to EVERY inline script on
        // every page. The old webdriver bypass referenced
        // Object.getOwnPropertyDescriptor before Object was a global, so it
        // panicked on every page: "Cannot read property
        // 'getOwnPropertyDescriptor' of undefined".
        let mut engine = JsEngine::new();
        let injection = crate::navigator::full_injection_script("chrome_120");
        let r = engine.evaluate(&injection);
        match &r {
            JsResult::Ok(_) => {}
            JsResult::Err(e) => panic!("injection panicked: {}", e),
        }

        // Both webdriver probe paths report a clean Chrome.
        let wd = engine.evaluate_str("navigator.webdriver");
        assert_eq!(wd, "false", "navigator.webdriver: got '{}'", wd);
        let desc = engine.evaluate_str(
            "Object.getOwnPropertyDescriptor(navigator, 'webdriver').value");
        assert_eq!(desc, "false", "webdriver descriptor value: got '{}'", desc);
    }

    #[test]
    fn test_window_globals_read_as_undefined() {
        // window.ue on a fresh engine reads as undefined (falsy), not a
        // panic — page scripts probe optional window properties constantly.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("typeof window.ue");
        assert_eq!(r, "object", "window.ue typeof: got '{}'", r);
        let r2 = engine.evaluate_str("window.ue == undefined || window.ue === null");
        assert_eq!(r2, "true", "window.ue undefined check: got '{}'", r2);
    }

    // =======================================================================
    // CodeQC round 3 regressions (t_cb54a0c0)
    // =======================================================================

    #[test]
    fn test_ternary_in_object_literal_does_not_freeze() {
        // CodeQC ERROR 1 (the Amazon parser freeze): `var o = {a:true?1:2};
        // o.a` used to spin parse_primary until the 100K runaway guard fired
        // because the `?` stopped every grammar level without advancing, and
        // execute_scripts broke on the first Err — every script after the
        // freezing one never ran.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var o = {a:true?1:2}; o.a");
        assert_eq!(r, "1", "ternary in object literal: got '{}'", r);
        let r2 = engine.evaluate_str("var o = {a:false?1:2}; o.a");
        assert_eq!(r2, "2", "ternary false branch: got '{}'", r2);
        // A bare ternary in expression position works too.
        let r3 = engine.evaluate_str("true ? 'yes' : 'no'");
        assert_eq!(r3, "yes", "bare ternary: got '{}'", r3);
    }

    #[test]
    fn test_object_literal_unparseable_token_does_not_spin() {
        // Progress-guard half of ERROR 1: tokens the grammar stops at without
        // advancing (`&`, `~`, `^`, stray `?`) must not freeze the loop even
        // where ternary parsing does not apply.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var o = {a & b: 1}; o.a");
        assert!(r == "undefined" || r == "1" || !r.starts_with("Error"),
            "object literal with stray token: got '{}'", r);
        let r2 = engine.evaluate_str("var o = {x: 1 ~ 2}; o.x");
        assert!(!r2.starts_with("Error: JS evaluation panic"),
            "tilde in object value spun the parser: got '{}'", r2);
    }

    #[test]
    fn test_function_expression_keeps_body() {
        // CodeQC WARNING: function expressions in expression position used to
        // parse to a bodyless synthetic Call, so `f()` returned undefined and
        // object values like `{ randomUUID: function() {...} }` were Nil.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var f = function(a) { return a * 2; }; f(21)");
        assert_eq!(r, "42", "function expression call: got '{}'", r);
        let r2 = engine.evaluate_str("var o = {u: function() { return \"uuid\"; }}; o.u()");
        assert_eq!(r2, "uuid", "function expression as object value: got '{}'", r2);
        // IIFE form: (function() { return 7; })()
        let r3 = engine.evaluate_str("(function() { return 7; })()");
        assert_eq!(r3, "7", "IIFE function expression: got '{}'", r3);
    }

    #[test]
    fn test_expr_depth_is_per_nesting_not_lifetime_total() {
        // CodeQC ERROR 4: expr_depth was only ever incremented, so a
        // long-lived Interpreter (JsEngine lives per Page; execute_scripts
        // pushes every inline script plus the injection through the same
        // engine) exceeded the 100K budget on cumulative evaluations —
        // Amazon's 738 KB page with dozens of scripts died with "JS
        // expression depth exceeded" and the rest of its scripts were
        // silently dropped. 150 evaluations × 800 expressions = 120K total,
        // far over the old budget, must all succeed on one engine.
        let mut engine = JsEngine::new();
        let script: String = (0..800)
            .map(|i| format!("v{} = {};", i, i))
            .collect::<Vec<_>>()
            .join(" ");
        for round in 0..150 {
            let r = engine.evaluate(&script);
            match r {
                JsResult::Ok(_) => {}
                JsResult::Err(e) => panic!("round {} failed: {} (expr_depth leak regressed)", round, e),
            }
        }
    }

    #[test]
    fn test_empty_window_global_is_truthy() {
        // CodeQC WARNING: the empty `window` Object was falsy pre-injection,
        // so `if (window)` took the false branch. Real JS objects are always
        // truthy, empty ones included.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var w = window ? \"truthy\" : \"falsy\"; w");
        assert_eq!(r, "truthy", "empty window truthiness: got '{}'", r);
        let r2 = engine.evaluate_str("var e = {}; e ? \"truthy\" : \"falsy\"");
        assert_eq!(r2, "truthy", "empty object truthiness: got '{}'", r2);
    }

    // =======================================================================
    // CodeQC round 3 regressions (t_4235c7f9): reachable depth caps,
    // once-only arg evaluation, working break/continue
    // =======================================================================

    #[test]
    fn test_paren_nesting_guard_fires_catchably() {
        // CodeQC round 3 ERROR: max_expr_depth=2_000 was unreachable — paren
        // nesting overflowed the native stack at ~295 levels on an 8MB thread
        // (measured, cargo debug), SIGSEGV-aborting the whole process with no
        // catchable panic. The parser now caps expression nesting at
        // MAX_PARSE_EXPR_DEPTH (220, under the ~295 debug death point) and the
        // stack budget (30KB/paren) fires at ~239 — both catchable:
        // just under the cap evaluates, just over panics catchably, and the
        // engine stays usable after.
        let cap = crate::parser::MAX_PARSE_EXPR_DEPTH as usize;
        let h = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut engine = JsEngine::new();
                // Under both the parser cap (220) and the stack budget
                // (30KB/paren, fires at ~239): cap - 50 = 170 * 30KB = 5.2MB,
                // comfortably under both, so it evaluates.
                let under = format!("{}1{}", "(".repeat(cap - 50), ")".repeat(cap - 50));
                match engine.evaluate(&under) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("paren nesting under cap failed: {}", e),
                }
                let over = format!("{}1{}", "(".repeat(cap + 50), ")".repeat(cap + 50));
                match engine.evaluate(&over) {
                    JsResult::Ok(s) => panic!("over-cap parens should have errored, got Ok({})", s),
                    JsResult::Err(_) => {}
                }
                // Engine survived the caught panic: still evaluates.
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 8MB probe thread");
        h.join().expect("8MB probe thread died — native stack overflow, cap unreachable");
    }

    #[test]
    fn test_addition_chain_expr_cap_fires_catchably() {
        // Eval-side cap: `1+1+1+...` parses iteratively (parse_addition loops)
        // but evaluates recursively (~10 KB/level measured); native overflow
        // hit at ~805 levels on 8MB while the old 2_000 cap never fired.
        // MAX_EXPR_DEPTH = 600 panics catchably with ~25% margin.
        let cap = crate::interpreter::MAX_EXPR_DEPTH as usize;
        let chain = |n: usize| format!("1{}", "+1".repeat(n - 1));
        let h = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut engine = JsEngine::new();
                let under = chain(cap - 10);
                match engine.evaluate(&under) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("chain under cap failed: {}", e),
                }
                let over = chain(cap + 20);
                match engine.evaluate(&over) {
                    JsResult::Ok(s) => panic!("over-cap chain should have errored, got Ok({})", s),
                    JsResult::Err(_) => {}
                }
                assert_eq!(engine.evaluate_str("2 + 3"), "5");
            })
            .expect("spawn 8MB probe thread");
        h.join().expect("8MB probe thread died — native stack overflow, cap unreachable");
    }

    #[test]
    fn test_block_nesting_guard_fires_catchably() {
        // Parser block recursion had no cap at all: `{{{...}}}` overflowed
        // natively at ~1_700 levels on 8MB (measured). MAX_PARSE_BLOCK_DEPTH
        // = 1_200 fires catchably with ~30% margin.
        let cap = crate::parser::MAX_PARSE_BLOCK_DEPTH as usize;
        let h = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut engine = JsEngine::new();
                let under = format!("{}1{}", "{".repeat(cap - 10), "}".repeat(cap - 10));
                match engine.evaluate(&under) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("blocks under cap failed: {}", e),
                }
                let over = format!("{}1{}", "{".repeat(cap + 50), "}".repeat(cap + 50));
                match engine.evaluate(&over) {
                    JsResult::Ok(s) => panic!("over-cap blocks should have errored, got Ok({})", s),
                    JsResult::Err(_) => {}
                }
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 8MB probe thread");
        h.join().expect("8MB probe thread died — native stack overflow, cap unreachable");
    }

    #[test]
    fn test_call_cap_fires_catchably_on_2mb_stack() {
        // max_call_depth is sized for the smallest stack production sees: a
        // Rust default (spawned/libtest) thread is 2 MB, where infinite
        // recursion overflowed natively at ~64 frames (~32 KB per JS call
        // level, measured) while the old 250 cap was unreachable there. 50
        // fires catchably on any stack >= 2 MB.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                assert_eq!(
                    engine.evaluate_str("function r(n){ if(n<=0) return 0; return r(n-1)+1; } r(45)"),
                    "45", "r(45) should succeed under the call cap");
                match engine.evaluate("function r(n){ return r(n+1); } r(0)") {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("infinite recursion should have errored, got Ok({})", s),
                }
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 2MB probe thread");
        h.join().expect("2MB probe thread died — native stack overflow, cap unreachable");
    }

    #[test]
    fn test_declared_func_call_evaluates_args_once() {
        // CodeQC round 3 WARNING: `f(i++)` evaluated i++ twice for declared
        // functions — eval_call evaluated args at the top, then the
        // Value::Func arm re-evaluated them (shadowing the vec), so i ended
        // at 2. The closure form was already correct; the two callable forms
        // had inconsistent side-effect semantics.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var i = 0; function f(x){ return x; } f(i++); i");
        assert_eq!(r, "1", "declared func double-evaluated args: got '{}'", r);
        let mut engine2 = JsEngine::new();
        let r2 = engine2.evaluate_str("var i = 0; var f = function(x){ return x; }; f(i++); i");
        assert_eq!(r2, "1", "closure form double-evaluated args: got '{}'", r2);
        // A function taking two args still receives both, once each.
        let mut engine3 = JsEngine::new();
        let r3 = engine3.evaluate_str("var i = 0; function g(a,b){ return a+b; } g(i++, i++); i");
        assert_eq!(r3, "2", "two side-effecting args: i should be 2, got '{}'", r3);
    }

    #[test]
    fn test_break_and_continue_work() {
        // CodeQC round 3 STYLE: Stmt::Break/Continue were no-ops, so
        // `while(true){break;}` spun to the 100K loop-limit panic. They now
        // set a signal the innermost enclosing loop consumes.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var s = 0; while (true) { s += 1; if (s >= 4) break; } s");
        assert_eq!(r, "4", "while+break: got '{}'", r);
        let r2 = engine.evaluate_str("var s = 0; for (var i = 0; i < 5; i++) { if (i == 2) continue; s += i; } s");
        assert_eq!(r2, "8", "for+continue: got '{}'", r2);
        // Inner break only exits the inner loop.
        let r3 = engine.evaluate_str(
            "var n = 0; for (var i = 0; i < 3; i++) { for (var j = 0; j < 3; j++) { if (j == 1) break; n += 1; } } n");
        assert_eq!(r3, "3", "nested break: got '{}'", r3);
    }

    #[test]
    fn test_empty_array_shift_slice_splice_do_not_panic() {
        // CodeQC round 3 STYLE: [].shift() panicked on remove(0), and
        // slice/splice panicked on out-of-range indices — catchable, but a
        // page script doing basic array ops got a swallowed script error.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str("var a = []; a.shift(); 'ok'");
        assert_eq!(r, "ok", "empty shift: got '{}'", r);
        let r2 = engine.evaluate_str("[1,2,3].slice(5, 1); 'ok'");
        assert_eq!(r2, "ok", "reversed slice range: got '{}'", r2);
        let r3 = engine.evaluate_str("[1,2,3].splice(10); 'ok'");
        assert_eq!(r3, "ok", "out-of-range splice: got '{}'", r3);
        let r4 = engine.evaluate_str("var b = []; b.splice(); 'ok'");
        assert_eq!(r4, "ok", "no-arg splice: got '{}'", r4);
        // Normal behavior is unchanged.
        assert_eq!(engine.evaluate_str("[1,2,3].shift()"), "1");
        assert_eq!(engine.evaluate_str("[1,2,3].slice(1)"), "[2.0, 3.0]");
        assert_eq!(engine.evaluate_str("var a = [1,2,3]; a.push(4); a.length"), "4");
        assert_eq!(engine.evaluate_str("var b = [3,1,2]; b.sort(); b[0]"), "1");
    }

    // =======================================================================
    // CodeQC round 4 regressions (t_1150a90f): engine owns its eval thread,
    // so depth caps are deterministic regardless of the caller's stack size.
    // =======================================================================

    /// Run the nested-paren depth probe on a caller thread of the given stack
    /// size. The engine spawns its own 8 MB worker (JsEngine::EVAL_STACK_SIZE)
    /// internally, so the result must be identical on a 2 MB and an 8 MB
    /// caller — that independence is the whole point of Option A.
    fn paren_depth_probe(caller_stack: usize) {
        let cap = crate::parser::MAX_PARSE_EXPR_DEPTH as usize;
        let h = std::thread::Builder::new()
            .stack_size(caller_stack)
            .spawn(move || {
                let mut engine = JsEngine::new();
                // Under the parser cap (220) AND the stack budget (30KB/paren,
                // budget fires at ~239): cap - 50 = 170 * 30KB = 5.2MB. Pure
                // paren nesting SIGABRTs natively at ~295 levels in debug, so
                // 170 sits comfortably under both guards and evaluates.
                let under = format!("{}1{}", "(".repeat(cap - 50), ")".repeat(cap - 50));
                match engine.evaluate(&under) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!(
                        "parens under parser cap ({}) failed on {} KB caller: {}",
                        cap, caller_stack / 1024, e),
                }
                // Over the parser cap: the parser panics catchably (caught by
                // catch_unwind on the worker), surfacing as JsResult::Err —
                // NOT a SIGABRT from native stack overflow.
                let over = format!("{}1{}", "(".repeat(cap + 60), ")".repeat(cap + 60));
                match engine.evaluate(&over) {
                    JsResult::Ok(s) => panic!(
                        "over-cap parens ({}) should have errored on {} KB caller, got Ok({})",
                        cap + 60, caller_stack / 1024, s),
                    JsResult::Err(_) => {}
                }
                // Engine survived the caught panic: still evaluates.
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn caller thread");
        h.join().expect("caller thread died — engine worker stack overflowed");
    }

    #[test]
    fn test_expr_depth_deterministic_on_2mb_caller() {
        // CodeQC round 4 ERROR: Browser::fetch ran JS evaluation on the
        // caller's thread. On a 2 MB caller (a Rust default spawned/libtest
        // stack) nested parens overflowed natively at ~100-110 levels while
        // MAX_EXPR_DEPTH=600 sat unreachable — SIGSEGV-aborting the process,
        // uncatchable, no message. The engine now owns an 8 MB worker thread,
        // so the parser's 220 cap fires catchably on a 2 MB caller exactly as
        // on an 8 MB one. This is the configuration that was broken.
        paren_depth_probe(2 * 1024 * 1024);
    }

    #[test]
    fn test_expr_depth_deterministic_on_8mb_caller() {
        // Same probe from an 8 MB caller. The engine owns its own 8 MB worker
        // either way, so results are identical to the 2 MB case — the caller's
        // stack size no longer matters (Option A). 8MB passing is what had been
        // hiding the 2MB failure, so this test pins the invariant explicitly.
        paren_depth_probe(8 * 1024 * 1024);
    }

    #[test]
    fn test_call_and_expr_caps_deterministic_on_2mb_caller() {
        // The call cap and the eval-side expr cap (addition chain) must also
        // fire catchably on a 2 MB caller, since the engine runs them on its
        // own 8 MB worker. Previously the call cap was verified on 2MB but the
        // expr cap was left sized for 8MB while running on the caller's stack.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                // Call cap: deep recursion fires catchably, shallow succeeds.
                assert_eq!(
                    engine.evaluate_str("function r(n){ if(n<=0) return 0; return r(n-1)+1; } r(45)"),
                    "45", "r(45) should succeed under the call cap on a 2MB caller");
                match engine.evaluate("function r(n){ return r(n+1); } r(0)") {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("infinite recursion should have errored, got Ok({})", s),
                }
                // Eval-side expr cap: addition chain over MAX_EXPR_DEPTH.
                let cap = crate::interpreter::MAX_EXPR_DEPTH as usize;
                let chain = |n: usize| format!("1{}", "+1".repeat(n - 1));
                match engine.evaluate(&chain(cap - 10)) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("chain under cap failed on 2MB caller: {}", e),
                }
                match engine.evaluate(&chain(cap + 20)) {
                    JsResult::Ok(s) => panic!("over-cap chain should have errored, got Ok({})", s),
                    JsResult::Err(_) => {}
                }
                assert_eq!(engine.evaluate_str("2 + 3"), "5");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — engine worker stack overflowed");
    }

    // =======================================================================
    // CodeQC round 5 regressions (t_78964318): the single stack budget makes
    // composed families catchable. Testing families individually is what let
    // the composition failure through four rounds — test the COMBINATION.
    // =======================================================================

    #[test]
    fn test_composed_chain_and_block_fires_catchably_not_sigabrt() {
        // CodeQC round 5 ERROR B, CTO's exact repro ladder on the engine's
        // 8MB worker (measured 2026-12-29, js/tests/stack_probe.rs):
        //   chain=800  block=1200: STACK OVERFLOW SIGABRT (process died)
        //   chain=900  block=1200: STACK OVERFLOW SIGABRT
        //   chain=1000 block=1600: SIGABRT (parser cap 1200 fired late)
        // Per-family caps were each satisfied; the stack usage ADDED across
        // families. The single budget (7MB, measured per-level costs) must
        // turn every rung into a catchable Err. Run on a 2MB caller: the
        // engine owns its worker, so the result is caller-independent.
        let make = |chain: usize, blocks: usize| {
            format!(
                "{}{}{}",
                "{".repeat(blocks),
                format!("1{}", "+1".repeat(chain.saturating_sub(1))),
                "}".repeat(blocks)
            )
        };
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let mut engine = JsEngine::new();
                for &(chain, blocks) in &[(800usize, 1200usize), (900, 1200), (1000, 1600), (400, 1200)] {
                    match engine.evaluate(&make(chain, blocks)) {
                        JsResult::Err(_) => {}
                        JsResult::Ok(s) => panic!(
                            "chain={} block={} should have errored via the stack budget, got Ok({})",
                            chain, blocks, s
                        ),
                    }
                }
                // CodeQC's composed shape: 50 calls, 24 nested blocks per
                // frame, 300-term chain — ~9.5MB of native stack across three
                // families at once.
                let mut code = String::from("function r(n){ if(n<=0) return 0; ");
                for _ in 0..24 { code.push('{'); }
                code.push_str(&format!("return {} + r(n-1);", "1+1".repeat(150)));
                for _ in 0..24 { code.push('}'); }
                code.push_str("} r(49);");
                match engine.evaluate(&code) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("K=50 B=24 C=300 shape should have errored, got Ok({})", s),
                }
                // Engine survived every caught budget panic: still evaluates.
                assert_eq!(engine.evaluate_str("2 + 3"), "5");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — engine worker stack overflowed despite the budget");
    }

    #[test]
    fn test_parser_block_paren_composition_fires_catchably() {
        // Parser-phase composition (measured, parse-only probe): 1_100 nested
        // blocks + 380 parens kills the parser natively (~11MB of parser stack:
        // blocks ~1.2KB/level + parens ~28KB/level in debug) while both parser
        // caps (1_200 / 220) are individually satisfied for the block count.
        // The blocks eat ~1.35MB of the 7MB budget, so the paren share fires
        // catchably at ~(7MB - 1.35MB) / 30KB ≈ 188 parens — before the cap
        // (220) and before the ~295-level native death.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                let code = format!(
                    "{}{}1{}{}",
                    "{".repeat(1100),
                    "(".repeat(380),
                    ")".repeat(380),
                    "}".repeat(1100)
                );
                match engine.evaluate(&code) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("1100 blocks + 380 parens should have errored, got Ok({})", s),
                }
                // The same shape one paren lighter still errors via the
                // budget (1100*1.2KB + 300*30KB = 10.3MB > 7MB).
                let code2 = format!(
                    "{}{}1{}{}",
                    "{".repeat(1100),
                    "(".repeat(300),
                    ")".repeat(300),
                    "}".repeat(1100)
                );
                match engine.evaluate(&code2) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("1100 blocks + 300 parens should have errored, got Ok({})", s),
                }
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — parser stack overflowed natively");
    }

    #[test]
    fn test_budget_under_shapes_still_evaluate() {
        // The budget must not break ordinary composed-but-small code: a
        // function with nested blocks, a chain, a call and parens together,
        // well under 7MB.
        let mut engine = JsEngine::new();
        let r = engine.evaluate_str(
            "function f(a){ { { var x = a + 1; return (x * 2) + 1; } } } f(5)",
        );
        assert_eq!(r, "13", "small composed shape: got '{}'", r);
        let r2 = engine.evaluate_str(
            "var s = 0; for (var i = 0; i < 10; i++) { { s += i; } } s",
        );
        assert_eq!(r2, "45", "loop+block composition: got '{}'", r2);
    }

    // ============================================================
    // CodeQC round 6 ERROR B — the two recursive families that escaped
    // the round-5 budget entirely.
    // ============================================================

    /// Resolve a crate source file at compile time via include_str! (relative
    /// to engine.rs, i.e. js/src/). Works under cargo and bazel alike — the
    /// .rs files are declared compile inputs, so no runtime path resolution or
    /// runfiles lookup is needed.
    const INTERP_SRC: &str = include_str!("interpreter.rs");
    const RUNTIME_SRC: &str = include_str!("runtime.rs");
    const PARSER_SRC: &str = include_str!("parser.rs");
    // CodeQC round 7 WARNING: the audit sweep only covered the three files
    // above. engine.rs, lexer.rs, ast.rs, navigator.rs and the dom re-export
    // shim are in the js crate's recursion surface too — sweep them all.
    const ENGINE_SRC: &str = include_str!("engine.rs");
    const LEXER_SRC: &str = include_str!("lexer.rs");
    const AST_SRC: &str = include_str!("ast.rs");
    const NAVIGATOR_SRC: &str = include_str!("navigator.rs");
    const DOM_REEXPORT_SRC: &str = include_str!("dom_reexport.rs");

    /// All swept js-crate sources, in a stable order.
    fn audit_sources() -> Vec<(&'static str, &'static str)> {
        vec![
            ("interpreter.rs", INTERP_SRC),
            ("runtime.rs", RUNTIME_SRC),
            ("parser.rs", PARSER_SRC),
            ("engine.rs", ENGINE_SRC),
            ("lexer.rs", LEXER_SRC),
            ("ast.rs", AST_SRC),
            ("navigator.rs", NAVIGATOR_SRC),
            ("dom_reexport.rs", DOM_REEXPORT_SRC),
        ]
    }

    #[test]
    fn test_unbraced_stmt_nesting_fires_catchably() {
        // CodeQC round 6 ERROR B-1. `if(1) if(1) ... var z=1;` recurses
        // eval_stmt -> exec_stmts -> eval_stmt per level with NO Block
        // wrapper, so the round-5 block charge never fired and neither did a
        // cap. Measured on the engine's 8MB worker (js/tests/stack_probe.rs):
        //   unbraced if depth 1625: OK
        //   unbraced if depth 1650: PROCESS DIED (SIGABRT)
        // Same for while/for; try is heavier (catch_unwind, death ~1250).
        // The universal eval_stmt charge (STMT_STACK_COST=8000) fires at
        // ~918 levels (7,340,032 / 8000) — before native death on the 8 MB
        // worker (probe: depth 1700 is a catchable budget panic, not SIGABRT) —
        // as a catchable Err.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                // Unbraced if: over the budget -> catchable Err, not SIGABRT.
                let code = format!("{}var z = 1;", "if(1) ".repeat(1700));
                match engine.evaluate(&code) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("unbraced if depth 1700 should error via the budget, got Ok({})", s),
                }
                // Under the budget still works: 850 * 8000 = 6.8MB < 7.34MB
                // budget (~7% headroom — CodeQC round 9: 900 sat at 98% of
                // the 918-level firing point, a 2% margin that flakes on any
                // frame-size shift).
                let small = format!("{}var z = 1;", "if(1) ".repeat(850));
                match engine.evaluate(&small) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("unbraced if depth 850 is under budget, got Err({})", e),
                }
                // while / for nest the same way.
                let wcode = format!("var i = 1701; {}var z = 1;", "while(i--) ".repeat(1700));
                match engine.evaluate(&wcode) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("unbraced while depth 1700 should error, got Ok({})", s),
                }
                let fcode = format!("var i = 1700; {}var z = 1;", "for(;i>0;i--) ".repeat(1700));
                match engine.evaluate(&fcode) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("unbraced for depth 1700 should error, got Ok({})", s),
                }
                // try nesting (catch_unwind frames, native death ~1250): must
                // not crash. The budget panic is swallowed by the innermost
                // catch_unwind, so the observable guarantee is "process lives"
                // (Ok or Err), versus the pre-fix SIGABRT at this depth.
                let tcode = format!("{}var z = 1; {}", "try ".repeat(1300), "catch(e){} ".repeat(1300));
                let _ = engine.evaluate(&tcode);
                // Engine survived every caught panic: still evaluates.
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — unbraced statement nesting overflowed the worker natively");
    }

    #[test]
    fn test_unary_chain_fires_catchably() {
        // CodeQC round 7 ERROR + round 8 parity fold. `!!!!!...!1` used to
        // recurse `parse_unary` once per level: the parse-side budget fired at
        // 10485 levels but the interpreter's 8 MB worker still SIGABRT'd
        // natively around 13500 because the recursion ran inside the worker
        // thread. `parse_unary_inner` now collects the whole prefix chain into
        // a Vec (no self-recursion) and folds runs of involutive ops — Neg /
        // Not / BitNot applied k times equal k % 2 applications, Typeof reduces
        // to 2, Void to 1 — so a 13000-deep chain collapses to a single
        // application (or none for an even run). Parse, eval and drop are all
        // shallow now; the chain evaluates to its folded value. The 2 MB caller
        // thread proves the worker survives without a native overflow.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                // 13000 `!` on `1`: even run -> identity -> "1". Pre-fix this
                // SIGABRT'd natively at ~13500 levels.
                let code = format!("{}1", "!".repeat(13000));
                match engine.evaluate(&code) {
                    JsResult::Ok(s) => assert_eq!(s, "1", "13000 `!` should fold to identity, got '{}'", s),
                    JsResult::Err(e) => panic!("unary chain depth 13000 should fold and evaluate, got Err({})", e),
                }
                // Odd run: 13001 `!` -> single Not -> false.
                let odd = format!("{}1", "!".repeat(13001));
                match engine.evaluate(&odd) {
                    JsResult::Ok(s) => assert_eq!(s, "false", "13001 `!` should fold to one Not, got '{}'", s),
                    JsResult::Err(e) => panic!("odd unary chain should fold, got Err({})", e),
                }
                // 500 levels: even run -> identity -> "1".
                let small = format!("{}1", "!".repeat(500));
                match engine.evaluate(&small) {
                    JsResult::Ok(s) => assert_eq!(s, "1", "500 `!` should fold to identity, got '{}'", s),
                    JsResult::Err(e) => panic!("unary chain depth 500 should fold, got Err({})", e),
                }
                // Minus chains fold the same way — space-separated, since the
                // lexer pairs adjacent `-` `-` into MinusMinus (--) and a
                // contiguous run never reaches parse_unary per level. 13000
                // minuses -> even run -> identity -> "1".
                let mcode = format!("{}1", "- ".repeat(13000));
                match engine.evaluate(&mcode) {
                    JsResult::Ok(s) => assert_eq!(s, "1", "13000 `-` should fold to identity, got '{}'", s),
                    JsResult::Err(e) => panic!("minus chain depth 13000 should fold, got Err({})", e),
                }
                // Parens break the prefix fold (each `(!` starts a fresh
                // chain), so nesting re-enters parse_unary/parse_primary per
                // level, charged at PARSER_EXPR_STACK_COST (30KB): 500 nested
                // parens trip the parser cap (220) catchably — and the budget
                // (30KB/paren) would fire at ~239 anyway — well before the
                // ~295-level native death. This exercises the parse-side guard
                // the folded chains above never reach (CodeQC round 9 WARNING).
                let parens = format!("{}1{}", "(!".repeat(500), ")".repeat(500));
                match engine.evaluate(&parens) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("500 nested parens should fire the parse budget, got Ok({})", s),
                }
                // Engine survived the deep chains: still evaluates.
                assert_eq!(engine.evaluate_str("1 + 1"), "2");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — unary chain folding overflowed the worker natively");
    }

    #[test]
    fn test_dom_walker_composed_with_chain_fires_catchably() {
        // CodeQC round 6 ERROR B-2. The runtime.rs DOM walkers recurse over
        // the tree with no charge, so a charged eval chain composed with a
        // deep tree ate the remaining native stack. Measured (probe): the
        // walker ALONE survives a 5000-deep tree, but composed with a chain
        // that has already eaten ~6MB it SIGABRTs. Right-nested chain
        // `1+(1+(...+(W)))` keeps M eval_expr frames live (11KB each) while W
        // recurses the tree.
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut engine = JsEngine::new();
                // CodeQC round 7 WARNING + round 9 re-tune: the right-nested
                // chain `1+(1+(...+(W)))` is M parens deep, and the parser cap
                // is now 220 (30KB/paren budget fires at ~239; debug native
                // death ~295). The heavy shapes use audit_rnest(280) — 280
                // parens trip the parser cap catchably at 220, well before the
                // native death — so textContent / tag / innerHTML / querySelector
                // all surface a catchable Err. That is the assertion that
                // protects the walker charge: the chain is caught by the parser
                // guard before the tree walk can SIGABRT.
                let tcode = format!("{} {}", audit_tree(2998), audit_rnest(280, "e0.textContent.length"));
                match engine.evaluate(&tcode) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("textContent walker composed with chain=280 tree=2998 should error via the parser cap, got Ok({})", s),
                }
                // The walker-charge path itself is still exercised: a chain just
                // under the parser cap (200 * 30KB = 6MB < 7MB budget, 200 < 220
                // cap) parses clean, then the RUNTIME budget fires during the
                // tree walk — chain 200 * 14KB = 2.8MB + tree at DOM_STACK_COST
                // crosses 7MB at ~1500 tree levels, where the actual stack is
                // still under the 8MB worker — a catchable Err, not SIGABRT.
                let shapes = [
                    ("getElementsByTagName", audit_rnest(200, "e0.getElementsByTagName('div').length")),
                    ("innerHTML", audit_rnest(200, "e0.innerHTML.length")),
                ];
                for (name, expr) in shapes {
                    let code = format!("{} {}", audit_tree(2998), expr);
                    match engine.evaluate(&code) {
                        JsResult::Err(_) => {}
                        JsResult::Ok(s) => panic!("{} walker composed with chain=200 tree=2998 should error via the budget, got Ok({})", name, s),
                    }
                }
                // querySelector needs a matching leaf in the tree.
                let qcode = format!(
                    "var e0 = document.createElement('div'); e0.innerHTML = '{}<span>leaf</span></div>'; {}",
                    "<div>".repeat(2998),
                    audit_rnest(200, "(e0.querySelector('span') ? 1 : 0)")
                );
                match engine.evaluate(&qcode) {
                    JsResult::Err(_) => {}
                    JsResult::Ok(s) => panic!("querySelector walker composed with chain=200 should error, got Ok({})", s),
                }
                // A light chain (100 * 30KB parser = 3MB) + a moderate tree stays
                // under budget (3MB + 1500 * 2000 = 6MB < 7MB) and returns.
                let light = format!("{} {}", audit_tree(1500), audit_rnest(100, "e0.getElementsByTagName('div').length"));
                match engine.evaluate(&light) {
                    JsResult::Ok(_) => {}
                    JsResult::Err(e) => panic!("chain=100 tree=1500 is under budget, got Err({})", e),
                }
                assert_eq!(engine.evaluate_str("2 + 3"), "5");
            })
            .expect("spawn 2MB caller thread");
        h.join().expect("2MB caller thread died — DOM walker composition overflowed the worker natively");
    }

    #[test]
    fn test_recursive_entry_points_charge_the_budget() {
        // CodeQC round 6 structural rule: "a budget that only counts the paths
        // that remember to call it is a simulation, not a guard." This test
        // makes forgetting to charge detectable by inspection — it scans the
        // interpreter, runtime and parser source and asserts every recursive
        // entry point either charges push_stack directly or routes its
        // recursion through a charged choke point. A new recursive helper that
        // forgets to charge fails this test instead of escaping to a fuzzer.
        let interp = INTERP_SRC;
        let runtime = RUNTIME_SRC;
        let parser = PARSER_SRC;

        // (file, fn name, required charge token or choke-point call)
        let required = [
            // interpreter: the universal statement choke point (ERROR B-1)
            (&interp, "fn eval_stmt(", "push_stack(STMT_STACK_COST)"),
            // expression recursion (eval_expr wrapper charges; eval_expr_inner
            // is the recursive body reached through it)
            (&interp, "fn eval_expr(", "push_stack(EXPR_STACK_COST)"),
            // call frames
            (&interp, "fn run_func_body(", "push_stack(CALL_STACK_COST)"),
            // parser: universal statement choke point (ERROR B-1 parse side)
            (&parser, "fn parse_statement(", "push_stack(crate::interpreter::PARSER_STMT_STACK_COST)"),
            // parser: unary chains (CodeQC round 7 ERROR — `-`/`!` self-recursion)
            (&parser, "fn parse_unary(", "push_stack(crate::interpreter::PARSER_UNARY_STACK_COST)"),
            // parser: paren/grammar chain + block
            (&parser, "fn parse_expression(", "push_stack(crate::interpreter::PARSER_EXPR_STACK_COST)"),
            (&parser, "fn parse_block(", "push_stack(crate::interpreter::PARSER_BLOCK_STACK_COST)"),
            // runtime DOM walkers (ERROR B-2): each recurses per tree level
            (&runtime, "fn collect_elements_by_tag_recursive(", "push_stack(crate::interpreter::DOM_STACK_COST)"),
            (&runtime, "fn find_dom_by_id_from_root(", "push_stack(crate::interpreter::DOM_STACK_COST)"),
            (&runtime, "fn find_selector_recursive(", "push_stack(crate::interpreter::DOM_STACK_COST)"),
            (&runtime, "fn render_dom_node(", "push_stack(crate::interpreter::DOM_STACK_COST)"),
            (&runtime, "fn extract_text_from_node(", "push_stack(crate::interpreter::DOM_STACK_COST)"),
        ];
        for (src, header, charge) in required {
            let body = fn_body(src, header);
            assert!(
                body.contains(charge),
                "{} must charge {} — a recursive path with no charge escapes the budget",
                header, charge
            );
        }

        // JSON.parse recursion cap (was uncapped, trivial native-stack kill).
        let json_body = fn_body(&runtime, "fn parse_json(");
        assert!(
            json_body.contains("MAX_JSON_DEPTH"),
            "parse_json must be depth-capped (MAX_JSON_DEPTH)"
        );

        // General sweep: every self-recursive fn in EVERY swept js-crate source
        // must be bounded — charge push_stack, route through a charged choke
        // point, or carry an explicit depth cap (JSON.parse uses
        // MAX_JSON_DEPTH). CodeQC round 7 WARNING: this used to cover only
        // interpreter/runtime/parser; engine/lexer/ast/navigator/dom_reexport
        // are swept too.
        //
        // choke_points: fn names whose own recursion is charged (verified by
        // the `required` list above). parse_unary/parse_primary were removed
        // from this list in round 7 — parse_unary used to hide here while
        // charging nothing (the round-7 ERROR); it charges now, and
        // parse_primary does not self-recurse at all.
        //
        // "DropItem" marks the iterative worklist drain in ast.rs's
        // `impl Drop for Expr`: extract_expr_children is flat (pushes direct
        // children onto `work`), the drain is `while let Some(item) =
        // work.pop()` (BFS, O(n), no recursion depth), and re-entry via
        // drop(bx) lands on a hollowed node that `forget`s. Bounded by
        // construction, so it needs no push_stack charge (a Drop impl has no
        // Runtime handle to charge through).
        let choke_points = [
            "eval_stmt(", "eval_expr(", "exec_stmts(", "run_func_body(",
            "parse_statement(", "parse_expression(", "parse_block(",
            "parse_statement_block(", "parse_paren_sequence(",
            "push_stack(", "MAX_JSON_DEPTH", "depth > ", "DropItem",
        ];
        let sources = audit_sources();
        for (label, src) in &sources {
            for (name, body) in fn_bodies(src) {
                if !is_self_recursive(&name, &body) {
                    continue;
                }
                let charges = body.contains("push_stack(")
                    || choke_points.iter().any(|c| body.contains(c));
                assert!(
                    charges,
                    "{}: self-recursive fn `{}` neither charges push_stack nor routes through a charged choke point",
                    label, name
                );
            }
        }

        // CodeQC round 7 WARNING: the self-recursion sweep above misses
        // MUTUAL recursion (A -> B -> A), which is the same native-stack
        // risk. Build a call graph over all swept sources (edges by fn name;
        // same-name fns in different files merge) and require every cycle to
        // contain at least a billed fn — one that charges push_stack or
        // carries an explicit depth cap.
        use std::collections::{HashMap, HashSet};
        let mut by_name: HashMap<String, Vec<(&'static str, String)>> = HashMap::new();
        for (label, src) in &sources {
            for (name, body) in fn_bodies(src) {
                if name.is_empty() {
                    continue;
                }
                by_name.entry(name.clone()).or_default().push((label, body));
            }
        }
        let names: Vec<String> = by_name.keys().cloned().collect();
        // edge: caller name -> callee name when the caller body invokes the
        // callee (self.NAME( or a bare NAME( not qualified by . : _ or an
        // identifier char — same rule as is_self_recursive).
        let mut graph: HashMap<String, HashSet<String>> = HashMap::new();
        for caller in &names {
            let mut targets: HashSet<String> = HashSet::new();
            for (_, body) in by_name.get(caller).unwrap() {
                for callee in &names {
                    if callee == caller {
                        continue;
                    }
                    if body.contains(&format!("self.{}(", callee)) || calls_bare(body, callee) {
                        targets.insert(callee.clone());
                    }
                }
            }
            graph.insert(caller.clone(), targets);
        }
        // SCCs by mutual reachability (the graph is small — a few hundred
        // fns — so n BFS passes are cheap and obviously correct).
        let reachable = |from: &str, to: &str| -> bool {
            if from == to {
                return true;
            }
            let mut seen: HashSet<String> = HashSet::new();
            let mut queue: Vec<String> = vec![from.to_string()];
            while let Some(cur) = queue.pop() {
                if cur == to {
                    return true;
                }
                if !seen.insert(cur.clone()) {
                    continue;
                }
                if let Some(targets) = graph.get(&cur) {
                    for t in targets {
                        if !seen.contains(t) {
                            queue.push(t.clone());
                        }
                    }
                }
            }
            false
        };
        let mut sccs: Vec<Vec<String>> = Vec::new();
        let mut assigned: HashSet<String> = HashSet::new();
        for name in &names {
            if assigned.contains(name) {
                continue;
            }
            let comp: Vec<String> = names
                .iter()
                .filter(|n| reachable(name, n) && reachable(n, name))
                .cloned()
                .collect();
            for n in &comp {
                assigned.insert(n.clone());
            }
            sccs.push(comp);
        }
        let billed = |name: &str| {
            by_name.get(name).map_or(false, |entries| {
                entries.iter().any(|(_, body)| {
                    body.contains("push_stack(") || body.contains("MAX_JSON_DEPTH") || body.contains("depth > ")
                })
            })
        };
        for comp in &sccs {
            if comp.len() < 2 {
                continue; // single-fn self-loops are covered by the sweep above
            }
            assert!(
                comp.iter().any(|n| billed(n)),
                "mutual recursion cycle {:?} contains no billed fn — every cycle must charge push_stack or carry a depth cap",
                comp
            );
        }
    }

/// Build an N-deep div tree rooted at e0 via innerHTML (connected, unlike the
/// runtime's appendChild loop which leaves the chain disconnected).
fn audit_tree(n: usize) -> String {
    format!(
        "var e0 = document.createElement('div'); e0.innerHTML = '{}x{}';",
        "<div>".repeat(n), "</div>".repeat(n)
    )
}

/// Right-nested chain `1+(1+(...+(w)))` with M levels.
fn audit_rnest(m: usize, w: &str) -> String {
    format!("{}{}{}", "1+(".repeat(m), w, ")".repeat(m))
}

/// Extract the body of a function whose definition line contains `header`
/// (e.g. "fn eval_stmt("), up to the next top-level `fn ` or EOF.
fn fn_body(src: &str, header: &str) -> String {
    let mut lines = src.lines();
    let mut capture = false;
    let mut out = String::new();
    for line in lines.by_ref() {
        if !capture {
            if line.contains(header) {
                capture = true;
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        // Stop at the next function definition at the same (4-space) indent.
        if line.starts_with("    fn ") || line.starts_with("fn ") || line.starts_with("pub fn ") {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Split a source file into (fn_name, body) pairs for self-recursion sweep.
/// The signature line is NOT part of the body, so a fn's own name in its
/// signature (`fn new(`) is not mistaken for a self-call.
fn fn_bodies(src: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_body = String::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        let is_fn = trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ");
        if is_fn {
            if let Some(name) = cur_name.take() {
                result.push((name, std::mem::take(&mut cur_body)));
            }
            let after = trimmed.trim_start_matches("pub ").trim_start_matches("fn ");
            let name = after.split('(').next().unwrap_or("").trim().to_string();
            cur_name = Some(name);
            cur_body.clear();
            continue;
        }
        if cur_name.is_some() {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    if let Some(name) = cur_name {
        result.push((name, cur_body));
    }
    result
}

/// True if the fn body genuinely calls itself. Method recursion shows up as
/// `self.NAME(`; free-fn recursion as a bare `NAME(` not preceded by `.`, `:`
/// or an identifier char (so a delegation like `self.runtime.pop_stack(` or
/// `Runtime::new(` is not mistaken for self-recursion).
fn is_self_recursive(name: &str, body: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if body.contains(&format!("self.{}(", name)) {
        return true;
    }
    calls_bare(body, name)
}

/// True if the body invokes `name` as a bare call — `NAME(` not preceded by
/// `.`, `:` or `_`, or an identifier char (so `self.runtime.pop_stack(` or
/// `Runtime::new(` do not count).
fn calls_bare(body: &str, name: &str) -> bool {
    let needle = format!("{}(", name);
    for (i, _) in body.match_indices(&needle) {
        let prev = body[..i].chars().next_back();
        let qualified = matches!(prev, Some('.') | Some(':') | Some('_'))
            || prev.map_or(false, |c| c.is_alphanumeric());
        if !qualified {
            return true;
        }
    }
    false
}
}
