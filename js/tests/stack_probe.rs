// TEMPORARY stack-cost probe (CodeQC rounds 5-6). One process per shape/depth:
// native stack overflow kills the process (rc=134), catchable panic prints.
// This is a measurement harness, not a regression test — it needs the
// PROBE_SHAPE/PROBE_N env vars, so it is #[ignore]'d to stay out of the
// default suite. Run with:
//   PROBE_SHAPE=unbraced_if PROBE_N=1700 \
//     cargo test -p js --test stack_probe -- --ignored --exact probe --nocapture
use js::ast::*;
use js::engine::JsEngine;
use js::interpreter::Interpreter;
use js::runtime::{Runtime, Value};

/// Build a chain of `depth` nested DOM elements (div by default, `leaf`
/// tag for the innermost node) rooted at a single DomNode pushed into
/// dom_nodes[0]. Returns the root index.
fn build_dom_chain(rt: &mut Runtime, depth: usize, tag: &str, leaf: &str) {
    use js::dom_reexport::node::DomNode;
    // Build bottom-up: innermost leaf first, then wrap with `tag` parents.
    let mut node = DomNode::element(leaf, vec![]);
    for _ in 0..depth - 1 {
        let mut parent = DomNode::element(tag, vec![]);
        parent.push_child(node);
        node = parent;
    }
    rt.dom_nodes.clear();
    rt.dom_nodes.push(node);
}

/// Right-nested chain `1+(1+(...+(w)))` with M levels: the eval_expr frames
/// stay live (charged) while the recursion descends to `w`, so a charged
/// chain composed with a deep walker keeps both families on the stack at once.
fn rnest(m: usize, w: &str) -> String {
    format!("{}{}{}", "1+(".repeat(m), w, ")".repeat(m))
}

#[test]
#[ignore]
fn probe() {
    let shape = std::env::var("PROBE_SHAPE").unwrap_or_default();
    let n: usize = std::env::var("PROBE_N").unwrap_or_else(|_| "1600".to_string()).parse().unwrap();
    let m: usize = std::env::var("PROBE_M").unwrap_or_else(|_| "0".to_string()).parse().unwrap();
    let h = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            match shape.as_str() {
                // Interpreter block frame cost: hand-built nested Stmt::Block
                // tree, evaluated directly (no parser). Death N gives
                // B = 8MB / N.
                "block" => {
                    let mut inner = Stmt::Expr(Expr::NumLit(1.0));
                    for _ in 0..n {
                        inner = Stmt::Block(vec![inner]);
                    }
                    let mut interp = Interpreter::new(Runtime::new());
                    interp.eval_stmt(&inner);
                    println!("OK block n={}", n);
                }
                // Parser composed death: N nested blocks wrapping M-deep
                // parens.
                "parser" => {
                    let code = format!(
                        "{}{}1{}{}",
                        "{".repeat(n),
                        "(".repeat(m),
                        ")".repeat(m),
                        "}".repeat(n)
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("parser n={} m={} -> Ok({})", n, m, s),
                        js::engine::JsResult::Err(e) => println!("parser n={} m={} -> Err({})", n, m, e),
                    }
                }
                // Eval chain+block composed death.
                "chainblock" => {
                    let chain = format!("1{}", "+1".repeat(n.saturating_sub(1)));
                    let code = format!("{}{}{}", "{".repeat(m), chain, "}".repeat(m));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("chainblock blocks={} chain={} -> Ok({})", m, n, s),
                        js::engine::JsResult::Err(e) => println!("chainblock blocks={} chain={} -> Err({})", m, n, e),
                    }
                }
                // Parser-phase-only death: tokenize + parse, no eval.
                "parseonly" => {
                    let code = format!(
                        "{}{}1{}{}",
                        "{".repeat(n),
                        "(".repeat(m),
                        ")".repeat(m),
                        "}".repeat(n)
                    );
                    let tokens = js::lexer::Lexer::new(&code).tokenize();
                    let mut parser = js::parser::Parser::new(tokens);
                    let stmts = parser.parse();
                    println!("parseonly n={} m={} -> {} stmts", n, m, stmts.len());
                }
                // ---- CodeQC round 6 shapes ----
                // B-1: unbraced statement nesting. `if(1) if(1) ... var z=1;`
                // recurses eval_stmt -> exec_stmts -> eval_stmt per level with
                // no Block wrapper. Full engine (parse + eval) on the worker.
                "unbraced_if" => {
                    let code = format!("{}var z = 1;", "if(1) ".repeat(n));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unbraced_if n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unbraced_if n={} -> Err({})", n, e),
                    }
                }
                // Parser-side unbraced if chain: parse only, on the probe
                // thread (8MB). Gives the parser's per-level cost for the
                // parse_if -> parse_statement_block -> parse_statement cycle.
                "parse_unbraced_if" => {
                    let code = format!("{}var z = 1;", "if(1) ".repeat(n));
                    let tokens = js::lexer::Lexer::new(&code).tokenize();
                    let mut parser = js::parser::Parser::new(tokens);
                    let stmts = parser.parse();
                    println!("parse_unbraced_if n={} -> {} stmts", n, stmts.len());
                }
                // ---- CodeQC round 7 shapes ----
                // Unary chain: `!!!!!...!1` recurses parse_unary per level.
                // Pre-fix: ~620B/level charged nothing, native SIGABRT at
                // ~13500 on this 8MB worker. Post-fix: PARSER_UNARY_STACK_COST
                // =700 fires catchably at ~10485 levels (7,340,032 / 700).
                "unary_chain" => {
                    let code = format!("{}1", "!".repeat(n));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unary_chain n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unary_chain n={} -> Err({})", n, e),
                    }
                }
                // Minus unary chain, space-separated — the lexer pairs adjacent
                // `-` `-` into MinusMinus, so a contiguous run never reaches
                // parse_unary per level.
                "unary_chain_minus" => {
                    let code = format!("{}1", "- ".repeat(n));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unary_chain_minus n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unary_chain_minus n={} -> Err({})", n, e),
                    }
                }
                // B-1 while: `var i=n; while(i--) while(i--) ... var z=1;`
                // enters n nested whiles (each cond consumes one i), then
                // unwinds. Eval recursion depth n.
                "unbraced_while" => {
                    let code = format!("var i = {}; {}var z = 1;", n + 1, "while(i--) ".repeat(n));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unbraced_while n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unbraced_while n={} -> Err({})", n, e),
                    }
                }
                // B-1 for: `var i=n; for(;i>0;i--) for(;i>0;i--) ... var z=1;`
                // — n nested fors, innermost runs n iterations at depth n.
                "unbraced_for" => {
                    let code = format!("var i = {}; {}var z = 1;", n, "for(;i>0;i--) ".repeat(n));
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unbraced_for n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unbraced_for n={} -> Err({})", n, e),
                    }
                }
                // B-1 try: n nested unbraced tries, each with catch_unwind.
                "unbraced_try" => {
                    let code = format!(
                        "{}var z = 1; {}",
                        "try ".repeat(n),
                        "catch(e){} ".repeat(n)
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("unbraced_try n={} -> Ok({})", n, s),
                        js::engine::JsResult::Err(e) => println!("unbraced_try n={} -> Err({})", n, e),
                    }
                }
                // B-2 walker alone: deep tree, walker called directly on the
                // probe thread (no charged chain). Death N gives the walker's
                // per-level frame cost = 8MB / N.
                "walk_tag" => {
                    let mut rt = Runtime::new();
                    build_dom_chain(&mut rt, n, "div", "div");
                    let r = rt.call_native("DomElement.getElementsByTagName", &[Value::DomElement(0), Value::Str("div".to_string())]);
                    println!("walk_tag n={} -> {:?}", n, r);
                }
                "walk_sel" => {
                    // Chain of divs with a span leaf; "#nope" never matches so
                    // find_selector_recursive walks the full depth.
                    let mut rt = Runtime::new();
                    build_dom_chain(&mut rt, n, "div", "span");
                    let r = rt.call_native("DomElement.querySelector", &[Value::DomElement(0), Value::Str("span".to_string())]);
                    println!("walk_sel n={} -> {:?}", n, r);
                }
                "walk_inner" => {
                    let mut rt = Runtime::new();
                    build_dom_chain(&mut rt, n, "div", "div");
                    let r = rt.call_native("DomElement.innerHTML.get", &[Value::DomElement(0)]);
                    println!("walk_inner n={} -> len {}", n, match r { Value::Str(s) => s.len(), _ => 0 });
                }
                "walk_text" => {
                    let mut rt = Runtime::new();
                    build_dom_chain(&mut rt, n, "div", "div");
                    let r = rt.call_native("DomElement.textContent.get", &[Value::DomElement(0)]);
                    println!("walk_text n={} -> {:?}", n, r);
                }
                // B-2 composed: a charged eval chain (M terms, RIGHT-nested so
                // the frames stay live while the walker recurses) whose deepest
                // operand is a DOM walker over an N-deep tree. The tree is
                // built with innerHTML (the appendChild loop leaves the chain
                // disconnected in this runtime's DOM model). `1+(1+(...+(W)))`
                // right-descends M eval_expr levels (11KB each, live) before W
                // runs — the exact CTO composition. Full engine, 8MB worker.
                "walk_composed" => {
                    let code = format!(
                        "var e0 = document.createElement('div'); e0.innerHTML = '{}x{}'; {}",
                        "<div>".repeat(n), "</div>".repeat(n),
                        rnest(m, "e0.getElementsByTagName('div').length")
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("walk_composed tree={} chain={} -> Ok({})", n, m, s),
                        js::engine::JsResult::Err(e) => println!("walk_composed tree={} chain={} -> Err({})", n, m, e),
                    }
                }
                // Composition ending in textContent (heaviest walker,
                // ~1KB/level measured).
                "walk_composed_text" => {
                    let code = format!(
                        "var e0 = document.createElement('div'); e0.innerHTML = '{}x{}'; {}",
                        "<div>".repeat(n), "</div>".repeat(n),
                        rnest(m, "e0.textContent.length")
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("walk_composed_text tree={} chain={} -> Ok({})", n, m, s),
                        js::engine::JsResult::Err(e) => println!("walk_composed_text tree={} chain={} -> Err({})", n, m, e),
                    }
                }
                // Composition ending in querySelector (find_selector_recursive).
                "walk_composed_sel" => {
                    let code = format!(
                        "var e0 = document.createElement('div'); e0.innerHTML = '{}<span>leaf</span></div>'; {}",
                        "<div>".repeat(n),
                        rnest(m, "(e0.querySelector('span') ? 1 : 0)")
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("walk_composed_sel tree={} chain={} -> Ok({})", n, m, s),
                        js::engine::JsResult::Err(e) => println!("walk_composed_sel tree={} chain={} -> Err({})", n, m, e),
                    }
                }
                // Composition ending in the innerHTML getter (render_dom_node).
                "walk_composed_inner" => {
                    let code = format!(
                        "var e0 = document.createElement('div'); e0.innerHTML = '{}x{}'; {}",
                        "<div>".repeat(n), "</div>".repeat(n),
                        rnest(m, "e0.innerHTML.length")
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("walk_composed_inner tree={} chain={} -> Ok({})", n, m, s),
                        js::engine::JsResult::Err(e) => println!("walk_composed_inner tree={} chain={} -> Err({})", n, m, e),
                    }
                }
                // Three-family composition (CTO's failure mode): 900 nested
                // blocks wrapping a 400-term chain whose deepest operand is a
                // walker over an N-deep tree. Pre-fix this is ~11MB of native
                // stack (blocks 4.7KB + chain 10KB + walker 0.75KB per level)
                // and SIGABRTs; post-fix every family charges the single
                // budget and it panics catchably.
                "walk_composed_blocks" => {
                    let blocks = 900usize;
                    let chain = format!("1{}", "+1".repeat(m.saturating_sub(1)));
                    let code = format!(
                        "{}var e0 = document.createElement('div'); e0.innerHTML = '{}x{}'; {} + e0.getElementsByTagName('div').length{}",
                        "{".repeat(blocks), "<div>".repeat(n), "</div>".repeat(n), chain, "}".repeat(blocks)
                    );
                    let mut engine = JsEngine::new();
                    match engine.evaluate(&code) {
                        js::engine::JsResult::Ok(s) => println!("walk_composed_blocks tree={} chain={} blocks={} -> Ok({})", n, m, blocks, s),
                        js::engine::JsResult::Err(e) => println!("walk_composed_blocks tree={} chain={} blocks={} -> Err({})", n, m, blocks, e),
                    }
                }
                _ => panic!("unknown shape"),
            }
        })
        .expect("spawn probe thread");
        h.join().expect("probe thread died — native stack overflow");
    }

    // CodeQC round 9: the `(!`×N form used in test_unary_chain_fires_catchably.
    // Bisect N in cargo debug to find the native SIGABRT threshold vs the
    // catchable parser-cap / budget fire.
    #[test]
    #[ignore]
    fn probe_bang_paren() {
        let n: usize = std::env::var("PROBE_N").unwrap_or_else(|_| "500".to_string()).parse().unwrap();
        let h = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let code = format!("{}1{}", "(!".repeat(n), ")".repeat(n));
                let mut engine = JsEngine::new();
                match engine.evaluate(&code) {
                    js::engine::JsResult::Ok(s) => println!("bang_paren n={} -> Ok({})", n, s),
                    js::engine::JsResult::Err(e) => println!("bang_paren n={} -> Err({})", n, e),
                }
            })
            .expect("spawn probe thread");
        h.join().expect("probe thread died — native stack overflow");
    }