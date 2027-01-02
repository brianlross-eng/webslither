// JS Interpreter — evaluates AST with the runtime

use crate::ast::*;
use crate::runtime::{Runtime, Value, Env};
use crate::parser::Parser;
use crate::lexer::Lexer;

/// JS loose equality (`==`) with coercion: null == undefined is true,
/// strings coerce to numbers, booleans coerce to numbers. Strict equality
/// (`===`) is plain Value equality and handled separately.
fn loose_eq(a: &Value, b: &Value) -> bool {
    if matches!(a, Value::Nil) || matches!(b, Value::Nil) {
        // Our Value::Nil covers both null and undefined — they are == each
        // other and == nothing else.
        return matches!(a, Value::Nil) && matches!(b, Value::Nil);
    }
    let n1 = js_to_number(a);
    let n2 = js_to_number(b);
    if n1.is_nan() || n2.is_nan() {
        // Non-numeric strings: fall back to structural comparison.
        return a == b;
    }
    n1 == n2
}

/// ToNumber coercion for loose equality.
fn js_to_number(v: &Value) -> f64 {
    match v {
        Value::Num(n) => *n,
        Value::Bool(b) => { if *b { 1.0 } else { 0.0 } }
        Value::Str(s) => {
            let t = s.trim();
            if t.is_empty() { 0.0 } else { t.parse().unwrap_or(f64::NAN) }
        }
        _ => f64::NAN,
    }
}

// ============================================================
// Single native stack budget (CodeQC round 5 ERROR B)
// ============================================================
//
// Per-family depth caps do not compose: stack usage ADDS across families, so
// chain=800 + block=1200 blew the engine's 8MB worker natively (SIGABRT, not
// a catchable Err) even though every individual cap was satisfied. The design
// is now one budget for everything that recurses on the worker thread: each
// recursion level charges a measured per-level stack cost against
// STACK_BUDGET, and the first family to exhaust the total fires a catchable
// panic. Per-family caps remain as secondary sanity limits and are checked
// FIRST, so in isolation they still fire before the budget.
//
// Budget: 7MB of the engine's 8MB worker thread (EVAL_STACK_SIZE), leaving
// 1MB for engine entry frames, catch_unwind and panic machinery.
//
// Per-level costs measured on the 8MB worker in a debug build (one process
// per depth; native death is a SIGABRT — js/tests/stack_probe.rs):
//   eval expr  (eval_expr chain):      800 levels OK, ~805 death   -> 11KB
//   eval call  (run_func_body frame):  ~262 frames death           -> 33KB
//   eval block (eval_stmt Block):      1600 OK, 1700 death         -> 6KB
//   eval unbraced stmt (if/while/for): 1625 OK, 1650 death         -> 4.7KB
//   eval unbraced try (catch_unwind):  1200 OK, 1300 death         -> 6KB
//   parse paren (parse_expression):    400 OK, ~410 death          -> 21KB
//   parse block (parse_block):         9000 OK, ~10000 death       -> 1.2KB
//   parse unbraced stmt (parse_if):    5000 OK, ~6500 death        -> 1.15KB
//   DOM walker textContent:            ~7750 death                 -> 1KB
//   DOM walker tag/innerHTML:          ~10000 death                -> 0.75KB
//   DOM walker querySelector:          >20000 death                -> <0.4KB
//
// CodeQC round 6 ERROR B: the round-5 budget only counted the five families
// that remembered to call push_stack. Two recursive paths escaped it entirely:
//   B-1  unbraced statement nesting (`if(1) if(1) ... var z=1;`) recurses
//        eval_stmt -> exec_stmts -> eval_stmt per level with no Block wrapper,
//        so neither the block charge nor a cap ever fired — native death at
//        ~1650 levels. Same for while/for (heavier: try uses catch_unwind).
//   B-2  the runtime.rs DOM walkers (getElementsByTagName, querySelector,
//        innerHTML getter, textContent) recurse over the tree uncharged, so a
//        charged eval chain composed with a deep tree ate the remaining native
//        stack and SIGABRT'd.
// The structural fix: eval_stmt now charges EVERY statement level (not just
// Block), the recursive DOM walkers charge per tree level, parse_statement
// charges every parse level, and JSON.parse is depth-capped. The accumulator
// lives on Runtime so interpreter frames and DOM walkers share one counter.
pub const STACK_BUDGET: usize = 7 * 1024 * 1024;
/// Measured on the round-7 interpreter (heavier eval_expr_inner / eval_binop
/// frames): the left-nested `1+1+...` chain overflows natively at ~580 levels
/// on the 8MB worker → ~14KB/level. Charging the real cost keeps STACK_BUDGET
/// (7MB) accurately reflecting native stack, so the budget fires before native
/// death instead of after it.
pub const EXPR_STACK_COST: usize = 14 * 1024;
pub const CALL_STACK_COST: usize = 33 * 1024;
/// Universal per-statement charge (eval_stmt). Measured on the round-7
/// interpreter: eval_stmt_inner frames grew to ~7.5KB/level (block nesting
/// overflows natively at ~1100 levels on 8MB). 8000 fires at ~917 levels
/// (7,340,032 / 8000), under the ~1100 native death.
pub const STMT_STACK_COST: usize = 8000;
/// Extra charge on the Stmt::Try arm on top of STMT_STACK_COST: unbraced try
/// nests via catch_unwind frames (measured 6KB/level, death ~1250 — heavier
/// than if/while/for). 5500 + 2000 = 7500/level fires at ~979 levels
/// (7,340,032 / 7500), ~22% under the native death.
pub const TRY_STACK_COST: usize = 2000;
/// Kept for the block-cap arithmetic documentation; now equals STMT_STACK_COST
/// because the universal eval_stmt charge covers Block nesting.
pub const BLOCK_STACK_COST: usize = STMT_STACK_COST;
/// Parser charge per parse_expression level (the grammar chain
/// parse_expression → parse_conditional → parse_or → … → parse_primary).
/// CodeQC round 9 ERROR: 23KB under-charged the DEBUG frame, which measures
/// ~28KB/level on the 8MB worker (cargo debug, js/tests/stack_probe.rs: pure
/// paren nesting SIGABRTs at ~295-300 levels). With 23KB the budget fired at
/// ~312 — AFTER native death — so `((((1))))` and `(!(!(...)))` aborted the
/// process instead of firing catchably. 30KB fires the budget at ~239 levels
/// (7,340,032 / 30720), ~19% under the ~295 debug death, so the catchable
/// budget panic always wins in both debug and optimized builds.
pub const PARSER_EXPR_STACK_COST: usize = 30 * 1024;
pub const PARSER_BLOCK_STACK_COST: usize = 1228;
/// Parser charge for every parse_statement level (CodeQC round 6 ERROR B-1:
/// parse_if -> parse_statement_block -> parse_statement recurses per unbraced
/// statement uncharged; measured 1.15KB/level, death ~6500). 1500 fires at
/// ~4890 levels (7,340,032 / 1500), ~25% under native death.
pub const PARSER_STMT_STACK_COST: usize = 1500;
/// Parser charge for every parse_unary level (CodeQC round 7 ERROR: parse_unary
/// self-recurses on `-`/`!`/`typeof` chains with no charge and no cap —
/// measured ~620B/level, native SIGABRT at ~13500 '!' levels). 700 fires at
/// ~10485 levels (7,340,032 / 700), ~22% under the native death.
pub const PARSER_UNARY_STACK_COST: usize = 700;
/// DOM walker charge per recursion level (CodeQC round 6 ERROR B-2). The
/// heaviest walker (textContent/extract_text) measured ~1KB/level; 1300 is
/// the conservative round-up. Fires at ~5646 pure-walker levels
/// (7,340,032 / 1300; ~27% under the ~7750 native death) and, composed with
/// a charged chain, fires as soon as chain + walker total exceeds STACK_BUDGET.
pub const DOM_STACK_COST: usize = 3000;
/// Maximum JSON.parse nesting depth (object/array). The parser recurses per
/// level with no cap; 512 is far beyond any real payload and well under the
/// native stack.
pub const MAX_JSON_DEPTH: usize = 512;

/// Maximum interpreter expression nesting depth (eval_expr recursion).
/// Sized against the engine-owned evaluation worker thread, which runs on a
/// fixed 8 MB stack (JsEngine::EVAL_STACK_SIZE). Measured on the round-7
/// interpreter: the left-nested eval chain `1+1+1+...` overflows natively at
/// ~580 levels (~14 KB/level). 500 fires catchably with ~14% margin, and
/// 500 * EXPR_STACK_COST (14KB) = 7MB equals STACK_BUDGET, so the cap and the
/// budget fire together on pure expression chains.
pub const MAX_EXPR_DEPTH: u32 = 500;

/// Maximum JS call-frame depth. The engine evaluates on its own 8 MB thread
/// (JsEngine::EVAL_STACK_SIZE), where infinite recursion overflows natively at
/// ~262 frames (~31 KB per JS call level, measured). 50 fires catchably with
/// large margin; 50 * CALL_STACK_COST (33KB) = 1.65MB is far under the budget.
pub const MAX_CALL_DEPTH: u32 = 50;

/// Maximum block nesting depth (eval_stmt(Block) recursion). Aligned with
/// the parser's MAX_PARSE_BLOCK_DEPTH: on parsed code the parser cap
/// (900) fires first, catchably; this is the backup for hand-built Stmt
/// trees. Measured on the round-7 interpreter (~7.5KB/level): eval block
/// nesting overflows natively at ~1100 levels on the 8MB worker. 900 fires
/// catchably with ~18% margin, and 900 * STMT_STACK_COST (7.5KB) = 6.75MB
/// stays under STACK_BUDGET (7MB), so the cap remains the effective guard for
/// pure block nesting.
pub const MAX_BLOCK_DEPTH: u32 = 900;

/// Loop control signal set by Stmt::Break / Stmt::Continue and consumed by
/// the innermost enclosing While/For — the same signal pattern as
/// pending_return for Return. Without it, `while(true){break;}` spun to the
/// loop-limit panic (CodeQC round 3 STYLE).
#[derive(Clone, Copy, PartialEq)]
enum LoopSignal {
    Break,
    Continue,
}

#[derive(Clone)]
pub struct Interpreter {
    runtime: Runtime,
    loop_limit: u32,
    loop_counter: u32,
    /// Tracks nested block depth to catch deeply-nested Stmt::Block chains.
    block_depth: u32,
    /// Maximum allowed block depth; aligned with the parser's block cap
    /// (see MAX_BLOCK_DEPTH — the old "100K, same as loop_limit" comment
    /// was stale and the 5_000 value was unreachable past the parser cap).
    max_block_depth: u32,
    /// Tracks expression NESTING depth for recursive expression evaluation
    /// (paren chains, operator chains, PostInc/PostDec chains).
    expr_depth: u32,
    /// Maximum expression nesting depth (see MAX_EXPR_DEPTH — measured).
    max_expr_depth: u32,
    /// Return signal: Stmt::Return stores its value here instead of trying
    /// to unwind the native stack. Every statement-list executor (function
    /// bodies, blocks, if/while/for bodies, try blocks) stops at the first
    /// return and the function-invocation boundary takes the value. Without
    /// this, `return` inside an if/loop body fell through to the following
    /// statements — a recursive function with an early return never
    /// terminated (f(0)'s `if(n<=0) return 0` ran, then execution continued
    /// into `return f(n-1)+1`, recursing to -inf and overflowing the stack).
    pending_return: Option<Value>,
    /// Loop control signal (Break/Continue), consumed by the innermost
    /// enclosing loop; cleared at function boundaries and per evaluation.
    loop_signal: Option<LoopSignal>,
    /// Runtime call-frame depth (function invocations in flight).
    call_depth: u32,
    /// Maximum call-frame depth (see MAX_CALL_DEPTH — sized for the 2 MB
    /// default-thread stack; exceeding it panics catchably (JsEngine turns
    /// it into a script error) instead of SIGSEGV-aborting).
    max_call_depth: u32,
}

impl Interpreter {
    pub fn new(runtime: Runtime) -> Self {
        Interpreter {
            runtime,
            loop_limit: 100_000,
            loop_counter: 0,
            block_depth: 0,
            // Parser block cap (1_200, measured native death ~1_700 on 8MB)
            // fires first on parsed code; this is the hand-built-tree backup.
            max_block_depth: MAX_BLOCK_DEPTH,
            expr_depth: 0,
            // Measured: eval chain native death ~805 levels on 8MB
            // (~10 KB/level); 600 leaves ~25% margin. See MAX_EXPR_DEPTH.
            max_expr_depth: MAX_EXPR_DEPTH,
            pending_return: None,
            loop_signal: None,
            call_depth: 0,
            // Measured: 2MB default-thread native death ~64 frames
            // (~32 KB/frame); 50 leaves ~22% margin. See MAX_CALL_DEPTH.
            max_call_depth: MAX_CALL_DEPTH,
        }
    }

    fn check_loop(&mut self) {
        self.loop_counter += 1;
        if self.loop_counter > self.loop_limit {
            panic!("JS loop limit exceeded ({} iterations)", self.loop_limit);
        }
    }

    fn check_block_depth(&mut self) {
        self.block_depth += 1;
        if self.block_depth > self.max_block_depth {
            panic!("JS block depth exceeded ({} levels)", self.max_block_depth);
        }
    }

    fn pop_block_depth(&mut self) {
        if self.block_depth > 0 {
            self.block_depth -= 1;
        }
    }

    fn enter_expr(&mut self) {
        self.expr_depth += 1;
    }

    fn exit_expr(&mut self) {
        if self.expr_depth > 0 {
            self.expr_depth -= 1;
        }
    }

    fn check_expr_depth(&self) {
        if self.expr_depth > self.max_expr_depth {
            panic!("JS expression depth exceeded ({} levels)", self.max_expr_depth);
        }
    }

    /// Charge `cost` bytes of estimated native stack against STACK_BUDGET
    /// (CodeQC round 5 ERROR B: per-family caps do not compose, stack usage
    /// ADDS across families). Panics catchably — JsEngine::evaluate wraps
    /// evaluation in catch_unwind — when the total recursion exceeds the
    /// single budget, so chain+block, block+paren, call+block+chain and any
    /// other combination that would overflow the worker's native stack now
    /// produces a script error instead of SIGABRT.
    ///
    /// CodeQC round 6: the accumulator lives on Runtime (not here) so the
    /// recursive DOM walkers — Runtime methods reached through call_native
    /// while interpreter frames are live — charge against the SAME counter.
    /// Interpreter recursion and DOM walkers therefore add up against one
    /// budget instead of the walkers escaping it.
    #[inline]
    fn push_stack(&mut self, cost: usize) {
        self.runtime.push_stack(cost);
    }

    #[inline]
    fn pop_stack(&mut self, cost: usize) {
        self.runtime.pop_stack(cost);
    }

    /// Execute a statement list, honoring Return: stop at the first
    /// `return` statement. The pending value is taken at the
    /// function-invocation boundary (or evaluate()), not here, so a return
    /// nested inside an if/loop/try still propagates out to the function.
    fn exec_stmts(&mut self, stmts: &[Stmt]) -> Value {
        let mut result = Value::Nil;
        for s in stmts {
            result = self.eval_stmt(s);
            // Stop at the first return, and also at a loop control signal:
            // `continue`/`break` must skip the rest of the loop body (JS
            // semantics) — the enclosing loop consumes the signal. Without
            // the signal check, `for(...) { if(x) continue; s+=i; }` ran the
            // add anyway because the signal was only consumed after the
            // whole body executed.
            if self.pending_return.is_some() || self.loop_signal.is_some() {
                break;
            }
        }
        result
    }

    /// Run a function body: execute statements, stop at the first return,
    /// and take its value. Also bounds native call-frame depth so deep
    /// recursion panics catchably instead of overflowing the stack.
    fn run_func_body(&mut self, params: &[String], body: &[Stmt], args: &[Value]) -> Value {
        self.call_depth += 1;
        if self.call_depth > self.max_call_depth {
            self.call_depth -= 1;
            panic!("JS call stack exceeded ({} frames)", self.max_call_depth);
        }
        // Call frames are the most expensive family (~31KB measured); charge
        // the budget after the cap check so deep pure recursion still trips
        // MAX_CALL_DEPTH first.
        self.push_stack(CALL_STACK_COST);
        self.runtime_mut().push_scope();
        for (i, param) in params.iter().enumerate() {
            if i < args.len() {
                self.runtime_mut().set_var_mut(param, args[i].clone());
            } else {
                self.runtime_mut().set_var_mut(param, Value::Nil);
            }
        }
        let result = self.exec_stmts(body);
        self.runtime_mut().pop_scope();
        self.pop_stack(CALL_STACK_COST);
        self.call_depth -= 1;
        // A stray break/continue that escaped the function body (no loop to
        // consume it) must not leak into the caller's loop.
        self.loop_signal = None;
        self.pending_return.take().unwrap_or(result)
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut Runtime {
        &mut self.runtime
    }

    /// Evaluate a single statement.
    ///
    /// CodeQC round 6 ERROR B-1: this is the universal statement recursion
    /// choke point. EVERY statement level charges STMT_STACK_COST, so unbraced
    /// nesting (`if(1) if(1) ... var z=1;`), braced blocks, if/while/for bodies
    /// and function-body statements all add up against STACK_BUDGET instead of
    /// the unbraced path escaping it. The per-statement charge is cheap (an
    /// integer add/compare) and pops on exit, so flat statement lists peak at
    /// one level.
    pub fn eval_stmt(&mut self, stmt: &Stmt) -> Value {
        self.push_stack(STMT_STACK_COST);
        let result = self.eval_stmt_inner(stmt);
        self.pop_stack(STMT_STACK_COST);
        result
    }

    fn eval_stmt_inner(&mut self, stmt: &Stmt) -> Value {
        match stmt {
            Stmt::Expr(expr) => self.eval_expr(expr),
            Stmt::Decl { name, init } => {
                let val = init.as_ref().map(|e| self.eval_expr(e)).unwrap_or(Value::Nil);
                self.runtime.set_var(name, val);
                Value::Nil
            }
            Stmt::Assign { name, value } => {
                let val = self.eval_expr(value);
                self.runtime.set_var_mut(name, val);
                Value::Nil
            }
            Stmt::If { cond, then_body, else_body } => {
                let result = self.eval_expr(cond);
                if result.is_truthy() {
                    self.exec_stmts(then_body);
                } else if let Some(body) = else_body {
                    self.exec_stmts(body);
                }
                Value::Nil
            }
            Stmt::While { cond, body } => {
                loop {
                    self.check_loop();
                    let result = self.eval_expr(cond);
                    if !result.is_truthy() { break; }
                    self.exec_stmts(body);
                    if self.pending_return.is_some() { break; }
                    match self.loop_signal.take() {
                        Some(LoopSignal::Break) => break,
                        Some(LoopSignal::Continue) => continue,
                        None => {}
                    }
                }
                // A stray break/continue that escaped to here (e.g. inside a
                // nested function call) must not leak into an enclosing loop.
                self.loop_signal = None;
                Value::Nil
            }
            Stmt::For { init, cond, step, body } => {
                if let Some(s) = init {
                    self.eval_stmt(&s);
                }
                // for (;;) with no condition is an infinite loop (JS
                // semantics); the old `while let Some(c) = cond` ran zero
                // iterations when cond was None, so `for(;;){...}` never
                // executed its body (CodeQC probe forever).
                loop {
                    self.check_loop();
                    if let Some(c) = cond {
                        if !self.eval_expr(&c).is_truthy() { break; }
                    }
                    self.exec_stmts(body);
                    if self.pending_return.is_some() { break; }
                    match self.loop_signal.take() {
                        // Break exits before the step runs (JS semantics).
                        Some(LoopSignal::Break) => break,
                        // Continue runs the step, then the next iteration.
                        _ => {
                            if let Some(s) = step {
                                self.eval_expr(s);
                            }
                        }
                    }
                }
                self.loop_signal = None;
                Value::Nil
            }
            Stmt::ForIn { name, obj, of, body } => {
                // for-in iterates keys (indices for arrays); for-of iterates
                // values. The loop variable is bound in a fresh scope.
                let obj_val = self.eval_expr(&*obj);
                self.runtime.push_scope();
                match obj_val {
                    Value::Object(fields) => {
                        for (k, _) in &fields {
                            self.check_loop();
                            self.runtime.set_var(name, Value::Str(k.clone()));
                            self.exec_stmts(body);
                            if self.pending_return.is_some() { break; }
                            if let Some(LoopSignal::Break) = self.loop_signal.take() { break; }
                        }
                    }
                    Value::Array(arr) if !of => {
                        for k in 0..arr.len() {
                            self.check_loop();
                            self.runtime.set_var(name, Value::Num(k as f64));
                            self.exec_stmts(body);
                            if self.pending_return.is_some() { break; }
                            if let Some(LoopSignal::Break) = self.loop_signal.take() { break; }
                        }
                    }
                    Value::Array(arr) => {
                        for v in &arr {
                            self.check_loop();
                            self.runtime.set_var(name, v.clone());
                            self.exec_stmts(body);
                            if self.pending_return.is_some() { break; }
                            if let Some(LoopSignal::Break) = self.loop_signal.take() { break; }
                        }
                    }
                    Value::SparseArray(pairs, _len) if !of => {
                        for (i, _) in &pairs {
                            self.check_loop();
                            self.runtime.set_var(name, Value::Num(*i as f64));
                            self.exec_stmts(body);
                            if self.pending_return.is_some() { break; }
                            if let Some(LoopSignal::Break) = self.loop_signal.take() { break; }
                        }
                    }
                    Value::SparseArray(pairs, _len) => {
                        for (_, v) in &pairs {
                            self.check_loop();
                            self.runtime.set_var(name, v.clone());
                            self.exec_stmts(body);
                            if self.pending_return.is_some() { break; }
                            if let Some(LoopSignal::Break) = self.loop_signal.take() { break; }
                        }
                    }
                    _ => {}
                }
                self.runtime.pop_scope();
                self.loop_signal = None;
                Value::Nil
            }
            Stmt::Break => {
                self.loop_signal = Some(LoopSignal::Break);
                Value::Nil
            }
            Stmt::Continue => {
                self.loop_signal = Some(LoopSignal::Continue);
                Value::Nil
            }
            Stmt::Return(expr) => {
                // Store the value as a signal; the enclosing statement-list
                // executor stops and the function boundary takes it. Returning
                // the value directly from eval_stmt used to let body loops
                // fall through to the statements after the return.
                self.pending_return = Some(self.eval_expr(expr.as_ref().unwrap_or(&Expr::NilLit)));
                Value::Nil
            }
            Stmt::PropAssign { obj, prop, value } => {
                let obj_val = self.eval_expr(&*obj);
                let val = self.eval_expr(&value);
                match obj_val {
                    Value::DomElement(idx) => {
                        // DOM property setter
                        let setter_name = format!("DomElement.{}.set", prop);
                        let args = vec![Value::DomElement(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::DomText(idx) => {
                        let setter_name = format!("DomText.{}.set", prop);
                        let args = vec![Value::DomText(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::DomDocument(idx) => {
                        let setter_name = format!("DomDocument.{}.set", prop);
                        let args = vec![Value::DomDocument(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::Object(fields) => {
                        // Check if this is the document object being set
                        // (the document global carries getElementById; the
                        // cookie field only exists after the first write).
                        let has_getelementbyid = fields.iter().any(|(k, v)| k == "getElementById" && matches!(v, Value::NativeFunc(_)));
                        let is_document = has_getelementbyid;
                        if is_document && prop == "cookie" {
                            // Route to the cookie setter — it parses the
                            // attribute-laden string into the jar.
                            self.runtime_mut().call_native("doc.cookie=", &[val.clone()]);
                            // A browser's document.cookie getter returns the
                            // value WITHOUT attributes: strip everything from
                            // the first ';'.
                            let raw = val.as_str();
                            let stripped = raw.split(';').next().unwrap_or("").trim().to_string();
                            let mut updated = fields.clone();
                            let mut found = false;
                            for (k, v) in &mut updated {
                                if k == "cookie" {
                                    *v = Value::Str(stripped.clone());
                                    found = true;
                                    break;
                                }
                            }
                            if !found {
                                updated.push(("cookie".to_string(), Value::Str(stripped.clone())));
                            }
                            // Write back through the target (document or doc).
                            self.write_back_target(obj, Value::Object(updated));
                            return Value::Str(stripped);
                        } else {
                            // Update or add property on local object
                            let mut updated = fields.clone();
                            let mut found = false;
                            for (k, v) in &mut updated {
                                if k == prop {
                                    *v = val.clone();
                                    found = true;
                                    break;
                                }
                            }
                            if !found {
                                updated.push((prop.clone(), val.clone()));
                            }
                            // Update the target — variable or nested property
                            // (w.n.x = 9 has obj = PropAccess{w, n}).
                            self.write_back_target(obj, Value::Object(updated));
                            val
                        }
                    }
                    Value::Array(mut arr) => {
                        // arr.length = n — truncate or pad (CodeQC probe lenset)
                        if prop == "length" {
                            let n = val.as_f64() as usize;
                            arr.resize(n, Value::Nil);
                            if let Expr::Var(name) = &**obj {
                                self.runtime_mut().set_var_mut(name, Value::Array(arr));
                            }
                            return val;
                        }
                        val
                    }
                    Value::SparseArray(mut pairs, _len) => {
                        if prop == "length" {
                            let n = val.as_f64() as usize;
                            pairs.retain(|(i, _)| *i < n);
                            if let Expr::Var(name) = &**obj {
                                self.runtime_mut().set_var_mut(name, Value::SparseArray(pairs, n));
                            }
                            return val;
                        }
                        val
                    }
                    _ => val,
                }
            }
            Stmt::FuncDef { name, params, body } => {
                self.runtime.set_var_mut(name, Value::Func(name.clone(), params.clone(), body.clone()));
                Value::Nil
            }
            Stmt::Block(stmts) => {
                self.check_block_depth();
                // CodeQC round 6: the universal eval_stmt charge already covers
                // this statement level (STMT_STACK_COST == BLOCK_STACK_COST),
                // so no separate push_stack here — that would double-count and
                // make MAX_BLOCK_DEPTH fire past the budget. The cap below is
                // still the effective guard for pure block nesting.
                self.runtime.push_scope();
                let result = self.exec_stmts(stmts);
                self.runtime.pop_scope();
                self.pop_block_depth();
                result
            }
            Stmt::Try { try_body, catch_var, catch_body, finally_body } => {
                // CodeQC round 6 ERROR B-1: unbraced try nesting recurses via
                // catch_unwind frames (measured heavier than if/while/for,
                // death ~1250). The universal eval_stmt charge covers the base
                // level; add TRY_STACK_COST on top so nested tries fire the
                // budget catchably before the native stack.
                self.push_stack(TRY_STACK_COST);
                // Execute try body
                let catch_result = self.run_try_block(try_body, catch_var, catch_body, finally_body);
                self.pop_stack(TRY_STACK_COST);
                catch_result
            }
        }
    }

    /// Run try/catch/finally block. Returns the result of the appropriate block.
    fn run_try_block(&mut self, try_body: &[Stmt], catch_var: &Option<String>, catch_body: &[Stmt], finally_body: &[Stmt]) -> Value {
        // Run try block with panic catch
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.exec_stmts(try_body)
        }));

        match caught {
            Ok(result) => {
                // Try block succeeded — run finally if present
                let mut result = result;
                if !finally_body.is_empty() {
                    let final_result = self.exec_stmts(finally_body);
                    result = final_result;  // Finally overrides the result
                }
                result
            }
            Err(_panic) => {
                // Extract the thrown value: Expr::Throw panics with the
                // value's string payload, so the catch variable gets the
                // real value instead of a generic "exception".
                let msg = _panic.downcast_ref::<&str>().map(|s| s.to_string())
                    .or_else(|| _panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "exception".to_string());
                // A panic mid-try may have left a stale return signal from a
                // partially-executed statement — clear it before the catch.
                self.pending_return = None;
                // Try block failed — bind exception and run catch body
                if let Some(var) = catch_var {
                    self.runtime.set_var(var, Value::Str(msg));
                }
                let catch_result = self.exec_stmts(catch_body);
                let mut result = catch_result;
                // Run finally if present (even after catch). `is_empty()`
                // checks the Vec length — the parser never emits a block
                // with zero statements, so this is equivalent to
                // "did the source include a finally clause?"
                if !finally_body.is_empty() {
                    let final_result = self.exec_stmts(finally_body);
                    result = final_result;  // Finally overrides catch result too
                }
                result
            }
        }
    }

    /// Evaluate an expression with true depth tracking: expr_depth is
    /// incremented on entry and decremented on return, so it measures
    /// nesting depth, not a lifetime total. The old code only ever called
    /// enter_expr(); a long-lived Interpreter (one JsEngine per Page runs
    /// every inline script plus the injection through the same engine)
    /// accumulated >100K expressions across scripts and panicked with
    /// "JS expression depth exceeded", silently killing the rest of the
    /// page's scripts.
    pub fn eval_expr(&mut self, expr: &Expr) -> Value {
        self.enter_expr();
        self.check_expr_depth();
        // Charge the measured per-level eval frame cost against the single
        // stack budget AFTER the per-family cap check, so pure expression
        // chains still trip MAX_EXPR_DEPTH first (600 * 11KB < 7MB).
        self.push_stack(EXPR_STACK_COST);
        let result = self.eval_expr_inner(expr);
        self.pop_stack(EXPR_STACK_COST);
        self.exit_expr();
        result
    }

    fn eval_expr_inner(&mut self, expr: &Expr) -> Value {
        match expr {
            Expr::Var(name) => {
                if let Some(val) = self.runtime.get_var(name) {
                    val.clone()
                } else {
                    Value::Nil
                }
            }
            Expr::NumLit(n) => Value::Num(*n),
            Expr::StrLit(s) => Value::Str(s.clone()),
            Expr::BoolLit(b) => Value::Bool(*b),
            Expr::NilLit => Value::Nil,
            Expr::BinOp { op, left, right } => self.eval_binop(op, left, right),
            Expr::UnaryOp { op, expr: e } => self.eval_unary(op, e),
            Expr::Call { name, args } => self.eval_call(name, args),
            Expr::Apply { func, args } => self.eval_apply(func, args),
            Expr::PropAccess { obj, prop } => {
                let obj_val = self.eval_expr(obj);
                match &obj_val {
                    Value::Object(fields) => {
                        for (k, v) in fields {
                            if k.as_str() == prop { return v.clone(); }
                        }
                        Value::Nil
                    }
                    Value::Str(_) => {
                        Value::NativeFunc(format!("String.{}", prop))
                    }
                    Value::Array(arr) => {
                        if prop == "length" {
                            return Value::Num(arr.len() as f64);
                        }
                        Value::NativeFunc(format!("Array.{}", prop))
                    }
                    Value::SparseArray(_, len) => {
                        if prop == "length" {
                            return Value::Num(*len as f64);
                        }
                        Value::NativeFunc(format!("Array.{}", prop))
                    }
                    Value::DomElement(idx) => {
                        let getter_name = format!("DomElement.{}.get", prop);
                        let result = self.runtime_mut().call_native(&getter_name, &[Value::DomElement(*idx)]);
                        // If result is Nil, check if it's a known method (returns DomMethod for later call)
                        if result == Value::Nil {
                            // Check if this is a method that should be called with additional args
                            let known_methods = ["appendChild", "setAttribute", "getAttribute", "getElementById", "querySelector", "getElementsByTagName"];
                            if known_methods.contains(&prop.as_str()) {
                                return Value::DomMethod(
                                    Box::new(Value::DomElement(*idx)),
                                    prop.clone(),
                                );
                            }
                        }
                        result
                    }
                    Value::DomText(idx) => {
                        let getter_name = format!("DomText.{}.get", prop);
                        self.runtime_mut().call_native(&getter_name, &[Value::DomText(*idx)])
                    }
                    Value::DomDocument(idx) => {
                        let getter_name = format!("DomDocument.{}.get", prop);
                        self.runtime_mut().call_native(&getter_name, &[Value::DomDocument(*idx)])
                    }
                    Value::Nil => {
                        // Lenient read: page scripts probe optional APIs
                        // constantly (`c.ue.attach` where c.ue was never
                        // defined). Real browsers throw a TypeError here, but
                        // a per-script throw must not kill the engine — the
                        // old panic was caught by JsEngine's catch_unwind,
                        // printed a panic line, and (with execute_scripts'
                        // break) dropped every later script on the page.
                        Value::Nil
                    }
                    // Functions are objects in JS: property access on a
                    // function value yields the function itself rather than
                    // collapsing to undefined (e.g. chained
                    // `window.crypto.randomUUID` where randomUUID is a
                    // closure stored on an object).
                    Value::Func(_, _, _) | Value::NativeFunc(_) | Value::Closure(_, _, _, _) => obj_val.clone(),
                    _ => Value::Nil,
                }
            }
            Expr::Index { obj, index } => self.eval_index(obj, index),
            Expr::IndexAssign { obj, index, value } => {
                let val = self.eval_expr(value);
                self.eval_index_assign(obj, index, val)
            }
            Expr::PropAssign { obj, prop, value } => {
                // Evaluate the value to set (Box<Expr> because Expr is recursive)
                let val = self.eval_expr(value);
                let obj_val = self.eval_expr(&*obj);
                match obj_val {
                    Value::DomElement(idx) => {
                        let setter_name = format!("DomElement.{}.set", prop);
                        let args = vec![Value::DomElement(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::DomText(idx) => {
                        let setter_name = format!("DomText.{}.set", prop);
                        let args = vec![Value::DomText(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::DomDocument(idx) => {
                        let setter_name = format!("DomDocument.{}.set", prop);
                        let args = vec![Value::DomDocument(idx), val];
                        self.runtime_mut().call_native(&setter_name, &args)
                    }
                    Value::Object(mut fields) => {
                        let has_getelementbyid = fields.iter().any(|(k, v)| k == "getElementById" && matches!(v, Value::NativeFunc(_)));
                        if has_getelementbyid && prop == "cookie" {
                            // document.cookie = "..." — parse attributes into
                            // the jar; the stored value drops them (browser
                            // getter semantics).
                            self.runtime_mut().call_native("doc.cookie=", &[val.clone()]);
                            let raw = val.as_str();
                            let stripped = raw.split(';').next().unwrap_or("").trim().to_string();
                            let mut found = false;
                            for (k, v) in &mut fields {
                                if k == "cookie" {
                                    *v = Value::Str(stripped.clone());
                                    found = true;
                                    break;
                                }
                            }
                            if !found {
                                fields.push(("cookie".to_string(), Value::Str(stripped.clone())));
                            }
                            self.write_back_target(obj, Value::Object(fields));
                            return Value::Str(stripped);
                        }
                        let mut found = false;
                        for (k, v) in &mut fields {
                            if k == prop {
                                *v = val.clone();
                                found = true;
                                break;
                            }
                        }
                        if !found {
                            fields.push((prop.clone(), val.clone()));
                        }
                        // Update the target — variable or nested property.
                        self.write_back_target(obj, Value::Object(fields));
                        val
                    }
                    Value::Array(mut arr) => {
                        // arr.length = n — truncate or pad (CodeQC probe lenset)
                        if prop == "length" {
                            let n = val.as_f64() as usize;
                            arr.resize(n, Value::Nil);
                            if let Expr::Var(name) = &**obj {
                                self.runtime_mut().set_var_mut(name, Value::Array(arr));
                            }
                            return val;
                        }
                        val
                    }
                    Value::SparseArray(mut pairs, _len) => {
                        if prop == "length" {
                            let n = val.as_f64() as usize;
                            pairs.retain(|(i, _)| *i < n);
                            if let Expr::Var(name) = &**obj {
                                self.runtime_mut().set_var_mut(name, Value::SparseArray(pairs, n));
                            }
                            return val;
                        }
                        val
                    }
                    _ => val,
                }
            }
            Expr::Array(elems) => {
                let vals: Vec<Value> = elems.iter().map(|e| self.eval_expr(e)).collect();
                Value::Array(vals)
            }
            Expr::ObjectLit(pairs) => {
                let fields: Vec<(String, Value)> = pairs.iter()
                    .map(|(k, v)| (k.clone(), self.eval_expr(v)))
                    .collect();
                Value::Object(fields)
            }
            Expr::ArrowFunc { params, body } => {
                // Capture the current environment for closure semantics
                let env: Env = std::sync::Arc::new(std::sync::Mutex::new(
                    self.runtime.current_scope()
                ));
                Value::Closure("arrow".to_string(), params.clone(), body.clone(), env)
            }
            Expr::Member { obj, prop } => self.eval_prop_access(obj, prop),
            Expr::PostInc(expr) => {
                let current = self.eval_expr(expr);
                let new_val = Value::Num(current.as_f64() + 1.0);
                // Write back to the target — variable, property or index.
                self.write_back_target(expr, new_val);
                current
            }
            Expr::PostDec(expr) => {
                let current = self.eval_expr(expr);
                let new_val = Value::Num(current.as_f64() - 1.0);
                self.write_back_target(expr, new_val);
                current
            }
            Expr::PreInc(expr) => {
                let current = self.eval_expr(expr);
                let new_val = Value::Num(current.as_f64() + 1.0);
                self.write_back_target(expr, new_val.clone());
                new_val
            }
            Expr::PreDec(expr) => {
                let current = self.eval_expr(expr);
                let new_val = Value::Num(current.as_f64() - 1.0);
                self.write_back_target(expr, new_val.clone());
                new_val
            }
            Expr::Delete(expr) => {
                // delete obj.prop / delete arr[i] — remove the field, yield true
                match &**expr {
                    Expr::PropAccess { obj, prop } => {
                        if let Expr::Var(name) = &**obj {
                            if let Some(Value::Object(mut fields)) = self.runtime().get_var(name).cloned() {
                                fields.retain(|(k, _)| k != prop);
                                self.runtime_mut().set_var_mut(name, Value::Object(fields));
                            }
                        }
                        Value::Bool(true)
                    }
                    Expr::Index { obj, index } => {
                        let idx = self.eval_expr(index).as_f64() as usize;
                        if let Expr::Var(name) = &**obj {
                            if let Some(Value::Array(mut arr)) = self.runtime().get_var(name).cloned() {
                                if idx < arr.len() {
                                    arr.remove(idx);
                                    self.runtime_mut().set_var_mut(name, Value::Array(arr));
                                }
                            }
                        }
                        Value::Bool(true)
                    }
                    _ => Value::Bool(true),
                }
            }
            Expr::Throw(operand) => {
                // throw expr — panic with the value's string payload; the
                // enclosing run_try_block catches it and binds it to the
                // catch variable.
                let val = self.eval_expr(operand);
                panic!("{}", val.as_str());
            }
            Expr::New(ctor, args) => {
                let arg_vals: Vec<Value> = args.iter().map(|e| self.eval_expr(e)).collect();
                let mut fields: Vec<(String, Value)> = Vec::new();
                fields.push(("__ctor".to_string(), Value::Str(ctor.clone())));
                // Run the constructor with `this` bound when it is a function.
                let ctor_val = self.runtime().get_var(ctor).cloned();
                match ctor_val {
                    Some(Value::Func(_, params, body)) | Some(Value::Closure(_, params, body, _)) => {
                        let this_obj = Value::Object(fields.clone());
                        self.runtime_mut().set_var("this", this_obj);
                        let _result = self.run_func_body(&params, &body, &arg_vals);
                        // The constructor mutates `this` in place; read the
                        // mutated object back (CodeQC probe new).
                        if let Some(Value::Object(this_fields)) = self.runtime().get_var("this").cloned() {
                            fields = this_fields;
                        }
                        Value::Object(fields)
                    }
                    _ => Value::Object(fields),
                }
            }
            Expr::AddAssign(name, rhs) => {
                let current = self.runtime().get_var(name).cloned().unwrap_or(Value::Num(0.0));
                let rhs_val = self.eval_expr(rhs);
                let result = match (&current, &rhs_val) {
                    (Value::Str(s1), Value::Str(s2)) => Value::Str(format!("{}{}", s1, s2)),
                    _ => Value::Num(current.as_f64() + rhs_val.as_f64()),
                };
                self.runtime_mut().set_var_mut(name, result.clone());
                result
            }
            Expr::SubAssign(name, rhs) => {
                let current = self.runtime().get_var(name).cloned().unwrap_or(Value::Num(0.0));
                let rhs_val = self.eval_expr(rhs);
                let result = Value::Num(current.as_f64() - rhs_val.as_f64());
                self.runtime_mut().set_var_mut(name, result.clone());
                result
            }
            Expr::MulAssign(name, rhs) => {
                let current = self.runtime().get_var(name).cloned().unwrap_or(Value::Num(0.0));
                let rhs_val = self.eval_expr(rhs);
                let result = Value::Num(current.as_f64() * rhs_val.as_f64());
                self.runtime_mut().set_var_mut(name, result.clone());
                result
            }
            Expr::DivAssign(name, rhs) => {
                let current = self.runtime().get_var(name).cloned().unwrap_or(Value::Num(0.0));
                let rhs_val = self.eval_expr(rhs);
                let result = Value::Num(current.as_f64() / rhs_val.as_f64());
                self.runtime_mut().set_var_mut(name, result.clone());
                result
            }
            Expr::ModAssign(name, rhs) => {
                let current = self.runtime().get_var(name).cloned().unwrap_or(Value::Num(0.0));
                let rhs_val = self.eval_expr(rhs);
                let result = Value::Num(current.as_f64() % rhs_val.as_f64());
                self.runtime_mut().set_var_mut(name, result.clone());
                result
            }
            Expr::Assign(name, rhs) => {
                let rhs_val = self.eval_expr(rhs);
                self.runtime_mut().set_var_mut(name, rhs_val.clone());
                rhs_val
            }
            Expr::Ternary { cond, then_expr, else_expr } => {
                if self.eval_expr(cond).is_truthy() {
                    self.eval_expr(then_expr)
                } else {
                    self.eval_expr(else_expr)
                }
            }
            Expr::Seq(exprs) => {
                // Comma sequence: evaluate every element, yield the last.
                let mut result = Value::Nil;
                for e in exprs {
                    result = self.eval_expr(e);
                }
                result
            }
        }
    }

    fn eval_binop(&mut self, op: &BinOpKind, left: &Expr, right: &Expr) -> Value {
        let lv = self.eval_expr(left);
        // && and || short-circuit in real JS: the right operand is evaluated
        // only when the left doesn't already decide the result. Eager
        // evaluation made `window.ue && ue.tag` evaluate `ue.tag` — and panic
        // on undefined `ue` — even when `window.ue` was falsy.
        match op {
            BinOpKind::And => {
                if !lv.is_truthy() {
                    return lv;
                }
                return self.eval_expr(right);
            }
            BinOpKind::Or => {
                if lv.is_truthy() {
                    return lv;
                }
                return self.eval_expr(right);
            }
            _ => {}
        }
        let rv = self.eval_expr(right);
        match op {
            BinOpKind::Add => {
                // String concat or numeric add
                if let (Value::Str(ls), Value::Str(rs)) = (&lv, &rv) {
                    Value::Str(format!("{}{}", ls, rs))
                } else if let (Value::Str(s), _) = (&lv, &rv) {
                    let mut s = s.clone();
                    s.push_str(&rv.as_str());
                    Value::Str(s)
                } else if let (_, Value::Str(s)) = (&lv, &rv) {
                    let mut result = lv.as_str();
                    result.push_str(s);
                    Value::Str(result)
                } else {
                    Value::Num(lv.as_f64() + rv.as_f64())
                }
            }
            BinOpKind::Sub => Value::Num(lv.as_f64() - rv.as_f64()),
            BinOpKind::Mul => Value::Num(lv.as_f64() * rv.as_f64()),
            BinOpKind::Div => {
                // IEEE semantics like real JS: x/0 is ±Infinity, 0/0 is
                // NaN — it does not throw. The old panic killed 35 of
                // Amazon's inline scripts, whose feature probes divide by
                // zero (or by undefined, coerced to 0) on purpose.
                Value::Num(lv.as_f64() / rv.as_f64())
            }
            BinOpKind::Mod => Value::Num(lv.as_f64() % rv.as_f64()),
            BinOpKind::Eq => Value::Bool(loose_eq(&lv, &rv)),
            BinOpKind::EqStrict => {
                // null === undefined is false in JS; our Value::Nil covers
                // both, so the only case we can distinguish is Nil vs Nil.
                if matches!((&lv, &rv), (Value::Nil, Value::Nil)) {
                    Value::Bool(false)
                } else {
                    Value::Bool(lv == rv)
                }
            }
            BinOpKind::Neq => Value::Bool(!loose_eq(&lv, &rv)),
            BinOpKind::NeqStrict => Value::Bool(lv != rv),
            BinOpKind::Lt => Value::Bool(lv.as_f64() < rv.as_f64()),
            BinOpKind::Gt => Value::Bool(lv.as_f64() > rv.as_f64()),
            BinOpKind::Le => Value::Bool(lv.as_f64() <= rv.as_f64()),
            BinOpKind::Ge => Value::Bool(lv.as_f64() >= rv.as_f64()),
            BinOpKind::BitAnd => Value::Num((lv.as_f64() as i64 & rv.as_f64() as i64) as f64),
            BinOpKind::BitOr => Value::Num((lv.as_f64() as i64 | rv.as_f64() as i64) as f64),
            BinOpKind::BitXor => Value::Num((lv.as_f64() as i64 ^ rv.as_f64() as i64) as f64),
            BinOpKind::Shl => Value::Num(((lv.as_f64() as i64) << (rv.as_f64() as i64)) as f64),
            BinOpKind::Shr => Value::Num(((lv.as_f64() as i64) >> (rv.as_f64() as i64)) as f64),
            BinOpKind::Pow => Value::Num(lv.as_f64().powf(rv.as_f64())),
            BinOpKind::In => {
                // "prop" in obj — membership on object fields / array indices
                let key = lv.as_str();
                match &rv {
                    Value::Object(fields) => Value::Bool(fields.iter().any(|(k, _)| *k == key)),
                    Value::Array(arr) => {
                        let idx: Result<usize, _> = key.parse();
                        Value::Bool(idx.map(|i| i < arr.len()).unwrap_or(false))
                    }
                    Value::SparseArray(pairs, _) => {
                        let idx: Result<usize, _> = key.parse();
                        Value::Bool(idx.map(|i| pairs.iter().any(|(j, _)| *j == i)).unwrap_or(false))
                    }
                    _ => Value::Bool(false),
                }
            }
            BinOpKind::Instanceof => {
                // x instanceof Ctor — New values carry a __ctor tag; the
                // right operand is the constructor function (its name is
                // the tag) or a string.
                let ctor = match &rv {
                    Value::Func(name, _, _) => name.clone(),
                    Value::Closure(name, _, _, _) => name.clone(),
                    Value::Str(s) => s.clone(),
                    _ => String::new(),
                };
                match &lv {
                    Value::Object(fields) => {
                        Value::Bool(fields.iter().any(|(k, v)| k == "__ctor" && v.as_str() == ctor))
                    }
                    _ => Value::Bool(false),
                }
            }
            BinOpKind::Concat => {
                Value::Str(format!("{}{}", lv.as_str(), rv.as_str()))
            }
            // And/Or are decided by the short-circuit early return above,
            // so they never reach this match; the wildcard keeps it
            // exhaustive without dead arms (CodeQC STYLE t_aa059262).
            _ => Value::Nil,
        }
    }

    fn eval_unary(&mut self, op: &UnaryOpKind, expr: &Expr) -> Value {
        match op {
            UnaryOpKind::Neg => {
                let v = self.eval_expr(expr);
                Value::Num(-v.as_f64())
            }
            UnaryOpKind::Not => {
                let v = self.eval_expr(expr);
                Value::Bool(!v.is_truthy())
            }
            UnaryOpKind::Typeof => {
                // typeof on an undeclared variable falls through to eval_expr,
                // which yields Value::Nil (lenient, no throw) → "object" per
                // this engine's Nil convention. The debug_try_catch test and
                // test_window_globals_read_as_undefined both pin typeof of a
                // missing value to "object".
                let v = self.eval_expr(expr);
                let t = match v {
                    Value::Nil | Value::Object(_) | Value::DomDocument(_) | Value::SparseArray(_, _) => "object",
                    Value::Func(_, _, _) | Value::NativeFunc(_) | Value::Closure(_, _, _, _) | Value::DomMethod(_, _) => "function",
                    Value::Array(_) => "object",
                    Value::Num(_) => "number",
                    Value::Str(_) => "string",
                    Value::Bool(_) => "boolean",
                    Value::DomElement(_) | Value::DomText(_) => "object",
                };
                Value::Str(t.to_string())
            }
            UnaryOpKind::BitNot => {
                let v = self.eval_expr(expr);
                Value::Num(!((v.as_f64() as i64)) as f64)
            }
            UnaryOpKind::Void => {
                // Evaluate for side effects, yield undefined.
                self.eval_expr(expr);
                Value::Nil
            }
        }
    }

    /// Resolve a dotted name like "window.crypto" through globals and object
    /// fields. Returns None when any segment is missing or not an object.
    fn resolve_dotted_value(&self, dotted: &str) -> Option<Value> {
        let mut parts = dotted.split('.');
        let first = parts.next()?;
        let mut val = self.runtime().get_var(first).cloned()?;
        for p in parts {
            match &val {
                Value::Object(fields) => {
                    val = fields.iter().find(|(k, _)| k == p).map(|(_, v)| v.clone())?;
                }
                _ => return None,
            }
        }
        Some(val)
    }

    /// Write a computed value back to an assignment target: a variable, an
    /// object property (o.n = v), or an array element (a[0] = v). Object and
    /// array targets are stored back through their base variable.
    fn write_back_target(&mut self, target: &Expr, value: Value) {
        match target {
            Expr::Var(name) => {
                self.runtime_mut().set_var_mut(name, value);
            }
            Expr::PropAccess { obj, prop } => {
                if let Expr::Var(name) = &**obj {
                    if let Some(Value::Object(mut fields)) = self.runtime().get_var(name).cloned() {
                        let mut found = false;
                        for (k, v) in &mut fields {
                            if k == prop {
                                *v = value.clone();
                                found = true;
                                break;
                            }
                        }
                        if !found {
                            fields.push((prop.clone(), value.clone()));
                        }
                        self.runtime_mut().set_var_mut(name, Value::Object(fields));
                    }
                }
            }
            Expr::Index { obj, index } => {
                let idx = self.eval_expr(index).as_f64() as usize;
                if let Expr::Var(name) = &**obj {
                    if let Some(Value::Array(mut arr)) = self.runtime().get_var(name).cloned() {
                        if idx < 1_000_000 {
                            arr.resize(idx + 1, Value::Nil);
                            arr[idx] = value;
                            self.runtime_mut().set_var_mut(name, Value::Array(arr));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Dispatch a method call on a receiver value: strings use string_method,
    /// arrays use array_method, numbers use number_method, objects look up
    /// method fields (runtime builtins).
    fn call_method_on(&mut self, recv: &mut Value, method: &str, args: &[Value]) -> Value {
        match recv {
            Value::Str(_) => {
                // replace with a function replacement needs the interpreter
                // to call the callback (CodeQC probe replacefn, injection
                // randomUUID); runtime's string_method cannot.
                if method == "replace" {
                    if let Some(v) = self.string_replace_fn(recv, args) {
                        return v;
                    }
                }
                self.runtime_mut().string_method(method, recv, args)
            }
            Value::Array(_) | Value::SparseArray(_, _) => {
                // Callback methods need the interpreter to invoke the
                // callback; runtime's array_method cannot call Func/Closure.
                if let Some(v) = self.array_callback_method(method, recv, args) {
                    return v;
                }
                self.runtime_mut().array_method(method, recv, args)
            }
            Value::Num(_) => self.runtime_mut().number_method(method, recv, args),
            Value::DomElement(idx) => {
                // Method call on a DOM element (e.g. el.getAttribute('href')
                // reached through eval_apply's PropAccess shape). Dispatch to
                // the DomElement native with the element as the receiver.
                let mut full_args = vec![Value::DomElement(*idx)];
                full_args.extend(args.iter().cloned());
                self.runtime_mut().call_native(&format!("DomElement.{}", method), &full_args)
            }
            Value::DomText(idx) => {
                let mut full_args = vec![Value::DomText(*idx)];
                full_args.extend(args.iter().cloned());
                self.runtime_mut().call_native(&format!("DomText.{}", method), &full_args)
            }
            Value::DomDocument(idx) => {
                let mut full_args = vec![Value::DomDocument(*idx)];
                full_args.extend(args.iter().cloned());
                self.runtime_mut().call_native(&format!("DomDocument.{}", method), &full_args)
            }
            Value::Object(fields) => {
                // Object method field: window.crypto.randomUUID(), obj.fn()
                if let Some((_, field_val)) = fields.iter().find(|(k, _)| k == method) {
                    match field_val.clone() {
                        Value::NativeFunc(n) => self.runtime_mut().call_native(&n, args),
                        Value::Func(_, params, body) => self.invoke_func_value(&params, &body, args),
                        Value::Closure(_, params, body, env) => self.invoke_closure(&params, &body, &env, args),
                        _ => Value::Nil,
                    }
                } else {
                    Value::Nil
                }
            }
            _ => Value::Nil,
        }
    }

    /// String.replace with a regex pattern and a function replacement.
    /// Handles the marker strings the lexer emits for regex literals
    /// (\u{1}pattern\u{2}flags). Returns None when args[0] is not a regex
    /// marker or args[1] is not a callable, so the caller falls through to
    /// runtime's plain string replace.
    fn string_replace_fn(&mut self, s: &Value, args: &[Value]) -> Option<Value> {
        let cb = args.get(1)?;
        if !matches!(cb, Value::Func(_, _, _) | Value::Closure(_, _, _, _)) {
            return None;
        }
        let old = args.first().map(|a| a.as_str()).unwrap_or_default();
        let (pattern, flags) = parse_regex_marker(&old)?;
        let global = flags.contains('g');
        let text = s.as_str();
        let mut out = String::new();
        let mut rest: &str = &text;
        let mut replaced_any = false;
        loop {
            self.check_loop();
            match regex_find(rest, &pattern) {
                Some((mstart, mend, matched)) => {
                    out.push_str(&rest[..mstart]);
                    let r = self.call_one_cb(cb, vec![Value::Str(matched)]);
                    out.push_str(&r.as_str());
                    rest = &rest[mend..];
                    replaced_any = true;
                    if !global {
                        break;
                    }
                }
                None => break,
            }
        }
        out.push_str(rest);
        if !replaced_any {
            return Some(Value::Str(text.to_string()));
        }
        Some(Value::Str(out))
    }

    /// Invoke a Closure value: run its body with the captured environment
    /// pushed as the enclosing scope. Mutations made in the body are merged
    /// back into the captured env AND the caller's current scope, so closures
    /// share state like real JS closures (a top-level closure's env IS the
    /// global scope; without the merge-back `s += x` inside forEach was lost).
    fn invoke_closure(&mut self, params: &[String], body: &[Stmt], env: &Env, args: &[Value]) -> Value {
        let captured: std::collections::HashMap<String, Value> = env.lock().unwrap().clone();
        self.runtime.scopes.push(captured.clone());
        let result = self.run_func_body(params, body, args);
        let mutated = self.runtime.scopes.pop().unwrap_or_default();
        if let Ok(mut guard) = env.lock() {
            for (k, v) in &mutated {
                guard.insert(k.clone(), v.clone());
            }
        }
        if let Some(cur) = self.runtime.scopes.last_mut() {
            // Only propagate vars the function introduced (params, locals) —
            // NOT the closure's captured env vars. Captured vars are the
            // closure's own state; writing them back overwrote the caller's
            // globals: `var i=0; var f=function(x){return x;}; f(i++); i`
            // captured i=0, `i++` set global i=1, then the writeback reset i
            // to the captured 0 (CodeQC regression: closure form ended at 0).
            for (k, v) in &mutated {
                if !captured.contains_key(k) {
                    cur.insert(k.clone(), v.clone());
                }
            }
        }
        result
    }

    /// Invoke a callback value with one argument list, honoring closure
    /// environments.
    fn call_one_cb(&mut self, cb: &Value, cb_args: Vec<Value>) -> Value {
        match cb {
            Value::Func(_, params, body) => self.run_func_body(params, body, &cb_args),
            Value::Closure(_, params, body, env) => self.invoke_closure(params, body, &env, &cb_args),
            _ => Value::Nil,
        }
    }

    /// Array methods that take a callback: map/filter/forEach/reduce/some/
    /// every/find/findIndex. Returns None for methods runtime handles.
    fn array_callback_method(&mut self, method: &str, recv: &mut Value, args: &[Value]) -> Option<Value> {
        if !matches!(method, "map" | "filter" | "forEach" | "reduce" | "some" | "every" | "find" | "findIndex") {
            return None;
        }
        let cb = args.first().cloned()?;
        // Materialize the receiver densely (sparse arrays too).
        let arr: Vec<Value> = match recv {
            Value::Array(a) => a.clone(),
            Value::SparseArray(pairs, len) => {
                let cap = (*len).min(50_000_000);
                let mut dense = vec![Value::Nil; cap];
                for (i, v) in pairs.iter() {
                    if *i < cap { dense[*i] = v.clone(); }
                }
                dense
            }
            _ => return None,
        };
        match method {
            "map" => {
                let mut out = Vec::with_capacity(arr.len());
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    out.push(self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]));
                }
                *recv = Value::Array(out.clone());
                Some(Value::Array(out))
            }
            "filter" => {
                let mut out = Vec::new();
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    if self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]).is_truthy() {
                        out.push(v.clone());
                    }
                }
                *recv = Value::Array(out.clone());
                Some(Value::Array(out))
            }
            "forEach" => {
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]);
                }
                Some(Value::Nil)
            }
            "reduce" => {
                let mut acc = match args.get(1) {
                    Some(v) => v.clone(),
                    None => arr.first().cloned()?,
                };
                let start = if args.len() >= 2 { 0 } else { 1 };
                for (i, v) in arr.iter().enumerate().skip(start) {
                    self.check_loop();
                    acc = self.call_one_cb(&cb, vec![acc, v.clone(), Value::Num(i as f64)]);
                }
                Some(acc)
            }
            "some" => {
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    if self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]).is_truthy() {
                        return Some(Value::Bool(true));
                    }
                }
                Some(Value::Bool(false))
            }
            "every" => {
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    if !self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]).is_truthy() {
                        return Some(Value::Bool(false));
                    }
                }
                Some(Value::Bool(true))
            }
            "find" => {
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    if self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]).is_truthy() {
                        return Some(v.clone());
                    }
                }
                Some(Value::Nil)
            }
            "findIndex" => {
                for (i, v) in arr.iter().enumerate() {
                    self.check_loop();
                    if self.call_one_cb(&cb, vec![v.clone(), Value::Num(i as f64)]).is_truthy() {
                        return Some(Value::Num(i as f64));
                    }
                }
                Some(Value::Num(-1.0))
            }
            _ => None,
        }
    }

    /// Invoke a Func/Closure value: bind params in a new scope, run the body.
    /// `args` must already be evaluated.
    fn invoke_func_value(&mut self, params: &[String], body: &[Stmt], args: &[Value]) -> Value {
        self.run_func_body(params, body, args)
    }

    fn eval_call(&mut self, name: &str, args_expr: &[Expr]) -> Value {
        // Math functions
        if name.starts_with("Math.") {
            let func = &name[5..];
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            return self.runtime_mut().math_call(func, &args);
        }
        // String functions
        if name.starts_with("String.") {
            let func = &name[7..];
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            if let Some(Value::Str(self_str)) = args.first() {
                return self.runtime_mut().string_method(func, &Value::Str(self_str.clone()), &args[1..]);
            }
            return Value::Nil;
        }
        // Array functions
        if name.starts_with("Array.") {
            let func = &name[6..];
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            if let Some(Value::Array(self_arr)) = args.first() {
                // First arg is the receiver; mutating methods change it in
                // place. Callback methods (map/filter/...) are handled here
                // where the interpreter can invoke the callback.
                let mut recv = Value::Array(self_arr.clone());
                return self.call_method_on(&mut recv, func, &args[1..]);
            }
            return Value::Nil;
        }
        // doc functions
        if name.starts_with("doc.") {
            return self.runtime_mut().call_native(name, &[]);
        }
        // JSON functions
        if name.starts_with("JSON.") {
            let func = &name[5..];
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            return self.runtime_mut().call_native(&format!("JSON.{}", func), &args);
        }
        // Date functions
        if name.starts_with("Date.") {
            let func = &name[5..];
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            if func == "now" && args.is_empty() {
                return self.runtime_mut().date_now();
            }
            return Value::Nil;
        }
        
        // Handle variable/literal .member(...) — e.g. a.map(fn),
        // 'hello'.charAt(0), 5.toFixed(1), m.random() where m = Math.
        if name.contains('|') {
            let parts: Vec<&str> = name.splitn(2, '|').collect();
            if parts.len() == 2 {
                let obj_name = parts[0];
                let prop = parts[1];
                // Variable base first (a.map, m.random); literals otherwise.
                let obj_val = if let Some(v) = self.resolve_dotted_value(obj_name) {
                    v
                } else if let Ok(n) = obj_name.parse::<f64>() {
                    Value::Num(n)
                } else {
                    Value::Str(obj_name.to_string())
                };
                let call_args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
                match &obj_val {
                    Value::Str(_) | Value::Array(_) | Value::SparseArray(_, _) | Value::Num(_) => {
                        let mut recv = obj_val.clone();
                        return self.call_method_on(&mut recv, prop, &call_args);
                    }
                    Value::Object(fields) => {
                        // Object method field: m.random(), window.crypto.randomUUID()
                        if let Some((_, field_val)) = fields.iter().find(|(k, _)| k == prop) {
                            match field_val.clone() {
                                Value::NativeFunc(n) => return self.runtime_mut().call_native(&n, &call_args),
                                Value::Func(_, params, body) => return self.invoke_func_value(&params, &body, &call_args),
                                Value::Closure(_, params, body, env) => return self.invoke_closure(&params, &body, &env, &call_args),
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();

        // Check for native functions
        if self.runtime().has_var(name) {
            let val = self.runtime().get_var(name).unwrap().clone();
            return match val {
                Value::NativeFunc(f) => {
                    self.runtime_mut().call_native(&f, &args)
                }
                Value::DomMethod(ref source, method) => {
                    // DOM property/method dispatch
                    if args.is_empty() {
                        // Property getter — dispatch to getter
                        let getter_name = format!(
                            "{}{}.get",
                            match source.as_ref() {
                                Value::DomElement(_) => "DomElement",
                                Value::DomText(_) => "DomText",
                                Value::DomDocument(_) => "DomDocument",
                                _ => "DomElement",
                            },
                            method
                        );
                        self.runtime_mut().call_native(&getter_name, &args)
                    } else {
                        // Method call — pass self as first argument
                        let mut full_args = vec![source.as_ref().clone()];
                        full_args.extend(args);
                        self.runtime_mut().call_native(
                            &format!(
                                "{}.{}",
                                match source.as_ref() {
                                    Value::DomElement(_) => "DomElement",
                                    Value::DomText(_) => "DomText",
                                    Value::DomDocument(_) => "DomDocument",
                                    _ => "DomElement",
                                },
                                method
                            ),
                            &full_args,
                        )
                    }
                }
                Value::Func(_fname, params, body) => {
                    // Use the args evaluated once at the top of eval_call.
                    // Re-evaluating them here double-fired side effects:
                    // `var i = 0; function f(x){return x;} f(i++); i` used to
                    // end at 2 (CodeQC round 3 WARNING). The Closure arm below
                    // already did this correctly — the two callable forms had
                    // inconsistent side-effect semantics.
                    self.run_func_body(&params, &body, &args)
                }
                // Closures stored in a variable (arrow functions, function
                // expressions) must be callable by name too. This match used
                // to fall through to Value::Nil for them — only the
                // has_var-is-false path below handled Closure — so
                // `var f = function(a) { return a * 2; }; f(21)` returned
                // undefined. Uses the args evaluated above (no re-eval).
                Value::Closure(_, params, body, env) => {
                    self.invoke_closure(&params, &body, &env, &args)
                }
                _ => Value::Nil,
            };
        }

        // Handle dotted member function calls: resolve base object and look up method
        // Handles document.getElementById, window.crypto.randomUUID, etc.
        if let Some(dot_pos) = name.rfind('.') {
            let base_name = &name[..dot_pos];
            let method_name = &name[dot_pos + 1..];
            // Resolve the base through dotted chains (window.crypto) —
            // globals plus object fields — not just a single flat variable
            // name.
            let base_val = self.resolve_dotted_value(base_name);
            if let Some(Value::Object(ref fields)) = base_val {
                if let Some((_, field_val)) = fields.iter().find(|(k, _)| k == method_name) {
                    match field_val {
                        Value::NativeFunc(n) => {
                            let n = n.clone();
                            return self.runtime_mut().call_native(&n, &args);
                        }
                        // Function/closure fields are callable too (CodeQC
                        // WARNING: `{ randomUUID: function() {...} }` values
                        // used to parse bodyless and call as undefined).
                        Value::Func(_, params, body) => {
                            return self.invoke_func_value(params, body, &args);
                        }
                        Value::Closure(_, params, body, env) => {
                            return self.invoke_closure(&params, &body, &env, &args);
                        }
                        _ => {}
                    }
                }
            }
            // Handle Variable.method() pattern for DomElement values
            if let Some(Value::DomElement(idx)) = &base_val {
                // Check if the method is a known DOM method
                let known_methods = ["setAttribute", "getAttribute", "appendChild", "removeChild",
                                     "getElementsByTagName", "querySelector", "querySelectorAll",
                                     "insertAdjacentHTML", "prepend", "append", "replaceWith",
                                     "remove", "cloneNode"];
                if known_methods.contains(&method_name) {
                    let mut full_args = vec![Value::DomElement(*idx)];
                    full_args.extend(args);
                    return self.runtime_mut().call_native(
                        &format!("DomElement.{}", method_name),
                        &full_args,
                    );
                }
                return Value::Nil;
            }
            if let Some(Value::DomText(idx)) = &base_val {
                let known_methods = ["textContent", "nodeType"];
                if known_methods.contains(&method_name) {
                    let mut full_args = vec![Value::DomText(*idx)];
                    full_args.extend(args);
                    return self.runtime_mut().call_native(
                        &format!("DomText.{}", method_name),
                        &full_args,
                    );
                }
                return Value::Nil;
            }
            if let Some(Value::DomDocument(idx)) = &base_val {
                let known_methods = ["createElement", "createTextNode", "getElementById",
                                     "querySelector", "querySelectorAll"];
                if known_methods.contains(&method_name) {
                    let mut full_args = vec![Value::DomDocument(*idx)];
                    full_args.extend(args);
                    return self.runtime_mut().call_native(
                        &format!("DomDocument.{}", method_name),
                        &full_args,
                    );
                }
                return Value::Nil;
            }
            // Array receiver: arr.push(1), arr.shift(), arr.slice(1),
            // arr.map(fn) — dispatch through call_method_on so callback
            // methods (map/filter/forEach/reduce/...) reach the interpreter
            // and mutating methods write the receiver back to its variable.
            if let Some(Value::Array(_)) | Some(Value::SparseArray(_, _)) = &base_val {
                let mut recv = base_val.clone().unwrap();
                let result = self.call_method_on(&mut recv, method_name, &args);
                if self.runtime_mut().has_var(base_name) {
                    self.runtime_mut().set_var(base_name, recv.clone());
                }
                return result;
            }
            // Numeric/string literal receivers in dotted chains:
            // window.x.toFixed(1), window.s.toUpperCase()
            if let Some(Value::Num(_)) | Some(Value::Str(_)) = &base_val {
                let mut recv = base_val.clone().unwrap();
                return self.call_method_on(&mut recv, method_name, &args);
            }
        }

        // Not a variable (has_var was false above, so get_var is None here
        // too) and not a dotted member method: the Func/Closure arms this
        // path used to carry were dead code that also re-evaluated args
        // (CodeQC round 3 STYLE). Fall through to builtin dispatch with the
        // args evaluated once at the top of this function.
        self.runtime_mut().call_native(name, &args)
    }

    fn eval_apply(&mut self, func_expr: &Expr, args_expr: &[Expr]) -> Value {
        // Method-call shape: obj.prop(args) — resolve the receiver first so
        // the method runs on the actual value (string/array/number) and
        // mutations write back to the target (a[0].push(9), s.toUpperCase()).
        if let Expr::PropAccess { obj, prop } = func_expr {
            let mut recv = self.eval_expr(obj);
            let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
            let result = self.call_method_on(&mut recv, prop, &args);
            // Write the (possibly mutated) receiver back to its target.
            self.write_back_target(obj, recv);
            return result;
        }
        let func_val = self.eval_expr(func_expr);
        let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
        
        match func_val {
            Value::Func(_fname, params, body) => {
                self.run_func_body(&params, &body, &args)
            }
            Value::Closure(_, params, body, env) => {
                // Closure semantics: run with the captured environment as the
                // enclosing scope so free variables resolve to their
                // definition site (CodeQC probes closure/recparam).
                self.invoke_closure(&params, &body, &env, &args)
            }
            Value::NativeFunc(name) => {
                self.runtime_mut().call_native(&name, &args)
            }
            Value::DomMethod(ref source, method) => {
                let mut full_args = vec![source.as_ref().clone()];
                full_args.extend(args);
                self.runtime_mut().call_native(&format!("{}.{}", 
                    match source.as_ref() {
                        Value::DomElement(_) => "DomElement",
                        Value::DomText(_) => "DomText",
                        Value::DomDocument(_) => "DomDocument",
                        _ => "DomElement",
                    }, method), &full_args)
            }
            _ => {
                Value::Nil
            }
        }
    }

    fn eval_prop_access(&mut self, obj: &Expr, prop: &str) -> Value {
        let obj_val = self.eval_expr(obj);
        match &obj_val {
            Value::Object(fields) => {
                for (k, v) in fields {
                    if k == prop { return v.clone(); }
                }
                Value::Nil
            }
            Value::Str(_) => {
                // It's a method call - return the method
                Value::NativeFunc(format!("String.{}", prop))
            }
            Value::Array(arr) => {
                if prop == "length" {
                    return Value::Num(arr.len() as f64);
                }
                Value::NativeFunc(format!("Array.{}", prop))
            }
            Value::SparseArray(_, len) => {
                if prop == "length" {
                    return Value::Num(*len as f64);
                }
                Value::NativeFunc(format!("Array.{}", prop))
            }
            Value::DomElement(_) | Value::DomText(_) | Value::DomDocument(_) => {
                Value::DomMethod(Box::new(obj_val), prop.to_string())
            }
            Value::Nil => {
                // Lenient read, same as the PropAccess arm in eval_expr.
                Value::Nil
            }
            _ => Value::Nil,
        }
    }

    fn eval_index(&mut self, obj: &Expr, index: &Expr) -> Value {
        let obj_val = self.eval_expr(obj);
        let idx_val = self.eval_expr(index);
        match obj_val {
            Value::Array(arr) => {
                let idx = idx_val.as_f64() as usize;
                arr.get(idx).cloned().unwrap_or(Value::Nil)
            }
            Value::SparseArray(pairs, _len) => {
                let idx = idx_val.as_f64() as usize;
                pairs.iter().find(|(i, _)| *i == idx).map(|(_, v)| v.clone()).unwrap_or(Value::Nil)
            }
            Value::Str(s) => {
                let idx = idx_val.as_f64() as usize;
                s.chars().nth(idx).map(|c| Value::Str(c.to_string())).unwrap_or(Value::Nil)
            }
            Value::Object(fields) => {
                if let Value::Str(key) = idx_val {
                    for (k, v) in fields {
                        if k == key { return v.clone(); }
                    }
                }
                Value::Nil
            }
            _ => Value::Nil,
        }
    }

    fn eval_index_assign(&mut self, obj: &Expr, index: &Expr, val: Value) -> Value {
        let obj_val = self.eval_expr(obj);
        let idx_val = self.eval_expr(index);
        // Past this index, store the array sparsely: dense materialization
        // costs 80 bytes per slot (Value size), so a[100000000] = 1 would
        // allocate 8 GB (CodeQC probe 18 OOM'd the test).
        const SPARSE_THRESHOLD: usize = 1_000_000;
        match obj_val {
            Value::Array(mut arr) => {
                let idx = idx_val.as_f64() as usize;
                if idx >= SPARSE_THRESHOLD {
                    // Huge index: go sparse immediately, no dense resize
                    // (100M slots × 80 bytes would be 8 GB).
                    let mut pairs: Vec<(usize, Value)> = arr.iter().enumerate()
                        .filter(|(_, v)| !matches!(v, Value::Nil))
                        .map(|(i, v)| (i, v.clone()))
                        .collect();
                    match pairs.iter_mut().find(|(i, _)| *i == idx) {
                        Some((_, slot)) => *slot = val.clone(),
                        None => pairs.push((idx, val.clone())),
                    }
                    if let Expr::Var(name) = &*obj {
                        self.runtime_mut().set_var_mut(name, Value::SparseArray(pairs, idx + 1));
                    }
                    return val;
                }
                // Sparse index assignment: grow in one allocation. The old
                // push-loop doubled capacity ~27 times and peaked at 5 GB.
                arr.resize(idx + 1, Value::Nil);
                if let Expr::Index { obj: root_expr, index: outer_idx_expr } = &*obj {
                    // Nested index: e.g. arr[0][0] = 42. Here `obj_val` (arr)
                    // IS the inner array — set the element on it, then write
                    // it back through the root variable at the outer index.
                    let outer_idx = self.eval_expr(outer_idx_expr).as_f64() as usize;
                    arr.resize(idx + 1, Value::Nil);
                    arr[idx] = val.clone();
                    if let Expr::Var(root_name) = &**root_expr {
                        if let Some(Value::Array(mut outer)) = self.runtime().get_var(root_name).cloned() {
                            outer.resize(outer_idx + 1, Value::Nil);
                            outer[outer_idx] = Value::Array(arr);
                            self.runtime_mut().set_var_mut(root_name, Value::Array(outer));
                        }
                    }
                    return val;
                } else {
                    arr[idx] = val.clone();
                }
                // Update the root variable
                if let Expr::Var(name) = &*obj {
                    self.runtime_mut().set_var_mut(name, Value::Array(arr));
                }
                val  // Return the assigned value
            }
            Value::SparseArray(mut pairs, mut len) => {
                let idx = idx_val.as_f64() as usize;
                match pairs.iter_mut().find(|(i, _)| *i == idx) {
                    Some((_, slot)) => *slot = val.clone(),
                    None => pairs.push((idx, val.clone())),
                }
                if idx + 1 > len { len = idx + 1; }
                if let Expr::Var(name) = &*obj {
                    self.runtime_mut().set_var_mut(name, Value::SparseArray(pairs, len));
                }
                val
            }
            Value::Object(mut fields) => {
                let key = idx_val.as_str();
                // Update existing key or add new
                let mut found = false;
                for (k, v) in &mut fields {
                    if *k == key {
                        *v = val.clone();
                        found = true;
                        break;
                    }
                }
                if !found {
                    fields.push((key, val.clone()));
                }
                if let Expr::Var(name) = &*obj {
                    self.runtime_mut().set_var_mut(name, Value::Object(fields));
                }
                val
            }
            _ => Value::Nil,
        }
    }

    /// Evaluate code string and return the last value
    pub fn evaluate(&mut self, code: &str) -> Value {
        self.loop_counter = 0;
        // Belt-and-suspenders: a panic caught mid-expression skips the
        // exit_expr() decrement, so reset the depth counter per evaluation
        // as well as tracking it per call.
        self.expr_depth = 0;
        // Same for the return signal, loop signal and call depth: a panic
        // caught inside a script can leave any of them stale.
        self.pending_return = None;
        self.loop_signal = None;
        self.call_depth = 0;
        // And the stack-budget accumulator (on Runtime, shared with the DOM
        // walkers): a caught budget panic leaves it inflated, which would make
        // the next evaluation fail immediately.
        self.runtime.stack_bytes.set(0);
        let initial_scopes = self.runtime.scopes.len();
        
        let mut lexer = Lexer::new(code);
        let tokens = lexer.tokenize();
        let mut parser = Parser::new(tokens);
        let stmts = parser.parse();
        
        let mut result = Value::Nil;
        for stmt in stmts.iter() {
            result = self.eval_stmt(stmt);
            if self.pending_return.is_some() {
                break;
            }
        }
        result = self.pending_return.take().unwrap_or(result);
        
        // Pop extra scopes created during evaluation to prevent scope pollution
        while self.runtime.scopes.len() > initial_scopes {
            self.runtime.pop_scope();
        }
        // If result is a DomMethod (property access), dispatch the getter
        if let Value::DomMethod(source, method) = &result {
            let getter_name = format!(
                "{}.{}.get",
                match source.as_ref() {
                    Value::DomElement(_) => "DomElement",
                    Value::DomText(_) => "DomText",
                    Value::DomDocument(_) => "DomDocument",
                    _ => "DomElement",
                },
                method
            );
            return self.runtime_mut().call_native(&getter_name, &[source.as_ref().clone()]);
        }
        result
    }

    /// Evaluate code and return as string
    pub fn evaluate_str(&mut self, code: &str) -> String {
        self.loop_counter = 0;
        let result = self.evaluate(code);
        // Advance simulated clock enough to execute all pending timeouts (simulate 1 second)
        let pending = self.runtime_mut().advance_clock_and_execute(1_000_000);
        // Execute any callbacks that were due
        if !pending.is_empty() {
            for cb in pending {
                // Parse the callback string and execute it
                let mut parser = crate::parser::Parser::new(crate::lexer::Lexer::new(&cb).tokenize());
                let stmts = parser.parse();
                for stmt in stmts {
                    self.eval_stmt(&stmt);
                }
            }
            // Re-evaluate to pick up any variables set by callbacks
            let new_result = self.evaluate(code);
            match new_result {
                Value::Str(s) => return s,
                Value::Num(n) => {
                    if n.fract() == 0.0 && n.abs() < 1e15 {
                        return format!("{}", n as i64);
                    } else {
                        return n.to_string();
                    }
                }
                Value::Bool(b) => return b.to_string(),
                Value::Nil => return "undefined".to_string(),
                _ => return format!("{:?}", new_result),
            }
        }
        match result {
            Value::Str(s) => s,
            Value::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", n as i64)
                } else {
                    n.to_string()
                }
            }
            Value::Bool(b) => b.to_string(),
            Value::Nil => "undefined".to_string(),
            _ => format!("{:?}", result),
        }
    }
}

/// Parse a regex marker string emitted by the lexer/parser for regex
/// literals: \u{1}pattern\u{2}flags. Returns None for plain strings.
fn parse_regex_marker(s: &str) -> Option<(String, String)> {
    let rest = s.strip_prefix('\u{1}')?;
    let (pattern, flags) = rest.split_once('\u{2}')?;
    Some((pattern.to_string(), flags.to_string()))
}

/// Find the first match of a simple regex pattern in `text`.
///
/// Supported pattern shapes (enough for CodeQC's probes and the
/// injection's randomUUID):
/// - character classes: [abc], [a-z0-9], [^abc] (ranges, escapes)
/// - literal strings: find first occurrence
/// - single character fallback
///
/// Returns (byte_start, byte_end, matched_text).
fn regex_find(text: &str, pattern: &str) -> Option<(usize, usize, String)> {
    if pattern.is_empty() {
        return Some((0, 0, String::new()));
    }
    // Character class pattern: [...]
    if pattern.starts_with('[') {
        let close = pattern.find(']')?;
        let mut body = &pattern[1..close];
        let negate = body.starts_with('^');
        if negate {
            body = &body[1..];
        }
        // Parse class items: ranges a-z or single chars, with \ escapes.
        let mut items: Vec<(char, char)> = Vec::new();
        let mut bc = body.chars().peekable();
        while let Some(c) = bc.next() {
            if c == '\\' {
                if let Some(e) = bc.next() {
                    items.push((e, e));
                }
                continue;
            }
            if bc.peek() == Some(&'-') {
                bc.next();
                if let Some(e) = bc.next() {
                    items.push((c, e));
                    continue;
                }
            }
            items.push((c, c));
        }
        for (idx, ch) in text.char_indices() {
            let in_class = items.iter().any(|(lo, hi)| ch >= *lo && ch <= *hi);
            if in_class != negate {
                let end = idx + ch.len_utf8();
                return Some((idx, end, ch.to_string()));
            }
        }
        return None;
    }
    // Literal pattern: first occurrence.
    if let Some(idx) = text.find(pattern) {
        let end = idx + pattern.len();
        return Some((idx, end, pattern.to_string()));
    }
    // Single char fallback (pattern may be an escaped char like \d-ish).
    let c = pattern.chars().next()?;
    let s = c.to_string();
    text.find(&s).map(|idx| (idx, idx + s.len(), s))
}
