// JS Interpreter — evaluates AST with the runtime

use crate::ast::*;
use crate::runtime::{Runtime, Value, Env};
use crate::parser::Parser;
use crate::lexer::Lexer;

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
pub const EXPR_STACK_COST: usize = 11 * 1024;
pub const CALL_STACK_COST: usize = 33 * 1024;
/// Universal per-statement charge (eval_stmt). Covers unbraced if/while/for
/// (measured 4.7KB/level, death ~1650) and block nesting (Block arm no longer
/// charges separately — this does, so 1_200 * 5.5KB = 6.6MB stays under the
/// budget and MAX_BLOCK_DEPTH still fires first on pure block nesting).
pub const STMT_STACK_COST: usize = 5500;
/// Extra charge on the Stmt::Try arm on top of STMT_STACK_COST: unbraced try
/// nests via catch_unwind frames (measured 6KB/level, death ~1250 — heavier
/// than if/while/for). 5500 + 2000 = 7500/level fires at ~979 levels
/// (7,340,032 / 7500), ~22% under the native death.
pub const TRY_STACK_COST: usize = 2000;
/// Kept for the block-cap arithmetic documentation; now equals STMT_STACK_COST
/// because the universal eval_stmt charge covers Block nesting.
pub const BLOCK_STACK_COST: usize = STMT_STACK_COST;
pub const PARSER_EXPR_STACK_COST: usize = 21 * 1024;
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
pub const DOM_STACK_COST: usize = 1300;
/// Maximum JSON.parse nesting depth (object/array). The parser recurses per
/// level with no cap; 512 is far beyond any real payload and well under the
/// native stack.
pub const MAX_JSON_DEPTH: usize = 512;

/// Maximum interpreter expression nesting depth (eval_expr recursion).
/// Sized against the engine-owned evaluation worker thread, which runs on a
/// fixed 8 MB stack (JsEngine::EVAL_STACK_SIZE) — so this cap is deterministic
/// regardless of the caller's stack size. Measured on an 8 MB stack: the
/// left-nested eval chain `1+1+1+...` overflows natively at ~805 levels
/// (~10 KB/level — eval_expr → eval_expr_inner → eval_binop). 600 fires
/// catchably with ~25% margin, and 600 * EXPR_STACK_COST (11KB) = 6.6MB stays
/// under STACK_BUDGET (7MB), so the cap remains the effective guard for pure
/// expression chains while the budget catches cross-family composition.
pub const MAX_EXPR_DEPTH: u32 = 600;

/// Maximum JS call-frame depth. The engine evaluates on its own 8 MB thread
/// (JsEngine::EVAL_STACK_SIZE), where infinite recursion overflows natively at
/// ~262 frames (~31 KB per JS call level, measured). 50 fires catchably with
/// large margin; 50 * CALL_STACK_COST (33KB) = 1.65MB is far under the budget.
pub const MAX_CALL_DEPTH: u32 = 50;

/// Maximum block nesting depth (eval_stmt(Block) recursion). Aligned with
/// the parser's MAX_PARSE_BLOCK_DEPTH: on parsed code the parser cap
/// (1_200) fires first, catchably; this is the backup for hand-built Stmt
/// trees. Measured eval block frames are ~5KB (1600 OK, 1700 native death on
/// the 8MB worker); BLOCK_STACK_COST (5.5KB) keeps 1_200 * cost = 6.6MB under
/// STACK_BUDGET (7MB), so the cap stays the effective guard for pure block
/// nesting while the budget catches cross-family composition.
pub const MAX_BLOCK_DEPTH: u32 = 1_200;

/// Loop control signal set by Stmt::Break / Stmt::Continue and consumed by
/// the innermost enclosing While/For — the same signal pattern as
/// pending_return for Return. Without it, `while(true){break;}` spun to the
/// loop-limit panic (CodeQC round 3 STYLE).
#[derive(Clone, Copy, PartialEq)]
enum LoopSignal {
    Break,
    Continue,
}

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
                while let Some(c) = cond {
                    self.check_loop();
                    if !self.eval_expr(&c).is_truthy() { break; }
                    self.exec_stmts(body);
                    if self.pending_return.is_some() { break; }
                    let signal = self.loop_signal.take();
                    match signal {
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
                        // Look for the combination of "cookie" NativeFunc + "getElementById" NativeFunc
                        let has_cookie_func = fields.iter().any(|(k, v)| k == "cookie" && matches!(v, Value::NativeFunc(_)));
                        let has_getelementbyid = fields.iter().any(|(k, v)| k == "getElementById" && matches!(v, Value::NativeFunc(_)));
                        let is_document = has_cookie_func && has_getelementbyid;
                        if is_document && prop == "cookie" {
                            // Route to the cookie setter
                            self.runtime_mut().call_native("doc.cookie=", &[val])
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
                            // Update the object variable
                            if let Expr::Var(name) = &**obj {
                                self.runtime_mut().set_var_mut(name, Value::Object(updated));
                            }
                            val
                        }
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
                // A panic mid-try may have left a stale return signal from a
                // partially-executed statement — clear it before the catch.
                self.pending_return = None;
                // Try block failed — bind exception and run catch body
                if let Some(var) = catch_var {
                    self.runtime.set_var(var, Value::Str("exception".to_string()));
                }
                let catch_result = self.exec_stmts(catch_body);
                let mut result = catch_result;
                // Run finally if present (even after catch)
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
                        // Update the object variable
                        if let Expr::Var(name) = &**obj {
                            self.runtime_mut().set_var_mut(name, Value::Object(fields));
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
                // Update the variable — supports Expr::Var only.
                // Expr::PropAccess (e.g. obj.prop++) is not yet handled;
                // callers should use pre-increment or explicit assignment.
                if let Expr::Var(name) = &**expr {
                    self.runtime_mut().set_var_mut(name, new_val.clone());
                }
                current
            }
            Expr::PostDec(expr) => {
                let current = self.eval_expr(expr);
                let new_val = Value::Num(current.as_f64() - 1.0);
                // Same limitation: only Expr::Var is supported.
                if let Expr::Var(name) = &**expr {
                    self.runtime_mut().set_var_mut(name, new_val.clone());
                }
                current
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
            BinOpKind::Eq => Value::Bool(lv == rv),
            BinOpKind::Neq => Value::Bool(lv != rv),
            BinOpKind::Lt => Value::Bool(lv.as_f64() < rv.as_f64()),
            BinOpKind::Gt => Value::Bool(lv.as_f64() > rv.as_f64()),
            BinOpKind::Le => Value::Bool(lv.as_f64() <= rv.as_f64()),
            BinOpKind::Ge => Value::Bool(lv.as_f64() >= rv.as_f64()),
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
                let v = self.eval_expr(expr);
                let t = match v {
                    Value::Nil | Value::Object(_) | Value::DomDocument(_) => "object",
                    Value::Func(_, _, _) | Value::NativeFunc(_) | Value::Closure(_, _, _, _) | Value::DomMethod(_, _) => "function",
                    Value::Array(_) => "object",
                    Value::Num(_) => "number",
                    Value::Str(_) => "string",
                    Value::Bool(_) => "boolean",
                    Value::DomElement(_) | Value::DomText(_) => "object",
                };
                Value::Str(t.to_string())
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
                // place (array_method is &mut now).
                let mut recv = Value::Array(self_arr.clone());
                return self.runtime_mut().array_method(func, &mut recv, &args[1..]);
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
        
        // Handle literal.member(...) pattern - e.g. 'hello'.charAt(0) or 5.toFixed()
        if name.contains('|') {
            let parts: Vec<&str> = name.splitn(2, '|').collect();
            if parts.len() == 2 {
                let obj_name = parts[0];
                let prop = parts[1];
                let obj_val = match obj_name {
                    s if s.parse::<f64>().is_ok() => Value::Num(s.parse().unwrap()),
                    _ => Value::Str(obj_name.to_string()),
                };
                match &obj_val {
                    Value::Str(_) => {
                        let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
                        return self.runtime_mut().string_method(prop, &obj_val, &args);
                    }
                    Value::Array(_) => {
                        let arr_args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
                        let mut recv = obj_val.clone();
                        return self.runtime_mut().array_method(prop, &mut recv, &arr_args);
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
                Value::Closure(_, params, body, _env) => {
                    self.run_func_body(&params, &body, &args)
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
                        Value::Closure(_, params, body, _) => {
                            return self.invoke_func_value(params, body, &args);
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
            // Array receiver: arr.push(1), arr.shift(), arr.slice(1) — this
            // used to fall through to builtin dispatch and silently do
            // nothing (CodeQC round 3). Dispatch to array_method with the
            // receiver as self; mutating methods change it in place, so write
            // the receiver back to its variable.
            if let Some(Value::Array(_)) = &base_val {
                let mut recv = base_val.clone().unwrap();
                let result = self.runtime_mut().array_method(method_name, &mut recv, &args);
                if self.runtime_mut().has_var(base_name) {
                    self.runtime_mut().set_var(base_name, recv.clone());
                }
                return result;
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
        // Evaluate the function expression to get the callable value
        let func_val = self.eval_expr(func_expr);
        let args: Vec<Value> = args_expr.iter().map(|e| self.eval_expr(e)).collect();
        
        match func_val {
            Value::Func(_fname, params, body) => {
                self.run_func_body(&params, &body, &args)
            }
            Value::Closure(_, params, body, _env) => {
                self.run_func_body(&params, &body, &args)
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
        match obj_val {
            Value::Array(mut arr) => {
                let idx = idx_val.as_f64() as usize;
                while arr.len() <= idx {
                    arr.push(Value::Nil);
                }
                if let Expr::Index { obj: _inner_obj, index: inner_idx } = &*obj {
                    // Nested index: e.g. arr[0][0] = 42
                    // Find the inner array and set the element on it
                    if let Some(Ok(inner_arr)) = arr.get(idx).map(|v| {
                        if let Value::Array(a) = v {
                            Ok(a.clone())
                        } else {
                            Err(())
                        }
                    }) {
                        let mut inner_arr = inner_arr;
                        let inner_idx = self.eval_expr(inner_idx).as_f64() as usize;
                        while inner_arr.len() <= inner_idx {
                            inner_arr.push(Value::Nil);
                        }
                        inner_arr[inner_idx] = val.clone();
                        arr[idx] = Value::Array(inner_arr);
                    } else {
                        // Inner element is not an array — store val directly
                        arr[idx] = val.clone();
                    }
                } else {
                    arr[idx] = val.clone();
                }
                // Update the root variable
                if let Expr::Var(name) = &*obj {
                    self.runtime_mut().set_var_mut(name, Value::Array(arr));
                }
                val  // Return the assigned value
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
