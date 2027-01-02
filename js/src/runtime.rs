// JS runtime — variable scopes, Math, Date, cookies, builtins

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Environment: a stack of variable bindings for closures. Uses Arc<Mutex<>>
/// rather than Rc<RefCell<>> so the whole Interpreter is Send and can be moved
/// onto the engine-owned evaluation worker thread (JsEngine::evaluate spawns one
/// with a fixed 8 MB stack — CodeQC round 4, t_1150a90f). The interpreter is
/// only ever accessed from a single thread at a time, so the Mutex is never
/// contended; it exists solely to satisfy the Send bound for thread::spawn.
pub type Env = Arc<Mutex<HashMap<String, Value>>>;

use crate::ast::Stmt;

/// Value type for the JS runtime
#[derive(Clone)]
pub enum Value {
    Nil,
    Num(f64),
    Str(String),
    Bool(bool),
    Func(String, Vec<String>, Vec<Stmt>), // name, params, body
    NativeFunc(String),
    /// Closure — captures an environment at creation time.
    /// (name, params, body, captured_env)
    Closure(String, Vec<String>, Vec<Stmt>, Env),
    Array(Vec<Value>),
    /// Sparse array — (index, value) pairs plus the logical length. Used for
    /// huge index assignments (a[100000000] = 1) where dense materialization
    /// would cost 80 bytes × index (CodeQC probe 18 OOM'd at 8 GB). Missing
    /// indices read as Nil, matching JS sparse-array semantics.
    SparseArray(Vec<(usize, Value)>, usize),
    /// Keyed object — uses linear O(n) field lookup.
    /// Suitable for small objects typical in JS interpreters.
    /// For large objects with many fields, consider switching to a HashMap.
    Object(Vec<(String, Value)>),
    /// Wrapped DOM element — the usize is an index into the engine's node store.
    DomElement(usize),
    /// Wrapped text node — the usize is an index into the engine's node store.
    DomText(usize),
    /// Wrapped document — the usize is an index into the engine's node store.
    DomDocument(usize),
    /// DOM method handle — (dom_value, method_name) for property access on DOM elements.
    DomMethod(Box<Value>, String),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Nil, Value::Nil) => true,
            (Value::Num(a), Value::Num(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Array(a), Value::Array(b)) => a == b,
            (Value::SparseArray(a, la), Value::SparseArray(b, lb)) => la == lb && a == b,
            (Value::Object(a), Value::Object(b)) => a == b,
            (Value::NativeFunc(a), Value::NativeFunc(b)) => a == b,
            (Value::DomMethod(a1, m1), Value::DomMethod(a2, m2)) => a1 == a2 && m1 == m2,
            (Value::DomElement(a), Value::DomElement(b)) => a == b,
            (Value::DomText(a), Value::DomText(b)) => a == b,
            (Value::DomDocument(a), Value::DomDocument(b)) => a == b,
            _ => false,
        }
    }
}

impl Value {
    /// Depth-capped Debug. JS objects form cycles through closure envs
    /// (an object stores a closure whose captured scope references the
    /// object), and the derived Debug recursed through the cycle forever —
    /// Amazon's $Nav script (window.$Nav = r("rcx-nav")) blew the format
    /// string past 4GB and aborted the process with an allocation failure.
    /// Closures print their signature and statement count instead of the
    /// full AST/env; nesting past MAX_DEBUG_DEPTH prints "...".
    const MAX_DEBUG_DEPTH: usize = 24;

    fn fmt_debug(&self, f: &mut std::fmt::Formatter<'_>, depth: usize) -> std::fmt::Result {
        if depth > Self::MAX_DEBUG_DEPTH {
            return write!(f, "...");
        }
        match self {
            Value::Nil => write!(f, "null"),
            Value::Num(n) => write!(f, "{:?}", n),
            Value::Str(s) => write!(f, "{:?}", s),
            Value::Bool(b) => write!(f, "{:?}", b),
            Value::Func(name, params, body) => {
                write!(f, "function {}({}) {{ {} stmts }}", name, params.join(", "), body.len())
            }
            Value::NativeFunc(n) => write!(f, "function {}() {{ native }}", n),
            Value::Closure(name, params, body, _env) => {
                write!(f, "function {}({}) {{ {} stmts }}", name, params.join(", "), body.len())
            }
            Value::Array(items) => {
                write!(f, "[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 { write!(f, ", ")?; }
                    item.fmt_debug(f, depth + 1)?;
                }
                write!(f, "]")
            }
            Value::SparseArray(pairs, len) => {
                write!(f, "[sparse len={}]", len)?;
                for (i, item) in pairs.iter() {
                    write!(f, " {}={:?}", i, item)?;
                }
                write!(f, "]")
            }
            Value::Object(fields) => {
                write!(f, "{{")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 { write!(f, ", ")?; }
                    write!(f, "{:?}: ", k)?;
                    v.fmt_debug(f, depth + 1)?;
                }
                write!(f, "}}")
            }
            Value::DomElement(i) => write!(f, "DomElement({})", i),
            Value::DomText(i) => write!(f, "DomText({})", i),
            Value::DomDocument(i) => write!(f, "DomDocument({})", i),
            Value::DomMethod(v, m) => write!(f, "{}.{}", v.as_str(), m),
        }
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.fmt_debug(f, 0)
    }
}

impl Value {
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Nil => false,
            Value::Bool(b) => *b,
            Value::Num(n) => *n != 0.0 && !n.is_nan(),
            Value::Str(s) => !s.is_empty(),
            // Real JS: every object and array is truthy, empty ones included.
            // The empty `window` global (runtime.rs inserts
            // Object(Vec::new()) before injection) used to read falsy, so
            // page scripts doing `if (window)` took the wrong branch.
            Value::Array(_) => true,
            Value::SparseArray(_, _) => true,
            Value::Object(_) => true,
            _ => true,
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Num(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Nil => "null".to_string(),
            _ => "".to_string(),
        }
    }

    pub fn as_f64(&self) -> f64 {
        match self {
            Value::Num(n) => *n,
            Value::Str(s) => s.parse().unwrap_or(0.0),
            Value::Bool(b) => if *b { 1.0 } else { 0.0 },
            _ => 0.0,
        }
    }
}

/// Runtime environment with scopes and builtins
#[derive(Clone)]
pub struct Runtime {
    pub scopes: Vec<HashMap<String, Value>>,
    pub cookies: HashMap<String, String>,
    pub seed: u64,
    pub window: HashMap<String, Value>,
    /// DOM node store — elements created by createElement are stored here.
    pub dom_nodes: Vec<crate::dom_reexport::node::DomNode>,
    /// Pending timeout callbacks: id -> (delay_ms, callback_expr_string)
    pub pending_timeouts: std::collections::HashMap<u64, (u64, String)>,
    /// Current simulated clock in ms
    pub simulated_clock_ms: u64,
    /// Next timeout ID
    pub next_timeout_id: u64,
    /// Shared native-stack budget accumulator (CodeQC round 6 ERROR B). The
    /// interpreter's recursion (eval_stmt / eval_expr / run_func_body) AND the
    /// recursive DOM walkers below all charge against this single counter, so
    /// composed families add up against STACK_BUDGET instead of the uncharged
    /// paths escaping it. It lives on Runtime — not on Interpreter — because
    /// the DOM walkers are Runtime methods reached through call_native while
    /// interpreter frames are live, and they take `&self`; a Cell lets them
    /// charge without a mutable borrow. Reset per Interpreter::evaluate.
    pub stack_bytes: std::cell::Cell<usize>,
}

impl Runtime {
    /// Charge `cost` bytes of estimated native stack against the shared
    /// STACK_BUDGET. Panics catchably (JsEngine::evaluate wraps evaluation in
    /// catch_unwind) when total recursion exceeds the budget.
    #[inline]
    pub fn push_stack(&self, cost: usize) {
        let v = self.stack_bytes.get() + cost;
        self.stack_bytes.set(v);
        if v > crate::interpreter::STACK_BUDGET {
            panic!(
                "JS stack budget exceeded ({} bytes of {} — nested families add up)",
                v, crate::interpreter::STACK_BUDGET
            );
        }
    }

    #[inline]
    pub fn pop_stack(&self, cost: usize) {
        self.stack_bytes.set(self.stack_bytes.get().saturating_sub(cost));
    }
}

impl Runtime {
    pub fn new() -> Self {
        let mut global = HashMap::new();
        global.insert("undefined".to_string(), Value::Nil);
        global.insert("NaN".to_string(), Value::Num(f64::NAN));
        global.insert("Infinity".to_string(), Value::Num(f64::INFINITY));
        global.insert("null".to_string(), Value::Nil);
        global.insert("true".to_string(), Value::Bool(true));
        global.insert("false".to_string(), Value::Bool(false));

        // Math object
        let math = Value::Object(vec![
            ("PI".to_string(), Value::Num(std::f64::consts::PI)),
            ("E".to_string(), Value::Num(std::f64::consts::E)),
            ("LN2".to_string(), Value::Num(std::f64::consts::LN_2)),
            ("LN10".to_string(), Value::Num(std::f64::consts::LN_10)),
            ("LOG2E".to_string(), Value::Num(std::f64::consts::LOG2_E)),
            ("LOG10E".to_string(), Value::Num(std::f64::consts::LOG10_E)),
            ("SQRT2".to_string(), Value::Num(std::f64::consts::SQRT_2)),
            ("abs".to_string(), Value::NativeFunc("Math.abs".to_string())),
            ("ceil".to_string(), Value::NativeFunc("Math.ceil".to_string())),
            ("floor".to_string(), Value::NativeFunc("Math.floor".to_string())),
            ("max".to_string(), Value::NativeFunc("Math.max".to_string())),
            ("min".to_string(), Value::NativeFunc("Math.min".to_string())),
            ("pow".to_string(), Value::NativeFunc("Math.pow".to_string())),
            ("random".to_string(), Value::NativeFunc("Math.random".to_string())),
            ("round".to_string(), Value::NativeFunc("Math.round".to_string())),
            ("sin".to_string(), Value::NativeFunc("Math.sin".to_string())),
            ("cos".to_string(), Value::NativeFunc("Math.cos".to_string())),
            ("sqrt".to_string(), Value::NativeFunc("Math.sqrt".to_string())),
            ("tan".to_string(), Value::NativeFunc("Math.tan".to_string())),
            ("log".to_string(), Value::NativeFunc("Math.log".to_string())),
            ("exp".to_string(), Value::NativeFunc("Math.exp".to_string())),
            ("log10".to_string(), Value::NativeFunc("Math.log10".to_string())),
            ("log2".to_string(), Value::NativeFunc("Math.log2".to_string())),
            ("sign".to_string(), Value::NativeFunc("Math.sign".to_string())),
            ("trunc".to_string(), Value::NativeFunc("Math.trunc".to_string())),
            ("sinh".to_string(), Value::NativeFunc("Math.sinh".to_string())),
            ("cosh".to_string(), Value::NativeFunc("Math.cosh".to_string())),
            ("tanh".to_string(), Value::NativeFunc("Math.tanh".to_string())),
        ]);
        global.insert("Math".to_string(), math);

        // Object statics. The webdriver bypass injection reads
        // Object.getOwnPropertyDescriptor on every page; without this global
        // the Var lookup yields Nil and the property access panics with
        // "Cannot read property 'getOwnPropertyDescriptor' of undefined".
        global.insert("Object".to_string(), Value::Object(vec![
            ("getOwnPropertyDescriptor".to_string(), Value::NativeFunc("Object.getOwnPropertyDescriptor".to_string())),
            ("keys".to_string(), Value::NativeFunc("Object.keys".to_string())),
            ("values".to_string(), Value::NativeFunc("Object.values".to_string())),
            ("assign".to_string(), Value::NativeFunc("Object.assign".to_string())),
        ]));

        // window global. Page scripts read window.* properties (amazon.com's
        // `window.ue && ue.tag`); without this global the first read panicked
        // on Nil. Missing properties read as Nil (undefined), like a browser;
        // the fingerprint injection assigns window.navigator etc. onto it.
        // crypto.randomUUID is pre-seeded so window.crypto.randomUUID() works
        // without the injection script (CodeQC probe uuid).
        global.insert("window".to_string(), Value::Object(vec![
            ("crypto".to_string(), Value::Object(vec![
                ("randomUUID".to_string(), Value::NativeFunc("crypto.randomUUID".to_string())),
            ])),
        ]));

        // Date.now
        global.insert("Date".to_string(), Value::Object(vec![
            ("now".to_string(), Value::NativeFunc("Date.now".to_string())),
        ]));

        // String prototype
        let string_proto = Value::Object(vec![
            ("charCodeAt".to_string(), Value::NativeFunc("String.charCodeAt".to_string())),
            ("charAt".to_string(), Value::NativeFunc("String.charAt".to_string())),
            ("indexOf".to_string(), Value::NativeFunc("String.indexOf".to_string())),
            ("substr".to_string(), Value::NativeFunc("String.substr".to_string())),
            ("substring".to_string(), Value::NativeFunc("String.substring".to_string())),
            ("slice".to_string(), Value::NativeFunc("String.slice".to_string())),
            ("toLowerCase".to_string(), Value::NativeFunc("String.toLowerCase".to_string())),
            ("toUpperCase".to_string(), Value::NativeFunc("String.toUpperCase".to_string())),
            ("trim".to_string(), Value::NativeFunc("String.trim".to_string())),
            ("split".to_string(), Value::NativeFunc("String.split".to_string())),
            ("replace".to_string(), Value::NativeFunc("String.replace".to_string())),
            ("match".to_string(), Value::NativeFunc("String.match".to_string())),
            ("search".to_string(), Value::NativeFunc("String.search".to_string())),
            ("includes".to_string(), Value::NativeFunc("String.includes".to_string())),
            ("startsWith".to_string(), Value::NativeFunc("String.startsWith".to_string())),
            ("endsWith".to_string(), Value::NativeFunc("String.endsWith".to_string())),
            ("concat".to_string(), Value::NativeFunc("String.concat".to_string())),
            ("length".to_string(), Value::NativeFunc("String.length".to_string())),
        ]);
        global.insert("String".to_string(), string_proto);

        // Array
        let array = Value::Object(vec![
            ("from".to_string(), Value::NativeFunc("Array.from".to_string())),
            ("isArray".to_string(), Value::NativeFunc("Array.isArray".to_string())),
            ("prototype".to_string(), Value::Object(vec![
                ("length".to_string(), Value::NativeFunc("Array.length".to_string())),
                ("push".to_string(), Value::NativeFunc("Array.push".to_string())),
                ("pop".to_string(), Value::NativeFunc("Array.pop".to_string())),
                ("shift".to_string(), Value::NativeFunc("Array.shift".to_string())),
                ("unshift".to_string(), Value::NativeFunc("Array.unshift".to_string())),
                ("join".to_string(), Value::NativeFunc("Array.join".to_string())),
                ("reverse".to_string(), Value::NativeFunc("Array.reverse".to_string())),
                ("sort".to_string(), Value::NativeFunc("Array.sort".to_string())),
                ("concat".to_string(), Value::NativeFunc("Array.concat".to_string())),
                ("slice".to_string(), Value::NativeFunc("Array.slice".to_string())),
                ("splice".to_string(), Value::NativeFunc("Array.splice".to_string())),
                ("map".to_string(), Value::NativeFunc("Array.map".to_string())),
                ("filter".to_string(), Value::NativeFunc("Array.filter".to_string())),
                ("forEach".to_string(), Value::NativeFunc("Array.forEach".to_string())),
                ("reduce".to_string(), Value::NativeFunc("Array.reduce".to_string())),
                ("some".to_string(), Value::NativeFunc("Array.some".to_string())),
                ("every".to_string(), Value::NativeFunc("Array.every".to_string())),
                ("indexOf".to_string(), Value::NativeFunc("Array.indexOf".to_string())),
                ("lastIndexOf".to_string(), Value::NativeFunc("Array.lastIndexOf".to_string())),
                ("find".to_string(), Value::NativeFunc("Array.find".to_string())),
                ("findIndex".to_string(), Value::NativeFunc("Array.findIndex".to_string())),
            ])),
        ]);
        global.insert("Array".to_string(), array);

        // JSON
        global.insert("JSON".to_string(), Value::Object(vec![
            ("parse".to_string(), Value::NativeFunc("JSON.parse".to_string())),
            ("stringify".to_string(), Value::NativeFunc("JSON.stringify".to_string())),
        ]));

        // document object with DOM methods
        let doc_obj = Value::Object(vec![
            ("getElementById".to_string(), Value::NativeFunc("document.getElementById".to_string())),
            ("querySelector".to_string(), Value::NativeFunc("document.querySelector".to_string())),
            ("createElement".to_string(), Value::NativeFunc("document.createElement".to_string())),
            ("createTextNode".to_string(), Value::NativeFunc("document.createTextNode".to_string())),
            ("body".to_string(), Value::NativeFunc("document.body".to_string())),
            ("documentElement".to_string(), Value::NativeFunc("document.documentElement".to_string())),
        ]);
        global.insert("document".to_string(), doc_obj.clone());
        // Also set doc for backward compat
        global.insert("doc".to_string(), doc_obj.clone());

        // setTimeout / clearTimeout
        global.insert("setTimeout".to_string(), Value::NativeFunc("setTimeout".to_string()));
        global.insert("clearTimeout".to_string(), Value::NativeFunc("clearTimeout".to_string()));

        // encodeURI / decodeURI
        global.insert("encodeURI".to_string(), Value::NativeFunc("encodeURI".to_string()));
        global.insert("encodeURIComponent".to_string(), Value::NativeFunc("encodeURIComponent".to_string()));
        global.insert("decodeURI".to_string(), Value::NativeFunc("decodeURI".to_string()));
        global.insert("decodeURIComponent".to_string(), Value::NativeFunc("decodeURIComponent".to_string()));
        global.insert("parseInt".to_string(), Value::NativeFunc("parseInt".to_string()));
        global.insert("parseFloat".to_string(), Value::NativeFunc("parseFloat".to_string()));
        global.insert("isNaN".to_string(), Value::NativeFunc("isNaN".to_string()));
        global.insert("isFinite".to_string(), Value::NativeFunc("isFinite".to_string()));
        global.insert("eval".to_string(), Value::NativeFunc("eval".to_string()));

        // Number constructor
        global.insert("Number".to_string(), Value::NativeFunc("Number".to_string()));

        // crypto.randomUUID — RFC 4122 v4 UUIDs from the deterministic seed.
        global.insert("crypto".to_string(), Value::Object(vec![
            ("randomUUID".to_string(), Value::NativeFunc("crypto.randomUUID".to_string())),
        ]));

        Runtime {
            scopes: vec![global],
            cookies: HashMap::new(),
            seed: 12345,
            window: HashMap::new(),
            dom_nodes: Vec::new(),
            pending_timeouts: std::collections::HashMap::new(),
            simulated_clock_ms: 0,
            next_timeout_id: 1,
            stack_bytes: std::cell::Cell::new(0),
        }
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    /// Get a cloneable reference to the current scope for closure capture.
    pub fn current_scope(&self) -> std::collections::HashMap<String, Value> {
        self.scopes.last().cloned().unwrap_or_default()
    }

    #[allow(dead_code)]  // retained API surface, unused internally (CodeQC hygiene)
    fn get_scope(&self) -> &HashMap<String, Value> {
        self.scopes.last().unwrap()
    }

    fn get_scope_mut(&mut self) -> &mut HashMap<String, Value> {
        self.scopes.last_mut().unwrap()
    }

    /// Look up a variable by name, searching through all scopes
    pub fn get_var(&self, name: &str) -> Option<&Value> {
        for scope in self.scopes.iter().rev() {
            if let Some(val) = scope.get(name) {
                return Some(val);
            }
        }
        None
    }

    pub fn set_var(&mut self, name: &str, value: Value) {
        self.get_scope_mut().insert(name.to_string(), value);
    }

    /// Look up a variable, searching through all scopes (mutable)
    pub fn get_var_mut(&mut self, name: &str) -> Option<&mut Value> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(val) = scope.get_mut(name) {
                return Some(val);
            }
        }
        None
    }

    /// Set a variable, searching through all scopes (mutable)
    pub fn set_var_mut(&mut self, name: &str, value: Value) {
        // Search through all scopes from outermost to innermost
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), value);
                return;
            }
        }
        // Not found in any scope — add to the global scope (first scope)
        self.scopes.first_mut().unwrap().insert(name.to_string(), value);
    }

    /// Check if variable exists in any scope
    pub fn has_var(&self, name: &str) -> bool {
        self.scopes.iter().any(|s| s.contains_key(name))
    }

    /// Get random number [0, 1)
    pub fn math_random(&mut self) -> f64 {
        self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.seed >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Math function dispatch
    pub fn math_call(&mut self, func: &str, args: &[Value]) -> Value {
        match func {
            "abs" => args.first().map(|a| Value::Num(a.as_f64().abs())).unwrap_or(Value::Nil),
            "ceil" => args.first().map(|a| Value::Num(a.as_f64().ceil())).unwrap_or(Value::Nil),
            "floor" => args.first().map(|a| Value::Num(a.as_f64().floor())).unwrap_or(Value::Nil),
            "round" => args.first().map(|a| Value::Num(a.as_f64().round())).unwrap_or(Value::Nil),
            "sqrt" => args.first().map(|a| Value::Num(a.as_f64().sqrt())).unwrap_or(Value::Nil),
            "pow" => {
                if args.len() >= 2 {
                    Value::Num(args[0].as_f64().powf(args[1].as_f64()))
                } else {
                    Value::Nil
                }
            }
            "max" => {
                if args.is_empty() {
                    Value::Num(-f64::INFINITY)
                } else {
                    Value::Num(args.iter().map(|a| a.as_f64()).fold(f64::NEG_INFINITY, f64::max))
                }
            }
            "min" => {
                if args.is_empty() {
                    Value::Num(f64::INFINITY)
                } else {
                    Value::Num(args.iter().map(|a| a.as_f64()).fold(f64::INFINITY, f64::min))
                }
            }
            "sin" => args.first().map(|a| Value::Num(a.as_f64().sin())).unwrap_or(Value::Nil),
            "cos" => args.first().map(|a| Value::Num(a.as_f64().cos())).unwrap_or(Value::Nil),
            "tan" => args.first().map(|a| Value::Num(a.as_f64().tan())).unwrap_or(Value::Nil),
            "log" => args.first().map(|a| Value::Num(a.as_f64().ln())).unwrap_or(Value::Nil),
            "log10" => args.first().map(|a| Value::Num(a.as_f64().log10())).unwrap_or(Value::Nil),
            "log2" => args.first().map(|a| Value::Num(a.as_f64().log2())).unwrap_or(Value::Nil),
            "exp" => args.first().map(|a| Value::Num(a.as_f64().exp())).unwrap_or(Value::Nil),
            "sign" => {
                args.first().map(|a| {
                    let v = a.as_f64();
                    if v > 0.0 { Value::Num(1.0) }
                    else if v < 0.0 { Value::Num(-1.0) }
                    else { Value::Num(0.0) }
                }).unwrap_or(Value::Nil)
            }
            "trunc" => args.first().map(|a| Value::Num(a.as_f64().trunc())).unwrap_or(Value::Nil),
            "sinh" => args.first().map(|a| Value::Num(a.as_f64().sinh())).unwrap_or(Value::Nil),
            "cosh" => args.first().map(|a| Value::Num(a.as_f64().cosh())).unwrap_or(Value::Nil),
            "tanh" => args.first().map(|a| Value::Num(a.as_f64().tanh())).unwrap_or(Value::Nil),
            "random" => Value::Num(self.math_random()),
            _ => Value::Nil,
        }
    }

    /// Date.now() — real wall-clock milliseconds since the Unix epoch.
    pub fn date_now(&self) -> Value {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Value::Num(ms as f64)
    }

    /// Number.prototype methods: toFixed, toString(radix).
    pub fn number_method(&self, method: &str, self_val: &Value, args: &[Value]) -> Value {
        let n = self_val.as_f64();
        match method {
            "toFixed" => {
                let digits = args.first().map(|a| a.as_f64() as i64).unwrap_or(0).max(0).min(100) as usize;
                Value::Str(format!("{:.*}", digits, n))
            }
            "toString" => {
                if let Some(radix_val) = args.first() {
                    let radix = radix_val.as_f64() as u32;
                    if (2..=36).contains(&radix) {
                        let mut x = n as i64;
                        let neg = x < 0;
                        if neg { x = -x; }
                        if x == 0 { return Value::Str("0".to_string()); }
                        const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
                        let mut s = String::new();
                        while x > 0 {
                            s.insert(0, DIGITS[(x % radix as i64) as usize] as char);
                            x /= radix as i64;
                        }
                        if neg { s.insert(0, '-'); }
                        return Value::Str(s);
                    }
                }
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    Value::Str(format!("{}", n as i64))
                } else {
                    Value::Str(n.to_string())
                }
            }
            _ => Value::Nil,
        }
    }

    /// String method dispatch
    pub fn string_method(&self, method: &str, self_val: &Value, args: &[Value]) -> Value {
        let s = match self_val {
            Value::Str(s) => s.clone(),
            Value::Num(n) => n.to_string(),
            _ => String::new(),
        };

        match method {
            "charCodeAt" => {
                if let Some(idx) = args.first() {
                    let i = idx.as_f64() as usize;
                    s.chars().nth(i).map(|c| Value::Num(c as u32 as f64)).unwrap_or(Value::Num(f64::NAN))
                } else { Value::Num(f64::NAN) }
            }
            "charAt" => {
                if let Some(idx) = args.first() {
                    let i = idx.as_f64() as usize;
                    s.chars().nth(i).map(|c| Value::Str(c.to_string())).unwrap_or(Value::Str(String::new()))
                } else { Value::Str(String::new()) }
            }
            "indexOf" => {
                if let Some(sub) = args.first() {
                    let s_val = sub.as_str();
                    Value::Num(s.find(&s_val).map_or(-1.0, |i| i as f64))
                } else { Value::Nil }
            }
            "substr" => {
                if args.len() >= 1 {
                    let start = args[0].as_f64() as isize;
                    let end = if args.len() >= 2 {
                        (start + args[1].as_f64() as isize).max(0) as usize
                    } else {
                        s.len()
                    };
                    Value::Str(s.chars().skip(start.max(0) as usize).take(end - start.max(0) as usize).collect())
                } else { Value::Nil }
            }
            "substring" => {
                if args.is_empty() {
                    return Value::Str(s.clone());
                }
                // JS semantics: negative/NaN args clamp to 0, args are
                // swapped so substring(3, 1) == substring(1, 3).
                let mut start = args[0].as_f64();
                let mut end = if args.len() >= 2 { args[1].as_f64() } else { s.chars().count() as f64 };
                if start.is_nan() { start = 0.0; }
                if end.is_nan() { end = s.chars().count() as f64; }
                if start < 0.0 { start = 0.0; }
                if end < 0.0 { end = 0.0; }
                let len = s.chars().count() as f64;
                if end > len { end = len; }
                if start > end { std::mem::swap(&mut start, &mut end); }
                let start = start as usize;
                let end = end as usize;
                Value::Str(s.chars().skip(start).take(end - start).collect())
            }
            "slice" => {
                if args.len() >= 2 {
                    let len = s.chars().count() as isize;
                    let mut start = args[0].as_f64() as isize;
                    let mut end = args[1].as_f64() as isize;
                    // Negative indices count from the end (JS semantics):
                    // 'hello'.slice(1, -1) == "ell".
                    if start < 0 { start += len; }
                    if end < 0 { end += len; }
                    if start < 0 { start = 0; }
                    if end < 0 { end = 0; }
                    if end > len { end = len; }
                    if start > end { start = end; }
                    Value::Str(s.chars().skip(start as usize).take((end - start) as usize).collect())
                } else if args.len() == 1 {
                    let start = args[0].as_f64() as isize;
                    let start = if start < 0 { (s.chars().count() as isize + start).max(0) } else { start };
                    Value::Str(s.chars().skip(start as usize).collect())
                } else { Value::Nil }
            }
            "toLowerCase" => Value::Str(s.to_lowercase()),
            "toUpperCase" => Value::Str(s.to_uppercase()),
            "trim" => Value::Str(s.trim().to_string()),
            "split" => {
                if let Some(sep) = args.first() {
                    let sep_str = sep.as_str();
                    let parts: Vec<Value> = if sep_str.is_empty() {
                        s.chars().map(|c| Value::Str(c.to_string())).collect()
                    } else {
                        s.split(&sep_str).map(|s| Value::Str(s.to_string())).collect()
                    };
                    Value::Array(parts)
                } else { Value::Nil }
            }
            "replace" => {
                if args.len() >= 2 {
                    let old = args[0].as_str();
                    let new = args[1].as_str();
                    Value::Str(s.replace(&old, &new))
                } else { Value::Nil }
            }
            "match" => {
                if let Some(pattern) = args.first() {
                    let pat = pattern.as_str();
                    if s.contains(&pat) {
                        Value::Array(vec![Value::Str(s[s.find(&pat).unwrap()..s.find(&pat).unwrap() + pat.len()].to_string())])
                    } else {
                        Value::Nil
                    }
                } else { Value::Nil }
            }
            "search" => {
                if let Some(pattern) = args.first() {
                    let pat = pattern.as_str();
                    Value::Num(s.find(&pat).map_or(-1.0, |i| i as f64))
                } else { Value::Nil }
            }
            "includes" => {
                if let Some(sub) = args.first() {
                    let sub = sub.as_str();
                    Value::Bool(s.contains(&sub))
                } else { Value::Bool(false) }
            }
            "startsWith" => {
                if let Some(prefix) = args.first() {
                    let prefix = prefix.as_str();
                    Value::Bool(s.starts_with(&prefix))
                } else { Value::Bool(false) }
            }
            "endsWith" => {
                if let Some(suffix) = args.first() {
                    let suffix = suffix.as_str();
                    Value::Bool(s.ends_with(&suffix))
                } else { Value::Bool(false) }
            }
            "concat" => {
                let mut result = s.clone();
                for arg in args {
                    result.push_str(&arg.as_str());
                }
                Value::Str(result)
            }
            "length" => Value::Num(s.len() as f64),
            _ => Value::Nil,
        }
    }

    /// Array method dispatch
    /// Dispatch an array method with the receiver as `self_val`. Mutating
    /// methods (push/pop/shift/unshift/reverse/sort/splice) change the
    /// receiver IN PLACE — JS array semantics — and the caller writes the
    /// receiver back to its variable (eval_call); non-mutating methods
    /// return a fresh value. (CodeQC round 3: `arr.push(4)` used to clone
    /// internally, drop the mutated copy and return only the new length, so
    /// array methods on variables silently did nothing.)
    pub fn array_method(&mut self, method: &str, self_val: &mut Value, args: &[Value]) -> Value {
        // The SparseArray arm below materializes densely and re-enters
        // array_method, so this is a self-recursive entry point: charge the
        // call budget like every other recursive fn (CodeQC structural rule).
        self.push_stack(crate::interpreter::CALL_STACK_COST);
        match self_val {
            Value::Array(arr) => {
                match method {
                    "length" => Value::Num(arr.len() as f64),
                    "push" => {
                        for arg in args { arr.push(arg.clone()); }
                        Value::Num(arr.len() as f64)
                    }
                    "pop" => arr.pop().unwrap_or(Value::Nil),
                    "shift" => {
                        // Empty-array shift returns undefined instead of
                        // panicking on remove(0) (CodeQC round 3 STYLE).
                        if arr.is_empty() { Value::Nil } else { arr.remove(0) }
                    }
                    "unshift" => {
                        for arg in args.iter().rev() { arr.insert(0, arg.clone()); }
                        Value::Num(arr.len() as f64)
                    }
                    "join" => {
                        let sep = if args.is_empty() { "," } else { &args[0].as_str() };
                        Value::Str(arr.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(sep))
                    }
                    "reverse" => {
                        arr.reverse();
                        Value::Nil
                    }
                    "sort" => {
                        // JS default sort: elements are stringified and
                        // compared lexicographically ([10,9,1] -> 1,10,9;
                        // ['b','a','c'] -> a,b,c).
                        arr.sort_by(|a, b| {
                            let sa = a.as_str();
                            let sb = b.as_str();
                            sa.cmp(&sb)
                        });
                        Value::Nil
                    }
                    "concat" => {
                        let mut result = arr.clone();
                        for arg in args {
                            if let Value::Array(items) = arg {
                                result.extend(items.clone());
                            }
                        }
                        Value::Array(result)
                    }
                    "slice" => {
                        // Clamp instead of panicking on out-of-range indices
                        // (CodeQC round 3 STYLE): negatives clamp to 0, ends
                        // clamp to length, start >= end yields the empty array.
                        let len = arr.len() as i64;
                        let start = if args.is_empty() { 0 } else { args[0].as_f64() as i64 };
                        let end = if args.len() >= 2 { args[1].as_f64() as i64 } else { len };
                        let s = (start.max(0) as usize).min(len.max(0) as usize);
                        let e = (end.max(0) as usize).min(len.max(0) as usize);
                        if s >= e {
                            Value::Array(Vec::new())
                        } else {
                            Value::Array(arr[s..e].to_vec())
                        }
                    }
                    "splice" => {
                        // Guard empty args and clamp ranges instead of
                        // panicking (CodeQC round 3 STYLE). Mutates in place.
                        if args.is_empty() {
                            return Value::Array(Vec::new());
                        }
                        let len = arr.len();
                        let start = ((args[0].as_f64() as i64).max(0) as usize).min(len);
                        let delete_count = if args.len() >= 2 {
                            (args[1].as_f64() as i64).max(0) as usize
                        } else {
                            len - start
                        };
                        let delete_count = delete_count.min(len - start);
                        let removed: Vec<Value> = arr.drain(start..start + delete_count).collect();
                        for arg in args.iter().skip(2) { arr.insert(start, arg.clone()); }
                        Value::Array(removed)
                    }
                    "map" => {
                        if let Value::Func(_, params, _body) = &args.first().unwrap_or(&Value::Nil) {
                            let mut result = Vec::new();
                            for item in arr.iter() {
                                let mut scope = HashMap::new();
                                if !params.is_empty() {
                                    scope.insert(params[0].clone(), item.clone());
                                }
                                result.push(Value::Object(scope.into_iter().collect()));
                            }
                            Value::Array(result)
                        } else { Value::Nil }
                    }
                    "indexOf" => {
                        if let Some(target) = args.first() {
                            Value::Num(arr.iter().position(|v| v == target).map_or(-1.0, |i| i as f64))
                        } else { Value::Nil }
                    }
                    _ => Value::Nil,
                }
            }
            Value::SparseArray(pairs, len) => {
                // Materialize densely so every array method works; capped at
                // 50M entries (4 GB worst case) to stay inside prlimit.
                let pairs = std::mem::take(pairs);
                let len = *len;
                let cap = len.min(50_000_000);
                let mut dense = vec![Value::Nil; cap];
                for (i, v) in pairs.iter() {
                    if *i < cap { dense[*i] = v.clone(); }
                }
                *self_val = Value::Array(dense);
                self.array_method(method, self_val, args)
            }
            _ => Value::Nil,
        }
    }

    /// Call a native function
    pub fn call_native(&mut self, func: &str, args: &[Value]) -> Value {
        match func {
            "parseInt" => {
                let raw = args.first().cloned().unwrap_or(Value::Nil);
                let s = match &raw {
                    Value::Num(n) => {
                        if n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", *n as i64) } else { n.to_string() }
                    }
                    _ => raw.as_str(),
                };
                let mut radix = args.get(1).map(|a| a.as_f64() as u32).unwrap_or(0);
                let mut t = s.trim().to_string();
                if radix == 0 {
                    // Auto-detect 0x prefix; otherwise decimal.
                    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                        t = hex.to_string();
                        radix = 16;
                    } else {
                        radix = 10;
                    }
                } else if radix == 16 {
                    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                        t = hex.to_string();
                    }
                }
                if radix < 2 || radix > 36 {
                    return Value::Num(f64::NAN);
                }
                let mut neg = false;
                if t.starts_with('-') { neg = true; t = t[1..].to_string(); }
                else if t.starts_with('+') { t = t[1..].to_string(); }
                let mut val: i64 = 0;
                let mut any = false;
                for b in t.bytes() {
                    match (b as char).to_digit(radix) {
                        Some(d) => {
                            val = val.wrapping_mul(radix as i64).wrapping_add(d as i64);
                            any = true;
                        }
                        None => break,
                    }
                }
                if !any {
                    return Value::Num(f64::NAN);
                }
                if neg { val = -val; }
                Value::Num(val as f64)
            }
            "parseFloat" => args.first().map(|a| Value::Num(a.as_str().parse::<f64>().unwrap_or(0.0))).unwrap_or(Value::Nil),
            "isNaN" => args.first().map(|a| Value::Bool(a.as_f64().is_nan())).unwrap_or(Value::Bool(false)),
            "isFinite" => args.first().map(|a| Value::Bool(a.as_f64().is_finite())).unwrap_or(Value::Bool(true)),
            "encodeURI" => args.first().map(|a| Value::Str(a.as_str().to_string())).unwrap_or(Value::Nil),
            "encodeURIComponent" => {
                let s = args.first().map(|a| a.as_str()).unwrap_or_default();
                let mut out = String::new();
                for b in s.bytes() {
                    let c = b as char;
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')') {
                        out.push(c);
                    } else {
                        out.push_str(&format!("%{:02X}", b));
                    }
                }
                Value::Str(out)
            }
            "decodeURI" => args.first().map(|a| Value::Str(a.as_str().to_string())).unwrap_or(Value::Nil),
            "decodeURIComponent" => args.first().map(|a| Value::Str(a.as_str().to_string())).unwrap_or(Value::Nil),
            "Math.abs" => { let mut rt = Runtime::new(); rt.math_call("abs", args) },
            "Math.ceil" => { let mut rt = Runtime::new(); rt.math_call("ceil", args) },
            "Math.floor" => { let mut rt = Runtime::new(); rt.math_call("floor", args) },
            "Math.max" => { let mut rt = Runtime::new(); rt.math_call("max", args) },
            "Math.min" => { let mut rt = Runtime::new(); rt.math_call("min", args) },
            "Math.pow" => { let mut rt = Runtime::new(); rt.math_call("pow", args) },
            "Math.random" => { let mut rt = Runtime::new(); rt.math_call("random", args) },
            "Math.round" => { let mut rt = Runtime::new(); rt.math_call("round", args) },
            "Math.sin" => { let mut rt = Runtime::new(); rt.math_call("sin", args) },
            "Math.cos" => { let mut rt = Runtime::new(); rt.math_call("cos", args) },
            "Math.sqrt" => { let mut rt = Runtime::new(); rt.math_call("sqrt", args) },
            "Math.log" => { let mut rt = Runtime::new(); rt.math_call("log", args) },
            "Math.exp" => { let mut rt = Runtime::new(); rt.math_call("exp", args) },
            "Date.now" => {
                let ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                Value::Num(ms as f64)
            }
            "undefined" => Value::Nil,
            "NaN" => Value::Num(f64::NAN),
            "null" => Value::Nil,
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            "Array" => {
                if args.is_empty() {
                    Value::Array(Vec::new())
                } else if args.len() == 1 {
                    let len = args[0].as_f64() as usize;
                    Value::Array(vec![Value::Nil; len])
                } else {
                    Value::Array(args.to_vec())
                }
            }
            "String" => args.first().map(|a| Value::Str(a.as_str())).unwrap_or(Value::Nil),
            "Number" => {
                let v = args.first().cloned().unwrap_or(Value::Nil);
                match v {
                    Value::Num(n) => Value::Num(n),
                    Value::Bool(b) => Value::Num(if b { 1.0 } else { 0.0 }),
                    Value::Str(s) => {
                        let t = s.trim();
                        if t.is_empty() { Value::Num(0.0) } else { Value::Num(t.parse().unwrap_or(f64::NAN)) }
                    }
                    _ => Value::Num(0.0),
                }
            }
            "crypto.randomUUID" => {
                // RFC 4122 v4 UUID from the deterministic seed (LCG stream).
                let mut s = self.seed;
                let mut bytes = [0u8; 16];
                for b in bytes.iter_mut() {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    *b = (s >> 32) as u8;
                }
                bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
                bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
                Value::Str(format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                    bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
                ))
            }
            "Object" => {
                if args.is_empty() {
                    Value::Object(Vec::new())
                } else {
                    Value::Object(vec![("constructor".to_string(), args[0].clone())])
                }
            }
            "Object.getOwnPropertyDescriptor" => {
                // Minimal descriptor. Detection scripts probe
                // navigator.webdriver with this; report it as a clean
                // false-valued property.
                let prop = args.get(1).map(|a| a.as_str()).unwrap_or_default();
                if prop == "webdriver" {
                    return Value::Object(vec![
                        ("value".to_string(), Value::Bool(false)),
                        ("writable".to_string(), Value::Bool(true)),
                        ("enumerable".to_string(), Value::Bool(true)),
                        ("configurable".to_string(), Value::Bool(true)),
                    ]);
                }
                let found = match args.first() {
                    Some(Value::Object(fields)) => {
                        fields.iter().find(|(k, _)| k.as_str() == prop).map(|(_, v)| v.clone())
                    }
                    _ => None,
                };
                match found {
                    Some(v) => Value::Object(vec![
                        ("value".to_string(), v),
                        ("writable".to_string(), Value::Bool(true)),
                        ("enumerable".to_string(), Value::Bool(true)),
                        ("configurable".to_string(), Value::Bool(true)),
                    ]),
                    None => Value::Nil,
                }
            }
            "Object.keys" => match args.first() {
                Some(Value::Object(fields)) => Value::Array(
                    fields.iter().map(|(k, _)| Value::Str(k.clone())).collect(),
                ),
                _ => Value::Array(Vec::new()),
            },
            "Object.values" => match args.first() {
                Some(Value::Object(fields)) => Value::Array(
                    fields.iter().map(|(_, v)| v.clone()).collect(),
                ),
                _ => Value::Array(Vec::new()),
            },
            "Object.assign" => {
                let mut result = args.first().cloned().unwrap_or(Value::Object(Vec::new()));
                for src in args.iter().skip(1) {
                    if let (Value::Object(dst), Value::Object(src_fields)) = (&mut result, src) {
                        for (k, v) in src_fields {
                            if let Some(slot) = dst.iter_mut().find(|(dk, _)| dk == k) {
                                slot.1 = v.clone();
                            } else {
                                dst.push((k.clone(), v.clone()));
                            }
                        }
                    }
                }
                result
            }
            "JSON.parse" => {
                if let Some(Value::Str(s)) = args.first() {
                    json_parse_value(s)
                } else {
                    Value::Nil
                }
            }
            "JSON.stringify" => {
                args.first()
                    .map(|a| match value_to_json(a, 0) {
                        Ok(s) => Value::Str(s),
                        Err(_) => Value::Nil, // depth overflow: signal failure as nil
                    })
                    .unwrap_or(Value::Nil)
            }
            "eval" => {
                if let Some(Value::Str(code)) = args.first() {
                    Value::Str(code.clone())
                } else { Value::Nil }
            }
            "typeof" => {
                args.first().map(|a| {
                    let t = match a {
                        Value::Nil | Value::Object(_) => "object",
                        Value::Func(_, _, _) => "function",
                        Value::NativeFunc(_) => "function",
                        Value::Closure(_, _, _, _) => "function",
                        Value::DomMethod(_, _) => "function",
                        Value::Array(_) => "object",
                        Value::SparseArray(_, _) => "object",
                        Value::Num(_) => "number",
                        Value::Str(_) => "string",
                        Value::Bool(_) => "boolean",
                        Value::DomElement(_) | Value::DomText(_) | Value::DomDocument(_) => "object",
                    };
                    Value::Str(t.to_string())
                }).unwrap_or(Value::Str("undefined".to_string()))
            }
            "document" => Value::Object(vec![
                ("cookie".to_string(), Value::NativeFunc("doc.cookie".to_string())),
            ]),
            "doc.cookie" => {
                let parts: Vec<String> = self.cookies.iter().map(|(k, v)| format!("{}={}", k, v)).collect();
                Value::Str(parts.join("; "))
            }
            "doc.cookie=" => {
                if let Some(Value::Str(cookie_str)) = args.first() {
                    for pair in cookie_str.split(';') {
                        let pair = pair.trim();
                        if let Some(eq_pos) = pair.find('=') {
                            let key = pair[..eq_pos].trim();
                            let value = pair[eq_pos + 1..].trim();
                            self.cookies.insert(key.to_string(), value.to_string());
                        }
                    }
                }
                Value::Nil
            }
            // DOM methods
            "document.getElementById" => {
                if let Some(Value::Str(id)) = args.first() {
                    match self.dom_nodes.first() {
                        Some(root) => {
                            if let Some(node) = self.find_dom_by_id(root, id) {
                                return Value::DomElement(node);
                            }
                            Value::Nil
                        }
                        None => Value::Nil,
                    }
                } else {
                    Value::Nil
                }
            }
            "document.body" => {
                // Return a body element — create it lazily if needed
                if !self.dom_nodes.iter().any(|n| matches!(&n.node_type, crate::dom_reexport::node::NodeType::Element { name, .. } if name == "body")) {
                    let body_node = crate::dom_reexport::node::DomNode::element("body", vec![]);
                    let idx = self.dom_nodes.len();
                    self.dom_nodes.push(body_node);
                    return Value::DomElement(idx);
                }
                // Return the existing body element
                if let Some(idx) = self.dom_nodes.iter().position(|n| {
                    matches!(&n.node_type, crate::dom_reexport::node::NodeType::Element { name, .. } if name == "body")
                }) {
                    return Value::DomElement(idx);
                }
                Value::Nil
            }
            "document.documentElement" => {
                // Return the root element (first element child of the document)
                if let Some(root) = self.dom_nodes.first() {
                    if let Some(body_idx) = root.children.iter().position(|c| {
                        matches!(&c.node_type, crate::dom_reexport::node::NodeType::Element { name, .. } if name == "body")
                    }) {
                        return Value::DomElement(body_idx);
                    }
                    // If no body, return the first element child of the document
                    if let Some(elem_idx) = root.children.iter().position(|c| {
                        matches!(&c.node_type, crate::dom_reexport::node::NodeType::Element { .. })
                    }) {
                        if let Some(real_idx) = self.dom_nodes.iter().position(|n| n.node_id == root.children[elem_idx].node_id) {
                            return Value::DomElement(real_idx);
                        }
                    }
                }
                Value::Nil
            }
            "document.querySelector" => {
                if let Some(Value::Str(sel)) = args.first() {
                    // Search all dom_nodes for a match
                    if let Some(node) = self.dom_nodes.first() {
                        if let Some(idx) = self.find_dom_by_selector_recursive(node, sel) {
                            return Value::DomElement(idx);
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            "document.createElement" => {
                if let Some(Value::Str(tag)) = args.first() {
                    let node = crate::dom_reexport::node::DomNode::element(tag, vec![]);
                    let idx = self.dom_nodes.len();
                    self.dom_nodes.push(node);
                    return Value::DomElement(idx);
                }
                Value::Nil
            }
            "document.createTextNode" => {
                if let Some(Value::Str(text)) = args.first() {
                    let node = crate::dom_reexport::node::DomNode::text(text);
                    let idx = self.dom_nodes.len();
                    self.dom_nodes.push(node);
                    return Value::DomText(idx);
                }
                Value::Nil
            }
            // Element children getter
            "DomElement.children.get" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(node) = self.dom_nodes.get(idx) {
                        // Return an array of child DomElement values
                        let child_elements: Vec<Value> = node.children
                            .iter()
                            .filter(|c| matches!(c.node_type, crate::dom_reexport::node::NodeType::Element { .. }))
                            .map(|c| {
                                // Match by node_id for stable identity (works on clones too)
                                if let Some(pos) = self.dom_nodes.iter()
                                    .position(|n| n.node_id == c.node_id) {
                                    return Value::DomElement(pos);
                                }
                                // Fallback: match by name and attributes
                                if let crate::dom_reexport::node::NodeType::Element { name: child_name, attributes: child_attrs } = &c.node_type {
                                    for (i, n) in self.dom_nodes.iter().enumerate() {
                                        if let crate::dom_reexport::node::NodeType::Element { name: nname, attributes: _nattrs } = &n.node_type {
                                            if nname == child_name {
                                                let mut attrs_match = true;
                                                for attr in child_attrs {
                                                    if let Some(nval) = n.get_attribute(&attr.name) {
                                                        if nval != attr.value { attrs_match = false; break; }
                                                    } else { attrs_match = false; break; }
                                                }
                                                if attrs_match {
                                                    return Value::DomElement(i);
                                                }
                                            }
                                        }
                                    }
                                }
                                Value::Nil
                            })
                            .collect();
                        return Value::Array(child_elements);
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element innerHTML getter
            "DomElement.innerHTML.get" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(node) = self.dom_nodes.get(idx) {
                        return Value::Str(self.render_dom_node(node));
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element innerHTML setter
            "DomElement.innerHTML.set" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(html)) = args.get(1) {
                        // Parse HTML and extract body children
                        let parsed = crate::dom_reexport::parser::parse_html(html);
                        // Extract body element's children (skip document and body wrappers)
                        let body_children: Vec<_> = if let crate::dom_reexport::node::NodeType::Element { name: body_name, .. } = &parsed.node_type {
                            if body_name == "body" {
                                parsed.children.iter().cloned().collect()
                            } else {
                                // No body, use parsed children directly
                                parsed.children.iter().cloned().collect()
                            }
                        } else {
                            parsed.children.iter().cloned().collect()
                        };
                        // Clear old children
                        if let Some(node) = self.dom_nodes.get_mut(idx) {
                            node.children.clear();
                        }
                        // Add new children to dom_nodes
                        let start = self.dom_nodes.len();
                        for child in body_children {
                            self.dom_nodes.push(child);
                        }
                        // Push clones to the element's children (dom_nodes is the authoritative store)
                        let new_nodes: Vec<_> = (start..self.dom_nodes.len()).map(|i| self.dom_nodes[i].clone()).collect();
                        if let Some(node) = self.dom_nodes.get_mut(idx) {
                            for child in new_nodes {
                                node.children.push(child);
                            }
                        }
                        return Value::Nil;
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element textContent getter
            "DomElement.textContent.get" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(node) = self.dom_nodes.get(idx) {
                        return Value::Str(self.extract_text_from_node(node));
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element textContent setter
            "DomElement.textContent.set" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(text)) = args.get(1) {
                        // Create text node and push to dom_nodes first
                        let text_node = crate::dom_reexport::node::DomNode::text(text);
                        let child_clone = text_node.clone();
                        self.dom_nodes.push(text_node);
                        // Clear old children and add new one
                        if let Some(node) = self.dom_nodes.get_mut(idx) {
                            node.children.clear();
                            node.children.push(child_clone);
                        }
                        return Value::Nil;
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element appendChild
            "DomElement.appendChild" => {
                if let Some(Value::DomElement(parent_idx)) = args.first() {
                    let parent_idx = *parent_idx as usize;
                    if let Some(Value::DomElement(child_idx)) = args.get(1) {
                        let child_idx = *child_idx as usize;
                        // Clone the child first to avoid double borrow
                        if let Some(child_node) = self.dom_nodes.get(child_idx) {
                            let child_clone = child_node.clone();
                            if let Some(parent) = self.dom_nodes.get_mut(parent_idx) {
                                parent.push_child(child_clone);
                            }
                        }
                    }
                    if let Some(Value::DomElement(idx)) = args.first() {
                        return Value::DomElement(*idx);
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element setAttribute
            "DomElement.setAttribute" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(name)) = args.get(1) {
                        if let Some(Value::Str(value)) = args.get(2) {
                            if let Some(node) = self.dom_nodes.get_mut(idx) {
                                node.set_attribute(name.clone(), value.clone());
                            }
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element getAttribute
            "DomElement.getAttribute" | "DomElement.getAttribute.get" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(name)) = args.get(1) {
                        if let Some(node) = self.dom_nodes.get(idx) {
                            return Value::Str(node.get_attribute(name).unwrap_or("").to_string());
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element tagName
            "DomElement.tagName" | "DomElement.tagName.get" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(node) = self.dom_nodes.get(idx) {
                        if let Some(tag) = node.tag_name() {
                            return Value::Str(tag.to_uppercase());
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element getElementById
            "DomElement.getElementById" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(id)) = args.get(1) {
                        if let Some(node) = self.dom_nodes.get(idx) {
                            if let Some(child_idx) = self.find_dom_by_id(node, id) {
                                return Value::DomElement(child_idx);
                            }
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element querySelector
            "DomElement.querySelector" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(sel)) = args.get(1) {
                        if let Some(node) = self.dom_nodes.get(idx) {
                            if let Some(child_idx) = self.find_dom_by_selector_recursive(node, sel) {
                                return Value::DomElement(child_idx);
                            }
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            // Element getElementsByTagName
            "DomElement.getElementsByTagName" => {
                if let Some(Value::DomElement(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(Value::Str(tag)) = args.get(1) {
                        if let Some(node) = self.dom_nodes.get(idx) {
                            let results = self.collect_elements_by_tag_recursive(node, tag);
                            return Value::Array(results);
                        }
                    }
                    Value::Array(Vec::new())
                } else {
                    Value::Array(Vec::new())
                }
            }
            // textContent getter for text nodes
            "DomText.textContent.get" => {
                if let Some(Value::DomText(idx)) = args.first() {
                    let idx = *idx as usize;
                    if let Some(node) = self.dom_nodes.get(idx) {
                        if let crate::dom_reexport::node::NodeType::Text(text) = &node.node_type {
                            return Value::Str(text.clone());
                        }
                    }
                    Value::Nil
                } else {
                    Value::Nil
                }
            }
            "setTimeout" => {
                // Schedule a callback — simulate immediate execution for now
                // Store the timeout with a unique ID
                let id = self.next_timeout_id;
                self.next_timeout_id += 1;
                let delay = if args.len() >= 2 {
                    args[1].as_f64() as u64
                } else {
                    0
                };
                let callback_expr = if let Some(Value::Str(expr)) = args.first() {
                    expr.clone()
                } else {
                    String::new()
                };
                self.pending_timeouts.insert(id, (delay, callback_expr));
                Value::Num(id as f64)
            }
            "clearTimeout" => {
                if let Some(Value::Num(id)) = args.first() {
                    let id = *id as u64;
                    self.pending_timeouts.remove(&id);
                }
                Value::Nil
            }
            _ => Value::Nil,
        }
    }

    /// Advance the simulated clock by `ms` milliseconds and execute any
    /// pending timeouts whose delay has elapsed. Returns the callbacks
    /// (as code strings) that were executed, in order.
    pub fn advance_clock_and_execute(&mut self, ms: u64) -> Vec<String> {
        let executed: Vec<String> = self.pending_timeouts
            .iter()
            .filter(|(_, (delay, _))| *delay <= ms)
            .map(|(_, (_, cb))| cb.clone())
            .collect();
        // Remove executed timeouts
        self.pending_timeouts.retain(|_, (delay, _)| *delay > ms);
        self.simulated_clock_ms += ms;
        executed
    }

    /// Get cookie value by name
    pub fn get_cookie(&self, name: &str) -> Option<String> {
        self.cookies.get(name).cloned()
    }

    /// Find a DOM node by id attribute (searches all dom_nodes)
    fn find_dom_by_id(&self, _root: &crate::dom_reexport::node::DomNode, id: &str) -> Option<usize> {
        for (i, node) in self.dom_nodes.iter().enumerate() {
            if let Some(node_id) = node.get_attribute("id") {
                if node_id == id {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Find a DOM node by id attribute (recursive) — uses index matching
    #[allow(dead_code)]  // retained API surface, unused internally (CodeQC hygiene)
    fn find_dom_by_id_from_root(&self, root: &crate::dom_reexport::node::DomNode, id: &str) -> Option<usize> {
        // Charge per recursion level (CodeQC round 6 ERROR B-2: if a helper
        // recurses, it charges). Recursion routes back through this charged
        // entry, so every tree level adds DOM_STACK_COST.
        self.push_stack(crate::interpreter::DOM_STACK_COST);
        let result = self.find_dom_by_id_from_root_body(root, id);
        self.pop_stack(crate::interpreter::DOM_STACK_COST);
        result
    }

    fn find_dom_by_id_from_root_body(&self, root: &crate::dom_reexport::node::DomNode, id: &str) -> Option<usize> {
        if let Some(node_id) = root.get_attribute("id") {
            if node_id == id {
                if let Some(idx) = self.dom_nodes.iter().position(|n| n.node_id == root.node_id) {
                    return Some(idx);
                }
            }
        }
        for child in &root.children {
            if let Some(child_idx) = self.find_dom_by_id_from_root(child, id) {
                return Some(child_idx);
            }
        }
        None
    }

    /// Find a DOM node by CSS selector (iterates all nodes)
    #[allow(dead_code)]  // retained API surface, unused internally (CodeQC hygiene)
    fn find_dom_by_selector(&self, _root: &crate::dom_reexport::node::DomNode, sel: &str) -> Option<usize> {
        // Parse selector and match
        if let Some(selector) = crate::dom_reexport::selector::parse_selector(sel) {
            for (i, node) in self.dom_nodes.iter().enumerate() {
                if crate::dom_reexport::selector::matches_selector(node, &selector) {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Recursively collect DOM element indices by tag name
    fn collect_elements_by_tag_recursive(&self, root: &crate::dom_reexport::node::DomNode, tag: &str) -> Vec<Value> {
        // CodeQC round 6 ERROR B-2: this walker recurses per tree level with
        // no charge, so a charged eval chain composed with a deep tree blew
        // the worker's native stack. Charge the measured per-level walker
        // frame cost (extract_text ~1KB/level measured, rounded up) against
        // the shared budget.
        self.push_stack(crate::interpreter::DOM_STACK_COST);
        let mut results = Vec::new();
        if let crate::dom_reexport::node::NodeType::Element { name, .. } = &root.node_type {
            if name.to_lowercase() == tag.to_lowercase() {
                // Find the index in dom_nodes for this node by node_id first
                if let Some(idx) = self.dom_nodes.iter().position(|n| n.node_id == root.node_id) {
                    results.push(Value::DomElement(idx));
                } else {
                    // Node might be a clone; search by name+attributes
                    for (i, n) in self.dom_nodes.iter().enumerate() {
                        if let crate::dom_reexport::node::NodeType::Element { name: nname, attributes: _nattrs } = &n.node_type {
                            if nname.to_lowercase() == name.to_lowercase() {
                                // Check attributes match
                                let mut attrs_match = true;
                                if let crate::dom_reexport::node::NodeType::Element { attributes: rattrs, .. } = &root.node_type {
                                    for a in rattrs {
                                        if let Some(v) = n.get_attribute(&a.name) {
                                            if v != &a.value { attrs_match = false; break; }
                                        } else { attrs_match = false; break; }
                                    }
                                }
                                if attrs_match {
                                    results.push(Value::DomElement(i));
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        for child in &root.children {
            results.extend(self.collect_elements_by_tag_recursive(child, tag));
        }
        self.pop_stack(crate::interpreter::DOM_STACK_COST);
        results
    }

    /// Recursive selector search starting from a specific root node
    fn find_dom_by_selector_recursive(&self, root: &crate::dom_reexport::node::DomNode, sel: &str) -> Option<usize> {
        if let Some(selector) = crate::dom_reexport::selector::parse_selector(sel) {
            Self::find_selector_recursive(self, root, &selector)
        } else {
            None
        }
    }

    /// Recursively find a matching selector starting from root
    fn find_selector_recursive(&self, root: &crate::dom_reexport::node::DomNode, selector: &crate::dom_reexport::selector::Selector) -> Option<usize> {
        // Charge per recursion level (CodeQC round 6 ERROR B-2).
        self.push_stack(crate::interpreter::DOM_STACK_COST);
        let result = self.find_selector_recursive_body(root, selector);
        self.pop_stack(crate::interpreter::DOM_STACK_COST);
        result
    }

    fn find_selector_recursive_body(&self, root: &crate::dom_reexport::node::DomNode, selector: &crate::dom_reexport::selector::Selector) -> Option<usize> {
        if crate::dom_reexport::selector::matches_selector(root, selector) {
            if let Some(idx) = self.dom_nodes.iter().position(|n| n.node_id == root.node_id) {
                return Some(idx);
            }
            // Fallback: search by identity
            for (i, n) in self.dom_nodes.iter().enumerate() {
                if n.node_id == root.node_id {
                    return Some(i);
                }
            }
            return None;
        }
        for child in &root.children {
            if let Some(idx) = self.find_selector_recursive(child, selector) {
                return Some(idx);
            }
        }
        None
    }

    /// Render a DOM node to HTML string
    fn render_dom_node(&self, node: &crate::dom_reexport::node::DomNode) -> String {
        // Charge per recursion level (CodeQC round 6 ERROR B-2: the innerHTML
        // getter recurses over the whole subtree uncharged).
        self.push_stack(crate::interpreter::DOM_STACK_COST);
        let html = self.render_dom_node_body(node);
        self.pop_stack(crate::interpreter::DOM_STACK_COST);
        html
    }

    fn render_dom_node_body(&self, node: &crate::dom_reexport::node::DomNode) -> String {
        use crate::dom_reexport::node::NodeType;
        match &node.node_type {
            NodeType::Element { name, attributes } => {
                let attrs_str: String = attributes.iter()
                    .map(|a| format!(" {}=\"{}\"", a.name, a.value))
                    .collect();
                if node.children.is_empty() {
                    format!("<{}{} />", name, attrs_str)
                } else {
                    let children_html: String = node.children.iter()
                        .map(|c| self.render_dom_node(c))
                        .collect();
                    format!("<{}{}>{}</{}>", name, attrs_str, children_html, name)
                }
            }
            NodeType::Text(text) => text.clone(),
            NodeType::Comment(text) => format!("<!--{}-->", text),
            NodeType::DocumentType(_) | NodeType::ProcessingInstruction(_) => String::new(),
        }
    }

    /// Extract text content from a DOM node (recursive)
    fn extract_text_from_node(&self, node: &crate::dom_reexport::node::DomNode) -> String {
        // Charge per recursion level (CodeQC round 6 ERROR B-2: the
        // textContent getter recurses uncharged; measured ~1KB/level).
        self.push_stack(crate::interpreter::DOM_STACK_COST);
        let text = self.extract_text_from_node_body(node);
        self.pop_stack(crate::interpreter::DOM_STACK_COST);
        text
    }

    fn extract_text_from_node_body(&self, node: &crate::dom_reexport::node::DomNode) -> String {
        use crate::dom_reexport::node::NodeType;
        match &node.node_type {
            NodeType::Text(text) => text.clone(),
            NodeType::Element { .. } => {
                node.children.iter()
                    .map(|c| self.extract_text_from_node(c))
                    .collect::<Vec<_>>()
                    .join("")
            }
            NodeType::Comment(_) | NodeType::DocumentType(_) | NodeType::ProcessingInstruction(_) => String::new(),
        }
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

/// Serialize a Value to JSON (JSON.stringify).
/// `depth` is internal-only: the sole entry point (call_native's
/// "JSON.stringify" arm) passes 0; recursion increments it.
fn value_to_json(v: &Value, depth: usize) -> Result<String, String> {
    // CodeQC round 7: JSON.stringify recursed unbounded on nested
    // Array/Object/SparseArray, so a deep value overflowed the worker
    // natively. Cap at MAX_JSON_DEPTH like parse_json does on the way in.
    // CodeQC round 9: panic with a real RangeError payload. The engine's
    // throw model is panic-with-string (Expr::Throw, caught by
    // run_try_block), so a script catches "RangeError: ..." exactly like a
    // native throw, and an uncaught cap surfaces as an engine error that
    // carries the RangeError name instead of a generic panic string.
    if depth > crate::interpreter::MAX_JSON_DEPTH {
        return Err(
            "RangeError: Maximum call stack size exceeded (JSON.stringify nesting exceeds {} levels)"
                .to_string(),
        );
    }
    match v {
        Value::Nil => Ok("null".to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Num(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                Ok(format!("{}", *n as i64))
            } else {
                Ok(n.to_string())
            }
        }
        Value::Str(s) => {
            let mut out = String::from("\"");
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
            Ok(out)
        }
        Value::Array(arr) => {
            let mut items: Vec<String> = Vec::with_capacity(arr.len());
            for v in arr {
                items.push(value_to_json(v, depth + 1)?);
            }
            Ok(format!("[{}]", items.join(",")))
        }
        Value::SparseArray(pairs, _len) => {
            // Holes serialize as null, in index order.
            let mut sorted = pairs.clone();
            sorted.sort_by_key(|(i, _)| *i);
            let mut out = String::from("[");
            let mut next = 0usize;
            let mut first = true;
            for (i, v) in &sorted {
                while next < *i {
                    if !first { out.push(','); }
                    out.push_str("null");
                    first = false;
                    next += 1;
                }
                if !first { out.push(','); }
                out.push_str(&value_to_json(v, depth + 1)?);
                first = false;
                next = *i + 1;
            }
            out.push(']');
            Ok(out)
        }
        Value::Object(fields) => {
            let mut items: Vec<String> = Vec::with_capacity(fields.len());
            for (k, v) in fields {
                items.push(format!("\"{}\":{}", k, value_to_json(v, depth + 1)?));
            }
            Ok(format!("{{{}}}", items.join(",")))
        }
        _ => Ok("null".to_string()),
    }
}

/// Simple JSON parser that handles objects, arrays, strings, numbers, booleans, and null.
fn json_parse_value(s: &str) -> Value {
    let s = s.trim();
    if s.is_empty() {
        return Value::Nil;
    }
    let chars: Vec<char> = s.chars().collect();

    fn skip_ws(chars: &[char], pos: usize) -> usize {
        let mut p = pos;
        while p < chars.len() && (chars[p] == ' ' || chars[p] == '\t' || chars[p] == '\n' || chars[p] == '\r') {
            p += 1;
        }
        p
    }

    fn parse_str_val(chars: &[char], pos: usize) -> Option<(String, usize)> {
        let mut p = skip_ws(chars, pos);
        if p >= chars.len() || chars[p] != '"' {
            return None;
        }
        p += 1;
        let mut s = String::new();
        while p < chars.len() {
            if chars[p] == '\\' {
                p += 1;
                if p < chars.len() {
                    match chars[p] {
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        '/' => s.push('/'),
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        _ => { s.push('\\'); s.push(chars[p]); }
                    }
                }
                p += 1;
            } else if chars[p] == '"' {
                p += 1;
                return Some((s, p));
            } else {
                s.push(chars[p]);
                p += 1;
            }
        }
        None
    }

    fn parse_num_val(chars: &[char], pos: usize) -> Option<(f64, usize)> {
        let mut p = skip_ws(chars, pos);
        let start = p;
        if p < chars.len() && (chars[p] == '-' || chars[p] == '+') {
            p += 1;
        }
        let has_digit = (start..p).any(|i| chars[i].is_ascii_digit());
        let mut has_digits = false;
        while p < chars.len() && chars[p].is_ascii_digit() {
            has_digits = true;
            p += 1;
        }
        if p < chars.len() && chars[p] == '.' {
            p += 1;
            let start_frac = p;
            while p < chars.len() && chars[p].is_ascii_digit() {
                p += 1;
            }
            if start_frac == p { return None; }
        }
        if p < chars.len() && (chars[p] == 'e' || chars[p] == 'E') {
            p += 1;
            if p < chars.len() && (chars[p] == '-' || chars[p] == '+') {
                p += 1;
            }
            let start_exp = p;
            while p < chars.len() && chars[p].is_ascii_digit() {
                p += 1;
            }
            if start_exp == p { return None; }
        }
        if !has_digits && !has_digit { return None; }
        let num_str: String = chars[start..p].iter().collect();
        num_str.parse::<f64>().ok().map(|n| (n, p))
    }

    fn parse_json(chars: &[char], pos: usize, depth: usize) -> Option<(Value, usize)> {
        // CodeQC round 6 ERROR B-2: JSON.parse recurses per nesting level
        // (object/array) with no cap and no budget charge. Deeply nested JSON
        // is a trivial native-stack kill. Cap the recursion depth.
        if depth > crate::interpreter::MAX_JSON_DEPTH {
            panic!("JSON nesting too deep ({} levels)", crate::interpreter::MAX_JSON_DEPTH);
        }
        let mut p = skip_ws(chars, pos);

        if p >= chars.len() { return None; }

        // Object
        if chars[p] == '{' {
            p += 1;
            let mut obj = Vec::new();
            p = skip_ws(chars, p);
            if p < chars.len() && chars[p] == '}' { return None; }
            loop {
                let (k, p2) = parse_str_val(chars, p)?;
                p = skip_ws(chars, p2);
                if p >= chars.len() || chars[p] != ':' { return None; }
                p = skip_ws(chars, p + 1);
                let (v, p2) = parse_json(chars, p, depth + 1)?;
                obj.push((k, v));
                p = skip_ws(chars, p2);
                if p >= chars.len() { return None; }
                if chars[p] == '}' {
                    let p = skip_ws(chars, p + 1);
                    return Some((Value::Object(obj), p));
                }
                if chars[p] != ',' { return None; }
                p = skip_ws(chars, p + 1);
            }
        }

        // Array
        if chars[p] == '[' {
            p += 1;
            let mut arr = Vec::new();
            p = skip_ws(chars, p);
            if p < chars.len() && chars[p] == ']' { return None; }
            loop {
                let (v, p2) = parse_json(chars, p, depth + 1)?;
                arr.push(v);
                p = skip_ws(chars, p2);
                if p >= chars.len() { return None; }
                if chars[p] == ']' {
                    let p = skip_ws(chars, p + 1);
                    return Some((Value::Array(arr), p));
                }
                if chars[p] != ',' { return None; }
                p = skip_ws(chars, p + 1);
            }
        }

        // String
        if chars[p] == '"' {
            let (s, p) = parse_str_val(chars, p)?;
            let p = skip_ws(chars, p);
            return Some((Value::Str(s), p));
        }

        // Number
        if let Some((n, p)) = parse_num_val(chars, p) {
            let p = skip_ws(chars, p);
            return Some((Value::Num(n), p));
        }

        // true
        if chars[p..].starts_with(&['t', 'r', 'u', 'e']) && (p + 4 >= chars.len() || !chars[p + 4].is_alphanumeric()) {
            let p = skip_ws(chars, p + 4);
            return Some((Value::Bool(true), p));
        }

        // false
        if chars[p..].starts_with(&['f', 'a', 'l', 's', 'e']) && (p + 5 >= chars.len() || !chars[p + 5].is_alphanumeric()) {
            let p = skip_ws(chars, p + 5);
            return Some((Value::Bool(false), p));
        }

        // null
        if chars[p..].starts_with(&['n', 'u', 'l', 'l']) && (p + 4 >= chars.len() || !chars[p + 4].is_alphanumeric()) {
            let p = skip_ws(chars, p + 4);
            return Some((Value::Nil, p));
        }

        None
    }

    let (val, _) = parse_json(&chars, 0, 0).unwrap_or((Value::Nil, 0));
    val
}
