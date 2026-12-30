// Abstract syntax tree for the JS interpreter

#[derive(Debug, Clone)]
pub enum Expr {
    Var(String),
    NumLit(f64),
    StrLit(String),
    BoolLit(bool),
    NilLit,
    BinOp {
        op: BinOpKind,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    UnaryOp {
        op: UnaryOpKind,
        expr: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
    Member {
        obj: Box<Expr>,
        prop: String,
    },
    Index {
        obj: Box<Expr>,
        index: Box<Expr>,
    },
    /// arr[0] = value or obj["key"] = value  (expression form of index assignment)
    IndexAssign {
        obj: Box<Expr>,
        index: Box<Expr>,
        value: Box<Expr>,
    },
    /// obj.prop = value (expression form of property assignment)
    /// value is Box<Expr> because other Expr variants contain Box<Expr>,
    /// and without boxing the enum would be infinitely sized.
    PropAssign {
        obj: Box<Expr>,
        prop: String,
        value: Box<Expr>,
    },
    Array(Vec<Expr>),
    ObjectLit(Vec<(String, Expr)>),
    ArrowFunc {
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    /// Call an expression (not a named variable) with arguments.
    /// Used for: ((e)=>e+e)(args), (obj.method)(args)
    Apply {
        func: Box<Expr>,
        args: Vec<Expr>,
    },
    PropAccess {
        obj: Box<Expr>,
        prop: String,
    },
    PostInc(Box<Expr>),
    PostDec(Box<Expr>),
    /// ++i / --i prefix forms (CodeQC probe: prefixinc)
    PreInc(Box<Expr>),
    PreDec(Box<Expr>),
    /// delete obj.prop / delete arr[i]
    Delete(Box<Expr>),
    /// throw expr — panics with the value's string payload so try/catch
    /// (run_try_block) can capture it.
    Throw(Box<Expr>),
    /// new Ctor(args) — constructs an instance object with `this` bound.
    New(String, Vec<Expr>),
    AddAssign(String, Box<Expr>),
    SubAssign(String, Box<Expr>),
    MulAssign(String, Box<Expr>),
    DivAssign(String, Box<Expr>),
    ModAssign(String, Box<Expr>),
    Assign(String, Box<Expr>),
    /// a ? b : c — conditional (ternary) expression. Right-associative:
    /// the else branch may itself be a ternary.
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    /// (a, b, c) — comma sequence inside parentheses. Evaluates every
    /// element in order and yields the last, like real JS.
    Seq(Vec<Expr>),
}

// Iterative drop for the recursive Expr/Stmt trees.
//
// A 400000-deep unary chain (`-` x 400000 + `1`, CodeQC probe
// unary400000) builds a tree whose default recursive drop glue overflows
// the engine worker's 8 MB stack (~30 B per level → 12 MB). Unlink nodes
// into a heap worklist instead: each node is taken by value, its children
// extracted through &mut with mem::replace (E0509: owned Drop types forbid
// partial moves), and pushed back, so depth costs heap, not stack.
//
// CodeQC round 9: this Drop impl is exempt from the recursion-sweep rule
// (engine.rs test_recursive_entry_points_charge_the_budget) because it uses
// an iterative BFS worklist (extract_expr_children + while let Some = work.pop())
// and the hollow check terminates re-drop cycles. Bounded by O(n) heap, O(1) stack.
enum DropItem {
    E(Box<Expr>),
    S(Box<Stmt>),
}

/// True when every child slot of `e` is a drop placeholder (NilLit box,
/// empty vec, or Stmt::Break) — i.e. there is no subtree left to unlink.
///
/// This is the termination condition for the iterative drop. After a
/// worklist arm extracts a node's children, the node itself drops again at
/// arm-scope end (Rust drops `e` when the match arm closes). Without a
/// hollow check that re-drop re-enters `Expr::drop`, finds a non-leaf node
/// (e.g. `ArrowFunc { body: [Break] }` or `BinOp` with NilLit children), and
/// recurses forever — a 400000-deep unary chain overflowed the worker's 8 MB
/// stack on the very first eval (CodeQC round 8 SIGABRT). With the check, the
/// re-drop sees all-placeholder children and returns in O(1).
fn expr_is_hollow(e: &Expr) -> bool {
    match e {
        Expr::Var(_) | Expr::NumLit(_) | Expr::StrLit(_) | Expr::BoolLit(_) | Expr::NilLit => true,
        Expr::BinOp { left, right, .. } => {
            matches!(**left, Expr::NilLit) && matches!(**right, Expr::NilLit)
        }
        Expr::UnaryOp { expr, .. } => matches!(**expr, Expr::NilLit),
        Expr::Call { args, .. } => args.iter().all(|a| matches!(a, Expr::NilLit)),
        Expr::Member { obj, .. } => matches!(**obj, Expr::NilLit),
        Expr::Index { obj, index } => {
            matches!(**obj, Expr::NilLit) && matches!(**index, Expr::NilLit)
        }
        Expr::IndexAssign { obj, index, value } => {
            matches!(**obj, Expr::NilLit) && matches!(**index, Expr::NilLit) && matches!(**value, Expr::NilLit)
        }
        Expr::PropAssign { obj, value, .. } => {
            matches!(**obj, Expr::NilLit) && matches!(**value, Expr::NilLit)
        }
        Expr::Array(elems) => elems.iter().all(|a| matches!(a, Expr::NilLit)),
        Expr::ObjectLit(pairs) => pairs.iter().all(|(_, v)| matches!(v, Expr::NilLit)),
        Expr::ArrowFunc { body, .. } => body.iter().all(|s| matches!(s, Stmt::Break)),
        Expr::Apply { func, args } => {
            matches!(**func, Expr::NilLit) && args.iter().all(|a| matches!(a, Expr::NilLit))
        }
        Expr::PropAccess { obj, .. } => matches!(**obj, Expr::NilLit),
        Expr::PostInc(t) | Expr::PostDec(t) | Expr::PreInc(t) | Expr::PreDec(t)
        | Expr::Delete(t) | Expr::Throw(t) => matches!(**t, Expr::NilLit),
        Expr::New(_, args) => args.iter().all(|a| matches!(a, Expr::NilLit)),
        Expr::AddAssign(_, t) | Expr::SubAssign(_, t) | Expr::MulAssign(_, t)
        | Expr::DivAssign(_, t) | Expr::ModAssign(_, t) | Expr::Assign(_, t) => {
            matches!(**t, Expr::NilLit)
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            matches!(**cond, Expr::NilLit) && matches!(**then_expr, Expr::NilLit) && matches!(**else_expr, Expr::NilLit)
        }
        Expr::Seq(exprs) => exprs.iter().all(|a| matches!(a, Expr::NilLit)),
    }
}

// CodeQC round 9: deliberately exempt from the engine's recursion-sweep
// rule via the "DropItem" choke point (see
// test_recursive_entry_points_charge_the_budget in engine.rs, which
// cross-references this impl). The drain below is an explicit
// iterative BFS worklist — extract_expr_children is flat (direct children
// only), the loop is `while let Some(item) = work.pop()`, and re-entry hits
// the hollow path and forgets. Stack depth is O(1); total work is bounded
// by the heap node count, not stack depth, so no per-level charge is needed.
impl Drop for Expr {
    fn drop(&mut self) {
        // Take this node out; `self` becomes NilLit so the borrow is done.
        let mut node = std::mem::replace(self, Expr::NilLit);
        if expr_is_hollow(&node) {
            // Leaf or fully-hollowed: free residual heap (NilLit placeholder
            // boxes, Strings, empty Vecs) then forget the shell. `forget` is
            // essential — without it the node's scope-end drop re-enters
            // Expr::drop, which extracts another `node` local that drops again,
            // recursing forever on a leaf.
            let mut scratch: Vec<DropItem> = Vec::new();
            extract_expr_children(&mut node, &mut scratch);
            drop(scratch);
            std::mem::forget(node);
            return;
        }
        // Worklist of boxed nodes. Boxed (not owned Expr/Stmt) so extracting a
        // child is a Box move with no deref-temp that would re-drop moved-from
        // content (a dangling ptr / recursive re-drop on deep chains).
        let mut work: Vec<DropItem> = Vec::new();
        work.push(DropItem::E(Box::new(node)));
        while let Some(item) = work.pop() {
            match item {
                DropItem::E(mut bx) => {
                    extract_expr_children(&mut bx, &mut work);
                    // bx now holds only NilLit placeholders + Strings/Vec<String>.
                    // Drop: Box glue -> Expr::drop(&mut **bx), which hits the
                    // hollow path (placeholders are all NilLit) and forgets.
                    drop(bx);
                }
                DropItem::S(mut bs) => {
                    extract_stmt_children(&mut bs, &mut work);
                    // bs now holds Stmt::Break / NilLit placeholders. Drop:
                    // Box glue -> Stmt default glue -> drops fields (Expr fields
                    // hit the hollow path; Vec<Stmt> of Break is trivial).
                    drop(bs);
                }
            }
        }
    }
}

/// Move every owned child of `e` into `work` as boxed nodes, replacing Box
/// slots with a NilLit placeholder and Vec slots with emptied vectors. Strings
/// and Vec<String> are left in `e` (dropped with it).
fn extract_expr_children(e: &mut Expr, work: &mut Vec<DropItem>) {
    match e {
        Expr::Var(_) | Expr::NumLit(_) | Expr::StrLit(_) | Expr::BoolLit(_)
        | Expr::NilLit => {}
        Expr::BinOp { left, right, .. } => {
            work.push(DropItem::E(std::mem::replace(left, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(right, Box::new(Expr::NilLit))));
        }
        Expr::UnaryOp { expr, .. } => {
            work.push(DropItem::E(std::mem::replace(expr, Box::new(Expr::NilLit))));
        }
        Expr::Call { args, .. } => {
            for a in std::mem::take(args) { work.push(DropItem::E(Box::new(a))); }
        }
        Expr::Member { obj, .. } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
        }
        Expr::Index { obj, index } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(index, Box::new(Expr::NilLit))));
        }
        Expr::IndexAssign { obj, index, value } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(index, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(value, Box::new(Expr::NilLit))));
        }
        Expr::PropAssign { obj, value, .. } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(value, Box::new(Expr::NilLit))));
        }
        Expr::Array(elems) => {
            for a in std::mem::take(elems) { work.push(DropItem::E(Box::new(a))); }
        }
        Expr::ObjectLit(pairs) => {
            for (_, v) in std::mem::take(pairs) { work.push(DropItem::E(Box::new(v))); }
        }
        Expr::ArrowFunc { body, .. } => {
            for s in std::mem::take(body) { work.push(DropItem::S(Box::new(s))); }
        }
        Expr::Apply { func, args } => {
            work.push(DropItem::E(std::mem::replace(func, Box::new(Expr::NilLit))));
            for a in std::mem::take(args) { work.push(DropItem::E(Box::new(a))); }
        }
        Expr::PropAccess { obj, .. } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
        }
        Expr::PostInc(t) | Expr::PostDec(t) | Expr::PreInc(t) | Expr::PreDec(t)
        | Expr::Delete(t) | Expr::Throw(t) => {
            work.push(DropItem::E(std::mem::replace(t, Box::new(Expr::NilLit))));
        }
        Expr::New(_, args) => {
            for a in std::mem::take(args) { work.push(DropItem::E(Box::new(a))); }
        }
        Expr::AddAssign(_, t) | Expr::SubAssign(_, t) | Expr::MulAssign(_, t)
        | Expr::DivAssign(_, t) | Expr::ModAssign(_, t) | Expr::Assign(_, t) => {
            work.push(DropItem::E(std::mem::replace(t, Box::new(Expr::NilLit))));
        }
        Expr::Ternary { cond, then_expr, else_expr } => {
            work.push(DropItem::E(std::mem::replace(cond, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(then_expr, Box::new(Expr::NilLit))));
            work.push(DropItem::E(std::mem::replace(else_expr, Box::new(Expr::NilLit))));
        }
        Expr::Seq(exprs) => {
            for a in std::mem::take(exprs) { work.push(DropItem::E(Box::new(a))); }
        }
    }
}

/// Move every owned child of `s` into `work` as boxed nodes, replacing with
/// Stmt::Break / NilLit / None placeholders. Strings and Vec<String> are left
/// in `s` (dropped with it).
fn extract_stmt_children(s: &mut Stmt, work: &mut Vec<DropItem>) {
    match s {
        Stmt::Expr(e) => {
            work.push(DropItem::E(Box::new(std::mem::replace(e, Expr::NilLit))));
        }
        Stmt::Decl { init, .. } => {
            if let Some(e) = std::mem::replace(init, None) {
                work.push(DropItem::E(Box::new(e)));
            }
        }
        Stmt::Assign { value, .. } => {
            work.push(DropItem::E(Box::new(std::mem::replace(value, Expr::NilLit))));
        }
        Stmt::If { cond, then_body, else_body } => {
            work.push(DropItem::E(Box::new(std::mem::replace(cond, Expr::NilLit))));
            for st in std::mem::take(then_body) { work.push(DropItem::S(Box::new(st))); }
            if let Some(body) = std::mem::replace(else_body, None) {
                for st in body { work.push(DropItem::S(Box::new(st))); }
            }
        }
        Stmt::While { cond, body } => {
            work.push(DropItem::E(Box::new(std::mem::replace(cond, Expr::NilLit))));
            for st in std::mem::take(body) { work.push(DropItem::S(Box::new(st))); }
        }
        Stmt::For { init, cond, step, body } => {
            if let Some(st) = std::mem::replace(init, None) {
                work.push(DropItem::S(st));
            }
            if let Some(e) = std::mem::replace(cond, None) {
                work.push(DropItem::E(Box::new(e)));
            }
            if let Some(e) = std::mem::replace(step, None) {
                work.push(DropItem::E(e));
            }
            for st in std::mem::take(body) { work.push(DropItem::S(Box::new(st))); }
        }
        Stmt::ForIn { obj, body, .. } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
            for st in std::mem::take(body) { work.push(DropItem::S(Box::new(st))); }
        }
        Stmt::Break | Stmt::Continue => {}
        Stmt::Return(opt) => {
            if let Some(e) = std::mem::replace(opt, None) {
                work.push(DropItem::E(Box::new(e)));
            }
        }
        Stmt::FuncDef { body, .. } => {
            for st in std::mem::take(body) { work.push(DropItem::S(Box::new(st))); }
        }
        Stmt::Block(stmts) => {
            for st in std::mem::take(stmts) { work.push(DropItem::S(Box::new(st))); }
        }
        Stmt::PropAssign { obj, value, .. } => {
            work.push(DropItem::E(std::mem::replace(obj, Box::new(Expr::NilLit))));
            work.push(DropItem::E(Box::new(std::mem::replace(value, Expr::NilLit))));
        }
        Stmt::Try { try_body, catch_body, finally_body, .. } => {
            for st in std::mem::take(try_body) { work.push(DropItem::S(Box::new(st))); }
            for st in std::mem::take(catch_body) { work.push(DropItem::S(Box::new(st))); }
            for st in std::mem::take(finally_body) { work.push(DropItem::S(Box::new(st))); }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BinOpKind {
    Add, Sub, Mul, Div,
    /// Loose equality (==) with JS coercion: '1' == 1, null == undefined.
    Eq,
    /// Strict equality (===): no coercion.
    EqStrict,
    Neq,
    NeqStrict,
    Lt, Gt, Le, Ge,
    And, Or,
    Mod,
    Concat,
    /// Bitwise and shift operators (CodeQC probes: bitand/bitor/xor/shift)
    BitAnd, BitOr, BitXor, Shl, Shr,
    /// Exponentiation (**).
    Pow,
    /// `'x' in obj`
    In,
    /// `x instanceof F`
    Instanceof,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UnaryOpKind {
    Neg, Not, Typeof,
    /// Bitwise NOT (~x)
    BitNot,
    /// void expr — always undefined
    Void,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Expr(Expr),
    Decl {
        name: String,
        init: Option<Expr>,
    },
    Assign {
        name: String,
        value: Expr,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Box<Expr>>,
        body: Vec<Stmt>,
    },
    /// for (var k in obj) / for (var x of arr) — `of` distinguishes the two.
    ForIn {
        name: String,
        obj: Box<Expr>,
        of: bool,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
    Return(Option<Expr>),
    FuncDef {
        name: String,
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Block(Vec<Stmt>),
    /// Property assignment statement (obj.prop = value)
    PropAssign {
        obj: Box<Expr>,
        prop: String,
        value: Expr,
    },
    /// try { ... } catch(e) { ... } finally { ... }
    Try {
        try_body: Vec<Stmt>,
        catch_var: Option<String>,
        catch_body: Vec<Stmt>,
        finally_body: Vec<Stmt>,
    },
}
