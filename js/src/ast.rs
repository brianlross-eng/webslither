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

#[derive(Debug, Clone, PartialEq)]
pub enum BinOpKind {
    Add, Sub, Mul, Div,
    Eq, Neq, Lt, Gt, Le, Ge,
    And, Or,
    Mod,
    Concat,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UnaryOpKind {
    Neg, Not, Typeof,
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
