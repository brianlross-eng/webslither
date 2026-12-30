use js::ast::{Expr, Stmt};

fn deep_unary(n: usize) -> Expr {
    // Build a chain of n `!` (Not) unary ops wrapping NumLit(1.0).
    // !(!(...!1)) — nested Box<Expr>, n deep.
    let mut e = Expr::NumLit(1.0);
    for _ in 0..n {
        e = Expr::UnaryOp { op: js::ast::UnaryOpKind::Not, expr: Box::new(e) };
    }
    e
}

fn main() {
    eprintln!("START");
    // Leaf drop.
    let e0 = Expr::NumLit(1.0);
    drop(e0);
    eprintln!("LEAF OK");

    // Deep chain drop — must not stack-overflow.
    let n = 400_000;
    let chain = deep_unary(n);
    eprintln!("CHAIN BUILT n={}", n);
    drop(chain);
    eprintln!("CHAIN OK");

    // Mixed: deep chain wrapped in a BinOp, plus a Stmt tree.
    let mut stmts = Vec::new();
    for i in 0..1000 {
        stmts.push(Stmt::Decl {
            name: format!("x{}", i),
            init: Some(deep_unary(100)),
        });
    }
    let body = Stmt::Block(stmts);
    drop(body);
    eprintln!("STMT OK");

    eprintln!("END");
}