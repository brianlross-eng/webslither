// Recursive descent parser for JavaScript

use crate::ast::*;
use crate::lexer::Token;

/// Maximum parser expression nesting depth. Measured on an 8MB-stack thread
/// (debug build, js/tests/stack_probe.rs): paren nesting `((((1))))`
/// overflows the native stack at ~295-300 levels — the grammar chain
/// parse_expression → parse_conditional → parse_or → … → parse_primary costs
/// ~28 KB of stack per paren level in debug. PARSER_EXPR_STACK_COST (30KB)
/// charges the single stack budget (STACK_BUDGET = 7MB) per level, so the
/// budget fires at ~239 parens — before native death (~295). The cap (220) is
/// set just under that so the catchable cap panic is the binding guard for
/// pure paren nesting in BOTH debug and optimized builds. CodeQC round 9:
/// the old cap (350) sat above the ~295 debug death, so `((((1))))` at
/// cap-50=300 SIGABRTed natively before either guard could fire catchably.
pub const MAX_PARSE_EXPR_DEPTH: u32 = 220;

/// Maximum parser block nesting depth. Measured on an 8MB-stack thread
/// (debug build): `{{{...}}}` survives 9_000 levels — parser block frames are
/// cheap (~1.2 KB per level via parse_block → parse_statement → parse_block),
/// unlike the ~7.5 KB eval-side block frames. PARSER_BLOCK_STACK_COST (1.2KB)
/// keeps 1_000 * (PARSER_BLOCK_STACK_COST + PARSER_STMT_STACK_COST) = 2.7MB
/// far under the budget, so the cap stays the effective guard for pure block
/// nesting; the budget catches block+paren composition. Aligned with the
/// interpreter's MAX_BLOCK_DEPTH (900) so parsed code trips the parser cap
/// catchably first.
pub const MAX_PARSE_BLOCK_DEPTH: u32 = 900;

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    parse_count: usize,
    /// Nested expression parse depth: incremented per parse_expression
    /// re-entry, so each paren / call-arg / ternary nesting level adds one.
    parse_depth: u32,
    /// Nested block parse depth (parse_block re-entry).
    block_depth: u32,
    /// Estimated native stack bytes consumed by parser recursion (CodeQC
    /// round 5 ERROR B: per-family caps do not compose — blocks + parens add
    /// up and overflowed the engine worker natively). Charged against
    /// STACK_BUDGET like the interpreter's accumulator; the parser runs on
    /// the same worker thread, so it shares the same budget.
    stack_bytes: usize,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Parser { tokens, pos: 0, parse_count: 0, parse_depth: 0, block_depth: 0, stack_bytes: 0 }
    }

    /// Charge `cost` bytes of estimated native stack against STACK_BUDGET.
    /// Panics catchably (JsEngine::evaluate wraps parsing in catch_unwind)
    /// when parser recursion exceeds the single budget.
    #[inline]
    fn push_stack(&mut self, cost: usize) {
        self.stack_bytes += cost;
        if self.stack_bytes > crate::interpreter::STACK_BUDGET {
            panic!(
                "JS parser stack budget exceeded ({} bytes of {} — nested families add up)",
                self.stack_bytes, crate::interpreter::STACK_BUDGET
            );
        }
    }

    #[inline]
    fn pop_stack(&mut self, cost: usize) {
        self.stack_bytes = self.stack_bytes.saturating_sub(cost);
    }

    pub fn parse(&mut self) -> Vec<Stmt> {
        let mut stmts = Vec::new();
        while self.peek().map_or(false, |t| *t != Token::Eof) {
            let pos_before = self.pos;
            stmts.push(self.parse_statement());
            // If parse_statement didn't advance the position, we'd loop forever
            // Advance one token to skip the unrecognized token
            if self.pos == pos_before {
                if let Some(tok) = self.peek().cloned() {
                    if tok != Token::Eof { self.advance(); }
                }
            }
        }
        stmts
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        self.pos += 1;
        tok
    }

    fn expect(&mut self, t: Token) -> bool {
        if self.peek().map_or(false, |tk| *tk == t) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn parse_statement(&mut self) -> Stmt {
        // CodeQC round 6 ERROR B-1: universal statement parse choke point.
        // EVERY statement level charges PARSER_STMT_STACK_COST, so unbraced
        // nesting (`if(1) if(1) ... var z=1;`) — parse_statement → parse_if →
        // parse_statement_block → parse_statement — adds up against the
        // budget instead of escaping it. Measured 1.15KB/level, native death
        // ~6500; 1500 fires at ~4666 levels (~28% margin).
        self.push_stack(crate::interpreter::PARSER_STMT_STACK_COST);
        let stmt = self.parse_statement_inner();
        self.pop_stack(crate::interpreter::PARSER_STMT_STACK_COST);
        stmt
    }

    fn parse_statement_inner(&mut self) -> Stmt {
        match self.peek() {
            None => Stmt::Expr(Expr::NilLit),
            Some(Token::Let | Token::Var | Token::Const) => self.parse_declaration(),
            Some(Token::If) => self.parse_if(),
            Some(Token::While) => self.parse_while(),
            Some(Token::For) => self.parse_for(),
            Some(Token::Try) => self.parse_try(),
            Some(Token::Break) => { self.advance(); Stmt::Break }
            Some(Token::Continue) => { self.advance(); Stmt::Continue }
            Some(Token::Return) => self.parse_return(),
            Some(Token::Function) => self.parse_func_def(),
            Some(Token::LBrace) => self.parse_block(),
            Some(Token::Semicolon) => { self.advance(); Stmt::Expr(Expr::NilLit) }
            _ => Stmt::Expr(self.parse_expression()),
        }
    }

    fn parse_block(&mut self) -> Stmt {
        self.block_depth += 1;
        if self.block_depth > MAX_PARSE_BLOCK_DEPTH {
            self.block_depth -= 1;
            panic!("JS block nesting too deep ({} levels)", MAX_PARSE_BLOCK_DEPTH);
        }
        // Charge the measured parser block frame cost (~0.8KB) against the
        // single stack budget after the cap check; block+paren composition
        // trips the budget instead of the native stack.
        self.push_stack(crate::interpreter::PARSER_BLOCK_STACK_COST);
        self.advance(); // {
        let mut stmts = Vec::new();
        while !self.expect(Token::RBrace) && self.peek().map_or(false, |t| *t != Token::Eof) {
            let pos_before = self.pos;
            stmts.push(self.parse_statement());
            // If parse_statement didn't advance, skip one token to avoid infinite loop
            if self.pos == pos_before {
                if let Some(tok) = self.peek().cloned() {
                    if tok != Token::RBrace && tok != Token::Eof { self.advance(); }
                }
            }
        }
        self.pop_stack(crate::interpreter::PARSER_BLOCK_STACK_COST);
        self.block_depth -= 1;
        Stmt::Block(stmts)
    }

    fn parse_declaration(&mut self) -> Stmt {
        self.advance(); // let/var/const
        let name = match self.advance() {
            Token::Ident(s) => s,
            _ => String::new(),
        };

        if self.expect(Token::Eq) {
            let init = Some(self.parse_expression());
            self.expect(Token::Semicolon);
            Stmt::Decl { name, init }
        } else {
            self.expect(Token::Semicolon);
            Stmt::Decl { name, init: None }
        }
    }

    fn parse_if(&mut self) -> Stmt {
        self.advance(); // if
        self.expect(Token::LParen);
        let cond = self.parse_expression();
        self.expect(Token::RParen);
        let then_body = self.parse_statement_block();
        let else_body = if self.expect(Token::Else) {
            Some(self.parse_statement_block())
        } else {
            None
        };
        Stmt::If { cond, then_body, else_body }
    }

    fn parse_try(&mut self) -> Stmt {
        self.advance(); // try
        let try_body = self.parse_statement_block();

        let _catch_var = if self.expect(Token::Catch) {
            // Parse optional catch variable: catch(e) or catch
            let _var = if self.expect(Token::LParen) {
                let ident = if self.peek().map_or(false, |t| matches!(t, Token::Ident(_))) {
                    let ident = match self.advance() {
                        Token::Ident(s) => s,
                        _ => String::new(),
                    };
                    self.expect(Token::RParen);
                    Some(ident)
                } else {
                    self.expect(Token::RParen);
                    None
                };
                let catch_body = self.parse_statement_block();
                // Check for finally
                let finally_body = if self.expect(Token::Finally) {
                    self.parse_statement_block()
                } else {
                    vec![]
                };
                return Stmt::Try {
                    try_body,
                    catch_var: ident,
                    catch_body,
                    finally_body,
                };
            } else {
                // catch without parens — unlikely but handle it
                let catch_body = self.parse_statement_block();
                let finally_body = if self.expect(Token::Finally) {
                    self.parse_statement_block()
                } else {
                    vec![]
                };
                return Stmt::Try {
                    try_body,
                    catch_var: None,
                    catch_body,
                    finally_body,
                };
            };
        } else {
            // No catch clause — check for finally
            let finally_body = if self.expect(Token::Finally) {
                self.parse_statement_block()
            } else {
                vec![]
            };
            return Stmt::Try {
                try_body,
                catch_var: None,
                catch_body: vec![],
                finally_body,
            };
        };
    }

    fn parse_while(&mut self) -> Stmt {
        self.advance(); // while
        self.expect(Token::LParen);
        let cond = self.parse_expression();
        self.expect(Token::RParen);
        let body = self.parse_statement_block();
        Stmt::While { cond, body }
    }

    fn parse_for(&mut self) -> Stmt {
        self.advance(); // for
        self.expect(Token::LParen);

        // for-in / for-of: for (var k in obj), for (k in obj), for (var x of arr)
        {
            let save = self.pos;
            if matches!(self.peek(), Some(Token::Var) | Some(Token::Let) | Some(Token::Const)) {
                self.advance(); // var/let/const
            }
            if let Some(Token::Ident(fname)) = self.peek().cloned() {
                self.advance(); // the loop variable
                // of/in follows the variable — check AFTER consuming it.
                let is_of = self.peek().map_or(false, |t| *t == Token::Of);
                let is_in = self.peek().map_or(false, |t| *t == Token::In);
                if is_of || is_in {
                    self.advance(); // of/in
                    let obj = self.parse_expression();
                    self.expect(Token::RParen);
                    let body = self.parse_statement_block();
                    return Stmt::ForIn { name: fname, obj: Box::new(obj), of: is_of, body };
                }
            }
            self.pos = save;
        }

        let (init, cond, step) = if self.peek().map_or(false, |t| matches!(t, Token::Let | Token::Var)) {
            let init_stmt = self.parse_declaration();
            let cond = if !self.peek().map_or(true, |t| *t == Token::Semicolon) {
                Some(self.parse_expression())
            } else { None };
            self.expect(Token::Semicolon);
            let step = if !self.peek().map_or(true, |t| *t == Token::Semicolon) {
                Some(Box::new(self.parse_expression()))
            } else {
                self.expect(Token::Semicolon);
                None
            };
            (Some(Box::new(init_stmt)), cond, step)
        } else {
            let init = if !self.peek().map_or(true, |t| *t == Token::Semicolon) {
                Some(Box::new(Stmt::Expr(self.parse_expression())))
            } else { None };
            self.expect(Token::Semicolon);
            let cond = if !self.peek().map_or(true, |t| *t == Token::Semicolon) {
                Some(self.parse_expression())
            } else { None };
            self.expect(Token::Semicolon);
            let step = if !self.peek().map_or(true, |t| *t == Token::RParen) {
                Some(Box::new(self.parse_expression()))
            } else { None };
            (init, cond, step)
        };

        self.expect(Token::RParen);
        let body = self.parse_statement_block();
        Stmt::For { init, cond, step, body }
    }

    fn parse_return(&mut self) -> Stmt {
        self.advance();
        let expr = if !self.peek().map_or(true, |t| *t == Token::Semicolon) {
            Some(self.parse_expression())
        } else { None };
        self.expect(Token::Semicolon);
        Stmt::Return(expr)
    }

    fn parse_func_def(&mut self) -> Stmt {
        self.advance(); // function
        let name = if self.peek().map_or(false, |t| matches!(t, Token::Ident(_))) {
            let s = self.advance();
            match s { Token::Ident(s) => s, _ => String::new() }
        } else { String::new() };

        self.expect(Token::LParen);
        let mut params = Vec::new();
        if !self.peek().map_or(false, |t| *t == Token::RParen) {
            params.push(if let Token::Ident(s) = self.advance() { s } else { String::new() });
            while self.expect(Token::Comma) {
                params.push(if let Token::Ident(s) = self.advance() { s } else { String::new() });
            }
        }
        self.expect(Token::RParen);

        let body = self.parse_statement_block();
        Stmt::FuncDef { name, params, body }
    }

    fn parse_statement_block(&mut self) -> Vec<Stmt> {
        if self.peek().map_or(false, |t| *t == Token::LBrace) {
            match self.parse_block() {
                Stmt::Block(stmts) => stmts,
                other => vec![other],
            }
        } else {
            vec![self.parse_statement()]
        }
    }

    // --- Expression parsing (precedence climbing) ---

    fn parse_expression(&mut self) -> Expr {
        self.parse_depth += 1;
        if self.parse_depth > MAX_PARSE_EXPR_DEPTH {
            self.parse_depth -= 1;
            panic!("JS expression nesting too deep ({} levels)", MAX_PARSE_EXPR_DEPTH);
        }
        // Charge the measured paren/grammar-chain cost (~20KB per level)
        // against the single stack budget after the cap check.
        self.push_stack(crate::interpreter::PARSER_EXPR_STACK_COST);
        let result = self.parse_expression_inner();
        self.pop_stack(crate::interpreter::PARSER_EXPR_STACK_COST);
        self.parse_depth -= 1;
        result
    }

    fn parse_expression_inner(&mut self) -> Expr {
        let left = self.parse_conditional();
        
        // Handle compound assignment operators
        if let Some(op) = self.peek().cloned() {
            let compound_op = match op {
                Token::AddAssign => BinOpKind::Add,
                Token::SubAssign => BinOpKind::Sub,
                Token::MulAssign => BinOpKind::Mul,
                Token::DivAssign => BinOpKind::Div,
                Token::ModAssign => BinOpKind::Mod,
                Token::ShlAssign => BinOpKind::Shl,
                Token::ShrAssign => BinOpKind::Shr,
                Token::BitAndAssign => BinOpKind::BitAnd,
                Token::BitOrAssign => BinOpKind::BitOr,
                Token::CaretAssign => BinOpKind::BitXor,
                _ => BinOpKind::Add, // not a compound op
            };
            let is_compound = matches!(op,
                Token::AddAssign | Token::SubAssign | Token::MulAssign | Token::DivAssign |
                Token::ModAssign | Token::ShlAssign | Token::ShrAssign | Token::BitAndAssign |
                Token::BitOrAssign | Token::CaretAssign);
            if is_compound {
                self.advance();
                let right = self.parse_expression();
                // Var targets keep the dedicated *Assign nodes.
                if let Expr::Var(vname) = &left {
                    let vname = vname.clone();
                    return match compound_op {
                        BinOpKind::Add => Expr::AddAssign(vname.clone(), Box::new(right)),
                        BinOpKind::Sub => Expr::SubAssign(vname.clone(), Box::new(right)),
                        BinOpKind::Mul => Expr::MulAssign(vname.clone(), Box::new(right)),
                        BinOpKind::Div => Expr::DivAssign(vname.clone(), Box::new(right)),
                        BinOpKind::Mod => Expr::ModAssign(vname.clone(), Box::new(right)),
                        _ => Expr::Assign(vname.clone(), Box::new(Expr::BinOp {
                            op: compound_op,
                            left: Box::new(Expr::Var(vname)),
                            right: Box::new(right),
                        })),
                    };
                }
                // PropAccess / Index targets: x.op= y  ==>  x.op = x.op binop y
                let bin = Expr::BinOp { op: compound_op, left: Box::new(left.clone()), right: Box::new(right) };
                // left is an owned Expr (custom Drop): extract fields via
                // mem::replace through &mut instead of partial moves (E0509).
                let mut left_slot = left;
                return match &mut left_slot {
                    Expr::PropAccess { obj, prop } => Expr::PropAssign {
                        obj: std::mem::replace(obj, Box::new(Expr::NilLit)),
                        prop: prop.clone(),
                        value: Box::new(bin),
                    },
                    Expr::Index { obj, index } => Expr::IndexAssign {
                        obj: std::mem::replace(obj, Box::new(Expr::NilLit)),
                        index: std::mem::replace(index, Box::new(Expr::NilLit)),
                        value: Box::new(bin),
                    },
                    other => std::mem::replace(other, Expr::NilLit),
                };
            }
        }
        
        // Handle simple assignment (x = value or arr[i] = value or obj.prop = value)
        if self.peek().map_or(false, |t| *t == Token::Eq) {
            self.advance(); // consume '='
            let right = self.parse_expression();
            // Owned Expr with custom Drop: unlink fields via mem::replace.
            let mut left_slot = left;
            return match &mut left_slot {
                Expr::Var(name) => Expr::Assign(name.clone(), Box::new(right)),
                Expr::Index { obj, index } => {
                    Expr::IndexAssign {
                        obj: std::mem::replace(obj, Box::new(Expr::NilLit)),
                        index: std::mem::replace(index, Box::new(Expr::NilLit)),
                        value: Box::new(right),
                    }
                }
                Expr::PropAccess { obj, prop } => {
                    Expr::PropAssign {
                        obj: std::mem::replace(obj, Box::new(Expr::NilLit)),
                        prop: prop.clone(),
                        value: Box::new(right),
                    }
                }
                _ => std::mem::replace(&mut left_slot, Expr::NilLit),
            };
        }

        // Handle postfix increment/decrement
        if self.peek().map_or(false, |t| *t == Token::PlusPlus) {
            self.advance();
            return Expr::PostInc(Box::new(left));
        }
        if self.peek().map_or(false, |t| *t == Token::MinusMinus) {
            self.advance();
            return Expr::PostDec(Box::new(left));
        }
        
        left
    }

    /// Conditional (ternary): `cond ? then : else`. Sits between assignment
    /// and logical-or in precedence. Without this, a `?` in expression or
    /// object-value position stopped every grammar level without advancing,
    /// and the enclosing loops spun parse_primary until the runaway guard
    /// fired (CodeQC ERROR 1, the Amazon parser freeze).
    fn parse_conditional(&mut self) -> Expr {
        let mut left = self.parse_or();
        if self.peek().map_or(false, |t| *t == Token::Question) {
            self.advance(); // consume '?'
            let then_expr = self.parse_expression();
            self.expect(Token::Colon);
            let else_expr = self.parse_expression();
            left = Expr::Ternary {
                cond: Box::new(left),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            };
        }
        left
    }

    /// Parenthesized expression sequence: `expr (, expr)*`. Commas are only
    /// meaningful inside parens. Amazon's `c.ue && (ue.uels = h, c.ue.attach
    /// && c.ue.attach("load", k))` used to stop at the comma: expect(RParen)
    /// failed, the post-comma part leaked out as a stray statement, and
    /// `c.ue.attach` on undefined `c.ue` panicked — killing that script and
    /// (via execute_scripts' break) every script after it.
    fn parse_paren_sequence(&mut self) -> Expr {
        let mut inner = self.parse_expression();
        while self.expect(Token::Comma) {
            let next = self.parse_expression();
            inner = Expr::Seq(vec![inner, next]);
        }
        inner
    }

    fn parse_or(&mut self) -> Expr {
        let mut left = self.parse_and();
        while self.peek().map_or(false, |t| *t == Token::Or) {
            self.advance();
            let right = self.parse_and();
            left = Expr::BinOp { op: BinOpKind::Or, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_and(&mut self) -> Expr {
        let mut left = self.parse_bitwise_or();
        while self.peek().map_or(false, |t| *t == Token::And) {
            self.advance();
            let right = self.parse_bitwise_or();
            left = Expr::BinOp { op: BinOpKind::And, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_bitwise_or(&mut self) -> Expr {
        let mut left = self.parse_bitwise_xor();
        while self.peek().map_or(false, |t| *t == Token::BitOr) {
            self.advance();
            let right = self.parse_bitwise_xor();
            left = Expr::BinOp { op: BinOpKind::BitOr, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_bitwise_xor(&mut self) -> Expr {
        let mut left = self.parse_bitwise_and();
        while self.peek().map_or(false, |t| *t == Token::Caret) {
            self.advance();
            let right = self.parse_bitwise_and();
            left = Expr::BinOp { op: BinOpKind::BitXor, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_bitwise_and(&mut self) -> Expr {
        let mut left = self.parse_equality();
        while self.peek().map_or(false, |t| *t == Token::BitAnd) {
            self.advance();
            let right = self.parse_equality();
            left = Expr::BinOp { op: BinOpKind::BitAnd, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_equality(&mut self) -> Expr {
        let mut left = self.parse_comparison();
        loop {
            let op = match self.peek() {
                Some(Token::EqEqEq) => BinOpKind::EqStrict,
                Some(Token::EqEq) => BinOpKind::Eq,
                Some(Token::NeEqEq) => BinOpKind::NeqStrict,
                Some(Token::NeEq) => BinOpKind::Neq,
                Some(Token::In) => BinOpKind::In,
                Some(Token::Ident(kw)) if kw == "instanceof" => BinOpKind::Instanceof,
                _ => break,
            };
            self.advance();
            let right = self.parse_comparison();
            left = Expr::BinOp { op, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_comparison(&mut self) -> Expr {
        let mut left = self.parse_shift();
        loop {
            let op = match self.peek() {
                Some(Token::Lt) => BinOpKind::Lt,
                Some(Token::Gt) => BinOpKind::Gt,
                Some(Token::LtEq) => BinOpKind::Le,
                Some(Token::GtEq) => BinOpKind::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_shift();
            left = Expr::BinOp { op, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_shift(&mut self) -> Expr {
        let mut left = self.parse_addition();
        loop {
            let op = match self.peek() {
                Some(Token::Shl) => BinOpKind::Shl,
                Some(Token::Shr) => BinOpKind::Shr,
                _ => break,
            };
            self.advance();
            let right = self.parse_addition();
            left = Expr::BinOp { op, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_addition(&mut self) -> Expr {
        let mut left = self.parse_multiplication();
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinOpKind::Add,
                Some(Token::Minus) => BinOpKind::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplication();
            left = Expr::BinOp { op, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    fn parse_multiplication(&mut self) -> Expr {
        let mut left = self.parse_unary();
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinOpKind::Mul,
                Some(Token::Slash) => BinOpKind::Div,
                Some(Token::Percent) => BinOpKind::Mod,
                Some(Token::Pow) => BinOpKind::Pow,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary();
            left = Expr::BinOp { op, left: Box::new(left), right: Box::new(right) };
        }
        left
    }

    /// CodeQC round 7 ERROR: parse_unary self-recurses on `-`/`!`/`typeof`
    /// chains with no charge and no cap — measured ~620B/level, native
    /// SIGABRT at ~13500 '!' levels on the 8MB worker. The wrapper charges
    /// PARSER_UNARY_STACK_COST per level (fires catchably at ~10485 levels,
    /// ~22% under native death); the recursion in parse_unary_inner routes
    /// back through this charged wrapper.
    fn parse_unary(&mut self) -> Expr {
        self.push_stack(crate::interpreter::PARSER_UNARY_STACK_COST);
        let expr = self.parse_unary_inner();
        self.pop_stack(crate::interpreter::PARSER_UNARY_STACK_COST);
        expr
    }

    fn parse_unary_inner(&mut self) -> Expr {
        // Collect the prefix-operator chain iteratively: a 60000-deep
        // `------...1` overflowed the parser's native stack via recursion
        // (CodeQC probe unarychain). Operators apply innermost-first.
        let mut ops: Vec<UnaryOpKind> = Vec::new();
        let mut pre_forms: Vec<char> = Vec::new();
        loop {
            if self.peek().map_or(false, |t| *t == Token::Minus) {
                self.advance();
                ops.push(UnaryOpKind::Neg);
            } else if self.peek().map_or(false, |t| *t == Token::Not) {
                self.advance();
                ops.push(UnaryOpKind::Not);
            } else if self.peek().map_or(false, |t| *t == Token::Typeof) {
                self.advance();
                ops.push(UnaryOpKind::Typeof);
            } else if self.peek().map_or(false, |t| *t == Token::Tilde) {
                self.advance();
                ops.push(UnaryOpKind::BitNot);
            } else if self.peek().map_or(false, |t| *t == Token::Plus) {
                // Unary plus is the identity (numeric coercion in JS).
                self.advance();
            } else if self.peek().map_or(false, |t| *t == Token::PlusPlus) {
                self.advance();
                pre_forms.push('+');
            } else if self.peek().map_or(false, |t| *t == Token::MinusMinus) {
                self.advance();
                pre_forms.push('-');
            } else if let Some(Token::Ident(kw)) = self.peek().cloned() {
                if kw == "delete" {
                    self.advance();
                    pre_forms.push('d');
                } else if kw == "void" {
                    self.advance();
                    pre_forms.push('v');
                } else {
                    break;
                }
            } else if let Some(Token::Throw) = self.peek() {
                self.advance();
                // throw takes the whole following expression as its operand.
                let operand = self.parse_expression();
                return Expr::Throw(Box::new(operand));
            } else {
                break;
            }
        }
        let mut expr = self.parse_primary();
        // Prefix forms (++, --, delete, void) apply innermost-first.
        for f in pre_forms.iter().rev() {
            expr = match f {
                '+' => Expr::PreInc(Box::new(expr)),
                '-' => Expr::PreDec(Box::new(expr)),
                'd' => Expr::Delete(Box::new(expr)),
                'v' => Expr::UnaryOp { op: UnaryOpKind::Void, expr: Box::new(expr) },
                _ => expr,
            };
        }
        // Compress runs of identical prefix operators: Neg/Not/BitNot are
        // involutions (applying twice = identity), so a run of length k
        // reduces to k % 2 applications. Typeof^k for k >= 2 always yields
        // "string" (typeof of any string is "string"), so it reduces to two
        // applications. Keeps a 400000-deep `-` chain (CodeQC probe
        // unary400000) shallow for eval recursion and drop.
        let mut compressed: Vec<UnaryOpKind> = Vec::new();
        let mut ci = 0;
        while ci < ops.len() {
            let kind = ops[ci].clone();
            let mut run = 1;
            while ci + run < ops.len() && ops[ci + run] == kind {
                run += 1;
            }
            let n = match kind {
                UnaryOpKind::Neg | UnaryOpKind::Not | UnaryOpKind::BitNot => run % 2,
                UnaryOpKind::Typeof => if run == 1 { 1 } else { 2 },
                UnaryOpKind::Void => run,
            };
            for _ in 0..n {
                compressed.push(kind.clone());
            }
            ci += run;
        }
        for op in compressed.into_iter().rev() {
            expr = Expr::UnaryOp { op, expr: Box::new(expr) };
        }
        expr
    }

    fn parse_primary(&mut self) -> Expr {
        self.parse_count += 1;
        if self.parse_count > 100000 {
            panic!("Parser runaway: parse_primary called >100K times, pos={}", self.pos);
        }
        
        let peeked = self.peek().cloned();
        match peeked {
            Some(Token::NumLit(s)) => {
                self.advance();
                // Check for postfix increment/decrement (3.2++)
                if self.peek().map_or(false, |t| *t == Token::PlusPlus) {
                    self.advance();
                    return Expr::PostInc(Box::new(Expr::NumLit(s.parse().unwrap_or(0.0))));
                }
                if self.peek().map_or(false, |t| *t == Token::MinusMinus) {
                    self.advance();
                    return Expr::PostDec(Box::new(Expr::NumLit(s.parse().unwrap_or(0.0))));
                }
                // Check for member access or call after number literal
                if self.peek().map_or(false, |t| *t == Token::Dot) {
                    self.advance();
                    if let Some(Token::Ident(_prop)) = self.peek() {
                        let prop_name = self.advance();
                        match prop_name {
                            Token::Ident(p) => {
                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                    self.advance();
                                    let mut args = Vec::new();
                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                        args.push(self.parse_expression());
                                        while self.expect(Token::Comma) {
                                            args.push(self.parse_expression());
                                        }
                                    }
                                    self.expect(Token::RParen);
                                    Expr::Call {
                                        name: format!("{}|{}", s, p),
                                        args,
                                    }
                                } else {
                                    Expr::PropAccess {
                                        obj: Box::new(Expr::NumLit(s.parse().unwrap_or(0.0))),
                                        prop: p,
                                    }
                                }
                            }
                            _ => Expr::NumLit(s.parse().unwrap_or(0.0))
                        }
                    } else { Expr::NumLit(s.parse().unwrap_or(0.0)) }
                } else {
                    Expr::NumLit(s.parse().unwrap_or(0.0))
                }
            }
            Some(Token::StrLit(s)) => {
                self.advance();
                // Check for member access or call after string literal
                if self.peek().map_or(false, |t| *t == Token::Dot) {
                    self.advance();
                    if let Some(Token::Ident(_prop)) = self.peek() {
                        let prop_name = self.advance();
                        match prop_name {
                            Token::Ident(p) => {
                                // Check for call after property access
                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                    self.advance();
                                    let mut args = Vec::new();
                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                        args.push(self.parse_expression());
                                        while self.expect(Token::Comma) {
                                            args.push(self.parse_expression());
                                        }
                                    }
                                    self.expect(Token::RParen);
                                    Expr::Call {
                                        name: format!("{}|{}", s, p),
                                        args,
                                    }
                                } else {
                                    // Member access on string literal - evaluate later
                                    Expr::PropAccess {
                                        obj: Box::new(Expr::StrLit(s.clone())),
                                        prop: p,
                                    }
                                }
                            }
                            _ => Expr::StrLit(s.clone())
                        }
                    } else { Expr::StrLit(s.clone()) }
                } else {
                    Expr::StrLit(s.clone())
                }
            }
            Some(Token::Regex(p, f)) => {
                self.advance();
                // Regex literals become marker strings (\u{1}pattern\u{2}flags)
                // that string replace recognizes (CodeQC probe regex,
                // injection randomUUID).
                Expr::StrLit(format!("\u{1}{}\u{2}{}", p, f))
            }
            Some(Token::BoolLit(b)) => {
                self.advance();
                Expr::BoolLit(b)
            }
            Some(Token::Nil) => {
                self.advance();
                Expr::NilLit
            }
            Some(Token::Ident(s)) => {
                let name = s.clone();
                self.advance();
                // `new Ctor(args)` — construct an instance object
                if name == "new" {
                    if let Some(Token::Ident(cname)) = self.peek().cloned() {
                        self.advance();
                        let mut cargs = Vec::new();
                        if self.peek().map_or(false, |t| *t == Token::LParen) {
                            self.advance();
                            if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                cargs.push(self.parse_expression());
                                while self.expect(Token::Comma) {
                                    cargs.push(self.parse_expression());
                                }
                            }
                            self.expect(Token::RParen);
                        }
                        return Expr::New(cname, cargs);
                    }
                }
                // Check for postfix increment/decrement (i++, i--)
                if self.peek().map_or(false, |t| *t == Token::PlusPlus) {
                    self.advance();
                    return Expr::PostInc(Box::new(Expr::Var(name)));
                }
                if self.peek().map_or(false, |t| *t == Token::MinusMinus) {
                    self.advance();
                    return Expr::PostDec(Box::new(Expr::Var(name)));
                }
                // Check for arrow function: name => expr
                if self.peek().map_or(false, |t| *t == Token::Arrow) {
                    return self.parse_arrow_func_with_param(name);
                }
                // Check for member access, index, or call
                if self.peek().map_or(false, |t| *t == Token::Dot) {
                    self.advance();
                    if let Some(Token::Ident(_prop)) = self.peek() {
                        let prop_name = self.advance();
                        match prop_name {
                            Token::Ident(p) => {
                                // Check for call after property access (e.g., Math.abs(-5))
                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                    self.advance();
                                    let mut args = Vec::new();
                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                        args.push(self.parse_expression());
                                        while self.expect(Token::Comma) {
                                            args.push(self.parse_expression());
                                        }
                                    }
                                    self.expect(Token::RParen);
                                    let mut expr = Expr::Call {
                                        name: format!("{}.{}", name, p),
                                        args,
                                    };
                                    // Handle [index] or .prop after call: obj.prop()[i] or obj.prop()[i].prop2
                                    loop {
                                        if self.peek().map_or(false, |t| *t == Token::LBracket) {
                                            self.advance();
                                            let index = self.parse_expression();
                                            self.expect(Token::RBracket);
                                            expr = Expr::Index { obj: Box::new(expr), index: Box::new(index) };
                                        } else if self.peek().map_or(false, |t| *t == Token::Dot) {
                                            self.advance();
                                            if let Some(Token::Ident(prop2)) = self.peek() {
                                                let prop2 = prop2.clone();
                                                self.advance();
                                                let mut next = Expr::PropAccess { obj: Box::new(expr), prop: prop2 };
                                                // Check for call after this property
                                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                                    self.advance();
                                                    let mut call_args = Vec::new();
                                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                                        call_args.push(self.parse_expression());
                                                        while self.expect(Token::Comma) {
                                                            call_args.push(self.parse_expression());
                                                        }
                                                    }
                                                    self.expect(Token::RParen);
                                                    next = Expr::Apply { func: Box::new(next), args: call_args };
                                                }
                                                expr = next;
                                            } else {
                                                break;
                                            }
                                        } else {
                                            break;
                                        }
                                    }
                                    expr
                                } else {
                                    let mut expr = Expr::PropAccess {
                                        obj: Box::new(Expr::Var(name)),
                                        prop: p,
                                    };
                                    // Handle [index] or chained .prop after property access: obj.prop[i] or obj.prop.prop2
                                    loop {
                                        if self.peek().map_or(false, |t| *t == Token::LBracket) {
                                            self.advance();
                                            let index = self.parse_expression();
                                            self.expect(Token::RBracket);
                                            expr = Expr::Index { obj: Box::new(expr), index: Box::new(index) };
                                        } else if self.peek().map_or(false, |t| *t == Token::Dot) {
                                            self.advance();
                                            if let Some(Token::Ident(prop2)) = self.peek() {
                                                let prop2 = prop2.clone();
                                                self.advance();
                                                let mut next = Expr::PropAccess { obj: Box::new(expr), prop: prop2 };
                                                // Check for call after this property
                                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                                    self.advance();
                                                    let mut call_args = Vec::new();
                                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                                        call_args.push(self.parse_expression());
                                                        while self.expect(Token::Comma) {
                                                            call_args.push(self.parse_expression());
                                                        }
                                                    }
                                                    self.expect(Token::RParen);
                                                    next = Expr::Apply { func: Box::new(next), args: call_args };
                                                }
                                                expr = next;
                                            } else {
                                                break;
                                            }
                                        } else {
                                            break;
                                        }
                                    }
                                    expr
                                }
                            }
                            _ => Expr::Var(name),
                        }
                    } else { Expr::Var(name) }
                } else if self.peek().map_or(false, |t| *t == Token::LBracket) {
                    self.advance();
                    let index = self.parse_expression();
                    self.expect(Token::RBracket);
                    let mut expr = Expr::Index { obj: Box::new(Expr::Var(name)), index: Box::new(index) };
                    // Chain further indexing or member calls: a[0][0], a[0].push(9), a[0].join(',')
                    loop {
                        if self.peek().map_or(false, |t| *t == Token::LBracket) {
                            self.advance();
                            let idx2 = self.parse_expression();
                            self.expect(Token::RBracket);
                            expr = Expr::Index { obj: Box::new(expr), index: Box::new(idx2) };
                        } else if self.peek().map_or(false, |t| *t == Token::Dot) {
                            self.advance();
                            if let Some(Token::Ident(prop2)) = self.peek() {
                                let prop2 = prop2.clone();
                                self.advance();
                                let mut next = Expr::PropAccess { obj: Box::new(expr), prop: prop2 };
                                if self.peek().map_or(false, |t| *t == Token::LParen) {
                                    self.advance();
                                    let mut call_args = Vec::new();
                                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                        call_args.push(self.parse_expression());
                                        while self.expect(Token::Comma) {
                                            call_args.push(self.parse_expression());
                                        }
                                    }
                                    self.expect(Token::RParen);
                                    next = Expr::Apply { func: Box::new(next), args: call_args };
                                }
                                expr = next;
                            } else {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    expr
                } else if self.peek().map_or(false, |t| *t == Token::LParen) {
                    self.advance();
                    let mut args = Vec::new();
                    if !self.peek().map_or(false, |t| *t == Token::RParen) {
                        args.push(self.parse_expression());
                        while self.expect(Token::Comma) {
                            args.push(self.parse_expression());
                        }
                    }
                    self.expect(Token::RParen);
                    let mut expr = Expr::Call { name, args };
                    // Handle [index] after call: fn()[i]
                    if self.peek().map_or(false, |t| *t == Token::LBracket) {
                        self.advance();
                        let index = self.parse_expression();
                        self.expect(Token::RBracket);
                        expr = Expr::Index { obj: Box::new(expr), index: Box::new(index) };
                    }
                    expr
                } else {
                    Expr::Var(name)
                }
            }
            Some(Token::LBrace) => {
                self.advance();
                // Object literal: { key: value, ... }
                let mut pairs = Vec::new();
                while !self.expect(Token::RBrace) && self.peek().map_or(false, |t| *t != Token::Eof) {
                    let pos_before = self.pos;
                    // Parse key (identifier or string)
                    let key = match self.peek().cloned() {
                        Some(Token::Ident(k)) => {
                            self.advance();
                            k
                        }
                        Some(Token::StrLit(_k)) => {
                            // Strip quotes
                            let s = match self.advance() {
                                Token::StrLit(s) => s,
                                _ => String::new(),
                            };
                            s
                        }
                        _ => String::new(),
                    };
                    // Expect colon
                    self.expect(Token::Colon);
                    // Parse value
                    let value = self.parse_expression();
                    pairs.push((key, value));
                    // Expect comma or end
                    self.expect(Token::Comma);
                    // Progress guard (CodeQC ERROR 1): if the iteration
                    // consumed nothing — a token the grammar stops at without
                    // advancing, e.g. `?`, `&`, `~`, `^` in value position —
                    // skip it so the loop cannot spin parse_primary until the
                    // 100K runaway guard fires. Same pattern as parse_block.
                    if self.pos == pos_before {
                        if let Some(tok) = self.peek().cloned() {
                            if tok != Token::RBrace && tok != Token::Eof { self.advance(); }
                        }
                    }
                }
                Expr::ObjectLit(pairs)
            }
            Some(Token::LParen) => {
                // Check for parenthesized arrow function: (params) => body
                // or parenthesized expression: (expression)
                self.advance(); // consume (

                // Check if this is an arrow function: (ident, ...) => or (ident) =>
                if self.peek().map_or(false, |t| matches!(t, Token::Ident(_))) {
                    // Collect comma-separated parameter names
                    let pos = self.pos;
                    let mut params: Vec<String> = Vec::new();
                    if let Token::Ident(first_name) = self.advance() {
                        params.push(first_name);
                        while self.peek().map_or(false, |t| *t == Token::Comma) {
                            self.advance(); // consume ','
                            if let Token::Ident(p) = self.advance() {
                                params.push(p);
                            } else {
                                break;
                            }
                        }
                    }
                    // Consume the closing paren of the parameter list —
                    // `(a, b) => ...` has RParen between the params and =>.
                    if self.peek().map_or(false, |t| *t == Token::RParen) {
                        self.advance();
                    }
                    if self.peek().map_or(false, |t| *t == Token::Arrow) {
                        return self.parse_arrow_func_multi(params);
                    }
                    // Not an arrow — rewind and parse as expression
                    self.pos = pos;
                    let inner = self.parse_paren_sequence();
                    self.expect(Token::RParen);
                    // After the closing paren: call, member access, or plain.
                    self.handle_post_paren_call(inner)
                } else if self.peek().map_or(false, |t| *t == Token::RParen) {
                    // Empty parens () — not valid JS but handle gracefully
                    self.advance();
                    Expr::NilLit
                } else {
                    // Regular parenthesized expression
                    let inner = self.parse_paren_sequence();
                    self.expect(Token::RParen);
                    // After the closing paren, check for call, member access, etc.
                    if self.peek().map_or(false, |t| *t == Token::LParen) {
                        // It's a function call
                        self.advance();
                        let mut args = Vec::new();
                        if !self.peek().map_or(false, |t| *t == Token::RParen) {
                            args.push(self.parse_expression());
                            while self.expect(Token::Comma) {
                                args.push(self.parse_expression());
                            }
                        }
                        self.expect(Token::RParen);
                        Expr::Apply { func: Box::new(inner), args }
                    } else if self.peek().map_or(false, |t| *t == Token::Dot) {
                        // Property access on parenthesized expression
                        self.advance();
                        if let Some(Token::Ident(_prop)) = self.peek() {
                            let prop_name = self.advance();
                            match prop_name {
                                Token::Ident(p) => {
                                    if self.peek().map_or(false, |t| *t == Token::LParen) {
                                        self.advance();
                                        let mut args = Vec::new();
                                        if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                            args.push(self.parse_expression());
                                            while self.expect(Token::Comma) {
                                                args.push(self.parse_expression());
                                            }
                                        }
                                        self.expect(Token::RParen);
                                        Expr::Apply {
                                            func: Box::new(Expr::PropAccess { obj: Box::new(inner), prop: p }),
                                            args,
                                        }
                                    } else {
                                        Expr::PropAccess {
                                            obj: Box::new(inner),
                                            prop: p,
                                        }
                                    }
                                }
                                _ => inner,
                            }
                        } else { inner }
                    } else {
                        inner
                    }
                }
            }
            Some(Token::LBracket) => {
                self.advance();
                let mut elems = Vec::new();
                if !self.peek().map_or(false, |t| *t == Token::RBracket) {
                    elems.push(self.parse_expression());
                    while self.expect(Token::Comma) {
                        elems.push(self.parse_expression());
                    }
                }
                self.expect(Token::RBracket);
                let mut expr = Expr::Array(elems);
                // Handle .prop access after array literal
                if self.peek().map_or(false, |t| *t == Token::Dot) {
                    self.advance(); // consume Dot
                    if let Some(Token::Ident(prop)) = self.peek() {
                        let prop = prop.clone();
                        self.advance();
                        if self.peek().map_or(false, |t| *t == Token::LParen) {
                            // Method call on an array literal: [1,2,3].slice(1).
                            // Route through the "Array." call convention: the
                            // receiver array is the first arg, the rest are the
                            // method's args (what eval_call's "Array." branch
                            // expects). Without this, `[1,2,3].slice(1)` parsed
                            // as a bare property access with the call parens
                            // dangling into the next statement (CodeQC round 3).
                            self.advance(); // (
                            let recv = match &expr {
                                Expr::Array(items) => Expr::Array(items.clone()),
                                _ => Expr::NilLit,
                            };
                            let mut call_args: Vec<Expr> = vec![recv];
                            if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                call_args.push(self.parse_expression());
                                while self.expect(Token::Comma) {
                                    call_args.push(self.parse_expression());
                                }
                            }
                            self.expect(Token::RParen);
                            expr = Expr::Call { name: format!("Array.{}", prop), args: call_args };
                        } else {
                            expr = Expr::PropAccess { obj: Box::new(expr), prop };
                        }
                    }
                }
                expr
            }
            Some(Token::Function) => {
                // Function expression: function(name?)(params) { body }
                // CodeQC WARNING: this used to return a synthetic
                // Expr::Call("__funcexpr_N") with no args, silently dropping
                // the body — so `var f = function() { return 1; }; f()`
                // returned undefined and object values like
                // `{ randomUUID: function() { return "x"; } }` evaluated to
                // Nil. Return an ArrowFunc instead: the interpreter evaluates
                // it to a Closure that eval_call/eval_apply can invoke.
                self.advance(); // consume 'function'

                // Optional function name (ignored — closures are unnamed here)
                if let Some(Token::Ident(_)) = self.peek() {
                    self.advance();
                }

                self.expect(Token::LParen);
                let mut params = Vec::new();
                if !self.peek().map_or(false, |t| *t == Token::RParen) {
                    params.push(if let Token::Ident(s) = self.advance() { s } else { String::new() });
                    while self.expect(Token::Comma) {
                        params.push(if let Token::Ident(s) = self.advance() { s } else { String::new() });
                    }
                }
                self.expect(Token::RParen);

                let body = self.parse_statement_block();

                Expr::ArrowFunc { params, body }
            }
            _ => Expr::NilLit
        }
    }

    /// Parse an arrow function with a single parameter already consumed.
    /// The parameter name is in `param`.
    /// Handles: `param => expr` or `param => { stmts }`
    fn parse_arrow_func_with_param(&mut self, param: String) -> Expr {
        self.expect(Token::Arrow); // consume =>
        let body = self.parse_arrow_body();
        Expr::ArrowFunc {
            params: vec![param],
            body,
        }
    }

    fn parse_arrow_func_multi(&mut self, params: Vec<String>) -> Expr {
        self.expect(Token::Arrow); // consume =>
        let body = self.parse_arrow_body();
        Expr::ArrowFunc { params, body }
    }

    /// Arrow body: a block `{ stmts }` or a single expression (implicit return).
    fn parse_arrow_body(&mut self) -> Vec<Stmt> {
        if self.peek().map_or(false, |t| *t == Token::LBrace) {
            self.advance();
            let mut stmts = Vec::new();
            while !self.expect(Token::RBrace) && self.peek().map_or(false, |t| *t != Token::Eof) {
                let pos_before = self.pos;
                stmts.push(self.parse_statement());
                if self.pos == pos_before {
                    if let Some(tok) = self.peek().cloned() {
                        if tok != Token::RBrace && tok != Token::Eof { self.advance(); }
                    }
                }
            }
            stmts
        } else {
            // Single expression body: convert to a Return statement
            let expr = self.parse_expression();
            vec![Stmt::Return(Some(expr))]
        }
    }

    /// Handle postfix call/property access after a parenthesized expression or arrow function.
    /// Checks for `(...)`, `.prop`, or `.prop(...)` and wraps the base expression.
    fn handle_post_paren_call(&mut self, base: Expr) -> Expr {
        if self.peek().map_or(false, |t| *t == Token::LParen) {
            self.advance();
            let mut args = Vec::new();
            if !self.peek().map_or(false, |t| *t == Token::RParen) {
                args.push(self.parse_expression());
                while self.expect(Token::Comma) {
                    args.push(self.parse_expression());
                }
            }
            self.expect(Token::RParen);
            Expr::Apply { func: Box::new(base), args }
        } else if self.peek().map_or(false, |t| *t == Token::Dot) {
            self.advance();
            if let Some(Token::Ident(_prop)) = self.peek() {
                let prop_name = self.advance();
                match prop_name {
                    Token::Ident(p) => {
                        if self.peek().map_or(false, |t| *t == Token::LParen) {
                            self.advance();
                            let mut args = Vec::new();
                            if !self.peek().map_or(false, |t| *t == Token::RParen) {
                                args.push(self.parse_expression());
                                while self.expect(Token::Comma) {
                                    args.push(self.parse_expression());
                                }
                            }
                            self.expect(Token::RParen);
                            Expr::Apply {
                                func: Box::new(Expr::PropAccess { obj: Box::new(base), prop: p }),
                                args,
                            }
                        } else {
                            Expr::PropAccess { obj: Box::new(base), prop: p }
                        }
                    }
                    _ => base,
                }
            } else { base }
        } else {
            base
        }
    }
}
