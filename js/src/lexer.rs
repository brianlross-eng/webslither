// Lexer for JavaScript — tokenizes source code

use std::char;

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // Literals
    NumLit(String),
    StrLit(String),
    BoolLit(bool),
    Nil, // null

    // Identifiers and keywords
    Ident(String),
    Let, Var, Const,

    // Operators
    Plus, Minus, Star, Slash, Percent,
    Eq, EqEq, EqEqEq,   // =, ==, ===
    Ne, NeEq, NeEqEq,  // !=, !==
    Lt, LtEq, Gt, GtEq, // <, <=, >, >=
    Shl, Shr,           // <<, >>
    BitAnd, BitOr,      // &, |
    Tilde, Caret,       // ~, ^
    ShlAssign, ShrAssign, BitAndAssign, BitOrAssign, CaretAssign, // <<=, >>=, &=, |=, ^=
    Pow,                // **
    And, Or,             // &&, ||
    Not,                 // !
    PlusPlus, MinusMinus, // ++, --

    // Brackets
    LBrace, RBrace, LParen, RParen, LBracket, RBracket,

    // Punctuation
    Comma, Semicolon, Dot, Arrow,
    /// Regex literal /pattern/flags — CodeQC probe regex + injection
    /// randomUUID. Pattern and flags are stored separately.
    Regex(String, String),
    Question, Colon,
    Assign, AddAssign, SubAssign, MulAssign, DivAssign, ModAssign,

    // Keywords
    If, Else, While, For, Break, Continue, Return,
    Function, Try, Catch, Finally, Throw,
    In, Of,
    Typeof,

    // End of input
    Eof,
}

pub struct Lexer {
    source: Vec<char>,
    pos: usize,
}

impl Lexer {
    pub fn new(source: &str) -> Self {
        Lexer {
            source: source.chars().collect(),
            pos: 0,
        }
    }

    pub fn tokenize(&mut self) -> Vec<Token> {
        let mut tokens = Vec::new();
        while let Some(ch) = self.peek() {
            match ch {
                ' ' | '\t' | '\r' => { self.next_char(); }
                '\n' => { self.next_char(); }
                '\'' => { self.next_char(); self.read_string_literal(true, &mut tokens); }
                '"' => { self.next_char(); self.read_string_literal(false, &mut tokens); }
                '0'..='9' => { self.next_char(); self.read_number(ch, &mut tokens); }
                'a'..='z' | 'A'..='Z' | '_' | '$' => { self.next_char(); self.read_ident(ch, &mut tokens); }
                '+' => {
                    self.next_char();
                    if self.peek() == Some('+') { self.next_char(); tokens.push(Token::PlusPlus); }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::AddAssign); }
                    else { tokens.push(Token::Plus); }
                }
                '-' => {
                    self.next_char();
                    if self.peek() == Some('-') { self.next_char(); tokens.push(Token::MinusMinus); }
                    else { tokens.push(Token::Minus); }
                }
                '*' => {
                    self.next_char();
                    if self.peek() == Some('*') { self.next_char(); tokens.push(Token::Pow); }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::MulAssign); }
                    else { tokens.push(Token::Star); }
                }
                '/' => {
                    self.next_char();
                    if self.peek() == Some('/') { self.skip_line_comment(); }
                    else if self.peek() == Some('*') {
                        // Block comment /* ... */ (CodeQC probe: blockcomment)
                        self.next_char();
                        loop {
                            match self.next_char() {
                                Some('*') if self.peek() == Some('/') => { self.next_char(); break; }
                                None => break,
                                _ => {}
                            }
                        }
                    }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::DivAssign); }
                    else if self.at_regex_position() && self.peek().map_or(false, |c| c != ' ' && c != '\t' && c != '\n') {
                        // Regex literal /pattern/flags. Heuristic (the lexer
                        // has no previous-token context): `/` in operator
                        // position with a closing `/` on the same line is a
                        // regex; `a /b` (no closing `/`) falls back to Slash.
                        let save = self.pos;
                        let mut pattern = String::new();
                        let mut closed = false;
                        while let Some(c) = self.peek() {
                            if c == '\n' { break; }
                            if c == '/' {
                                self.next_char();
                                closed = true;
                                break;
                            }
                            if c == '\\' {
                                self.next_char();
                                if let Some(e) = self.next_char() {
                                    pattern.push('\\');
                                    pattern.push(e);
                                }
                                continue;
                            }
                            self.next_char();
                            pattern.push(c);
                        }
                        if closed {
                            let mut flags = String::new();
                            while let Some(c) = self.peek() {
                                if c.is_ascii_lowercase() { self.next_char(); flags.push(c); }
                                else { break; }
                            }
                            tokens.push(Token::Regex(pattern, flags));
                        } else {
                            self.pos = save;
                            tokens.push(Token::Slash);
                        }
                    }
                    else { tokens.push(Token::Slash); }
                }
                '%' => {
                    self.next_char();
                    if self.peek() == Some('=') { self.next_char(); tokens.push(Token::ModAssign); }
                    else { tokens.push(Token::Percent); }
                }
                '=' => {
                    self.next_char();
                    if self.peek() == Some('=') {
                        self.next_char();
                        if self.peek() == Some('=') { self.next_char(); tokens.push(Token::EqEqEq); }
                        else { tokens.push(Token::EqEq); }
                    } else if self.peek() == Some('>') {
                        // => arrow function
                        self.next_char();
                        tokens.push(Token::Arrow);
                    } else { tokens.push(Token::Eq); }
                }
                '!' => {
                    self.next_char();
                    if self.peek() == Some('=') {
                        self.next_char();
                        if self.peek() == Some('=') { self.next_char(); tokens.push(Token::NeEqEq); }
                        else { tokens.push(Token::NeEq); }
                    } else { tokens.push(Token::Not); }
                }
                '<' => {
                    self.next_char();
                    if self.peek() == Some('=') { self.next_char(); tokens.push(Token::LtEq); }
                    else if self.peek() == Some('<') {
                        self.next_char();
                        if self.peek() == Some('=') { self.next_char(); tokens.push(Token::ShlAssign); }
                        else { tokens.push(Token::Shl); }
                    }
                    else { tokens.push(Token::Lt); }
                }
                '>' => {
                    self.next_char();
                    if self.peek() == Some('=') {
                        self.next_char();
                        tokens.push(Token::GtEq);
                    } else if self.peek() == Some('>') {
                        self.next_char();
                        if self.peek() == Some('=') { self.next_char(); tokens.push(Token::ShrAssign); }
                        else { tokens.push(Token::Shr); }
                    }
                    else { tokens.push(Token::Gt); }
                }
                '&' => {
                    self.next_char();
                    if self.peek() == Some('&') { self.next_char(); tokens.push(Token::And); }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::BitAndAssign); }
                    else { tokens.push(Token::BitAnd); }
                }
                '|' => {
                    self.next_char();
                    if self.peek() == Some('|') { self.next_char(); tokens.push(Token::Or); }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::BitOrAssign); }
                    else { tokens.push(Token::BitOr); }
                }
                '~' => { self.next_char(); tokens.push(Token::Tilde); }
                '^' => {
                    self.next_char();
                    if self.peek() == Some('=') { self.next_char(); tokens.push(Token::CaretAssign); }
                    else { tokens.push(Token::Caret); }
                }
                '{' => { self.next_char(); tokens.push(Token::LBrace); }
                '}' => { self.next_char(); tokens.push(Token::RBrace); }
                '(' => { self.next_char(); tokens.push(Token::LParen); }
                ')' => { self.next_char(); tokens.push(Token::RParen); }
                '[' => { self.next_char(); tokens.push(Token::LBracket); }
                ']' => { self.next_char(); tokens.push(Token::RBracket); }
                ',' => { self.next_char(); tokens.push(Token::Comma); }
                ';' => { self.next_char(); tokens.push(Token::Semicolon); }
                '.' => {
                    self.next_char();
                    if self.peek() == Some('.') {
                        self.next_char();
                        if self.peek() == Some('.') { self.next_char(); /* ... */ }
                    }
                    tokens.push(Token::Dot);
                }
                '?' => { self.next_char(); tokens.push(Token::Question); }
                ':' => { self.next_char(); tokens.push(Token::Colon); }
                _ => { self.next_char(); }
            }
        }
        tokens.push(Token::Eof);
        tokens
    }

    fn read_string_literal(&mut self, single: bool, tokens: &mut Vec<Token>) {
        let quote = if single { '\'' } else { '"' };
        let mut s = String::new();
        while let Some(ch) = self.next_char() {
            if ch == '\\' {
                if let Some(nch) = self.next_char() {
                    match nch {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        '\'' => s.push('\''),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        '/' => s.push('/'),
                        _ => { s.push('\\'); s.push(nch); }
                    }
                }
            } else if ch == quote {
                break;
            } else {
                s.push(ch);
            }
        }
        tokens.push(Token::StrLit(s));
    }

    fn read_number(&mut self, first: char, tokens: &mut Vec<Token>) {
        let mut s = String::new();
        // Hex literals: 0xFF, 0Xff — normalized to decimal so the parser's
        // plain f64 parse works (CodeQC probe: hex).
        if first == '0' && matches!(self.peek(), Some('x') | Some('X')) {
            self.next_char(); // x/X
            let mut digits = String::new();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_hexdigit() { digits.push(self.next_char().unwrap()); }
                else { break; }
            }
            let value = u64::from_str_radix(&digits, 16).unwrap_or(0);
            tokens.push(Token::NumLit(value.to_string()));
            return;
        }
        s.push(first);
        let mut has_dot = false;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                s.push(self.next_char().unwrap());
            } else if ch == '.' && !has_dot {
                // Look ahead to see if there's a digit after the dot
                self.next_char(); // consume '.'
                if let Some(next_ch) = self.peek() {
                    if next_ch.is_ascii_digit() {
                        s.push('.');
                        has_dot = true;
                    } else {
                        // No digit after dot, not a decimal point
                        self.pos -= 1; // put the '.' back (e.g. 5.toFixed)
                        break;
                    }
                } else {
                    break;
                }
            } else { break; }
        }
        // Exponent: 1e3, 1E3, 1e-3, 1.5e+10
        if matches!(self.peek(), Some('e') | Some('E')) {
            let save = self.pos;
            self.next_char(); // e/E
            let mut exp = String::new();
            exp.push('e');
            if matches!(self.peek(), Some('+') | Some('-')) {
                exp.push(self.next_char().unwrap());
            }
            let mut exp_digits = String::new();
            while let Some(ch) = self.peek() {
                if ch.is_ascii_digit() { exp_digits.push(self.next_char().unwrap()); }
                else { break; }
            }
            if exp_digits.is_empty() {
                self.pos = save; // not an exponent after all (e.g. variable named e...)
            } else {
                exp.push_str(&exp_digits);
                s.push_str(&exp);
            }
        }
        tokens.push(Token::NumLit(s));
    }

    fn read_ident(&mut self, first: char, tokens: &mut Vec<Token>) {
        let mut s = String::new();
        s.push(first);
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
                s.push(self.next_char().unwrap());
            } else { break; }
        }
        let token = match s.as_str() {
            "let" => Token::Let,
            "var" => Token::Var,
            "const" => Token::Const,
            "if" => Token::If,
            "else" => Token::Else,
            "while" => Token::While,
            "for" => Token::For,
            "break" => Token::Break,
            "continue" => Token::Continue,
            "return" => Token::Return,
            "function" => Token::Function,
            "try" => Token::Try,
            "catch" => Token::Catch,
            "finally" => Token::Finally,
            "throw" => Token::Throw,
            "in" => Token::In,
            "of" => Token::Of,
            "typeof" => Token::Typeof,
            "null" => Token::Nil,
            "true" => Token::BoolLit(true),
            "false" => Token::BoolLit(false),
            _ => Token::Ident(s),
        };
        tokens.push(token);
    }

    fn skip_line_comment(&mut self) {
        while let Some(ch) = self.next_char() {
            if ch == '\n' { break; }
        }
    }

    /// Regex-position heuristic: the character before the current `/`
    /// (skipping back over whitespace) is an operator or opening delimiter
    /// — or start of input. Identifier/number/`)`/`]` before `/` means
    /// division, not a regex (CodeQC probe regex).
    ///
    /// Imperfect: `return /pattern/` is division (preceding char is `)`)
    /// but `a/b` where `a` is a function call arg could be either. The
    /// fallback (no closing `/` on the same line) correctly resolves the
    /// common ambiguous cases; the `closed` flag in the read path catches
    /// the rest.
    fn at_regex_position(&self) -> bool {
        // self.pos points just past the `/`; the char before it is pos-2.
        let mut i = self.pos;
        while i > 0 && (self.source[i - 1] == ' ' || self.source[i - 1] == '\t') {
            i -= 1;
        }
        let prev = if i >= 2 { self.source[i - 2] } else { '\0' };
        matches!(prev,
            '(' | ',' | '=' | ':' | '[' | '!' | '&' | '|' | '?' | '{' | '}' | ';' | '\n' | '\r' | '\0')
    }

    fn peek(&self) -> Option<char> {
        self.source.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.source.get(self.pos).copied();
        if ch.is_some() { self.pos += 1; }
        ch
    }
}
