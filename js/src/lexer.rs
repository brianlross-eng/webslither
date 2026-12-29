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
    And, Or,             // &&, ||
    Not,                 // !
    PlusPlus, MinusMinus, // ++, --

    // Brackets
    LBrace, RBrace, LParen, RParen, LBracket, RBracket,

    // Punctuation
    Comma, Semicolon, Dot, Arrow,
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
                    if self.peek() == Some('=') { self.next_char(); tokens.push(Token::MulAssign); }
                    else { tokens.push(Token::Star); }
                }
                '/' => {
                    self.next_char();
                    if self.peek() == Some('/') { self.skip_line_comment(); }
                    else if self.peek() == Some('=') { self.next_char(); tokens.push(Token::DivAssign); }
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
                    else { tokens.push(Token::Lt); }
                }
                '>' => {
                    self.next_char(); // consume '>'
                    if self.peek() == Some('=') {
                        self.next_char();
                        tokens.push(Token::GtEq);
                    } else if self.peek() == Some('>') {
                        self.next_char();
                        tokens.push(Token::Gt);
                    }
                    else { tokens.push(Token::Gt); }
                }
                '&' => {
                    self.next_char();
                    if self.peek() == Some('&') { self.next_char(); tokens.push(Token::And); }
                    else { /* single & */ }
                }
                '|' => {
                    self.next_char();
                    if self.peek() == Some('|') { self.next_char(); tokens.push(Token::Or); }
                    else { /* single | */ }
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
                        break;
                    }
                } else {
                    break;
                }
            } else { break; }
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

    fn peek(&self) -> Option<char> {
        self.source.get(self.pos).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.source.get(self.pos).copied();
        if ch.is_some() { self.pos += 1; }
        ch
    }
}
