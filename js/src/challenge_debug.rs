/// Quick tokenizer test
use js::lexer::Lexer;
use js::lexer::Token;

fn main() {
    println!("Tokenizing: ((e)=>e+e)");
    let lexer = Lexer::new("((e)=>e+e)");
    let tokens = lexer.tokenize();
    for (i, tok) in tokens.iter().enumerate() {
        println!("  Token {}: {:?}", i, tok);
        if *tok == Token::Arrow {
            println!("    ^^ ARROW FOUND!");
        }
    }
    
    println!("
Tokenizing: x>=5");
    let lexer2 = Lexer::new("x>=5");
    let tokens2 = lexer2.tokenize();
    for (i, tok) in tokens2.iter().enumerate() {
        println!("  Token {}: {:?}", i, tok);
    }
    
    println!("
Tokenizing: e=>e+e");
    let lexer3 = Lexer::new("e=>e+e");
    let tokens3 = lexer3.tokenize();
    for (i, tok) in tokens3.iter().enumerate() {
        println!("  Token {}: {:?}", i, tok);
        if *tok == Token::Arrow {
            println!("    ^^ ARROW FOUND!");
        }
    }
}
