// HTML5 parser — recursive descent for building DOM trees
// Simpler than a state machine, correctly handles nesting.

use crate::node::{DomNode, Attribute};
use std::collections::HashMap;
use std::vec::Vec;

/// Maximum DOM nesting depth the parser builds into. Deeper elements are
/// flattened into the nearest capped level (each OpenTag still advances the
/// token position, so the loop terminates). Uses the crate-wide
/// MAX_DOM_DEPTH (dom/src/lib.rs, 3_000) — defined once so the parser and
/// the tree.rs extractor walks cannot diverge (CodeQC round 3 WARNING).
/// CodeQC round 5 ERROR A: build_children used to recurse on the CALLER's
/// thread (~2 KB native stack per element level in debug), so the 3_000 cap
/// was only reachable on an >=8 MB caller — on a 2 MB caller (the Rust
/// default for spawned and libtest threads, and what Browser::fetch does not
/// control) parsing SIGSEGV-aborted at ~2_000 nested elements, uncatchably.
/// The builder is now iterative with an explicit heap frame stack: parser
/// native stack usage is O(1) in tree depth, so MAX_DOM_DEPTH is meaningful
/// on any caller stack. The tree walkers (tree.rs, text.rs, selector.rs)
/// still recurse but are capped at WALK_DEPTH = MAX_DOM_DEPTH + 1 at ~0.4 KB
/// per level (~1.2 MB), which fits a 2 MB caller; Page::new_from_parts runs
/// parse + extract on a dom-owned 8 MB thread (dom::PARSE_STACK_SIZE) as
/// well.
use crate::MAX_DOM_DEPTH;

/// Void elements get no children and no frame push.
const VOID_ELEMENTS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
];

/// Parse HTML text into a DOM tree
pub fn parse_html(html: &str) -> DomNode {
    let tokens = tokenize(html);
    let mut parser = TreeBuilder::new(tokens);
    parser.build()
}

/// Iterative tree builder — explicit heap frame stack, O(1) native stack in
/// tree depth (CodeQC round 5 ERROR A).
struct TreeBuilder {
    tokens: Vec<Token>,
    pos: usize,
}

/// One open element level. `node` accumulates the element's children while
/// the frame is on top of the stack; it is pushed into its parent when the
/// frame is popped (close tag consumed, or EOF unwind).
struct Frame {
    node: DomNode,
    name: String,
    depth: usize,
}

impl TreeBuilder {
    fn new(tokens: Vec<Token>) -> TreeBuilder {
        TreeBuilder { tokens, pos: 0 }
    }

    fn build(&mut self) -> DomNode {
        let mut stack: Vec<Frame> = vec![Frame {
            node: DomNode::document(),
            name: "#document".to_string(),
            depth: 0,
        }];

        while self.pos < self.tokens.len() {
            // An element level stops at the first close tag it sees, so the
            // element does not swallow the rest of the document. If the close
            // tag matches the frame's tag, the frame is closed and the token
            // consumed; a mismatched one is left for the enclosing level,
            // mirroring how browsers implicitly close unclosed elements. The
            // document root (#document) has no close tag, so it skips stray
            // closes.
            let top = stack.last().unwrap();
            let stops_at_close = top.name != "#document";
            if stops_at_close {
                if let Token::CloseTag(close_name) = &self.tokens[self.pos] {
                    let frame = stack.pop().unwrap();
                    if let Some(parent) = stack.last_mut() {
                        parent.node.push_child(frame.node);
                    }
                    if close_name.to_lowercase() == frame.name.to_lowercase() {
                        self.pos += 1;
                    }
                    continue;
                }
            }

            match &self.tokens[self.pos] {
                Token::OpenTag(name, attrs) => {
                    let name = name.clone();
                    let attrs = attrs.clone();
                    self.pos += 1;

                    let element_attrs: Vec<Attribute> = attrs.into_iter()
                        .map(|(k, v)| Attribute { name: k, value: v })
                        .collect();

                    let element = DomNode::element(&name, element_attrs);
                    let is_void = VOID_ELEMENTS.contains(&name.to_lowercase().as_str());
                    let top_depth = stack.last().unwrap().depth;

                    // Void elements (no frame, children flat to parent) and
                    // elements at MAX_DOM_DEPTH (frame omitted, children flat
                    // to parent) share the else branch; non-void under-cap
                    // gets a new frame so its descendants nest normally.
                    if !is_void && top_depth < MAX_DOM_DEPTH {
                        stack.push(Frame { node: element, name, depth: top_depth + 1 });
                    } else if let Some(parent) = stack.last_mut() {
                        // Elements at the depth cap get no frame: nested
                        // tokens are flattened into this level.
                        // Every OpenTag still advances pos, so this terminates.
                        parent.node.push_child(element);
                    }
                }
                Token::Text(text) => {
                    let text = text.clone();
                    self.pos += 1;
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        if let Some(parent) = stack.last_mut() {
                            parent.node.push_child(DomNode::text(trimmed));
                        }
                    }
                }
                Token::Comment(text) => {
                    let text = text.clone();
                    self.pos += 1;
                    if let Some(parent) = stack.last_mut() {
                        parent.node.push_child(DomNode::comment(&text));
                    }
                }
                Token::CloseTag(_) => {
                    // Stray close tag at the document root (or a mismatched
                    // close that propagated all the way up): skip it.
                    self.pos += 1;
                }
                Token::Doctype(decl) => {
                    let decl = decl.clone();
                    self.pos += 1;
                    if let Some(parent) = stack.last_mut() {
                        parent.node.push_child(DomNode::document_type(&decl));
                    }
                }
            }
        }

        // EOF with frames still open: unwind innermost-first, pushing each
        // finished element into its parent — the same order the recursive
        // version produced as each build_children level returned.
        while stack.len() > 1 {
            let frame = stack.pop().unwrap();
            if let Some(parent) = stack.last_mut() {
                parent.node.push_child(frame.node);
            }
        }
        stack.pop().map(|f| f.node).unwrap_or_else(DomNode::document)
    }
}

/// Tokenize HTML text
fn tokenize(html: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut current_text = String::new();
    let mut chars = html.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '<' {
            if !current_text.is_empty() {
                tokens.push(Token::Text(current_text.clone()));
                current_text.clear();
            }

            if chars.peek() == Some(&'!') {
                chars.next();
                if chars.peek() == Some(&'-') {
                    chars.next();
                    if chars.peek() == Some(&'-') {
                        chars.next();
                        let mut comment = String::new();
                        // A comment ends only at `-->` (HTML spec); a lone
                        // '>' or '-' inside it is content. The old code
                        // ended at the first '>', so `<!-- a > b --><p>x</p>`
                        // leaked " b -->" into the page text — common with
                        // HTML-embedded minified JS.
                        loop {
                            if let Some('&') = chars.peek() {
                                chars.next();
                                let mut entity = String::new();
                                while let Some(c) = chars.next() {
                                    if c == ';' { break; }
                                    entity.push(c);
                                }
                                comment.push_str(&decode_entity(&entity));
                            } else if chars.peek() == Some(&'-') {
                                chars.next(); // consume the '-'
                                if chars.peek() == Some(&'-') {
                                    chars.next();
                                    if chars.peek() == Some(&'>') {
                                        chars.next();
                                        break; // '-->' terminator consumed
                                    }
                                    comment.push_str("--");
                                } else {
                                    comment.push('-');
                                }
                            } else {
                                // EOF-safe: an unterminated comment (a
                                // truncated response body) ends here
                                // instead of panicking on unwrap().
                                match chars.next() {
                                    Some(c) => comment.push(c),
                                    None => break,
                                }
                            }
                        }
                        tokens.push(Token::Comment(comment));
                        continue;
                    }
                    // Single '-' after '<!': not a comment; fall through to
                    // declaration parsing below, which consumes through '>'.
                }
                // Non-comment declaration (<!DOCTYPE ...>): consume through
                // '>'. Without this the doctype falls into tag parsing, where
                // the text after it (e.g. "html><html><head>...") is eaten as
                // an attribute name, collapsing the whole document into one
                // childless token.
                let mut decl = String::new();
                while let Some(c) = chars.next() {
                    if c == '>' { break; }
                    decl.push(c);
                }
                tokens.push(Token::Doctype(decl));
                continue;
            }

            if chars.peek() == Some(&'/') {
                chars.next();
                let mut name = String::new();
                while let Some(c) = chars.peek() {
                    if c.is_alphanumeric() || *c == '-' || *c == '_' {
                        name.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                tokens.push(Token::CloseTag(name));
                continue;
            }

            let mut name = String::new();
            let mut attrs = HashMap::new();

            while let Some(c) = chars.peek() {
                if c.is_alphanumeric() || *c == '-' || *c == '_' {
                    name.push(chars.next().unwrap());
                } else {
                    break;
                }
            }

            loop {
                if chars.peek().is_none() {
                    break; // EOF
                }
                
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        chars.next();
                    } else {
                        break;
                    }
                }

                if chars.peek() == Some(&'>') {
                    chars.next();
                    break;
                }

                // Self-closing tag: `/>` terminates the tag. Without this
                // the '/' is swallowed into an attribute name and the tag
                // keeps consuming: a `<meta charset="UTF-8" />` used to
                // merge the entire rest of <head> (title, script, link,
                // the next metas) into one token up to the next bare '>'.
                if chars.peek() == Some(&'/') {
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                        break;
                    }
                    continue; // lone '/': ignore, keep parsing attributes
                }
                
                if chars.peek().is_none() {
                    break; // EOF after whitespace skip
                }

                let mut attr_name = String::new();
                while let Some(c) = chars.peek() {
                    if *c != '=' && *c != '>' && !c.is_whitespace() {
                        attr_name.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }

                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        chars.next();
                    } else {
                        break;
                    }
                }

                if chars.peek() == Some(&'=') {
                    chars.next();
                    while let Some(&c) = chars.peek() {
                        if c.is_whitespace() {
                            chars.next();
                        } else {
                            break;
                        }
                    }

                    let mut attr_value = String::new();
                    if let Some('"') = chars.peek() {
                        chars.next();
                        while let Some(c) = chars.peek() {
                            if *c == '"' {
                                chars.next();
                                break;
                            }
                            attr_value.push(chars.next().unwrap());
                        }
                    } else if let Some('\'') = chars.peek() {
                        chars.next();
                        while let Some(c) = chars.peek() {
                            if *c == '\'' {
                                chars.next();
                                break;
                            }
                            attr_value.push(chars.next().unwrap());
                        }
                    } else {
                        while let Some(c) = chars.peek() {
                            if !c.is_whitespace() && *c != '>' {
                                attr_value.push(chars.next().unwrap());
                            } else {
                                break;
                            }
                        }
                    }

                    attrs.insert(attr_name, attr_value);
                } else {
                    if !attr_name.is_empty() {
                        attrs.insert(attr_name, String::new());
                    }
                }
            }

            tokens.push(Token::OpenTag(name.clone(), attrs));
            
            // Raw text elements: <style> and <script> consume everything until close tag
            let name_lower = name.to_lowercase();
            if name_lower == "style" || name_lower == "script" {
                let mut raw_content = String::new();
                let mut in_tag = false;
                let mut close_tag_name = String::new();
                
                loop {
                    let Some(c) = chars.next() else { break };
                    
                    if in_tag {
                        // We're inside </...>, building the close tag name
                        if c == '>' {
                            if close_tag_name.to_lowercase() == name_lower {
                                break;
                            }
                            in_tag = false;
                            close_tag_name.clear();
                            raw_content.push_str("</");
                            continue;
                        } else if c.is_alphanumeric() || c == '-' || c == '_' {
                            close_tag_name.push(c);
                        }
                    } else {
                        if c == '<' {
                            if chars.peek() == Some(&'/') {
                                chars.next();
                                in_tag = true;
                                close_tag_name.clear();
                            } else {
                                raw_content.push('<');
                            }
                        } else {
                            raw_content.push(c);
                        }
                    }
                }
                
                if !raw_content.is_empty() {
                    tokens.push(Token::Text(raw_content));
                }
                
                tokens.push(Token::CloseTag(name));
                continue;
            }
        } else if ch == '&' {
            let mut entity = String::new();
            while let Some(c) = chars.next() {
                if c == ';' { break; }
                entity.push(c);
            }
            current_text.push_str(&decode_entity(&entity));
        } else {
            current_text.push(ch);
        }
    }

    if !current_text.is_empty() {
        tokens.push(Token::Text(current_text));
    }

    tokens
}

fn decode_entity(entity: &str) -> String {
    match entity {
        "nbsp" => " ".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "amp" => "&".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        "copy" => "©".to_string(),
        "reg" => "®".to_string(),
        "trade" => "™".to_string(),
        "mdash" => "—".to_string(),
        "ndash" => "-".to_string(),
        "laquo" => "«".to_string(),
        "raquo" => "»".to_string(),
        "larr" => "←".to_string(),
        "rarr" => "→".to_string(),
        "uarr" => "↑".to_string(),
        "darr" => "↓".to_string(),
        "hellip" => "…".to_string(),
        _ => format!("&{};", entity),
    }
}

#[derive(Debug, Clone)]
enum Token {
    OpenTag(String, HashMap<String, String>),
    CloseTag(String),
    Text(String),
    Comment(String),
    Doctype(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeType;
    use crate::tree::extract_text;

    #[test]
    fn test_self_closing_meta_does_not_swallow_head() {
        // Regression: the attribute-name reader did not stop at '>', so the
        // '/' in `<meta charset="UTF-8" />` became an attribute name and the
        // tag kept consuming. On the real reddit.com page the first <meta/>
        // swallowed <title>, <script>, <link> and the next <meta> into one
        // token, so no <title> element ever existed and title extraction
        // returned None.
        let html = "<!DOCTYPE html><html><head>\
            <meta charset=\"UTF-8\" />\n\
            <meta name=\"viewport\" content=\"width=device-width\" />\n\
            <link href=\"https://x/favicon.png\" rel=\"icon\" />\n\
            <title>Reddit</title>\n\
            <script nonce=\"abc\">var a = 1;</script>\n\
            </head><body><p>hi</p></body></html>";
        let dom = parse_html(html);

        // Title element exists with exactly its own text.
        assert_eq!(
            crate::text::extract_title(&dom).as_deref(),
            Some("Reddit"),
            "title extraction failed on self-closing-meta head"
        );

        // head holds meta, meta, link, title, script as separate children.
        let html_el = &dom.children[1];
        assert!(html_el.is_element("html"));
        let head = &html_el.children[0];
        assert!(head.is_element("head"));
        let tags: Vec<&str> = head.children.iter()
            .filter_map(|c| c.tag_name())
            .collect();
        assert_eq!(tags, vec!["meta", "meta", "link", "title", "script"],
            "head children wrong: {:?}", tags);

        // The script kept its code as a text child, not the head.
        let script = head.children.iter().find(|c| c.is_element("script")).unwrap();
        assert!(crate::tree::extract_text(script).contains("var a = 1"));
    }

    #[test]
    fn test_build_children_stops_at_close_tag() {
        // Regression: build_children ran to EOF, so <title> swallowed every
        // following element. On amazon.com the title came out as
        // "Amazon.com. Spend less. Smile more." + the entire inline script
        // source + the rest of the document text.
        let html = "<html><head><title>Amazon.com. Spend less. Smile more.</title>\n\
            <script>if(window.ue&&ue.tag){ue.tag(\"hp\");}</script></head>\
            <body><p>deal of the day</p></body></html>";
        let dom = parse_html(html);
        assert_eq!(
            crate::text::extract_title(&dom).as_deref(),
            Some("Amazon.com. Spend less. Smile more."),
            "title must stop at </title>"
        );
        // body content is not inside the title
        let body_text = {
            let html_el = &dom.children[0];
            let body = html_el.children.iter().find(|c| c.is_element("body")).unwrap();
            crate::tree::extract_text(body)
        };
        assert!(body_text.contains("deal of the day"));
    }

    #[test]
    fn test_mismatched_close_tag_propagates() {
        // <div><p>x</div> — the </div> implicitly closes <p>; the div level
        // consumes it. Nothing swallows the document.
        let dom = parse_html("<div><p>hello</div><span>world</span>");
        let text = extract_text(&dom);
        assert!(text.contains("hello"));
        assert!(text.contains("world"));
    }

    #[test]
    fn test_doctype_does_not_swallow_document() {
        // Regression: <!DOCTYPE html> used to fall into tag parsing, where
        // "html><html>..." was eaten as an attribute name, collapsing the
        // whole document into one childless DOCTYPE token and making
        // page.text empty for every page that starts with a doctype.
        let dom = parse_html("<!DOCTYPE html><html><head><title>T</title></head><body><p>hello</p></body></html>");
        let text = extract_text(&dom);
        assert!(text.contains("hello"), "doctype swallowed the document, text = {:?}", text);
        assert!(text.contains("T"), "title text missing, text = {:?}", text);

        // The doctype becomes a DocumentType node, not an element, and the
        // document parses normally after it.
        assert!(matches!(dom.children[0].node_type, NodeType::DocumentType(_)),
            "expected DocumentType node first, got {:?}", dom.children[0].node_type);
        let doc = &dom.children[1];
        assert!(matches!(doc.node_type, NodeType::Element { ref name, .. } if name == "html"),
            "expected <html> as second child, got {:?}", doc.node_type);
    }

    #[test]
    fn test_comment_still_parsed() {
        let dom = parse_html("<!-- c --><p>x</p>");
        assert!(extract_text(&dom).contains("x"));
        assert!(matches!(dom.children[0].node_type, NodeType::Comment(_)));
    }

    #[test]
    fn test_unterminated_comment_at_eof_does_not_panic() {
        // Regression (CodeQC ERROR 2): the comment loop's else branch did
        // chars.next().unwrap(); at EOF both peek branches were None, so a
        // truncated body ending mid-comment panicked Page::from_html — and
        // Browser::fetch has no catch_unwind around parsing, so the panic
        // killed the fetch outright.
        let dom = parse_html("<html><body>hi<!-- truncated");
        assert!(extract_text(&dom).contains("hi"));
        // The truncated comment is kept as a comment node, not lost.
        let body = &dom.children[0].children[0]; // html > body
        assert!(body.children.iter().any(|c| matches!(c.node_type, NodeType::Comment(_))),
            "truncated comment node missing");
    }

    #[test]
    fn test_comment_ends_at_double_dash_gt_not_first_gt() {
        // Regression (CodeQC WARNING): the comment ended at the first '>',
        // so `<!-- a > b --><p>x</p>` leaked " b -->" into the page text.
        let dom = parse_html("<!-- a > b --><p>x</p>");
        let text = extract_text(&dom);
        assert!(text.contains("x"), "body text missing: {:?}", text);
        assert!(!text.contains("-->"), "comment terminator leaked into text: {:?}", text);
        assert!(!text.contains(" b "), "comment body leaked into text: {:?}", text);
        assert!(matches!(dom.children[0].node_type, NodeType::Comment(_)));
    }

    #[test]
    fn test_deep_nesting_2mb_caller_no_overflow() {
        // CodeQC round 5 ERROR A regression, CTO's exact measurements:
        // nested <div>s through parse_html on a 2 MB caller (the Rust
        // default for spawned and libtest threads):
        //   depth 500  OK / depth 1000 OK / depth 2000 SIGABRT
        //   depth 2900 SIGABRT / depth 3100 SIGABRT  (old recursive parser)
        // The builder is now iterative with a heap frame stack, so native
        // stack use is O(1) in tree depth and the MAX_DOM_DEPTH = 3_000 cap
        // is meaningful on ANY caller stack — no 8 MB thread required.
        let make_html = |depth: usize| {
            let mut s = String::new();
            for _ in 0..depth { s.push_str("<div>"); }
            s.push_str("deep text at the bottom");
            for _ in 0..depth { s.push_str("</div>"); }
            s
        };

        for depth in [500usize, 1000, 2000, 2900, 3100] {
            let html = make_html(depth);
            let handle = std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let dom = parse_html(&html);
                    // Parse completed and produced a document with content.
                    !dom.children.is_empty()
                })
                .expect("spawn 2MB caller thread");
            assert!(
                handle.join().expect("2MB caller thread died — parser stack overflowed natively despite the iterative builder"),
                "depth {} parse produced an empty document", depth
            );
        }

        // Way over the cap: 15K nested divs on a 2 MB caller. The old
        // uncapped recursion SIGSEGV-aborted at ~15-20K elements; the cap
        // flattens at 3_000 and the iterative builder never touches deep
        // native stack.
        let html = make_html(15_000);
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let dom = parse_html(&html);
                !dom.children.is_empty()
            })
            .expect("spawn 2MB caller thread");
        assert!(
            handle.join().expect("2MB caller thread died — 15K-deep parse overflowed"),
            "15K-deep parse produced an empty document"
        );
    }

    #[test]
    fn test_walker_guards_on_2mb_caller() {
        // CodeQC round 5 ERROR A: the text.rs and selector.rs walkers had NO
        // depth guard at all and recursed on the caller's thread. Measured
        // (dom/examples/walker_probe.rs, debug build): the raw walker chain
        // (extract_structured_text = 8 walkers + nested extract_text) fits a
        // true 2 MB thread to ~2_000-2_400 levels and needs the full
        // WALK_DEPTH = 3_001 only on an 8 MB stack — exactly the stack the
        // dom-owned thread (dom::PARSE_STACK_SIZE) gives it in production
        // (Page::new_from_parts). Two checks:
        //
        // 1. A true 2 MB caller at depth 2_000: every extractor completes and
        //    the content at the bottom survives (proves the guards bound
        //    recursion instead of running unbounded, and 2 MB is enough at
        //    realistic depth).
        // 2. Full WALK_DEPTH (3_000 nested divs) on an 8 MB stack (the
        //    production dom-thread size): completes, the guard caps at
        //    WALK_DEPTH, and the flattened content is still found.
        let make_html = |depth: usize| {
            let mut s = String::new();
            for _ in 0..depth { s.push_str("<div>"); }
            s.push_str("<p>para at the bottom</p><a href=\"/x\">link</a><img src=\"/i.png\"><title>T</title>");
            for _ in 0..depth { s.push_str("</div>"); }
            s
        };

        // 1. True 2 MB caller, depth 2_000.
        let html = make_html(2_000);
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let tree = parse_html(&html);
                let result = crate::text::extract_structured_text(&tree);
                let matches = crate::selector::find_elements(&tree, "div");
                (result.paragraphs.len(), result.links.len(), result.images.len(), result.title.is_some(), matches.len())
            })
            .expect("spawn 2MB caller thread");
        let (paras, links, images, has_title, divs) =
            handle.join().expect("2MB caller thread died — walker stack overflowed natively");
        assert!(paras >= 1, "paragraph at depth 2000 lost: {}", paras);
        assert!(links >= 1, "link at depth 2000 lost: {}", links);
        assert!(images >= 1, "image at depth 2000 lost: {}", images);
        assert!(has_title, "title at depth 2000 lost");
        assert!(divs >= 2_000, "expected ~2000 divs, got {}", divs);

        // 2. Full WALK_DEPTH on the production 8 MB dom-thread stack.
        let html = make_html(3_000);
        let handle = std::thread::Builder::new()
            .stack_size(crate::PARSE_STACK_SIZE)
            .spawn(move || {
                let tree = parse_html(&html);
                let result = crate::text::extract_structured_text(&tree);
                let matches = crate::selector::find_elements(&tree, "div");
                (result.links.len(), result.images.len(), result.title.is_some(), matches.len())
            })
            .expect("spawn 8MB dom thread");
        let (links, images, has_title, divs) =
            handle.join().expect("8MB dom thread died — walker stack overflowed at WALK_DEPTH");
        assert!(links >= 1, "link at depth 3000 lost: {}", links);
        assert!(images >= 1, "image at depth 3000 lost: {}", images);
        assert!(has_title, "title at depth 3000 lost");
        assert!(divs >= 3_000, "expected ~3000 divs, got {}", divs);
    }

    #[test]
    fn test_deep_nesting_capped_no_stack_overflow() {
        // Regression (CodeQC ERROR 3): build_children recursed without a cap;
        // on the caller's ~8MB stack (production Browser::fetch) ~15-20K
        // nested elements SIGSEGV-aborted the process. The parser now caps
        // recursion at MAX_DOM_DEPTH = 3_000 (measured: ~2 KB per recursion
        // level across the full fetch path in debug, so 3000 fits 8MB with
        // margin for the HTTP frames) and flattens deeper elements. Run on
        // an 8MB-stack thread to mirror the production condition exactly
        // (cargo test threads default to ~2MB, which is tighter than
        // production but not what the cap is sized for).
        let make_html = |depth: usize| {
            let mut s = String::new();
            for _ in 0..depth { s.push_str("<div>"); }
            s.push_str("deep");
            for _ in 0..depth { s.push_str("</div>"); }
            s
        };

        // Under the cap: content at depth ~4001 survives parse AND the
        // tree.rs extractors (which cap at 3_000 — deeper text is
        // flattened into the capped level, not lost).
        let html_under = make_html(4_000);
        let handle = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let dom = parse_html(&html_under);
                extract_text(&dom).contains("deep")
            })
            .expect("spawn deep-parse thread");
        assert!(handle.join().expect("under-cap thread panicked"),
            "deep text lost at 4000-deep nesting");

        // Over the cap: 15K nested divs must parse without overflowing the
        // 8MB stack (the old uncapped recursion SIGSEGV-aborted here).
        let html_over = make_html(15_000);
        let handle2 = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let dom = parse_html(&html_over);
                !dom.children.is_empty() // parse completed, document has content
            })
            .expect("spawn over-cap thread");
        assert!(handle2.join().expect("over-cap thread panicked"),
            "15K-deep parse produced an empty document");
    }
}
