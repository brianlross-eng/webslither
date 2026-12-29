// Probe: how deep can the raw dom walkers go on a given stack size?
// One process per depth (native overflow kills the process).
use std::env;

fn make_html(depth: usize) -> String {
    let mut s = String::new();
    for _ in 0..depth { s.push_str("<div>"); }
    s.push_str("<p>para</p><a href=\"/x\">link</a><img src=\"/i.png\"><title>T</title>");
    for _ in 0..depth { s.push_str("</div>"); }
    s
}

fn main() {
    let depth: usize = env::var("PROBE_N").unwrap_or_else(|_| "3000".into()).parse().unwrap();
    let stack: usize = env::var("PROBE_STACK").unwrap_or_else(|_| "2097152".into()).parse().unwrap();
    let html = make_html(depth);
    let h = std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let tree = dom::parser::parse_html(&html);
            let what = std::env::var("PROBE_WHAT").unwrap_or_else(|_| "all".to_string());
            if what == "text" || what == "all" {
                let r = dom::text::extract_structured_text(&tree);
                eprintln!("text ok paras={} links={} imgs={} title={}", r.paragraphs.len(), r.links.len(), r.images.len(), r.title.is_some());
            }
            if what == "sel" || what == "all" {
                let m = dom::selector::find_elements(&tree, "div");
                eprintln!("sel ok divs={}", m.len());
            }
            (0,0,0,false,0)
        })
        .unwrap();
    let (p, l, i, t, d) = h.join().unwrap();
    println!("OK depth={} stack={} paras={} links={} imgs={} title={} divs={}", depth, stack, p, l, i, t, d);
}