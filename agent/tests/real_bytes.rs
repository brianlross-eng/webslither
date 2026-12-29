// Title-extraction tests against REAL page bytes, served from fixtures —
// no network needed, no mock server shaping. The reddit fixture is the
// verbatim 8,397-byte response https://www.reddit.com returned to the
// Chrome 120 fingerprint on 2026-12-28 (same bytes curl gets).
//
// These reproduce the two real-site parser bugs hermetic mocks never hit:
//
//   1. Tokenizer: the first `<meta charset="UTF-8" />` on reddit's page did
//      not terminate at `/>` — the attribute reader kept going and merged
//      <title>, <script>, <link> and the next <meta> into one token, so no
//      <title> element existed and title extraction returned None.
//   2. Tree builder: build_children ran to EOF, so <title> swallowed every
//      following element. On amazon.com the title came back as the title
//      text + the entire inline script source + the rest of the document.

use agent::page::Page;

/// Load the verbatim reddit.com fixture. Works under cargo (CARGO_MANIFEST_DIR
/// points at the agent dir) and under bazel (data dep, runfiles-relative path).
fn load_reddit_fixture() -> String {
    if let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let p = format!("{}/tests/fixtures/reddit_real.html", dir);
        if let Ok(s) = std::fs::read_to_string(&p) {
            return s;
        }
    }
    for cand in [
        "agent/tests/fixtures/reddit_real.html",
        "../agent/tests/fixtures/reddit_real.html",
    ] {
        if let Ok(s) = std::fs::read_to_string(cand) {
            return s;
        }
    }
    panic!("reddit_real.html fixture not found (cargo: CARGO_MANIFEST_DIR, bazel: data dep)");
}

#[test]
fn test_fetch_reddit_real_bytes() {
    let html = load_reddit_fixture();
    assert_eq!(html.len(), 8397, "fixture is not the real reddit response");
    let page = Page::from_html(html, "https://www.reddit.com".to_string());

    println!(
        "reddit fixture: html_len={}, title={:?}, links={}",
        page.html.len(),
        page.title,
        page.links.len()
    );
    assert_eq!(page.title.as_deref(), Some("Reddit"),
        "title must be exactly the <title> text, got {:?}", page.title);

    // Structure: head holds meta, meta, link, title, script as siblings;
    // the script kept its code, the body is not inside the title.
    let dom = &page.dom;
    let html_el = dom.children.iter()
        .find(|c| c.is_element("html"))
        .expect("no <html> element");
    let head = html_el.children.iter()
        .find(|c| c.is_element("head"))
        .expect("no <head> element");
    let tags: Vec<&str> = head.children.iter().filter_map(|c| c.tag_name()).collect();
    assert_eq!(tags, vec!["meta", "meta", "link", "title", "script", "style"],
        "head children wrong: {:?}", tags);

    let body = html_el.children.iter()
        .find(|c| c.is_element("body"))
        .expect("no <body> element — body must be a sibling of head, not nested inside title/style");
    assert!(!page.title.as_ref().unwrap().contains("document.addEventListener"),
        "title swallowed the inline script");
    assert!(body.children.iter().any(|c| c.is_element("main")),
        "body structure wrong");
}

#[test]
fn test_fetch_amazon_shape_title_stops_at_close_tag() {
    // Amazon-shaped head: title immediately followed by an inline script.
    // No self-closing metas here — this isolates the build_children bug.
    let html = "<!DOCTYPE html><html><head>\n\
        <title>Amazon.com. Spend less. Smile more.</title>\n\
        <script>if(window.ue&&ue.tag){ue.tag(\"hp\");}window.gw&&window.gw(\"Ready\");</script>\n\
        </head><body><p>Black Friday deals</p></body></html>";
    let page = Page::from_html(html.to_string(), "https://www.amazon.com".to_string());
    println!("amazon-shape: title={:?}", page.title);
    assert_eq!(page.title.as_deref(), Some("Amazon.com. Spend less. Smile more."),
        "title must stop at </title>, got {:?}", page.title);
    assert!(page.text.contains("Black Friday deals"), "body text lost");
}
