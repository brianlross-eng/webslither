// Page object — represents a single fetched page
// Provides structured access to page data.

use crate::dom::node::{DomNode, NodeType};
use crate::dom::parser::parse_html;
use crate::dom::tree::{extract_text, HeadingInfo};
use crate::dom::selector::find_elements;
use crate::dom::text::{extract_structured_text, TextResult};
use std::collections::HashMap;
use std::vec::Vec;

/// Maximum DOM depth for the page extractors (title, links, forms, fields,
/// paragraphs). Adversarially nested HTML would otherwise overflow the stack;
/// the parser caps its own recursion at MAX_DOM_DEPTH = 3_000
/// (dom/src/lib.rs), flattening deeper elements; this is stricter.
const MAX_EXTRACT_DEPTH: usize = 1000;

/// Minimum extracted-text length for a page to be considered "ready."
/// Values below this are likely loading states or tiny error responses.
pub const MIN_READY_TEXT_LEN: usize = 100;

/// A structured representation of a fetched web page
#[derive(Clone)]
pub struct Page {
    /// Raw HTML content
    pub html: String,
    /// The URL this page was fetched from
    pub url: String,
    /// HTTP status code
    pub status: u16,
    /// HTTP status text
    pub status_text: String,
    /// Response headers
    pub headers: Vec<(String, String)>,
    /// Parsed DOM tree
    pub dom: DomNode,
    /// Extracted text content
    pub text: String,
    /// Page title (from <title> tag)
    pub title: Option<String>,
    /// Extracted links
    pub links: Vec<LinkInfo>,
    /// Extracted forms
    pub forms: Vec<FormInfo>,
    /// Response cookies
    pub cookies: Vec<CookieInfo>,
    /// JavaScript engine for evaluation
    js_engine: crate::js::engine::JsEngine,
    /// Navigator profile to inject (e.g. "chrome_120", "firefox_121")
    pub navigator_profile: String,
}

impl Page {
    /// Create a new Page from raw HTML
    pub fn from_html(html: String, url: String) -> Page {
        let status = 200u16;
        let status_text = "OK".to_string();
        let headers = Vec::new();
        let cookies = Vec::new();

        Page::new_from_parts(html, url, status, status_text, headers, cookies, "chrome_120".to_string())
    }

    /// Create a new Page from raw HTML with a specific navigator profile
    pub fn from_html_with_profile(html: String, url: String, navigator_profile: String) -> Page {
        let status = 200u16;
        let status_text = "OK".to_string();
        let headers = Vec::new();
        let cookies = Vec::new();

        Page::new_from_parts(html, url, status, status_text, headers, cookies, navigator_profile)
    }

    /// Create a Page from an HTTP response
    pub fn from_response(html: Vec<u8>, url: String, status: u16, headers: Vec<(String, String)>, cookies: Vec<crate::http::types::Cookie>) -> Page {
        let html_str = String::from_utf8_lossy(&html).to_string();
        let status_text = match status {
            200 => "OK",
            301 => "Moved Permanently",
            302 => "Found",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Unknown",
        }.to_string();

        Page::new_from_parts(html_str, url, status, status_text, headers, cookies, "chrome_120".to_string())
    }

    /// Internal constructor from parsed parts.
    ///
    /// CodeQC round 5 ERROR A: parsing + tree extraction used to run on
    /// whatever thread called Browser::fetch. A 2 MB caller (the Rust
    /// default for spawned and libtest threads — and what Browser::fetch
    /// does not control) SIGSEGV-aborted on deeply nested HTML: measured
    /// DOM depth 2000/2900/3100 all died on a 2 MB caller while the old
    /// recursive build_children cost ~2 KB of native stack per element
    /// level. The work now runs on a dom-owned thread with a known
    /// PARSE_STACK_SIZE (8 MB), mirroring js::engine::EVAL_STACK_SIZE.
    /// Belt and braces: the parser itself is iterative (O(1) native stack
    /// in tree depth) and every walker is depth-capped, so even the inline
    /// fallback below is stack-safe on a 2 MB caller.
    fn new_from_parts(html: String, url: String, status: u16, status_text: String, headers: Vec<(String, String)>, cookies: Vec<crate::http::types::Cookie>, navigator_profile: String) -> Page {
        let cookie_infos: Vec<CookieInfo> = cookies.iter().map(|c| CookieInfo {
            name: c.name.clone(),
            value: c.value.clone(),
            domain: c.domain.clone(),
            path: c.path.clone(),
        }).collect();

        // Run parse + extraction on the dom-owned thread. Spawn or join
        // failure (thread exhaustion) falls back to inline execution rather
        // than panicking — same reasoning as the JS engine's WARNING fix:
        // Browser::fetch has no catch_unwind around this, so a panic here
        // kills the process.
        let html_for_worker = html.clone();
        let url_for_worker = url.clone();
        let (dom, text, title, links, forms) =
            match std::thread::Builder::new()
                .stack_size(crate::dom::PARSE_STACK_SIZE)
                .spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        parse_and_extract(&html_for_worker, &url_for_worker)
                    }))
                }) {
                Ok(handle) => match handle.join() {
                    // Ok(Ok(..)): worker finished cleanly. Any other case
                    // (worker panicked inside catch_unwind, or died outside
                    // it) falls back to inline execution on this thread.
                    Ok(Ok(result)) => result,
                    _ => parse_and_extract(&html, &url),
                },
                Err(_) => parse_and_extract(&html, &url),
            };

        Page {
            html,
            url,
            status,
            status_text,
            headers,
            dom,
            text,
            title,
            links,
            forms,
            cookies: cookie_infos,
            js_engine: crate::js::engine::JsEngine::new(),
            navigator_profile,
        }
    }

    /// Get the raw HTML as a string slice
    pub fn html(&self) -> &str {
        &self.html
    }

    /// Get the extracted text content
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Get the page title
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Get all link URLs with their text content
    pub fn links(&self) -> &[LinkInfo] {
        &self.links
    }

    /// Get all forms with their fields
    pub fn forms(&self) -> &[FormInfo] {
        &self.forms
    }

    /// Get all cookies
    pub fn cookies(&self) -> &[CookieInfo] {
        &self.cookies
    }

    /// Find DOM nodes matching a CSS selector
    pub fn find(&self, selector: &str) -> Vec<DomNode> {
        find_elements(&self.dom, selector)
    }

    /// Find the first DOM node matching a CSS selector
    pub fn find_first(&self, selector: &str) -> Option<DomNode> {
        let nodes = self.find(selector);
        nodes.into_iter().next()
    }

    /// Check if page has any elements matching a selector
    pub fn has(&self, selector: &str) -> bool {
        !self.find(selector).is_empty()
    }

    /// Get structured text with headings, paragraphs, etc.
    pub fn structured_text(&self) -> StructuredText {
        extract_structured_text(&self.dom)
    }

    /// Evaluate JavaScript on this page
    pub fn evaluate(&mut self, js_code: &str) -> crate::js::engine::JsResult {
        // First inject navigator/fingerprint matching the browser's profile
        let injection = crate::js::navigator::full_injection_script(&self.navigator_profile);
        let code = format!("{}\n{}", injection, js_code);
        self.js_engine.evaluate(&code)
    }

    /// Evaluate JavaScript and get string result
    pub fn evaluate_str(&mut self, js_code: &str) -> String {
        match self.evaluate(js_code) {
            crate::js::engine::JsResult::Ok(result) => result,
            crate::js::engine::JsResult::Err(err) => format!("Error: {}", err),
        }
    }

    /// Execute all inline <script> tags on this page.
    pub fn execute_scripts(&mut self) -> crate::js::engine::JsResult {
        self.execute_scripts_with(Vec::new())
    }

    /// Execute inline scripts AND fetch + evaluate every <script src="...">
    /// before them. `fetcher` resolves a script URL to its source text
    /// (None = fetch failed, script skipped). External scripts run in
    /// document order interleaved with inline ones, like a real browser.
    pub fn execute_scripts_fetching<F>(&mut self, mut fetcher: F) -> crate::js::engine::JsResult
    where
        F: FnMut(&str) -> Option<String>,
    {
        let srcs = crate::js::engine::extract_script_srcs_from_dom(&self.dom);
        let external: Vec<String> = srcs.iter()
            .filter_map(|src| fetcher(src))
            .collect();
        self.execute_scripts_with(external)
    }

    /// Shared implementation: evaluate external scripts (already fetched)
    /// then inline scripts. Results accumulate in a Vec and join once at the
    /// end — the old code cloned the whole accumulated string per script,
    /// O(n²) on pages with many scripts.
    pub fn execute_scripts_with(&mut self, external: Vec<String>) -> crate::js::engine::JsResult {
        let scripts = crate::js::engine::extract_scripts_from_dom(&self.dom);
        if scripts.is_empty() && external.is_empty() {
            return crate::js::engine::JsResult::Ok(String::new());
        }

        let mut last_err: Option<String> = None;
        let injection = crate::js::navigator::full_injection_script(&self.navigator_profile);
        let mut outputs: Vec<String> = Vec::new();
        let mut any_ok = false;

        const MAX_SCRIPT_SIZE: usize = 200_000; // 200 KB per script

        // External scripts first (they typically define globals inline code uses)
        for code in external {
            if code.len() > MAX_SCRIPT_SIZE {
                continue;
            }
            let full = format!("{}{}", injection, code);
            match self.js_engine.evaluate(&full) {
                crate::js::engine::JsResult::Ok(val) => {
                    any_ok = true;
                    if !val.is_empty() {
                        outputs.push(val);
                    }
                }
                crate::js::engine::JsResult::Err(e) => last_err = Some(e),
            }
        }

        for script in scripts {
            if script.len() > MAX_SCRIPT_SIZE {
                continue;
            }

            let code = format!("{}{}", injection, script);

            match self.js_engine.evaluate(&code) {
                crate::js::engine::JsResult::Ok(val) => {
                    any_ok = true;
                    if !val.is_empty() {
                        outputs.push(val);
                    }
                }
                crate::js::engine::JsResult::Err(e) => {
                    // Real-browser semantics: a script that throws does not
                    // stop the scripts after it. Record the error and continue.
                    last_err = Some(e);
                }
            }
        }

        if !any_ok {
            if let Some(e) = last_err {
                return crate::js::engine::JsResult::Err(e);
            }
        }

        crate::js::engine::JsResult::Ok(outputs.join("\n"))
    }

    /// Get captured cookies from JS execution
    pub fn get_cookies(&self) -> HashMap<String, String> {
        self.js_engine.get_all_cookies()
    }

    /// Get a single cookie by name
    pub fn get_cookie(&self, name: &str) -> Option<String> {
        self.js_engine.get_cookie(name)
    }

    /// Get the page's base URL for resolving relative URLs
    pub fn base_url(&self) -> &str {
        &self.url
    }

    /// Get content type from headers
    pub fn content_type(&self) -> Option<&str> {
        for (name, value) in &self.headers {
            if name.to_lowercase() == "content-type" {
                return Some(value.as_str());
            }
        }
        None
    }

    /// Get a response header value by name
    pub fn get_header(&self, name: &str) -> Option<&str> {
        for (n, v) in &self.headers {
            if n.to_lowercase() == name.to_lowercase() {
                return Some(v.as_str());
            }
        }
        None
    }

    /// Check whether this page looks like a bot-challenge / interstitial
    /// (status 503/202, tiny body with challenge markers, or very small body
    /// with script tags). Returns `true` when the page likely needs JS resolution
    /// before the real content is available.
    pub fn is_challenge_page(&self) -> bool {
        const LIMIT_503: usize = 15_000;
        const LIMIT_4XX: usize = 3_000;
        const LIMIT_SCRIPT_BODY: usize = 5_000;

        // Known challenge status codes — 503/202 are strong indicators of
        // bot-interstitials (CloudFront, AWS WAF, etc.). Tightened threshold:
        // real pages under these statuses are typically < 5 KB (pure JS
        // interstitial). Normal 4xx pages (404, 403) use a tighter cap to
        // avoid false positives on legitimate small error pages.
        if self.status == 503 || self.status == 202 {
            return self.html.len() < LIMIT_503;
        }
        // Narrower 4xx trigger: body < 3 KB (was 10 KB → too many normal
        // error pages, tiny API responses, etc.)
        if self.status >= 400 && self.status < 500 && self.html.len() < LIMIT_4XX {
            return true;
        }
        // Tiny bodies with script tags are also likely challenges.
        // Check case-insensitively and exclude false positives like `<scripting>`
        // or attribute values (class="noscript") by requiring `<script` to be
        // followed by whitespace or `>`.
        if self.html.len() < LIMIT_SCRIPT_BODY && has_script_tag(&self.html) {
            return true;
        }
        false
    }

    /// Check whether the page is ready for DOM extraction. Returns `true` when
    /// the page has passed challenge resolution and contains meaningful content
    /// (links, text, or forms). This replaces the need for a fixed
    /// `time.sleep(8)` in browser_exec: callers can poll `is_ready()` instead
    /// of guessing how long to wait.
    pub fn is_ready(&self) -> bool {
        if self.is_challenge_page() {
            return false;
        }
        // Pages with meaningful content are ready even on non-200 statuses
        // (e.g., a paginated 404 with real HTML, or a cached response).
        let has_links = !self.links.is_empty();
        let has_text = self.text.len() > MIN_READY_TEXT_LEN;
        let has_forms = !self.forms.is_empty();
        has_links || has_text || has_forms
    }
}

/// Parse HTML and run every tree extractor. Runs on the dom-owned
/// PARSE_STACK_SIZE thread (or inline on the caller when the thread cannot
/// be spawned): the parser is iterative and the walkers are depth-capped
/// (page.rs MAX_EXTRACT_DEPTH = 1000, dom WALK_DEPTH = 3_001), so this is
/// stack-safe on any caller stack size.
fn parse_and_extract(html: &str, base_url: &str) -> (DomNode, String, Option<String>, Vec<LinkInfo>, Vec<FormInfo>) {
    let dom = parse_html(html);
    let text = extract_text(&dom);
    let title = extract_title(&dom, 0);
    let links = extract_links(&dom, 0, base_url);
    let forms = extract_forms(&dom, 0);
    (dom, text, title, links, forms)
}

/// Structured text content (re-exported from dom::text for convenience)
pub type StructuredText = TextResult;

/// Check whether HTML contains an actual `<script>` tag (not just the
/// substring inside words like `<scripting>` or attribute values).
/// Case-insensitive per HTML spec: accepts `<SCRIPT`, `<Script>`, etc.
/// Requires that `<script` is followed by whitespace or `>` to exclude
/// false positives on tags like `<scripting>`.
fn has_script_tag(html: &str) -> bool {
    let lower = html.to_lowercase();
    // Walk through every occurrence of "<script" and check what follows.
    // A match requires the next character (if any) to be whitespace, '>', or
    // end-of-string — this excludes <scripting>, class="noscript", etc.
    let bytes = lower.as_bytes();
    let script_len = b"<script".len(); // 7
    let mut i = 0;
    while i + script_len <= bytes.len() {
        if bytes[i] == b'<' && &bytes[i..i + script_len] == b"<script" {
            let next = i + script_len;
            return if next >= bytes.len() {
                true // end of string
            } else {
                matches!(bytes[next], b' ' | b'\t' | b'\n' | b'\r' | b'>')
            };
        }
        i += 1;
    }
    false
}

/// Link information
#[derive(Clone)]
pub struct LinkInfo {
    pub href: String,
    pub text: String,
    pub is_external: bool,
}

/// Form information
#[derive(Clone)]
pub struct FormInfo {
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub fields: Vec<FieldInfo>,
}

/// Form field information
#[derive(Clone)]
pub struct FieldInfo {
    pub name: String,
    pub value: String,
    pub tag: String,
    pub field_type: String,
}

/// Cookie information
#[derive(Clone)]
pub struct CookieInfo {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
}

/// Extract title from DOM
fn extract_title(node: &DomNode, depth: usize) -> Option<String> {
    if depth > MAX_EXTRACT_DEPTH {
        return None;
    }
    if let NodeType::Element { ref name, .. } = node.node_type {
        if name == "title" {
            let text = extract_text(node);
            if !text.is_empty() {
                return Some(text);
            }
        }
    }

    for child in &node.children {
        if let Some(title) = extract_title(child, depth + 1) {
            return Some(title);
        }
    }

    None
}

/// Extract links from DOM. `base_url` is the page URL; a link is external
/// when its href is an absolute URL whose origin (scheme + host[:port])
/// differs from the page's. Relative links and same-origin absolute links
/// are internal.
fn extract_links(node: &DomNode, depth: usize, base_url: &str) -> Vec<LinkInfo> {
    if depth > MAX_EXTRACT_DEPTH {
        return Vec::new();
    }
    let mut links = Vec::new();
    let page_origin = extract_origin(base_url);

    if let NodeType::Element { name, attributes } = &node.node_type {
        if name == "a" {
            let mut href = String::new();

            for attr in attributes {
                if attr.name == "href" {
                    href = attr.value.clone();
                }
            }

            let link_text = extract_text(node);

            let is_external = if href.starts_with("http://") || href.starts_with("https://") {
                extract_origin(&href) != page_origin
            } else {
                false
            };

            if !href.is_empty() {
                links.push(LinkInfo {
                    href,
                    text: link_text,
                    is_external,
                });
            }
        }
    }

    for child in &node.children {
        let child_links = extract_links(child, depth + 1, base_url);
        links.extend(child_links);
    }

    links
}

/// Extract the origin (scheme://host[:port]) from a URL, if present.
fn extract_origin(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let rest = &url[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    Some(url[..scheme_end + 3 + host_end].to_string())
}

/// Extract forms from DOM
fn extract_forms(node: &DomNode, depth: usize) -> Vec<FormInfo> {
    if depth > MAX_EXTRACT_DEPTH {
        return Vec::new();
    }
    let mut forms = Vec::new();

    if let NodeType::Element { ref name, ref attributes } = node.node_type {
        if name == "form" {
            let mut action = String::new();
            let mut method = "GET".to_string();
            let mut enctype = "application/x-www-form-urlencoded".to_string();

            for attr in attributes {
                if attr.name == "action" {
                    action = attr.value.clone();
                }
                if attr.name == "method" {
                    method = attr.value.clone();
                }
                if attr.name.eq_ignore_ascii_case("enctype") && !attr.value.is_empty() {
                    enctype = attr.value.clone();
                }
            }

            let fields = extract_form_fields(node, depth);

            forms.push(FormInfo {
                action,
                method,
                enctype,
                fields,
            });
        }
    }

    for child in &node.children {
        let child_forms = extract_forms(child, depth + 1);
        forms.extend(child_forms);
    }

    forms
}

/// Extract form fields from DOM.
///
/// Honors checked/selected state and option values:
/// - checkbox/radio inputs are only included when checked
/// - select expands to its options; the selected option's value is used
///   (first option if none selected), or all selected options when multiple
/// - textarea value comes from its text content
/// - disabled fields are skipped
fn extract_form_fields(node: &DomNode, depth: usize) -> Vec<FieldInfo> {
    if depth > MAX_EXTRACT_DEPTH {
        return Vec::new();
    }
    let mut fields = Vec::new();

    if let NodeType::Element { ref name, ref attributes } = node.node_type {
        let tag = name.clone();
        let has_attr = |attr_name: &str| attributes.iter().any(|a| a.name.eq_ignore_ascii_case(attr_name));
        let get_attr = |attr_name: &str| attributes.iter()
            .find(|a| a.name.eq_ignore_ascii_case(attr_name))
            .map(|a| a.value.clone());

        if has_attr("disabled") {
            // Disabled fields are not submitted.
        } else if tag == "input" {
            let field_name = get_attr("name").unwrap_or_default();
            let field_type = get_attr("type").unwrap_or_else(|| "text".to_string());
            let field_type_lower = field_type.to_lowercase();

            // checkbox/radio only submit when checked
            let is_toggle = field_type_lower == "checkbox" || field_type_lower == "radio";
            if is_toggle && !has_attr("checked") {
                // not submitted
            } else {
                let mut field_value = get_attr("value").unwrap_or_default();
                if is_toggle && field_value.is_empty() {
                    // Default value per HTML spec when no value attribute
                    field_value = "on".to_string();
                }
                fields.push(FieldInfo {
                    name: field_name,
                    value: field_value,
                    tag,
                    field_type,
                });
            }
        } else if tag == "textarea" {
            let field_name = get_attr("name").unwrap_or_default();
            // Textarea value is its text content, not a value attribute
            let field_value = extract_text(node);
            fields.push(FieldInfo {
                name: field_name,
                value: field_value,
                tag,
                field_type: "textarea".to_string(),
            });
        } else if tag == "select" {
            let field_name = get_attr("name").unwrap_or_default();
            let multiple = has_attr("multiple");

            // Collect options: value attribute or text content
            let mut options: Vec<(String, bool)> = Vec::new(); // (value, selected)
            for child in &node.children {
                if let NodeType::Element { name: child_name, attributes: child_attrs } = &child.node_type {
                    if child_name == "option" {
                        let opt_value = child_attrs.iter()
                            .find(|a| a.name.eq_ignore_ascii_case("value"))
                            .map(|a| a.value.clone())
                            .unwrap_or_else(|| extract_text(child).trim().to_string());
                        let selected = child_attrs.iter()
                            .any(|a| a.name.eq_ignore_ascii_case("selected"));
                        options.push((opt_value, selected));
                    }
                }
            }

            if multiple {
                // Include all selected options; if none selected, include all
                let selected: Vec<&(String, bool)> = options.iter().filter(|(_, s)| *s).collect();
                if selected.is_empty() {
                    for (value, _) in &options {
                        fields.push(FieldInfo {
                            name: field_name.clone(),
                            value: value.clone(),
                            tag: "select".to_string(),
                            field_type: "select-multiple".to_string(),
                        });
                    }
                } else {
                    for (value, _) in selected {
                        fields.push(FieldInfo {
                            name: field_name.clone(),
                            value: value.clone(),
                            tag: "select".to_string(),
                            field_type: "select-multiple".to_string(),
                        });
                    }
                }
            } else if !options.is_empty() {
                // Single-select: use the selected option, or the first one
                let chosen = options.iter().find(|(_, s)| *s).unwrap_or(&options[0]);
                fields.push(FieldInfo {
                    name: field_name,
                    value: chosen.0.clone(),
                    tag: "select".to_string(),
                    field_type: "select".to_string(),
                });
            }
        }
    }

    for child in &node.children {
        let child_fields = extract_form_fields(child, depth + 1);
        fields.extend(child_fields);
    }

    fields
}

/// Extract headings from a DOM tree
#[allow(dead_code)]
fn extract_headings(node: &DomNode) -> Vec<HeadingInfo> {
    crate::dom::tree::extract_headings(node)
}

/// Extract paragraphs from a DOM tree
#[allow(dead_code)]
fn extract_paragraphs(node: &DomNode, depth: usize) -> Vec<String> {
    if depth > MAX_EXTRACT_DEPTH {
        return Vec::new();
    }
    let mut paragraphs = Vec::new();

    if let NodeType::Element { ref name, .. } = node.node_type {
        if name == "p" {
            let text = extract_text(node);
            if !text.is_empty() && !text.trim().is_empty() {
                paragraphs.push(text.trim().to_string());
            }
        }
    }

    for child in &node.children {
        paragraphs.extend(extract_paragraphs(child, depth + 1));
    }

    paragraphs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_html(depth: usize) -> String {
        let mut html = String::new();
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("<form action=\"/submit\" method=\"POST\"><input name=\"q\" value=\"v\"></form>");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html
    }

    #[test]
    fn test_page_from_html_2mb_caller_deep_nesting() {
        // CodeQC round 5 ERROR A regression, CTO's exact measurements
        // through Page::from_html on a 2 MB caller (the Rust default for
        // spawned and libtest threads, and what Browser::fetch does not
        // control): depth 2000/2900/3100 all SIGABRT'd on the old recursive
        // parser. Page::new_from_parts now runs parse + extraction on a
        // dom-owned PARSE_STACK_SIZE (8 MB) thread, and the parser itself is
        // iterative, so every depth completes on any caller stack.
        let make_html = |depth: usize| {
            let mut s = String::new();
            for _ in 0..depth { s.push_str("<div>"); }
            s.push_str("<title>Deep Title</title><p>deep body</p>");
            for _ in 0..depth { s.push_str("</div>"); }
            s
        };

        for depth in [500usize, 1000, 2000, 2900, 3100] {
            let html = make_html(depth);
            let handle = std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let page = Page::from_html(html, "http://127.0.0.1/deep".to_string());
                    // Parse completed on the dom-owned thread; the document
                    // has content and the page is usable.
                    (!page.dom.children.is_empty(), page.html.len())
                })
                .expect("spawn 2MB caller thread");
            let (has_content, html_len) = handle
                .join()
                .expect("2MB caller thread died — DOM parse overflowed natively");
            assert!(has_content, "depth {} produced an empty document", depth);
            assert!(html_len > 0);
        }
    }

    #[test]
    fn test_deeply_nested_dom_no_stack_overflow() {
        // 5000 nested divs with a form buried at the bottom. The extractors
        // must cap their recursion (MAX_EXTRACT_DEPTH = 1000) instead of
        // overflowing the stack. Parsed on a big-stack thread: the parser's
        // own recursion (build_children) outgrows the default 2 MiB test-thread
        // stack around ~5K depth, well before the extractor cap is the limit.
        let html = nested_html(5000);
        let handle = std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let page = Page::from_html(html, "http://127.0.0.1/deep".to_string());
                // The form sits at depth ~5001, past the cap — extraction
                // stops early rather than crashing or recursing unbounded.
                assert!(page.forms.is_empty(),
                    "form past the depth cap should not be extracted, got {} forms",
                    page.forms.len());
            })
            .expect("spawn deep-parse thread");
        handle.join().expect("deep-parse thread panicked");

        // A shallow form is still found, fields included.
        let shallow = Page::from_html(
            "<div><div><form action=\"/x\" method=\"POST\"><input name=\"a\" value=\"b\"></form></div></div>".to_string(),
            "http://127.0.0.1/shallow".to_string(),
        );
        assert_eq!(shallow.forms.len(), 1);
        assert_eq!(shallow.forms[0].fields.len(), 1);
        assert_eq!(shallow.forms[0].fields[0].name, "a");
    }

    #[test]
    fn test_is_challenge_page_tightened_thresholds() {
        // Issue 3.2: is_challenge_page() was too aggressive on 4xx with body < 10KB.
        // Normal error pages (e.g., small 404 API responses) should NOT trigger it.

        // Status 503 + tiny body → still detected as challenge (Amazon CloudFront style)
        let challenge = Page::from_html(
            "<script>document.cookie='challenge=1'</script>".to_string(),
            "http://example.com".to_string(),
        );
        let mut challenge_page = challenge;
        challenge_page.status = 503u16;
        assert!(challenge_page.is_challenge_page(), "503 + tiny body should be a challenge");

        // Status 404 + large body (> 3KB) → NOT a challenge (normal API response)
        let mut body = "<html><body>{\"error\": \"not_found\", \"message\": \"The requested resource was not found on this server.\"}".to_string();
        while body.len() < 5_000 {
            body.push_str(" This is padding text to ensure the body exceeds the 3KB threshold so normal API responses with meaningful content are not mistakenly classified as bot interstitials.");
        }
        let api_response = Page::from_html(body, "http://example.com/api".to_string());
        let mut api_page = api_response;
        api_page.status = 404u16;
        assert!(api_page.html.len() > 3_000, "test setup: body must be > 3KB");
        assert!(!api_page.is_challenge_page(),
            "404 with body > 3KB should NOT be a challenge (issue 3.2 fix)");

        // Status 404 + very tiny body (< 3KB) → detected as potential challenge
        let tiny_404 = Page::from_html("<html><body>404</body></html>".to_string(), "http://x.com".to_string());
        let mut tiny_page = tiny_404;
        tiny_page.status = 404u16;
        assert!(tiny_page.is_challenge_page(), "404 with very tiny body should be a challenge");

        // Status 200 + links → NOT a challenge (real page)
        let real_page = Page::from_html(
            "<html><body><a href=\"/page1\">Link 1</a><a href=\"/page2\">Link 2</a></body></html>".to_string(),
            "http://example.com".to_string(),
        );
        assert!(!real_page.is_challenge_page(), "Normal page with links should NOT be a challenge");

        // Status 503 + large body (> 15KB) → NOT a challenge (actual content under 503)
        let large_body = "<html><body>".to_string() + &"x".repeat(20_000) + "</body></html>";
        let mut large_page = Page::from_html(large_body, "http://example.com".to_string());
        large_page.status = 503u16;
        assert!(!large_page.is_challenge_page(),
            "503 with large body should NOT be a challenge (real content under error status)");
    }

    #[test]
    fn test_is_ready() {
        // Normal page → ready
        let page = Page::from_html(
            "<html><body><a href=\"/x\">Link</a><p>Some text content that is long enough to satisfy the threshold.</p></body></html>".to_string(),
            "http://example.com".to_string(),
        );
        assert!(page.is_ready(), "Normal page should be ready");

        // Challenge page → not ready
        let mut challenge = Page::from_html(
            "<script>document.cookie='x'</script>".to_string(),
            "http://example.com".to_string(),
        );
        challenge.status = 503u16;
        assert!(!challenge.is_ready(), "Challenge page should not be ready");

        // Page with only minimal content → not ready (below thresholds)
        let minimal = Page::from_html("<html><body>hi</body></html>".to_string(), "http://x.com".to_string());
        assert!(!minimal.is_ready(), "Minimal page should not be ready");
    }

    #[test]
    fn test_is_challenge_page_no_false_positives_on_normal_pages() {
        // Regression: normal small pages should not trigger challenge detection.
        // This is the core fix for issue 3.2 — any HTTP 4xx with body < 10KB
        // was incorrectly flagged as a challenge before the threshold was tightened.

        // Normal HTML page (under 10KB) → NOT a challenge for 200 status
        let html = "<html><head><title>Small Page</title></head><body><p>This is a small but legitimate error response from an API, not a bot challenge interstitial.</p></body></html>";
        let page = Page::from_html(html.to_string(), "http://example.com".to_string());
        assert!(!page.is_challenge_page(),
            "Normal 200 with body under 10KB should NOT be a challenge");

        // Status 200 with small body (under 5KB) but no script → not a challenge
        let small_html = "<html><body><p>Hello world</p></body></html>";
        assert!(small_html.len() < 5_000);
        let small_page = Page::from_html(small_html.to_string(), "http://example.com".to_string());
        assert!(!small_page.is_challenge_page(),
            "Normal 200 with small body and no script should NOT be a challenge");

        // Status 404 + tiny body (< 3KB) → IS a challenge (very likely an interstitial)
        let tiny_404 = Page::from_html("<html><body>Not Found</body></html>".to_string(), "http://x.com".to_string());
        let mut tiny_page = tiny_404;
        tiny_page.status = 404u16;
        assert!(tiny_page.is_challenge_page(),
            "404 with very tiny body should be a challenge");

        // Status 403 + larger body (> 3KB) → NOT a challenge (normal access denied page)
        let mut denied = "<html><body>{\"error\": \"access_denied\", \"message\": \"You do not have permission to access this resource.\"}".to_string();
        while denied.len() < 5_000 {
            denied.push_str(" Additional padding content ensures this normal error response exceeds the 3KB threshold so it is not mistakenly classified as a bot interstitial despite having an HTTP 403 status code.");
        }
        let mut denied_page = Page::from_html(denied, "http://x.com".to_string());
        denied_page.status = 403u16;
        assert!(denied_page.html.len() > 3_000, "test setup: body must be > 3KB");
        assert!(!denied_page.is_challenge_page(),
            "403 with body > 3KB should NOT be a challenge");
    }

    #[test]
    fn test_has_script_tag_case_insensitive_and_no_false_positives() {
        // Case-insensitive: all these should match
        assert!(has_script_tag("<SCRIPT>alert(1)</SCRIPT>"));
        assert!(has_script_tag("<Script src='x.js'>"));
        assert!(has_script_tag("<script>document.cookie</script>"));
        // Should NOT match: <scripting>, class="noscript", etc.
        assert!(!has_script_tag("<!-- <scripting language=\"js\"> -->"));
        assert!(!has_script_tag("class=\"noscript\""));
        assert!(!has_script_tag("<scriptable>"));
    }

    #[test]
    fn test_is_challenge_page_detects_uppercase_script() {
        // Regression: the old is_challenge_page used self.html.contains("<script")
        // which missed <SCRIPT> and other case variants. has_script_tag fixes this.
        let mut page = Page::from_html(
            "<SCRIPT>document.cookie='challenge=1'</SCRIPT>".to_string(),
            "http://example.com".to_string(),
        );
        page.status = 200u16;
        assert!(page.is_challenge_page(),
            "<SCRIPT> (uppercase) in tiny body should be detected as challenge");
    }

}
