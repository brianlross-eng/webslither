// Agent-facing API for WebSlither
// High-level Browser struct and Page object for agent use.

use std::collections::HashMap;
use crate::http::client::HttpClient;
use crate::http::cookies::CookieJar;
use crate::http::headers::generate_headers;
use crate::dom::tree::extract_text;
use crate::js::engine::JsEngine;

use crate::profiles::chrome_120_linux;
use crate::page::{Page, CookieInfo, FormInfo};

/// Error types for the agent API
#[derive(Debug)]
pub enum BrowserError {
    /// HTTP request failed
    HttpError(String),
    /// DOM parsing failed
    ParseError(String),
    /// JavaScript evaluation failed
    JsError(String),
    /// Invalid URL
    InvalidUrl(String),
    /// Timeout
    Timeout,
    /// SSL/TLS error
    TlsError(String),
    /// Resource not found
    NotFound(String),
}

impl std::fmt::Display for BrowserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrowserError::HttpError(msg) => write!(f, "HTTP error: {}", msg),
            BrowserError::ParseError(msg) => write!(f, "Parse error: {}", msg),
            BrowserError::JsError(msg) => write!(f, "JS error: {}", msg),
            BrowserError::InvalidUrl(msg) => write!(f, "Invalid URL: {}", msg),
            BrowserError::Timeout => write!(f, "Request timed out"),
            BrowserError::TlsError(msg) => write!(f, "TLS error: {}", msg),
            BrowserError::NotFound(msg) => write!(f, "Not found: {}", msg),
        }
    }
}

/// The main Browser struct — manages the full browser lifecycle
pub struct Browser {
    pub client: HttpClient,
    pub cookie_jar: CookieJar,
    pub js_engine: JsEngine,
    pub profile_name: String,
    pub user_agent: String,
    pub verbose: bool,
    /// URL of the last fetched page (for relative URL resolution)
    pub current_url: Option<String>,
    /// Forms from the last fetched page (for form submission)
    pub last_forms: Vec<FormInfo>,
    /// Full parsed Page from the last fetch; used by is_ready() and
    /// wait_for_ready() to delegate readiness checks against content quality.
    pub last_page: Option<Page>,
}

impl Browser {
    /// Create a new Browser with default Chrome 120 fingerprint
    pub fn new() -> Browser {
        let profile = chrome_120_linux();
        Browser {
            client: HttpClient::new(&profile),
            cookie_jar: CookieJar::new(),
            js_engine: JsEngine::new(),
            profile_name: profile.name.clone(),
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string(),
            verbose: false,
            current_url: None,
            last_forms: Vec::new(),
            last_page: None,
        }
    }

    /// Create a new Browser with a specific fingerprint profile
    pub fn with_profile(profile_name: &str) -> Browser {
        let profile = crate::profiles::get_profile(profile_name)
            .unwrap_or_else(|| chrome_120_linux());
        let headers = generate_headers(profile.profile_type);
        Browser {
            client: HttpClient::new(profile),
            cookie_jar: CookieJar::new(),
            js_engine: JsEngine::new(),
            profile_name: profile_name.to_string(),
            user_agent: headers.user_agent,
            verbose: false,
            current_url: None,
            last_forms: Vec::new(),
            last_page: None,
        }
    }

    /// Create a new Browser with custom fingerprint profile
    pub fn with_custom_profile(profile: &'static crate::profiles::FingerprintProfile) -> Browser {
        let headers = generate_headers(profile.profile_type);
        Browser {
            client: HttpClient::new(profile),
            cookie_jar: CookieJar::new(),
            js_engine: JsEngine::new(),
            profile_name: profile.name.to_string(),
            user_agent: headers.user_agent,
            verbose: false,
            current_url: None,
            last_forms: Vec::new(),
            last_page: None,
        }
    }

    /// Copy every browser-jar cookie into the client jar so they are sent
    /// on the next request. CookieJar::add_cookie dedups by (domain, name),
    /// so repeated syncs replace values instead of growing either jar.
    fn sync_browser_jar_to_client(&mut self) {
        // Skip the deep clone entirely when the browser jar is empty —
        // the old code cloned every cookie on every fetch.
        if self.cookie_jar.cookies.is_empty() {
            return;
        }
        for dc in &self.cookie_jar.cookies {
            for cookie in &dc.cookies {
                self.client.cookie_jar.add_cookie(cookie.clone());
            }
        }
    }

    /// Copy every client-jar cookie into the browser jar (Set-Cookie results).
    fn sync_client_jar_to_browser(&mut self) {
        if self.client.cookie_jar.cookies.is_empty() {
            return;
        }
        for dc in &self.client.cookie_jar.cookies {
            for cookie in &dc.cookies {
                self.cookie_jar.add_cookie(cookie.clone());
            }
        }
    }

    /// Fetch a URL and return a Page
    pub fn fetch(&mut self, url: String) -> Result<Page, BrowserError> {
        // Validate URL
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(BrowserError::InvalidUrl(url));
        }

        // Sync browser jar cookies into client jar so they get sent on this request
        self.sync_browser_jar_to_client();

        // Use the client's profile directly (no re-lookup by name)
        let response = self.client.get(url.clone()).map_err(|e| BrowserError::HttpError(e.to_string()))?;

        // Store cookies — merge from client jar (which was updated during the request)
        self.sync_client_jar_to_browser();

        // Parse the HTML into a Page — use response.url (final URL after redirects)
        let html = String::from_utf8_lossy(&response.body).to_string();
        let mut page = Page::from_html_with_profile(html, response.url.clone(), self.navigator_profile_name());
        // Attach response metadata
        page.status = response.status.code;
        page.status_text = response.status.reason.to_string();
        page.headers = response.headers;
        page.cookies = response.cookies.iter().map(|c| {
            CookieInfo {
                name: c.name.clone(),
                value: c.value.clone(),
                domain: c.domain.clone(),
                path: c.path.clone(),
            }
        }).collect();

        // Resolve bot-challenge / CAPTCHA interstitial pages by looping
        // script execution + re-fetch until the page clears or we exhaust
        // retries.  Amazon's CloudFront challenge typically needs 2-3 cycles;
        // Reddit needs none (it returns 200 immediately).
        self.resolve_challenge_page(&mut page)?;

        // Track navigation state
        self.current_url = Some(response.url.clone());
        self.last_forms = page.forms.clone();
        self.last_page = Some(page.clone());

        Ok(page)
    }

    /// Navigate to a URL or path, resolving relative URLs against the current page.
    /// - Full URLs (http:// or https://) are fetched as-is
    /// - Absolute paths (/foo) are resolved against the current page's origin
    /// - Relative paths (foo) are resolved against the current page's directory
    pub fn navigate(&mut self, url_or_path: &str) -> Result<Page, BrowserError> {
        let resolved = if url_or_path.starts_with("http://") || url_or_path.starts_with("https://") {
            url_or_path.to_string()
        } else if let Some(ref base) = self.current_url {
            if url_or_path.starts_with('/') {
                // Absolute path: prepend origin (scheme + host[:port])
                let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
                let domain_end = base[scheme_end..].find('/').map(|i| scheme_end + i).unwrap_or(base.len());
                format!("{}{}", &base[..domain_end], url_or_path)
            } else {
                // Relative path: resolve against current directory
                match base.rfind('/') {
                    Some(i) => format!("{}{}", &base[..i + 1], url_or_path),
                    None => format!("{}/{}", base.trim_end_matches('/'), url_or_path),
                }
            }
        } else {
            return Err(BrowserError::InvalidUrl(format!(
                "Cannot resolve relative URL '{}' — no current page", url_or_path
            )));
        };

        self.fetch(resolved)
    }

    /// Submit a form by index from the last fetched page.
    /// Overrides replace or add field values by name.
    pub fn submit_form(&mut self, form_index: usize, overrides: HashMap<String, String>) -> Result<Page, BrowserError> {
        // Clone the form up front: the borrow of self.last_forms must end
        // before sync_browser_jar_to_client() takes &mut self.
        let form = self.last_forms.get(form_index).cloned()
            .ok_or_else(|| BrowserError::NotFound(format!("Form index {} not found (have {} forms)", form_index, self.last_forms.len())))?;

        // Resolve action URL against current page
        let action_url = if form.action.starts_with("http://") || form.action.starts_with("https://") {
            form.action.clone()
        } else if let Some(ref base) = self.current_url {
            if form.action.starts_with('/') {
                let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
                let domain_end = base[scheme_end..].find('/').map(|i| scheme_end + i).unwrap_or(base.len());
                format!("{}{}", &base[..domain_end], form.action)
            } else if form.action.is_empty() {
                base.clone()
            } else {
                match base.rfind('/') {
                    Some(i) => format!("{}{}", &base[..i + 1], form.action),
                    None => format!("{}/{}", base.trim_end_matches('/'), form.action),
                }
            }
        } else {
            return Err(BrowserError::InvalidUrl(form.action.clone()));
        };

        // Build form field pairs: use form defaults, apply overrides
        let mut pairs: Vec<(String, String)> = Vec::new();
        for field in &form.fields {
            if field.name.is_empty() {
                continue;
            }
            let value = overrides.get(&field.name)
                .cloned()
                .unwrap_or_else(|| field.value.clone());
            pairs.push((field.name.clone(), value));
        }
        // Add override fields not already in the form. Sorted by key so
        // field order is deterministic across runs (HashMap order varies).
        let mut extra_keys: Vec<&String> = overrides.keys()
            .filter(|key| !pairs.iter().any(|(k, _)| k == *key))
            .collect();
        extra_keys.sort();
        for key in extra_keys {
            pairs.push((key.clone(), overrides[key].clone()));
        }

        let method_upper = form.method.to_uppercase();

        if method_upper == "GET" {
            // Build query string and fetch via GET
            let query: String = pairs.iter()
                .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let sep = if action_url.contains('?') { '&' } else { '?' };
            let url = format!("{}{}{}", action_url, sep, query);
            self.fetch(url)
        } else {
            // POST/PUT/PATCH: send form data with the form's enctype
            let body: String = pairs.iter()
                .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                .collect::<Vec<_>>()
                .join("&");

            // Sync browser jar into client jar before the POST, same as fetch()
            // does for GET — otherwise browser-jar-only cookies are missed.
            self.sync_browser_jar_to_client();

            let mut request = crate::http::types::Request::post(action_url.clone())
                .with_body(body.into_bytes());
            // Honor the form's enctype (default urlencoded; multipart/text-plain
            // get their own Content-Type).
            request = request.with_extra_header("Content-Type", &form.enctype);
            let response = self.client.send(request)
                .map_err(|e| BrowserError::HttpError(e.to_string()))?;

            // Merge cookies from client jar into browser jar
            self.sync_client_jar_to_browser();

            // Build page from response — use response.url (final URL after redirects)
            let html = String::from_utf8_lossy(&response.body).to_string();
            let mut page = Page::from_html_with_profile(html, response.url.clone(), self.navigator_profile_name());
            page.status = response.status.code;
            page.status_text = response.status.reason.to_string();
            page.headers = response.headers;
            page.cookies = response.cookies.iter().map(|c| {
                CookieInfo {
                    name: c.name.clone(),
                    value: c.value.clone(),
                    domain: c.domain.clone(),
                    path: c.path.clone(),
                }
            }).collect();
            self.resolve_challenge_page(&mut page)?;

            // Track navigation state — use final URL from response
            self.current_url = Some(response.url.clone());
            self.last_forms = page.forms.clone();
            self.last_page = Some(page.clone());

            Ok(page)
        }
    }

    /// Fetch with custom options — honours method, headers, body, timeout, redirects
    pub fn fetch_with(&mut self, url: String, options: FetchOptions) -> Result<Page, BrowserError> {
        // Validate URL
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(BrowserError::InvalidUrl(url));
        }

        // Apply timeout if specified
        if let Some(timeout) = options.timeout_ms {
            self.client.timeout_ms = timeout;
        }

        // Apply redirect settings
        self.client.follow_redirects = options.follow_redirects;

        // Sync browser jar cookies into client jar
        self.sync_browser_jar_to_client();

        // Build request from options
        let method = match options.method.to_uppercase().as_str() {
            "POST" => crate::http::types::Method::Post,
            "PUT" => crate::http::types::Method::Put,
            "DELETE" => crate::http::types::Method::Delete,
            "PATCH" => crate::http::types::Method::Patch,
            "HEAD" => crate::http::types::Method::Head,
            "OPTIONS" => crate::http::types::Method::Options,
            _ => crate::http::types::Method::Get,
        };

        let mut request = crate::http::types::Request {
            method,
            url: url.clone(),
            version: crate::http::types::HttpVersion::Http11,
            headers: self.client.build_request_headers(),
            body: options.body.unwrap_or_default(),
            redirects: options.follow_redirects,
            follow_count: 0,
            max_redirects: self.client.max_redirects,
            extra_headers: Vec::new(),
        };

        // Apply custom headers: User-Agent overrides the profile UA; all
        // other custom headers go as extra headers emitted verbatim by send().
        for (name, value) in &options.headers {
            if name.eq_ignore_ascii_case("user-agent") {
                request.headers.user_agent = value.clone();
            } else {
                request.extra_headers.push((name.clone(), value.clone()));
            }
        }

        let response = self.client.send(request).map_err(|e| BrowserError::HttpError(e.to_string()))?;

        // Store cookies
        self.sync_client_jar_to_browser();

        // Parse the HTML into a Page — use profile-aware navigator injection
        let html = String::from_utf8_lossy(&response.body).to_string();
        let mut page = Page::from_html_with_profile(html, response.url.clone(), self.navigator_profile_name());
        page.status = response.status.code;
        page.status_text = response.status.reason.to_string();
        page.headers = response.headers;
        page.cookies = response.cookies.iter().map(|c| {
            CookieInfo {
                name: c.name.clone(),
                value: c.value.clone(),
                domain: c.domain.clone(),
                path: c.path.clone(),
            }
        }).collect();

        self.resolve_challenge_page(&mut page)?;

        self.current_url = Some(response.url.clone());
        self.last_forms = page.forms.clone();
        self.last_page = Some(page.clone());

        Ok(page)
    }

    /// Close the browser and clean up resources
    pub fn close(&mut self) {
        self.js_engine.close();
        self.cookie_jar.clear();
        self.client.cookie_jar.clear();
    }

    /// Set verbose logging
    pub fn with_verbose(mut self, verbose: bool) -> Browser {
        self.verbose = verbose;
        self
    }

    /// Get the navigator profile name for JS injection (e.g. "chrome_120", "firefox_121")
    fn navigator_profile_name(&self) -> String {
        match self.profile_name.as_str() {
            "chrome_121" | "Chrome121Linux" => "chrome_121".to_string(),
            "firefox_121" | "Firefox121Linux" => "firefox_121".to_string(),
            "firefox_122" | "Firefox122Linux" => "firefox_122".to_string(),
            _ => {
                // Unknown profile falls back to chrome_120 for JS injection.
                // This is intentional — a reasonable default for most sites.
                if self.verbose {
                    eprintln!("[webslither] unknown profile '{}' falling back to chrome_120", self.profile_name);
                }
                "chrome_120".to_string()
            }
        }
    }

    /// Fetch external <script src="..."> resources for a page, then evaluate
    /// them plus the inline scripts (real-browser semantics: src= scripts
    /// actually run). Fetch failures are skipped silently. Capped at
    /// MAX_EXTERNAL_SCRIPTS per page so a script-heavy page can't stall fetch.
    fn run_page_scripts(&mut self, page: &mut Page) {
        const MAX_EXTERNAL_SCRIPTS: usize = 20;
        let srcs = crate::js::engine::extract_script_srcs_from_dom(&page.dom);
        let mut external = Vec::new();
        for src in srcs.iter().take(MAX_EXTERNAL_SCRIPTS) {
            let resolved = resolve_href(&page.url, src);
            if let Ok(resp) = self.client.get(resolved) {
                external.push(String::from_utf8_lossy(&resp.body).to_string());
            }
        }
        let _ = page.execute_scripts_with(external);
    }

    /// Resolve a bot-challenge / CAPTCHA interstitial page.
    ///
    /// Detection criteria (in `Page::is_challenge_page`):
    /// - Status 503 or 202 with body < 15 KB (Amazon CloudFront, AWS WAF)
    /// - Any 4xx status with body < 3 KB (tightened from 10 KB to avoid
    ///   false positives on normal API error responses)
    /// - Any body < 5 KB with `<script>` tags
    ///
    /// Resolution loop:
    /// 1. Execute inline + external scripts (runs challenge JS)
    /// 2. Extract cookies from the JS engine and sync them back
    /// 3. Re-fetch the page
    /// 4. If still a challenge, repeat up to MAX_RETRY attempts
    /// 5. If the page clears, return early
    ///
    /// This handles Amazon's CloudFront JS challenge: the challenge page
    /// serves a small script that sets `document.cookie`, then redirects
    /// to the real content. Without this loop, `browser.fetch()` returns
    /// the ~2 KB challenge interstitial; with it, the real 800 KB+ page
    /// is returned after JS resolves the challenge.
    fn resolve_challenge_page(&mut self, page: &mut Page) -> Result<(), BrowserError> {
        const MAX_RETRY: usize = 5;
        let mut prev_status = page.status;
        let mut prev_body_size = page.html.len();

        for attempt in 0..MAX_RETRY {
            if !page.is_challenge_page() {
                break;
            }
            self.verbose_log(&format!(
                "Challenge page detected (attempt {}/{}): status={}, body={}B",
                attempt + 1, MAX_RETRY, page.status, page.html.len()
            ));

            // Execute scripts to resolve the challenge
            self.run_page_scripts(page);

            // Sync JS-extracted cookies back into the browser jar
            for (name, value) in page.get_cookies() {
                let domain = HttpClient::extract_domain(&page.url).unwrap_or_default();
                self.cookie_jar.add_cookie(crate::http::types::Cookie {
                    name,
                    value,
                    domain,
                    path: "/".to_string(),
                    expires: None,
                    max_age: None,
                    max_age_created_at: None,
                    secure: false,
                    http_only: false,
                    same_site: None,
                });
            }
            self.sync_browser_jar_to_client();

            // Re-fetch the page with new cookies
            let response = self.client.get(page.url.clone())
                .map_err(|e| BrowserError::HttpError(e.to_string()))?;

            page.status = response.status.code;
            page.status_text = response.status.reason.to_string();
            page.headers = response.headers.clone();
            page.cookies = response.cookies.iter().map(|c| {
                CookieInfo {
                    name: c.name.clone(),
                    value: c.value.clone(),
                    domain: c.domain.clone(),
                    path: c.path.clone(),
                }
            }).collect();
            page.html = String::from_utf8_lossy(&response.body).to_string();

            // Re-parse the DOM with the new HTML
            *page = Page::from_html_with_profile(
                page.html.clone(),
                response.url.clone(),
                self.navigator_profile_name(),
            );
            page.status = response.status.code;
            page.status_text = response.status.reason.to_string();
            page.headers = response.headers;
            page.cookies = response.cookies.iter().map(|c| {
                CookieInfo {
                    name: c.name.clone(),
                    value: c.value.clone(),
                    domain: c.domain.clone(),
                    path: c.path.clone(),
                }
            }).collect();
            self.sync_client_jar_to_browser();

            self.verbose_log(&format!(
                "After retry: status={}, body={}B",
                page.status, page.html.len()
            ));

            // Progress check: if status improved or body grew significantly,
            // run one more cycle of scripts before re-checking
            let status_improved = response.status.code < prev_status;
            let body_grew = page.html.len() > prev_body_size * 2;
            if status_improved || body_grew {
                prev_status = response.status.code;
                prev_body_size = page.html.len();
                continue;
            }
            // No progress — stop retrying
            break;
        }

        self.verbose_log(&format!(
            "Challenge resolution complete: status={}, body={}B, is_challenge={}",
            page.status, page.html.len(), page.is_challenge_page()
        ));

        Ok(())
    }

    /// Check whether the current page is ready for extraction (not in a
    /// challenge state and has meaningful content). Replaces the need for a
    /// fixed `time.sleep(8)` in browser_exec — callers can poll this instead
    /// of guessing how long to wait. See also `wait_for_ready()` which loops
    /// until ready or timeout.
    ///
    /// Delegates to `Page::is_ready()` so Browser and Page use identical
    /// readiness criteria: challenge state + link/text/form content checks.
    pub fn is_ready(&self) -> bool {
        self.last_page.as_ref().map(|p| p.is_ready()).unwrap_or(true)
    }

    /// Poll until the current page is ready for extraction or timeout_ms elapses.
    /// Returns `Ok(())` when the page has meaningful content and is not in a
    /// challenge state. Returns an error if the timeout elapses before the page
    /// becomes ready — this replaces the need for hardcoded `time.sleep(8)`.
    pub fn wait_for_ready(&mut self, timeout_ms: u64) -> Result<(), BrowserError> {
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() < timeout_ms as u128 {
            if let Some(ref page) = self.last_page {
                if page.is_ready() {
                    return Ok(());
                }
            } else {
                // No page fetched yet — nothing to wait for.
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Err(BrowserError::Timeout)
    }

    fn verbose_log(&self, msg: &str) {
        if self.verbose {
            eprintln!("[webslither] {}", msg);
        }
    }
}

/// Resolve an href (absolute URL, absolute path, or relative path) against a
/// base URL. Shared by navigate(), submit_form() and script-src resolution.
fn resolve_href(base: &str, href: &str) -> String {
    if href.starts_with("http://") || href.starts_with("https://") {
        return href.to_string();
    }
    if href.starts_with('/') {
        let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
        let domain_end = base[scheme_end..].find('/').map(|i| scheme_end + i).unwrap_or(base.len());
        return format!("{}{}", &base[..domain_end], href);
    }
    match base.rfind('/') {
        Some(i) => format!("{}{}", &base[..i + 1], href),
        None => format!("{}/{}", base.trim_end_matches('/'), href),
    }
}

/// Options for fetching
pub struct FetchOptions {
    pub method: String,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
    pub follow_redirects: bool,
}

/// Extract domain from URL
#[allow(dead_code)]
fn extract_domain(url: &str) -> String {
    let url = url.strip_prefix("https://").unwrap_or_else(|| url.strip_prefix("http://").unwrap_or(url));
    let domain = url.split('/').next().unwrap_or("");
    domain.to_string()
}

/// Percent-encode a string for use in URL query parameters or form bodies.
/// Encodes everything except unreserved characters (RFC 3986): A-Z a-z 0-9 - _ . ~
fn url_encode(input: &str) -> String {
    let mut result = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(byte as char);
            }
            _ => {
                result.push('%');
                result.push(hex_digit(byte >> 4));
                result.push(hex_digit(byte & 0x0F));
            }
        }
    }
    result
}

fn hex_digit(n: u8) -> char {
    if n < 10 {
        (b'0' + n) as char
    } else {
        (b'A' + n - 10) as char
    }
}

/// Extract title from DOM tree
#[allow(dead_code)]
fn extract_title_node(node: &crate::dom::node::DomNode) -> Option<String> {
    if let crate::dom::node::NodeType::Element { ref name, .. } = node.node_type {
        if name == "title" {
            let text = extract_text(node);
            if !text.is_empty() {
                return Some(text);
            }
        }
    }

    for child in &node.children {
        if let Some(title) = extract_title_node(child) {
            return Some(title);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_browser() {
        let browser = Browser::new();
        assert_eq!(browser.profile_name, chrome_120_linux().name);
    }

    #[test]
    fn test_create_browser_with_profile() {
        let browser = Browser::with_profile("firefox_121");
        assert_eq!(browser.profile_name, "firefox_121");
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(extract_domain("https://example.com/path"), "example.com");
        assert_eq!(extract_domain("http://api.example.com"), "api.example.com");
    }

    #[test]
    fn test_url_encode() {
        assert_eq!(url_encode("hello"), "hello");
        assert_eq!(url_encode("hello world"), "hello%20world");
        assert_eq!(url_encode("a=b&c=d"), "a%3Db%26c%3Dd");
        assert_eq!(url_encode("foo/bar"), "foo%2Fbar");
        assert_eq!(url_encode("test~val"), "test~val");
        assert_eq!(url_encode(""), "");
    }

    #[test]
    fn test_cookie_sync_browser_to_client() {
        // Verify that browser jar cookies get synced into client jar on fetch.
        // Hermetic: local test server instead of httpbin.org.
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();
        let cookie = crate::http::types::Cookie {
            name: "test_cookie".to_string(),
            value: "test_value".to_string(),
            domain: "127.0.0.1".to_string(),
            path: "/".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        browser.cookie_jar.add_cookie(cookie);

        // Fetch a page — the cookie should be synced to client jar
        let result = browser.fetch(format!("{}/cookies", server.base_url));
        assert!(result.is_ok(), "Fetch failed: {:?}", result.err());

        // Verify the cookie is now in the client jar (was synced before request)
        let client_cookies = browser.client.cookie_jar.get_cookies_for_domain("127.0.0.1");
        assert!(client_cookies.iter().any(|c| c.name == "test_cookie"),
            "Cookie was not synced to client jar");
    }

    #[test]
    fn test_cookie_persistence_across_requests() {
        // Fetch a URL that sets a cookie, then fetch another URL on the same domain
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        // First request: set a cookie
        let resp1 = browser.fetch(format!("{}/cookies/set?session=abc123", server.base_url));
        assert!(resp1.is_ok(), "First fetch failed: {:?}", resp1.err());

        // Verify cookie is in the browser jar
        let cookies = browser.cookie_jar.get_cookies_for_domain("127.0.0.1");
        assert!(cookies.iter().any(|c| c.name == "session" && c.value == "abc123"),
            "Cookie not stored in browser jar after first request");

        // Second request: the server echoes back received cookies
        let resp2 = browser.fetch(format!("{}/cookies", server.base_url));
        assert!(resp2.is_ok(), "Second fetch failed: {:?}", resp2.err());
        let page = resp2.unwrap();

        // The response body should contain the cookie we sent
        assert!(page.text.contains("session"),
            "Cookie was not sent on second request. Body: {}", page.text);
    }

    #[test]
    fn test_cookie_jar_does_not_grow_exponentially() {
        // Regression for the exponential-growth ERROR: a domain that sets the
        // same cookie on every response must not make the jar grow. add_cookie
        // dedups by (domain, name), and the browser<->client sync replaces
        // instead of appending. Without the fix the count follows a
        // Fibonacci-like recurrence (~2.6x per fetch).
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();
        let domain = "127.0.0.1";

        for i in 0..10 {
            let result = browser.fetch(format!("{}/cookies/set?session=abc123", server.base_url));
            assert!(result.is_ok(), "fetch {} failed: {:?}", i, result.err());
        }

        let browser_cookies = browser.cookie_jar.get_cookies_for_domain(domain);
        let client_cookies = browser.client.cookie_jar.get_cookies_for_domain(domain);
        assert_eq!(browser_cookies.len(), 1,
            "browser jar grew: {} entries", browser_cookies.len());
        assert_eq!(client_cookies.len(), 1,
            "client jar grew: {} entries", client_cookies.len());
        assert_eq!(browser_cookies[0].value, "abc123");

        // The Cookie header must not repeat the name either.
        let header = browser.client.cookie_jar.get_cookie_header(domain);
        assert_eq!(header.matches("session=").count(), 1,
            "duplicate cookie in header: {}", header);
    }

    #[test]
    fn test_navigate_absolute_path() {
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        // Fetch a page first to set current_url
        let page = browser.fetch(format!("{}/html", server.base_url));
        assert!(page.is_ok(), "Initial fetch failed: {:?}", page.err());

        // Navigate to an absolute path — should resolve against the origin
        let result = browser.navigate("/html");
        assert!(result.is_ok(), "Navigate failed: {:?}", result.err());
        let nav_page = result.unwrap();
        assert_eq!(nav_page.url, format!("{}/html", server.base_url));
        // The test server's /html page carries Herman Melville content
        assert!(nav_page.html.contains("Melville") || nav_page.text.contains("Melville") || nav_page.status == 200,
            "Navigated page missing expected content. Status: {}, HTML len: {}, Text len: {}",
            nav_page.status, nav_page.html.len(), nav_page.text.len());
    }

    #[test]
    fn test_navigate_relative_path() {
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        // Fetch a page to set current_url
        let page = browser.fetch(format!("{}/html", server.base_url));
        assert!(page.is_ok(), "Initial fetch failed: {:?}", page.err());
        assert_eq!(browser.current_url, Some(format!("{}/html", server.base_url)));

        // Navigate to a relative path — should resolve against current directory.
        // /html has no subdirectory, so "foo" resolves to {base}/foo
        let result = browser.navigate("foo");
        // The server returns 404 for /foo, but the URL resolution is what we're testing
        assert!(result.is_ok(), "Navigate failed: {:?}", result.err());
        let nav_page = result.unwrap();
        assert_eq!(nav_page.url, format!("{}/foo", server.base_url));
        assert!(nav_page.url.starts_with(&server.base_url),
            "Relative URL resolved to wrong origin: {}", nav_page.url);
    }

    #[test]
    fn test_navigate_full_url_passthrough() {
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        // Fetch a page to set current_url
        let _ = browser.fetch(format!("{}/html", server.base_url));

        // Navigate with a full URL — should pass through as-is
        let target = format!("{}/cookies", server.base_url);
        let result = browser.navigate(&target);
        assert!(result.is_ok(), "Navigate with full URL failed: {:?}", result.err());
        let page = result.unwrap();
        assert_eq!(page.url, target);
    }

    #[test]
    fn test_form_submit_post() {
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        // Set up the browser state manually with a form pointing at /post.
        // Also plant a browser-jar-only cookie: the POST path must sync it
        // into the client jar before sending (the old code bypassed fetch()).
        browser.current_url = Some(format!("{}/form", server.base_url));
        browser.cookie_jar.add_cookie(crate::http::types::Cookie {
            name: "post_sync".to_string(),
            value: "yes".to_string(),
            domain: "127.0.0.1".to_string(),
            path: "/".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        });
        browser.last_forms = vec![
            crate::page::FormInfo {
                action: "/post".to_string(),
                method: "POST".to_string(),
                enctype: "application/x-www-form-urlencoded".to_string(),
                fields: vec![
                    crate::page::FieldInfo {
                        name: "username".to_string(),
                        value: "testuser".to_string(),
                        tag: "input".to_string(),
                        field_type: "text".to_string(),
                    },
                    crate::page::FieldInfo {
                        name: "password".to_string(),
                        value: "secret123".to_string(),
                        tag: "input".to_string(),
                        field_type: "text".to_string(),
                    },
                ],
            }
        ];

        let mut overrides = HashMap::new();
        overrides.insert("password".to_string(), "newpass".to_string());

        let result = browser.submit_form(0, overrides);
        assert!(result.is_ok(), "Form submit failed: {:?}", result.err());
        let page = result.unwrap();

        // The server echoes the form data in the response
        assert!(page.text.contains("testuser") || page.html.contains("testuser"),
            "Username not found in response. Body: {}", page.text);
        assert!(page.text.contains("newpass") || page.html.contains("newpass"),
            "Overridden password not found in response. Body: {}", page.text);

        // The browser-jar-only cookie must have been synced to the client jar
        // before the POST went out.
        let client_cookies = browser.client.cookie_jar.get_cookies_for_domain("127.0.0.1");
        assert!(client_cookies.iter().any(|c| c.name == "post_sync"),
            "Browser-jar cookie was not synced to client jar before POST");
    }

    #[test]
    fn test_form_submit_get() {
        let server = crate::http::testserver::TestServer::start();
        let mut browser = Browser::new();

        browser.current_url = Some(format!("{}/form", server.base_url));
        browser.last_forms = vec![
            crate::page::FormInfo {
                action: "/get".to_string(),
                method: "GET".to_string(),
                enctype: "application/x-www-form-urlencoded".to_string(),
                fields: vec![
                    crate::page::FieldInfo {
                        name: "q".to_string(),
                        value: "hello world".to_string(),
                        tag: "input".to_string(),
                        field_type: "text".to_string(),
                    },
                ],
            }
        ];

        let result = browser.submit_form(0, HashMap::new());
        assert!(result.is_ok(), "GET form submit failed: {:?}", result.err());
        let page = result.unwrap();

        // The server echoes the query args
        assert!(page.html.contains("hello%20world") || page.text.contains("hello"),
            "GET form data not found in response. Body: {}", page.html);
    }

    #[test]
    fn test_form_index_not_found() {
        let mut browser = Browser::new();
        browser.current_url = Some("https://httpbin.org/form".to_string());
        browser.last_forms = Vec::new();

        let result = browser.submit_form(0, HashMap::new());
        assert!(result.is_err());
        match result {
            Err(BrowserError::NotFound(msg)) => assert!(msg.contains("Form index 0")),
            Err(e) => panic!("Expected NotFound, got: {:?}", e),
            Ok(_) => panic!("Expected error, got Ok"),
        }
    }
}
