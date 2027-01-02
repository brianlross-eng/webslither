// Cookie jar implementation for the stealth HTTP client
// Handles cookie storage, matching, and expiration.

use crate::types::Cookie;

// A cookie jar stores cookies per-domain and provides matching
// for incoming requests.
#[derive(Debug, Clone)]
pub struct CookieJar {
    /// Internal storage: domain -> Vec<Cookie>
    pub cookies: Vec<DomainCookies>,
}

#[derive(Debug, Clone)]
pub struct DomainCookies {
    pub domain: String,
    pub cookies: Vec<Cookie>,
}

impl CookieJar {
    // Create a new empty cookie jar
    pub fn new() -> CookieJar {
        CookieJar {
            cookies: Vec::new(),
        }
    }

    // Add a cookie to the jar, deduplicating by (domain, name).
    //
    // If a cookie with the same name already exists for this domain, its
    // value is replaced instead of pushing a duplicate. Without this, a
    // domain that sets a cookie on every response grows the jar without
    // bound: the browser<->client jar sync in agent/src/browser.rs copies
    // every cookie on every fetch, so the count follows a Fibonacci-like
    // recurrence (~2.6x per fetch) and the Cookie header repeats every name.
    pub fn add_cookie(&mut self, cookie: Cookie) {
        // Find existing domain entry
        for domain_cookies in self.cookies.iter_mut() {
            if domain_cookies.domain == cookie.domain {
                match domain_cookies.cookies.iter().position(|c| c.name == cookie.name) {
                    Some(idx) => domain_cookies.cookies[idx] = cookie,
                    None => domain_cookies.cookies.push(cookie),
                }
                return;
            }
        }
        // Create new domain entry
        let domain = cookie.domain.clone();
        let cookies = vec![cookie];
        self.cookies.push(DomainCookies { domain, cookies });
    }

    // Parse and add a Set-Cookie header (expires returns Option)
    pub fn add_set_cookie(&mut self, cookie_str: &str) {
        if let Some(cookie) = Cookie::parse_set_cookie(cookie_str) {
            self.add_cookie(cookie);
        }
    }

    // Get all cookies for a given domain using RFC 6265 domain matching.
    // Collects from ALL matching domain buckets (e.g. both "example.com" and
    // ".example.com"), not just the first one.
    pub fn get_cookies_for_domain(&self, domain: &str) -> Vec<&Cookie> {
        let mut result: Vec<&Cookie> = Vec::new();
        for domain_cookies in self.cookies.iter() {
            if domain_matches(domain_cookies.domain.as_str(), domain) {
                result.extend(
                    domain_cookies
                        .cookies
                        .iter()
                        .filter(|c| !is_expired(c)),
                );
            }
        }
        result
    }

    // Path-aware variant: additionally filters by RFC 6265 §5.1.4 path
    // matching so cookies scoped to e.g. /search are not sent to every path.
    //
    // Note: when a cookie's Path is omitted in Set-Cookie, RFC 6265 §4.1.1 says
    // the default path should be the "directory" of the request URI (everything
    // up to and including the right-most '/').  The current code defaults to "/"
    // for all such cookies.  This works for most sites but may send cookies to
    // sub-paths that a strict server intended to keep cookie-free.
    pub fn get_cookies_for_domain_path(&self, domain: &str, path: &str) -> Vec<&Cookie> {
        self.get_cookies_for_domain(domain)
            .into_iter()
            .filter(|c| path_matches(&c.path, path))
            .collect()
    }

    // Get cookies as a Cookie header value string
    pub fn get_cookie_header(&self, domain: &str) -> String {
        let cookies = self.get_cookies_for_domain(domain);
        Cookie::cookies_to_header(&cookies.iter().copied().collect::<Vec<_>>())
    }

    // Path-aware Cookie header value
    pub fn get_cookie_header_for_path(&self, domain: &str, path: &str) -> String {
        let cookies = self.get_cookies_for_domain_path(domain, path);
        Cookie::cookies_to_header(&cookies.iter().copied().collect::<Vec<_>>())
    }

    // Remove all cookies for a domain
    pub fn remove_domain(&mut self, domain: &str) {
        self.cookies.retain(|dc| !domain_matches(dc.domain.as_str(), domain));
    }

    // Remove a specific cookie by name
    pub fn remove_cookie(&mut self, domain: &str, name: &str) {
        for domain_cookies in self.cookies.iter_mut() {
            if domain_matches(domain_cookies.domain.as_str(), domain) {
                domain_cookies
                    .cookies
                    .retain(|c| c.name != name);
            }
        }
    }

    // Get all stored cookies
    pub fn all_cookies(&self) -> Vec<&Cookie> {
        self.cookies
            .iter()
            .flat_map(|dc| dc.cookies.iter())
            .filter(|c| !is_expired(c))
            .collect()
    }

    // Clear all cookies
    pub fn clear(&mut self) {
        self.cookies.clear();
    }
}

// Check if a domain matches a cookie domain
// RFC 6265 Section 5.1.3: case-insensitive, with optional subdomain matching
fn domain_matches(cookie_domain: &str, request_domain: &str) -> bool {
    let cookie_lower = cookie_domain.to_lowercase();
    let request_lower = request_domain.to_lowercase();
    // Exact match (case-insensitive)
    if cookie_lower == request_lower {
        return true;
    }
    // Subdomain matching: cookie domain starts with '.'
    if cookie_lower.starts_with('.') {
        let suffix = &cookie_lower[1..]; // strip leading dot
        // Check if request domain is exactly the bare cookie domain (no subdomain)
        if request_lower == suffix {
            return false;
        }
        // Check if request domain is a subdomain of the cookie domain
        // Use byte indexing for correct non-ASCII domain handling
        let req_bytes = request_lower.as_bytes();
        let suf_bytes = suffix.as_bytes();
        if req_bytes.len() > suf_bytes.len() + 1
            && request_lower.ends_with(suffix)
            && req_bytes[req_bytes.len() - suf_bytes.len() - 1] == b'.'
        {
            return true;
        }
    }
    // Non-dot-prefixed domain: only exact match (handled above)
    false
}

// Check if a cookie is expired (RFC 6265 §5.3)
fn is_expired(cookie: &Cookie) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if let Some(max_age) = cookie.max_age {
        if max_age <= 0 {
            return true;
        }
        // If max_age_created_at is None, treat as created now (RFC 6265 §4.1.2)
        let created = cookie.max_age_created_at.unwrap_or(now);
        if created + max_age as u64 <= now {
            return true;
        }
    }
    if let Some(expires) = cookie.expires {
        // RFC 6265: expires == 0 (epoch) means expired
        if expires == 0 {
            return true;
        }
        if now >= expires {
            return true;
        }
    }
    false
}

// RFC 6265 §5.1.4 path matching. Empty cookie path is treated as "/".
fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    let cpath = if cookie_path.is_empty() { "/" } else { cookie_path };
    let rpath = if request_path.is_empty() { "/" } else { request_path };
    if cpath == rpath {
        return true;
    }
    if !rpath.starts_with(cpath) {
        return false;
    }
    if cpath.ends_with('/') {
        return true;
    }
    // First char of rpath not in cpath must be '/'
    rpath.as_bytes().get(cpath.len()) == Some(&b'/')
}

// Domain wildcard matching for cookies
pub fn is_cookie_domain_match(cookie_domain: &str, request_domain: &str) -> bool {
    domain_matches(cookie_domain, request_domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_jar_is_empty() {
        let jar = CookieJar::new();
        assert!(jar.get_cookies_for_domain("example.com").is_empty());
    }

    #[test]
    fn test_add_and_retrieve_cookie() {
        let mut jar = CookieJar::new();
        let cookie = Cookie {
            name: "session".to_string(),
            value: "abc123".to_string(),
            domain: "example.com".to_string(),
            path: "/".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        jar.add_cookie(cookie);
        let cookies = jar.get_cookies_for_domain("example.com");
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].name, "session");
    }

    #[test]
    fn test_add_cookie_dedups_by_name() {
        // Re-setting the same (domain, name) replaces the value instead of
        // pushing a duplicate — this is what keeps the jar bounded when a
        // domain sets a cookie on every response.
        let mut jar = CookieJar::new();
        let make = |value: &str| Cookie {
            name: "session".to_string(),
            value: value.to_string(),
            domain: "example.com".to_string(),
            path: "/".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        for i in 0..50 {
            jar.add_cookie(make(&format!("v{}", i)));
        }
        let cookies = jar.get_cookies_for_domain("example.com");
        assert_eq!(cookies.len(), 1, "cookie jar grew: {} entries", cookies.len());
        assert_eq!(cookies[0].value, "v49");

        // A different name on the same domain is still stored separately.
        let mut other = make("x");
        other.name = "other".to_string();
        jar.add_cookie(other);
        assert_eq!(jar.get_cookies_for_domain("example.com").len(), 2);
    }

    #[test]
    fn test_domain_matching() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches(".example.com", "www.example.com"));
        assert!(domain_matches(".example.com", "api.example.com"));
        assert!(!domain_matches("example.com", "www.example.com"));
        assert!(!domain_matches(".example.com", "example.com"));
    }

    #[test]
    fn test_cookie_header_format() {
        let cookie1 = Cookie {
            name: "a".to_string(),
            value: "1".to_string(),
            domain: "".to_string(),
            path: "".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        let cookie2 = Cookie {
            name: "b".to_string(),
            value: "2".to_string(),
            domain: "".to_string(),
            path: "".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };
        let header = Cookie::cookies_to_header(&vec![&cookie1, &cookie2]);
        assert!(header.contains("a=1"));
        assert!(header.contains("b=2"));
    }
}
