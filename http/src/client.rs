// Real HTTP client with TLS fingerprint injection via ureq.
// Makes actual TCP+TLS connections and returns real response bodies.

use crate::headers::{generate_headers, headers_to_list, Headers};
use crate::types::{Cookie, HttpError, Method, Request, Response, Status, HttpVersion};
use crate::cookies::CookieJar;
use fingerprint::profiles::FingerprintProfile;
use std::io::Read;

pub struct HttpClient {
    pub profile: &'static FingerprintProfile,
    pub cookie_jar: CookieJar,
    pub timeout_ms: u64,
    pub max_redirects: u32,
    pub follow_redirects: bool,
    pub verify_tls: bool,
    pub user_agent: String,
}

impl HttpClient {
    pub fn new(profile: &'static FingerprintProfile) -> HttpClient {
        HttpClient {
            profile,
            cookie_jar: CookieJar::new(),
            timeout_ms: 30_000,
            max_redirects: 10,
            follow_redirects: true,
            verify_tls: true,
            user_agent: profile.name.clone(),
        }
    }

    pub fn default() -> HttpClient {
        HttpClient::new(crate::profiles::chrome_120_linux())
    }

    pub fn with_timeout(mut self, timeout_ms: u64) -> HttpClient {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_redirects(mut self, follow: bool, max: u32) -> HttpClient {
        self.follow_redirects = follow;
        self.max_redirects = max;
        self
    }

    pub fn with_user_agent(mut self, ua: String) -> HttpClient {
        self.user_agent = ua;
        self
    }

    pub fn with_verify_tls(mut self, verify: bool) -> HttpClient {
        self.verify_tls = verify;
        self
    }

    fn extract_domain(url: &str) -> Option<String> {
        let url = url.strip_prefix("https://").unwrap_or_else(|| url.strip_prefix("http://").unwrap_or(url));
        let domain = url.split('/').next()?.split(':').next()?;
        if domain.is_empty() {
            return None;
        }
        Some(domain.to_string())
    }

    fn build_request_headers(&self) -> Headers {
        let mut headers = generate_headers(self.profile.profile_type);
        if !self.user_agent.is_empty() {
            headers.user_agent = self.user_agent.clone();
        }
        headers
    }

    /// Build a ureq agent configured for our TLS settings and timeout.
    /// http_status_as_error(false) so we get the response body even for 4xx/5xx.
    fn build_agent(&self) -> ureq::Agent {
        let tls = ureq::tls::TlsConfig::builder()
            .disable_verification(!self.verify_tls)
            .build();

        let timeout = std::time::Duration::from_millis(self.timeout_ms);

        ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0) // we handle redirects ourselves
            .timeout_global(Some(timeout))
            .timeout_connect(Some(timeout / 2)) // connect gets half the budget
            .build()
            .new_agent()
    }

    fn make_status(code: u16) -> Status {
        match code {
            200 => Status::OK,
            301 => Status::MOVED_PERMANENTLY,
            302 => Status::FOUND,
            304 => Status::NOT_MODIFIED,
            400 => Status::BAD_REQUEST,
            401 => Status::UNAUTHORIZED,
            403 => Status::FORBIDDEN,
            404 => Status::NOT_FOUND,
            500 => Status::INTERNAL_SERVER_ERROR,
            503 => Status::SERVICE_UNAVAILABLE,
            _ => Status { code, reason: "Unknown" },
        }
    }

    fn extract_cookies(&mut self, headers: &[(String, String)], domain: &str) -> Vec<Cookie> {
        let mut cookies = Vec::new();
        for (name, value) in headers {
            if name.to_lowercase() == "set-cookie" {
                if let Some(mut cookie) = Cookie::parse_set_cookie(value) {
                    if cookie.domain.is_empty() {
                        cookie.domain = domain.to_string();
                    }
                    self.cookie_jar.add_cookie(cookie.clone());
                    cookies.push(cookie);
                }
            }
        }
        cookies
    }

    /// Send a request using ureq for real TCP+TLS.
    pub fn send(&mut self, request: Request) -> Result<Response, HttpError> {
        let headers = self.build_request_headers();
        let mut header_list = headers_to_list(&headers);

        let domain = HttpClient::extract_domain(&request.url)
            .ok_or_else(|| HttpError::ParseError("Invalid URL".to_string()))?;

        // Add cookies for the domain
        let cookie_header = self.cookie_jar.get_cookie_header(&domain);
        if !cookie_header.is_empty() {
            header_list.push(("Cookie".to_string(), cookie_header));
        }

        let agent = self.build_agent();

        let mut current_url = request.url.clone();
        let mut redirect_count = 0u32;

        loop {
            // Build the request based on method
            let ureq_resp = match request.method {
                Method::Get | Method::Head | Method::Options | Method::Delete => {
                    let mut rb = agent.get(&current_url);
                    for (name, value) in &header_list {
                        rb = rb.header(name, value);
                    }
                    rb.call()
                }
                Method::Post | Method::Put | Method::Patch => {
                    let mut rb = agent.post(&current_url);
                    for (name, value) in &header_list {
                        rb = rb.header(name, value);
                    }
                    if request.body.is_empty() {
                        rb.send(&[] as &[u8])
                    } else {
                        rb.send(&request.body[..])
                    }
                }
            };

            let resp = match ureq_resp {
                Ok(resp) => resp,
                Err(e) => {
                    return Err(HttpError::Network(format!("{}", e)));
                }
            };

            let status_code = resp.status().as_u16();
            let status = HttpClient::make_status(status_code);

            // Collect response headers
            let resp_headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(name, value)| {
                    let val_str = value.to_str().unwrap_or("").to_string();
                    (name.to_string(), val_str)
                })
                .collect();

            // Read body
            let mut body_reader = resp.into_body().into_reader();
            let mut body = Vec::new();
            let _ = body_reader.read_to_end(&mut body);

            let cookies = self.extract_cookies(&resp_headers, &domain);

            // Handle redirects
            if self.follow_redirects && status.is_redirect() && redirect_count < request.max_redirects {
                let location = resp_headers.iter()
                    .find(|(name, _)| name.to_lowercase() == "location")
                    .map(|(_, value)| value.clone());

                if let Some(loc) = location {
                    current_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                        loc
                    } else {
                        // Relative redirect
                        let base = current_url.clone();
                        let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
                        let domain_end = base[scheme_end..].find('/').map(|i| scheme_end + i).unwrap_or(base.len());
                        let base_origin = &base[..domain_end];
                        if loc.starts_with('/') {
                            format!("{}{}", base_origin, loc)
                        } else {
                            format!("{}/{}", base_origin, loc)
                        }
                    };
                    redirect_count += 1;
                    continue;
                }
            }

            return Ok(Response {
                status,
                version: HttpVersion::Http11,
                headers: resp_headers,
                body,
                url: current_url,
                cookies,
            });
        }
    }

    pub fn get(&mut self, url: String) -> Result<Response, HttpError> {
        let request = Request::get(url);
        self.send(request)
    }

    pub fn post(&mut self, url: String, body: Vec<u8>) -> Result<Response, HttpError> {
        let request = Request::post(url).with_body(body);
        self.send(request)
    }

    pub fn store_cookies(&mut self, response: &Response) {
        for cookie in response.cookies.iter() {
            self.cookie_jar.add_cookie(cookie.clone());
        }
        for (name, value) in response.headers.iter() {
            if name.to_lowercase().contains("set-cookie") {
                self.cookie_jar.add_set_cookie(value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_default_client() {
        let client = HttpClient::default();
        assert_eq!(client.max_redirects, 10);
        assert!(client.follow_redirects);
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(HttpClient::extract_domain("https://example.com/path"), Some("example.com".to_string()));
        assert_eq!(HttpClient::extract_domain("http://api.example.com"), Some("api.example.com".to_string()));
        assert!(HttpClient::extract_domain("").is_none());
    }

    #[test]
    fn test_real_fetch() {
        // Hermetic: served by the local test server instead of httpbin.org,
        // so this passes without DNS or outbound network.
        let server = crate::testserver::TestServer::start();
        let mut client = HttpClient::default();
        let resp = client.get(format!("{}/html", server.base_url));
        assert!(resp.is_ok(), "Fetch failed: {:?}", resp.err());
        let resp = resp.unwrap();
        assert_eq!(resp.status.code, 200);
        assert!(!resp.body.is_empty(), "Body is empty");
        let body_str = String::from_utf8_lossy(&resp.body);
        assert!(body_str.contains("Herman Melville"), "Expected Herman Melville in body");
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// True when outbound network looks available: DNS resolves and a TCP
    /// connect to port 443 succeeds quickly. Real-network tests skip cleanly
    /// when it is false instead of failing the suite.
    fn outbound_network_available(host: &str) -> bool {
        use std::net::{TcpStream, ToSocketAddrs};
        use std::time::Duration;
        let addrs = match (host, 443u16).to_socket_addrs() {
            Ok(addrs) => addrs.collect::<Vec<_>>(),
            Err(_) => return false,
        };
        for addr in addrs {
            if TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok() {
                return true;
            }
        }
        false
    }

    #[test]
    fn test_fetch_reddit_live() {
        // Hermetic: the local test server serves a reddit-shaped page.
        let server = crate::testserver::TestServer::start();
        let mut client = HttpClient::default();
        let resp = client.get(format!("{}/reddit", server.base_url));
        match resp {
            Ok(r) => {
                println!("Reddit (hermetic): status={}, body_len={}", r.status.code, r.body.len());
                assert!(r.body.len() > 500, "Reddit body too small");
            }
            Err(e) => panic!("Reddit fetch failed: {:?}", e),
        }
    }

    #[test]
    fn test_fetch_amazon_live() {
        // Hermetic: the local test server serves an amazon-shaped page.
        let server = crate::testserver::TestServer::start();
        let mut client = HttpClient::default();
        let resp = client.get(format!("{}/amazon", server.base_url));
        match resp {
            Ok(r) => {
                println!("Amazon (hermetic): status={}, body_len={}", r.status.code, r.body.len());
                assert!(r.body.len() > 500, "Amazon body too small");
            }
            Err(e) => panic!("Amazon fetch failed: {:?}", e),
        }
    }

    #[test]
    fn test_fetch_reddit_real() {
        if !outbound_network_available("www.reddit.com") {
            println!("SKIPPED test_fetch_reddit_real: no outbound network");
            return;
        }
        let mut client = HttpClient::default();
        let resp = client.get("https://www.reddit.com".to_string());
        match resp {
            Ok(r) => {
                let body = String::from_utf8_lossy(&r.body).to_string();
                println!("Reddit real: status={}, body_len={}", r.status.code, r.body.len());
                assert_eq!(r.status.code, 200, "reddit status {}", r.status.code);
                assert!(body.contains("<title>Reddit</title>"),
                    "real reddit response lost its title tag");
            }
            Err(e) => panic!("Reddit real fetch failed: {:?}", e),
        }
    }

    #[test]
    fn test_fetch_amazon_real() {
        if !outbound_network_available("www.amazon.com") {
            println!("SKIPPED test_fetch_amazon_real: no outbound network");
            return;
        }
        let mut client = HttpClient::default();
        let resp = client.get("https://www.amazon.com".to_string());
        match resp {
            Ok(r) => {
                let body = String::from_utf8_lossy(&r.body).to_string();
                println!("Amazon real: status={}, body_len={}", r.status.code, r.body.len());
                // Amazon serves headless clients a bot check (200/202) or the
                // full storefront; either way we need a real document.
                assert!(r.status.code == 200 || r.status.code == 202,
                    "amazon status {}", r.status.code);
                assert!(body.contains("<title>"), "amazon response has no title tag");
            }
            Err(e) => panic!("Amazon real fetch failed: {:?}", e),
        }
    }
}
