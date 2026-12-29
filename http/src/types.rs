// HTTP request and response types for the stealth HTTP client

pub use crate::profiles::ProfileType;

/// HTTP error type
#[derive(Debug, Clone)]
pub enum HttpError {
    Network(String),
    Timeout(u64),
    RedirectLoop,
    ParseError(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Network(msg) => write!(f, "Network error: {}", msg),
            HttpError::Timeout(duration_ms) => write!(f, "Timeout after {}ms", duration_ms),
            HttpError::RedirectLoop => write!(f, "Too many redirects"),
            HttpError::ParseError(msg) => write!(f, "Parse error: {}", msg),
        }
    }
}

/// HTTP request headers
pub struct Headers {
    pub user_agent: String,
    pub accept: String,
    pub accept_language: String,
    pub accept_encoding: String,
    pub sec_ch_ua: String,
    pub sec_ch_ua_mobile: String,
    pub sec_ch_ua_platform: String,
    pub sec_fetch_dest: String,
    pub sec_fetch_mode: String,
    pub sec_fetch_site: String,
    pub sec_fetch_user: String,
    pub dnt: String,
    pub upgrade_insecure_requests: String,
    pub te: String,
    pub priority: String,
}

/// HTTP method enum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
}

impl Method {
    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            Method::Patch => "PATCH",
            Method::Head => "HEAD",
            Method::Options => "OPTIONS",
        }
    }
}

/// HTTP version
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http11,
    Http2,
}

impl HttpVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpVersion::Http11 => "HTTP/1.1",
            HttpVersion::Http2 => "HTTP/2",
        }
    }
}

/// An HTTP request
pub struct Request {
    pub method: Method,
    pub url: String,
    pub version: HttpVersion,
    pub headers: Headers,
    pub body: Vec<u8>,
    pub redirects: bool,
    pub follow_count: u32,
    pub max_redirects: u32,
    /// Extra headers appended verbatim to the request (e.g. Content-Type for
    /// form submits). send() adds these after the profile headers.
    pub extra_headers: Vec<(String, String)>,
}

impl Request {
    pub fn get(url: String) -> Request {
        Request {
            method: Method::Get,
            url,
            version: HttpVersion::Http11,
            headers: Headers::default(),
            body: Vec::new(),
            redirects: true,
            follow_count: 0,
            max_redirects: 10,
            extra_headers: Vec::new(),
        }
    }

    pub fn post(url: String) -> Request {
        Request {
            method: Method::Post,
            url,
            version: HttpVersion::Http11,
            headers: Headers::default(),
            body: Vec::new(),
            redirects: true,
            follow_count: 0,
            max_redirects: 10,
            extra_headers: Vec::new(),
        }
    }

    pub fn with_headers(mut self, headers: Headers) -> Request {
        self.headers = headers;
        self
    }

    pub fn with_body(mut self, body: Vec<u8>) -> Request {
        self.body = body;
        self
    }

    /// Append a header that send() will emit verbatim (e.g. Content-Type).
    pub fn with_extra_header(mut self, name: &str, value: &str) -> Request {
        self.extra_headers.push((name.to_string(), value.to_string()));
        self
    }
}

impl Default for Headers {
    fn default() -> Headers {
        Headers {
            user_agent: String::new(),
            accept: String::new(),
            accept_language: String::new(),
            accept_encoding: String::new(),
            sec_ch_ua: String::new(),
            sec_ch_ua_mobile: String::new(),
            sec_ch_ua_platform: String::new(),
            sec_fetch_dest: String::new(),
            sec_fetch_mode: String::new(),
            sec_fetch_site: String::new(),
            sec_fetch_user: String::new(),
            dnt: String::new(),
            upgrade_insecure_requests: String::new(),
            te: String::new(),
            priority: String::new(),
        }
    }
}

/// HTTP response status codes
pub struct Status {
    pub code: u16,
    pub reason: &'static str,
}

impl Status {
    pub const OK: Status = Status { code: 200, reason: "OK" };
    pub const MOVED_PERMANENTLY: Status = Status { code: 301, reason: "Moved Permanently" };
    pub const FOUND: Status = Status { code: 302, reason: "Found" };
    pub const NOT_MODIFIED: Status = Status { code: 304, reason: "Not Modified" };
    pub const BAD_REQUEST: Status = Status { code: 400, reason: "Bad Request" };
    pub const UNAUTHORIZED: Status = Status { code: 401, reason: "Unauthorized" };
    pub const FORBIDDEN: Status = Status { code: 403, reason: "Forbidden" };
    pub const NOT_FOUND: Status = Status { code: 404, reason: "Not Found" };
    pub const INTERNAL_SERVER_ERROR: Status = Status { code: 500, reason: "Internal Server Error" };
    pub const SERVICE_UNAVAILABLE: Status = Status { code: 503, reason: "Service Unavailable" };

    pub fn is_success(&self) -> bool {
        self.code >= 200 && self.code < 300
    }

    pub fn is_redirect(&self) -> bool {
        self.code == 301 || self.code == 302 || self.code == 303 || self.code == 307 || self.code == 308
    }
}

/// An HTTP response
pub struct Response {
    pub status: Status,
    pub version: HttpVersion,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub url: String,
    pub cookies: Vec<Cookie>,
}

/// A single cookie
#[derive(Debug, Clone)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub expires: Option<u64>,
    pub max_age: Option<i64>,
    pub max_age_created_at: Option<u64>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

impl Cookie {
    /// Parse a Set-Cookie header value.
    ///
    /// Cookie values may contain ';' (real servers send them). Segments after
    /// the first that are neither attributes nor known flags are treated as
    /// continuations of the cookie value rather than dropped.
    pub fn parse_set_cookie(value: &str) -> Option<Cookie> {
        let parts: Vec<&str> = value.split(';').collect();
        if parts.is_empty() {
            return None;
        }

        let name_value: Vec<&str> = parts[0].trim().splitn(2, '=').collect();
        let name = name_value[0].trim().to_string();
        // Bare flag cookie (e.g. "flag" with no =value) keeps an empty value.
        let cookie_value = if name_value.len() == 2 {
            name_value[1].trim().to_string()
        } else {
            String::new()
        };

        let mut cookie = Cookie {
            name,
            value: cookie_value,
            domain: String::new(),
            path: "/".to_string(),
            expires: None,
            max_age: None,
            max_age_created_at: None,
            secure: false,
            http_only: false,
            same_site: None,
        };

        const KNOWN_ATTRS: &[&str] = &[
            "domain", "path", "expires", "max-age", "secure", "httponly", "samesite",
        ];

        for part in parts.iter().skip(1) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_lowercase();
                let val = v.trim().to_string();
                match key.as_str() {
                    "domain" => cookie.domain = val,
                    "path" => cookie.path = val,
                    "expires" => cookie.expires = parse_expires(&val),
                    "max-age" => {
                        cookie.max_age = val.parse().ok();
                        cookie.max_age_created_at = Some(Cookie::now_secs());
                    }
                    "secure" => cookie.secure = true,
                    "httponly" => cookie.http_only = true,
                    "samesite" => cookie.same_site = Some(val),
                    _ => {}
                }
            } else {
                // No '=' — either a known flag or a value continuation.
                let key = trimmed.to_lowercase();
                if key == "secure" {
                    cookie.secure = true;
                } else if key == "httponly" {
                    cookie.http_only = true;
                } else if KNOWN_ATTRS.contains(&key.as_str()) {
                    // Known attribute with no value — ignore.
                } else {
                    // Value continuation: rejoin with ';'
                    cookie.value.push(';');
                    cookie.value.push_str(trimmed);
                }
            }
        }

        Some(cookie)
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Parse a Cookie header value into individual cookies
    pub fn parse_cookie_header(value: &str) -> Vec<Cookie> {
        let mut cookies = Vec::new();
        for pair in value.split(';') {
            let pair = pair.trim();
            if let Some((name, value)) = pair.split_once('=') {
                cookies.push(Cookie {
                    name: name.trim().to_string(),
                    value: value.trim().to_string(),
                    domain: String::new(),
                    path: "/".to_string(),
                    expires: None,
                    max_age: None,
                    max_age_created_at: None,
                    secure: false,
                    http_only: false,
                    same_site: None,
                });
            }
        }
        cookies
    }

    /// Format this cookie for a Cookie header
    pub fn to_cookie_header(&self) -> String {
        format!("{}={}", self.name, self.value)
    }

    /// Format multiple cookies for a Cookie header
    pub fn cookies_to_header(cookies: &[&Cookie]) -> String {
        let parts: Vec<String> = cookies
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        parts.join("; ")
    }
}

fn parse_expires(value: &str) -> Option<u64> {
    // Try parsing RFC 822 / RFC 2822 date format used in Set-Cookie headers
    // Formats: "Wed, 09 Jun 2021 10:18:14 GMT" or "Thursday, 09-Jun-21 10:18:14 GMT"
    let value = value.trim();
    if value.len() < 20 {
        return None;
    }

    // Check if the value ends with GMT
    if !value.ends_with("GMT") {
        return None;
    }

    // Remove the "GMT" suffix
    let date_str = &value[..value.len() - 3];
    let date_str = date_str.trim();

    // Try parsing: "Wed, 09 Jun 2021 10:18:14" (RFC 822 with day-of-week)
    if let Some(idx) = date_str.find(", ") {
        if let Some(ts) = parse_rfc822_with_dow(&date_str[idx + 2..]) {
            return Some(ts);
        }
    }

    // Try parsing: "09 Jun 2021 10:18:14" (RFC 822 without day-of-week)
    if let Some(ts) = parse_rfc822_no_dow(date_str) {
        return Some(ts);
    }

    None
}

/// Parse RFC 822 date without day-of-week prefix: "09 Jun 2021 10:18:14"
fn parse_rfc822_no_dow(s: &str) -> Option<u64> {
    let parts: Vec<&str> = s.splitn(4, ' ').collect();
    if parts.len() < 4 {
        return None;
    }

    let day = parts[0].parse::<u32>().ok()?;
    let month_str = parts[1];
    let year = parts[2].parse::<u32>().ok()?;
    let time_str = parts[3];

    let month = month_to_num(month_str)?;

    // Parse time: HH:MM:SS
    let time_parts: Vec<&str> = time_str.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour = time_parts[0].parse::<u32>().ok()?;
    let minute = time_parts[1].parse::<u32>().ok()?;
    let second = time_parts[2].trim().parse::<u32>().ok()?;

    // Build a UTC timestamp using a simplified calculation
    // Days since epoch (1970-01-01)
    let days = days_since_epoch(year, month, day);
    Some(days + (hour as u64) * 3600 + (minute as u64) * 60 + (second as u64))
}

/// Parse RFC 822 date with day-of-week prefix: "09 Jun 2021 10:18:14"
fn parse_rfc822_with_dow(s: &str) -> Option<u64> {
    parse_rfc822_no_dow(s)
}

/// Convert month abbreviation to number
fn month_to_num(s: &str) -> Option<u32> {
    match s {
        "Jan" | "January" => Some(1),
        "Feb" | "February" => Some(2),
        "Mar" | "March" => Some(3),
        "Apr" | "April" => Some(4),
        "May" => Some(5),
        "Jun" | "June" => Some(6),
        "Jul" | "July" => Some(7),
        "Aug" | "August" => Some(8),
        "Sep" | "September" => Some(9),
        "Oct" | "October" => Some(10),
        "Nov" | "November" => Some(11),
        "Dec" | "December" => Some(12),
        _ => None,
    }
}

/// Calculate days since Unix epoch (1970-01-01) for a given year/month/day
fn days_since_epoch(year: u32, month: u32, day: u32) -> u64 {
    // Validate inputs
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return 0;
    }

    // Handle pre-1970 dates
    if year < 1970 {
        // Count backwards from 1970-01-01
        let mut days = 0u64;
        for y in year..1970 {
            days += if is_leap_year(y) { 366 } else { 365 };
        }
        // Subtract days from Jan 1 of the target year to the given date
        let month_days = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let mut day_offset = 0u64;
        for m in 1..month {
            day_offset += month_days[m as usize] as u64;
            if m == 2 && is_leap_year(year) {
                day_offset += 1;
            }
        }
        day_offset += (day - 1) as u64;
        return days.saturating_sub(day_offset);
    }

    // Days from complete years
    let mut days = 0u64;
    for y in 1970..year {
        days += if is_leap_year(y) { 366 } else { 365 };
    }

    // Days from complete months in the current year
    let month_days = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..month {
        days += month_days[m as usize] as u64;
        if m == 2 && is_leap_year(year) {
            days += 1;
        }
    }

    // Add remaining days
    days + (day as u64 - 1)
}

/// Check if a year is a leap year
fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}
