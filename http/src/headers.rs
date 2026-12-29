// HTTP header generation — produce browser-consistent headers
// These must match what the fingerprint profile sends

pub use crate::types::Headers;
use crate::types::ProfileType;

/// Generate headers that match a fingerprint profile
pub fn generate_headers(profile_type: ProfileType) -> Headers {
    match profile_type {
        ProfileType::Chrome120Linux | ProfileType::Chrome121Linux => chrome_120_headers(),
        ProfileType::Firefox121Linux | ProfileType::Firefox122Linux => firefox_121_headers(),
    }
}

fn chrome_120_headers() -> Headers {
    Headers {
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string(),
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8".to_string(),
        accept_language: "en-US,en;q=0.9".to_string(),
        accept_encoding: "gzip, deflate, br".to_string(),
        sec_ch_ua: "\"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\", \"Not(A:Brand\";v=\"99\"".to_string(),
        sec_ch_ua_mobile: "?0".to_string(),
        sec_ch_ua_platform: "\"Linux\"".to_string(),
        sec_fetch_dest: "document".to_string(),
        sec_fetch_mode: "navigate".to_string(),
        sec_fetch_site: "same-origin".to_string(),
        sec_fetch_user: "?1".to_string(),
        dnt: "1".to_string(),
        upgrade_insecure_requests: "1".to_string(),
        te: "trailers".to_string(),
        priority: "u=0, i".to_string(),
    }
}

fn firefox_121_headers() -> Headers {
    Headers {
        user_agent: "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0".to_string(),
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8".to_string(),
        accept_language: "en-US,en;q=0.5".to_string(),
        accept_encoding: "gzip, deflate, br".to_string(),
        sec_ch_ua: "\"Firefox\";v=\"121\", \"Chromium\";v=\"121\", \"Not_A Brand\";v=\"24\"".to_string(),
        sec_ch_ua_mobile: "?0".to_string(),
        sec_ch_ua_platform: "\"Linux\"".to_string(),
        sec_fetch_dest: "document".to_string(),
        sec_fetch_mode: "navigate".to_string(),
        sec_fetch_site: "same-origin".to_string(),
        sec_fetch_user: "?1".to_string(),
        dnt: "1".to_string(),
        upgrade_insecure_requests: "1".to_string(),
        te: "trailers".to_string(),
        priority: "u=0, i".to_string(),
    }
}

// Header name constants
pub const HEADER_USER_AGENT: &str = "User-Agent";
pub const HEADER_ACCEPT: &str = "Accept";
pub const HEADER_ACCEPT_LANGUAGE: &str = "Accept-Language";
pub const HEADER_ACCEPT_ENCODING: &str = "Accept-Encoding";
pub const HEADER_SEC_CH_UA: &str = "Sec-Ch-Ua";
pub const HEADER_SEC_CH_UA_MOBILE: &str = "Sec-Ch-Ua-Mobile";
pub const HEADER_SEC_CH_UA_PLATFORM: &str = "Sec-Ch-Ua-Platform";
pub const HEADER_SEC_FETCH_DEST: &str = "Sec-Fetch-Dest";
pub const HEADER_SEC_FETCH_MODE: &str = "Sec-Fetch-Mode";
pub const HEADER_SEC_FETCH_SITE: &str = "Sec-Fetch-Site";
pub const HEADER_SEC_FETCH_USER: &str = "Sec-Fetch-User";
pub const HEADER_DNT: &str = "DNT";
pub const HEADER_UPGRADE_INSECURE_REQUESTS: &str = "Upgrade-Insecure-Requests";
pub const HEADER_TE: &str = "TE";
pub const HEADER_PRIORITY: &str = "Priority";
pub const HEADER_CONNECTION: &str = "Connection";
pub const HEADER_HOST: &str = "Host";
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
pub const HEADER_CONTENT_LENGTH: &str = "Content-Length";
pub const HEADER_COOKIE: &str = "Cookie";
pub const HEADER_REFERER: &str = "Referer";
pub const HEADER_ORIGIN: &str = "Origin";

// Convert Headers to a list of (name, value) pairs
pub fn headers_to_list(headers: &Headers) -> Vec<(String, String)> {
    let mut result = Vec::new();
    result.push((HEADER_USER_AGENT.to_string(), headers.user_agent.clone()));
    result.push((HEADER_ACCEPT.to_string(), headers.accept.clone()));
    result.push((HEADER_ACCEPT_LANGUAGE.to_string(), headers.accept_language.clone()));
    result.push((HEADER_ACCEPT_ENCODING.to_string(), headers.accept_encoding.clone()));
    result.push((HEADER_SEC_CH_UA.to_string(), headers.sec_ch_ua.clone()));
    result.push((HEADER_SEC_CH_UA_MOBILE.to_string(), headers.sec_ch_ua_mobile.clone()));
    result.push((HEADER_SEC_CH_UA_PLATFORM.to_string(), headers.sec_ch_ua_platform.clone()));
    result.push((HEADER_SEC_FETCH_DEST.to_string(), headers.sec_fetch_dest.clone()));
    result.push((HEADER_SEC_FETCH_MODE.to_string(), headers.sec_fetch_mode.clone()));
    result.push((HEADER_SEC_FETCH_SITE.to_string(), headers.sec_fetch_site.clone()));
    result.push((HEADER_SEC_FETCH_USER.to_string(), headers.sec_fetch_user.clone()));
    result.push((HEADER_DNT.to_string(), headers.dnt.clone()));
    result.push((HEADER_UPGRADE_INSECURE_REQUESTS.to_string(), headers.upgrade_insecure_requests.clone()));
    result.push((HEADER_TE.to_string(), headers.te.clone()));
    result.push((HEADER_PRIORITY.to_string(), headers.priority.clone()));
    result
}
