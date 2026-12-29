// A minimal local HTTP/1.1 server for hermetic tests.
//
// Binds 127.0.0.1 on an ephemeral port and serves a fixed set of routes that
// mimic the httpbin.org / amazon / reddit endpoints the browser tests used to
// hit over the real internet. Tests that need network behavior run against
// this instead, so the suite passes with no DNS and no outbound connectivity.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// A running test server. Starts on `TestServer::start()`, shuts down on drop.
pub struct TestServer {
    /// Base URL to fetch from, e.g. "http://127.0.0.1:34567"
    pub base_url: String,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Bind an ephemeral port on 127.0.0.1 and start serving in a thread.
    pub fn start() -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let port = listener.local_addr().expect("test server local addr").port();
        listener
            .set_nonblocking(true)
            .expect("test server nonblocking");

        let running = Arc::new(AtomicBool::new(true));
        let flag = running.clone();
        let handle = std::thread::spawn(move || {
            while flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let _ = handle_connection(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        TestServer {
            base_url: format!("http://127.0.0.1:{}", port),
            running,
            handle: Some(handle),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Read one request from the connection, route it, write one response, close.
fn handle_connection(mut stream: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }

    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    // Request line: "METHOD /path?query HTTP/1.1"
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    let cookie_header = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();

    let (status, extra_headers, body_out) =
        route(&method, &path, &query, &cookie_header, &body);

    let mut response = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason_phrase(status),
        body_out.len()
    );
    for (name, value) in &extra_headers {
        response.push_str(&format!("{}: {}\r\n", name, value));
    }
    response.push_str("\r\n");

    stream.write_all(response.as_bytes())?;
    stream.write_all(body_out.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// Route a request to a (status, extra headers, body) triple.
fn route(
    method: &str,
    path: &str,
    query: &str,
    cookie_header: &str,
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    match (method, path) {
        ("GET", "/html") => (
            200,
            Vec::new(),
            html_page(
                "Herman Melville — Moby Dick",
                "<h1>Moby-Dick</h1><p>Called by a pursuant, I one day went on board the \
                 whale-ship...</p><p>The quick and furious employment of the whalemen \
                 was the theme on which old Tom began. He had been many years a \
                 whale hunter. In his youth he had a hand aboard of a Whale-ship \
                 one time double their required quantity of bread were served out. \
                 It was not a long voyage, something peculiarly disaffected to \
                 the whalemen at parting from home. It is the same in all hands. \
                 And as such, the following were the practical consequences with \
                 the whale-fishers generally, however new or old to them. </p>",
            ),
        ),
        ("GET", "/cookies") => {
            let received = if cookie_header.is_empty() {
                "none".to_string()
            } else {
                cookie_header.to_string()
            };
            (
                200,
                Vec::new(),
                html_page(
                    "Cookies",
                    &format!("<h1>Cookies</h1><p>received: {}</p>", received),
                ),
            )
        }
        ("GET", "/cookies/set") => {
            // httpbin-style: every query pair becomes a Set-Cookie header.
            let mut set_cookies = Vec::new();
            let mut names = Vec::new();
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((name, value)) = pair.split_once('=') {
                    set_cookies.push(format!("Set-Cookie: {}={}; Path=/", name, value));
                    names.push(format!("{}={}", name, value));
                }
            }
            let headers: Vec<(String, String)> = set_cookies
                .into_iter()
                .map(|h| {
                    let (name, value) = h.split_once(':').unwrap();
                    (name.to_string(), value.trim().to_string())
                })
                .collect();
            (
                200,
                headers,
                html_page(
                    "Cookies set",
                    &format!("<h1>Cookies set</h1><p>{}</p>", names.join(", ")),
                ),
            )
        }
        ("GET", "/get") => (
            200,
            Vec::new(),
            html_page(
                "GET args",
                &format!("<h1>Args</h1><p>args: {}</p>", if query.is_empty() { "none".to_string() } else { query.to_string() }),
            ),
        ),
        ("POST", "/post") => {
            let body_str = String::from_utf8_lossy(body);
            (
                200,
                Vec::new(),
                html_page(
                    "POST data",
                    &format!("<h1>Form data</h1><p>data: {}</p>", body_str),
                ),
            )
        }
        ("GET", "/form") => (
            200,
            Vec::new(),
            html_page(
                "Form",
                "<h1>Test form</h1>\
                 <form action=\"/post\" method=\"POST\">\
                 <input name=\"username\" value=\"testuser\" type=\"text\">\
                 <input name=\"password\" value=\"secret123\" type=\"password\">\
                 <input name=\"q\" value=\"hello world\" type=\"text\">\
                 <button type=\"submit\">Send</button></form>",
            ),
        ),
        ("GET", "/amazon") => (
            200,
            Vec::new(),
            big_page("Amazon.com: Online Shopping for Electronics, Computers, Books"),
        ),
        ("GET", "/reddit") => (
            200,
            Vec::new(),
            big_page("Reddit — Where the internet's community gathers"),
        ),
        _ => (
            404,
            Vec::new(),
            html_page("Not Found", "<h1>404 Not Found</h1>"),
        ),
    }
}

fn html_page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><title>{}</title></head><body>{}</body></html>",
        title, body
    )
}

/// A page comfortably over 1000 bytes, for the "real site" fetch tests.
fn big_page(title: &str) -> String {
    let filler = "The quick brown fox jumps over the lazy dog. Pack my box with five \
                  dozen liquor jugs. How vexingly quick daft zebras jump. Sphinx of \
                  black quartz, judge my vow. The five boxing wizards jump quickly. ";
    let mut body = String::new();
    for i in 0..30 {
        body.push_str(&format!("<p>Item {} of the feed: {}</p>", i, filler));
    }
    html_page(title, &body)
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_serves_routes() {
        let server = TestServer::start();
        let mut client = crate::client::HttpClient::default();

        let resp = client
            .get(format!("{}/html", server.base_url))
            .expect("GET /html");
        assert_eq!(resp.status.code, 200);
        let body = String::from_utf8_lossy(&resp.body).to_string();
        assert!(body.contains("Herman Melville"));

        let resp = client
            .get(format!("{}/cookies/set?session=abc123", server.base_url))
            .expect("GET /cookies/set");
        assert_eq!(resp.status.code, 200);
        assert!(
            resp.headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("set-cookie")
                    && value == "session=abc123; Path=/"),
            "Set-Cookie header missing: {:?}",
            resp.headers
        );

        let resp = client
            .post(
                format!("{}/post", server.base_url),
                b"username=testuser&password=newpass".to_vec(),
            )
            .expect("POST /post");
        assert_eq!(resp.status.code, 200);
        let body = String::from_utf8_lossy(&resp.body).to_string();
        assert!(body.contains("testuser"));
        assert!(body.contains("newpass"));

        let resp = client
            .get(format!("{}/nope", server.base_url))
            .expect("GET /nope");
        assert_eq!(resp.status.code, 404);
    }
}