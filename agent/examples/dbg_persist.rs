// Debug: what does the second fetch actually return?
use agent::browser::Browser;
use http::testserver::TestServer;

fn main() {
    let server = TestServer::start();
    let mut browser = Browser::new();

    let r1 = browser.fetch(format!("{}/cookies/set?session=abc123", server.base_url));
    println!("fetch1 ok={}", r1.is_ok());
    if let Ok(p) = &r1 {
        println!("fetch1 status={} html={:?}", p.status, &p.html[..p.html.len().min(200)]);
    }
    let cookies = browser.cookie_jar.get_cookies_for_domain("127.0.0.1");
    println!("browser jar: {} cookies: {:?}", cookies.len(), cookies.iter().map(|c| (&c.name, &c.value)).collect::<Vec<_>>());
    let header = browser.client.cookie_jar.get_cookie_header("127.0.0.1");
    println!("client jar header: {:?}", header);

    let r2 = browser.fetch(format!("{}/cookies", server.base_url));
    match &r2 {
        Ok(p) => {
            println!("fetch2 status={} html_len={} text_len={}", p.status, p.html.len(), p.text.len());
            println!("fetch2 html={:?}", &p.html[..p.html.len().min(300)]);
            println!("fetch2 text={:?}", &p.text[..p.text.len().min(200)]);
        }
        Err(e) => println!("fetch2 err: {:?}", e),
    }

    // raw request via a bare HttpClient to see what the server echoes
    let mut raw = http::client::HttpClient::default();
    let resp = raw.get(format!("{}/cookies", server.base_url)).unwrap();
    println!("raw status={} headers={:?} body={:?}", resp.status.code, resp.headers, String::from_utf8_lossy(&resp.body));
}