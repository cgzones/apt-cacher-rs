//! Response header completeness and connection semantics: `Via`, `Age`, `Server`, `Content-Type`, keep-alive.

use std::io::Read as _;
use std::net::TcpStream;
use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

// ---------------------------------------------------------------------------
// Response headers
// ---------------------------------------------------------------------------

/// Assert `value` is an IMF-fixdate (RFC 9110 section 5.6.7), the only form
/// a `Date:` may be sent in: `Sun, 06 Nov 1994 08:49:37 GMT`. No date crate
/// is a dev-dependency (`httpdate` is only transitive), so check the shape.
pub(crate) fn assert_http_date(value: &str, what: &str) {
    const DAYS: [&str; 7] = ["Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let fields: Vec<&str> = value.split(' ').collect();
    let well_formed = fields.len() == 6
        && DAYS.contains(&fields[0])
        && fields[1].len() == 2
        && all_digits(fields[1])
        && MONTHS.contains(&fields[2])
        && fields[3].len() == 4
        && all_digits(fields[3])
        && fields[4].len() == 8
        && fields[4]
            .split(':')
            .filter(|part| part.len() == 2 && all_digits(part))
            .count()
            == 3
        && fields[5] == "GMT";
    assert!(well_formed, "{what}: not an IMF-fixdate: {value:?}");
}

/// A `quick_response` rejection (PUT -> 405) carries the full error-response
/// header set: `Server`, a plain-text content type and a non-empty body.
#[test]
fn error_response_headers() {
    let server = TestServer::start();
    let resp = client()
        .put(server.url("/"))
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 405);
    assert_eq!(header_of(&resp, "server"), "apt-cacher-rs");
    assert_eq!(
        header_of(&resp, "content-type"),
        "text/plain; charset=utf-8"
    );
    let message = "Method not supported";
    assert_eq!(
        header_of(&resp, "content-length"),
        message.len().to_string()
    );
    assert_eq!(resp.text().expect("error body"), message);
}

#[test]
fn cached_file_response_headers() {
    let server = TestServer::start();
    let content = b"fake deb content for header test!!";
    server.seed_cache("deb.debian.invalid/debian/header_1.0_amd64.deb", content);
    let resp =
        server.get("http://deb.debian.invalid/debian/pool/main/h/headerpkg/header_1.0_amd64.deb");
    assert_eq!(resp.status(), 200);

    assert_eq!(header_of(&resp, "via"), "1.1 apt-cacher-rs");
    assert_eq!(
        header_of(&resp, "content-length"),
        content.len().to_string()
    );
    assert_eq!(header_of(&resp, "accept-ranges"), "bytes");
    // A cache hit answers on the origin's behalf: no `Server`, but a `Date`
    // (RFC 9110 section 6.6.1) in the one form the field allows.
    assert!(
        resp.headers().get("server").is_none(),
        "a cache-hit 200 must not carry Server, got {:?}",
        resp.headers().get("server")
    );
    assert_http_date(header_of(&resp, "date"), "cache-hit 200 Date");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], content);
}

// ---------------------------------------------------------------------------
// Category 3 — Response header completeness
// ---------------------------------------------------------------------------
pub(crate) const HDR_DEB_CACHE: &str = "deb.debian.invalid/debian/hdrdeb_1.0_amd64.deb";

pub(crate) const HDR_DEB_URL: &str =
    "http://deb.debian.invalid/debian/pool/main/h/hdrdeb/hdrdeb_1.0_amd64.deb";

#[test]
fn cached_file_has_last_modified_header() {
    let server = TestServer::start();
    server.seed_cache(HDR_DEB_CACHE, b"fake deb");
    let resp = server.get(HDR_DEB_URL);
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("last-modified").is_some(),
        "missing Last-Modified header"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"fake deb");
}

#[test]
fn cached_file_has_content_type_header() {
    let server = TestServer::start();
    server.seed_cache(HDR_DEB_CACHE, b"fake deb");
    let resp = server.get(HDR_DEB_URL);
    assert_eq!(resp.status(), 200);
    assert_eq!(
        header_of(&resp, "content-type"),
        "application/vnd.debian.binary-package"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"fake deb");
}

#[test]
fn responses_have_connection_keep_alive() {
    let server = TestServer::start();

    // Error response
    let resp = client()
        .put(server.url("/"))
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 405);
    // Every backend closes after a refusal other than the pdiff 410
    // (`RejectReason::closes_connection`).
    assert_eq!(header_of(&resp, "connection"), "close");

    // Cached file response
    server.seed_cache(HDR_DEB_CACHE, b"fake deb");
    let resp = server.get(HDR_DEB_URL);
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "connection"), "keep-alive");
}

// ---------------------------------------------------------------------------
// Cached volatile file content types
// ---------------------------------------------------------------------------

#[test]
fn release_file_cache_hit_headers() {
    // Volatile files like Release are served from cache with minimal headers.
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_Release",
        b"release content",
    );
    let resp = server.get("http://deb.debian.invalid/debian/dists/bookworm/Release");
    assert_eq!(resp.status(), 200);
    // Verify Accept-Ranges is present on volatile cache hits too.
    assert_eq!(header_of(&resp, "accept-ranges"), "bytes");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"release content");
}

// ---------------------------------------------------------------------------
// Multiple requests on same connection (connection reuse)
// ---------------------------------------------------------------------------

/// Three web-interface requests pipelined on one raw socket -- two pages and
/// a rejected method -- are all answered on that socket, in order. (A pooled
/// `reqwest` client reconnects silently, so it cannot prove reuse.)
#[test]
fn multiple_requests_reuse_connection() {
    let server = TestServer::start();
    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&["GET / HTTP/1.1", "GET /logs HTTP/1.1", "PUT / HTTP/1.1"]),
        ReadMode::Drain,
    ));
    assert_eq!(
        responses.len(),
        3,
        "expected three responses on the one connection; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert_eq!(responses[0].status, 200);
    assert!(
        String::from_utf8_lossy(&responses[0].body).contains("Daemon Status"),
        "first response is the dashboard"
    );
    assert_eq!(responses[0].header("connection"), Some("keep-alive"));
    assert_eq!(responses[1].status, 200);
    assert!(
        String::from_utf8_lossy(&responses[1].body).contains("Log Entries"),
        "second response is the logs page"
    );
    assert_eq!(responses[1].header("connection"), Some("keep-alive"));
    assert_eq!(responses[2].status, 405);
    assert_eq!(responses[2].body, b"Method not supported");
}

// ---------------------------------------------------------------------------
// Cached file Age header
// ---------------------------------------------------------------------------

#[test]
fn cached_volatile_has_age_header() {
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_Release",
        b"volatile with age",
    );
    let resp = server.get("http://deb.debian.invalid/debian/dists/bookworm/Release");
    assert_eq!(resp.status(), 200);
    // Fresh volatile files should have an Age header indicating cache age.
    assert!(
        resp.headers().get("age").is_some(),
        "cached volatile response should have Age header"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"volatile with age");
}

// ---------------------------------------------------------------------------
// Content-Type for known file extensions
// ---------------------------------------------------------------------------

#[test]
fn packages_gz_has_correct_content_type() {
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Packages.gz",
        b"fake gz",
    );
    let resp =
        server.get("http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Packages.gz");
    assert_eq!(resp.status(), 200);
    // Verify the content-length matches the seeded content.
    assert_eq!(header_of(&resp, "content-length"), "7");
    assert_eq!(header_of(&resp, "content-type"), "application/gzip");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"fake gz");
}

// ---------------------------------------------------------------------------
// Cached file Last-Modified header is well-formed HTTP date
// ---------------------------------------------------------------------------

#[test]
fn cached_file_last_modified_is_http_date() {
    let server = TestServer::start();
    server.seed_cache(
        "deb.debian.invalid/debian/lm_1.0_amd64.deb",
        b"test content",
    );
    let resp = server.get("http://deb.debian.invalid/debian/pool/main/l/lmpkg/lm_1.0_amd64.deb");
    assert_eq!(resp.status(), 200);
    let lm = header_of(&resp, "last-modified");
    // HTTP date format: "Thu, 01 Jan 1970 00:00:00 GMT"
    assert!(
        lm.ends_with(" GMT"),
        "Last-Modified should end with GMT: {lm}"
    );
    assert!(lm.contains(','), "Last-Modified should contain comma: {lm}");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"test content");
}

// ---------------------------------------------------------------------------
// Volatile cached files have Last-Modified and Content-Length headers
// ---------------------------------------------------------------------------

#[test]
fn volatile_cached_file_has_last_modified() {
    let server = TestServer::start();
    let content = b"volatile content for header check";
    server.seed_fresh_volatile("deb.debian.invalid/debian/dists/bookworm_Release", content);
    let resp = server.get("http://deb.debian.invalid/debian/dists/bookworm/Release");
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("last-modified").is_some(),
        "volatile cache hit should have Last-Modified header"
    );
    assert_eq!(
        header_of(&resp, "content-length"),
        content.len().to_string()
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], content);
}

// ---------------------------------------------------------------------------
// Volatile cached file has Via header
// ---------------------------------------------------------------------------

#[test]
fn volatile_cached_file_has_via_header() {
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_Release",
        b"content",
    );
    let resp = server.get("http://deb.debian.invalid/debian/dists/bookworm/Release");
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "via"), "1.1 apt-cacher-rs");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"content");
}

// ---------------------------------------------------------------------------
// If-Modified-Since on volatile file returns Age header on 200
// ---------------------------------------------------------------------------

#[test]
fn volatile_200_with_old_ims_has_age_header() {
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_Release",
        b"some content",
    );
    let resp = get_with_header(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/Release",
        "If-Modified-Since",
        "Thu, 01 Jan 1970 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("age").is_some(),
        "200 response with old IMS should have Age header"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"some content");
}

// ---------------------------------------------------------------------------
// Cached permanent file DOES carry an Age header (current behavior).
// ---------------------------------------------------------------------------

#[test]
fn permanent_cached_file_has_age_header() {
    let server = TestServer::start();
    server.seed_cache(
        "deb.debian.invalid/debian/aged_1.0_amd64.deb",
        b"permanent deb content",
    );
    let resp = server.get("http://deb.debian.invalid/debian/pool/main/a/aged/aged_1.0_amd64.deb");
    assert_eq!(resp.status(), 200);
    // All cached files (including permanent pool debs) include an Age header.
    let age_val: u64 = header_of(&resp, "age")
        .parse()
        .expect("failed to parse Age");
    // File was just created, so age should be very small.
    assert!(
        age_val < 60,
        "Age should be small for freshly seeded file: {age_val}"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"permanent deb content");
}

// ---------------------------------------------------------------------------
// HTTP/1.0 proxy request
// ---------------------------------------------------------------------------

#[test]
fn http10_proxy_request_returns_200() {
    let server = TestServer::start();
    server.seed_cache(
        "deb.debian.invalid/debian/http10_1.0_amd64.deb",
        b"http10 content",
    );
    let raw = raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian/pool/main/h/http10/http10_1.0_amd64.deb HTTP/1.0",
        ]),
        ReadMode::Drain,
    );
    // The status line echoes the request's protocol version, and an
    // HTTP/1.0 exchange defaults to close.
    assert!(
        raw.starts_with(b"HTTP/1.0 200 "),
        "status line should echo HTTP/1.0: {:?}",
        String::from_utf8_lossy(&raw[..raw.len().min(64)])
    );
    let resp = parse_http_response(&raw);
    assert_eq!(resp.status, 200);
    // The sendfile renderer derives `Connection:` from the protocol default;
    // `ResponseHead::into_hyper` always writes `keep-alive` and leaves the
    // actual close to hyper (the socket did close: the drain read ended).
    #[cfg(feature = "sendfile")]
    assert_eq!(resp.header("connection"), Some("close"));
    #[cfg(not(feature = "sendfile"))]
    assert_eq!(resp.header("connection"), Some("keep-alive"));
    assert_eq!(resp.body, b"http10 content");
}

// ---------------------------------------------------------------------------
// Keep-alive on proxy cache-hit responses
// ---------------------------------------------------------------------------

#[test]
fn multiple_proxy_requests_reuse_connection() {
    let server = TestServer::start();
    server.seed_cache(
        "deb.debian.invalid/debian/reuse1_1.0_amd64.deb",
        b"reuse1 content",
    );
    server.seed_cache(
        "deb.debian.invalid/debian/reuse2_1.0_amd64.deb",
        b"reuse2 content",
    );
    // Two cache hits pipelined on one raw socket: both answered on that
    // socket, the first with keep-alive. (A pooled `reqwest` client
    // reconnects silently, so it cannot prove reuse.)
    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian/pool/main/r/reuse1/reuse1_1.0_amd64.deb HTTP/1.1",
            "GET http://deb.debian.invalid/debian/pool/main/r/reuse2/reuse2_1.0_amd64.deb HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    assert_eq!(
        responses.len(),
        2,
        "expected both cache hits on the one connection; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert_eq!(responses[0].status, 200);
    assert_eq!(responses[0].header("connection"), Some("keep-alive"));
    assert_eq!(responses[0].body, b"reuse1 content");
    assert_eq!(responses[1].status, 200);
    assert_eq!(responses[1].body, b"reuse2 content");
}

// ---------------------------------------------------------------------------
// If-Modified-Since on 304 has correct headers
// ---------------------------------------------------------------------------

#[test]
fn not_modified_304_has_the_proxy_response_headers() {
    let server = TestServer::start();
    server.seed_fresh_volatile(
        "deb.debian.invalid/debian/dists/bookworm_Release",
        b"some content",
    );
    let resp = get_with_header(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/Release",
        "If-Modified-Since",
        "Sun, 01 Jan 2090 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 304);
    assert!(
        resp.headers().get("age").is_some(),
        "304 response should have Age header"
    );
    assert_eq!(header_of(&resp, "via"), "1.1 apt-cacher-rs");
    assert_eq!(header_of(&resp, "connection"), "keep-alive");
    // `ResponseHead::not_modified` is the one way to build a 304 on either
    // backend: no entity framing, no range advertisement, no `Server` (it
    // answers on the origin's behalf), but a well-formed `Date`.
    for absent in ["content-length", "accept-ranges", "server"] {
        assert!(
            resp.headers().get(absent).is_none(),
            "a 304 must not carry {absent}, got {:?}",
            resp.headers().get(absent)
        );
    }
    assert_http_date(header_of(&resp, "date"), "304 Date");
    assert!(resp.bytes().expect("body").is_empty());
}

// ---------------------------------------------------------------------------
// Inbound idle / header timeout
// ---------------------------------------------------------------------------

#[test]
fn idle_connection_closed_after_timeout() {
    // With a 1-second idle timeout, a connection that sends nothing must be
    // closed by the server well before our 5-second client-side read timeout.
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['deb.debian.invalid']\nclient_idle_timeout = 1\nhttp_timeout = 1",
    );
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set_read_timeout");

    let mut buf = [0u8; 16];
    let n = stream
        .read(&mut buf)
        .expect("read should return EOF, not time out -- server must close the idle connection");
    assert_eq!(n, 0, "server must close the idle connection at the timeout");
}

// ---------------------------------------------------------------------------
// Via header on every proxy-generated response class (RFC 9110 section 7.6.3)
// ---------------------------------------------------------------------------

/// Every proxy-generated response must carry `Via: 1.1 apt-cacher-rs`:
/// cache-hit 200, 416, 304, `quick_response` rejects (405/403) and the
/// upstream-error 502.
#[test]
fn via_header_on_proxy_generated_responses() {
    const EXPECTED_VIA: &str = "1.1 apt-cacher-rs";

    fn assert_via(resp: &reqwest::blocking::Response, class: &str) {
        assert_eq!(
            header_of(resp, "via"),
            EXPECTED_VIA,
            "unexpected Via value on {class} response"
        );
    }

    // Dead upstream: accepts each connection and immediately closes it, so
    // every upstream fetch fails. Cache hits never contact it.
    let upstream = MockUpstream::serve(|_, _| Reply::Close);
    let server = TestServer::for_mock("");
    let proxy = proxy_client(&server);

    // 1. Cache-hit 200 on a seeded permanent .deb.
    let deb_content = b"via test deb content";
    server.seed_cache(
        &upstream.cache_rel("debian/viadeb_1.0_amd64.deb"),
        deb_content,
    );
    let deb_url = upstream.url("/debian/pool/main/v/viadeb/viadeb_1.0_amd64.deb");
    let resp = proxy.get(&deb_url).send().expect("cache-hit request");
    assert_eq!(resp.status(), 200);
    assert_via(&resp, "cache-hit 200");
    assert_eq!(&resp.bytes().expect("body")[..], deb_content);

    // 2. 416 Range Not Satisfiable on the same cached file.
    let resp = get_with_header(&server, &deb_url, "Range", "bytes=100-200");
    assert_eq!(resp.status(), 416);
    assert_via(&resp, "416");

    // 3. 304 Not Modified: fresh cached volatile file + future If-Modified-Since.
    let release_rel = upstream.cache_rel("debian/dists/bookworm_Release");
    server.seed_fresh_volatile(&release_rel, b"via volatile content");
    let release_url = upstream.url("/debian/dists/bookworm/Release");
    let resp = get_with_header(
        &server,
        &release_url,
        "If-Modified-Since",
        "Sun, 01 Jan 2090 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 304);
    assert_via(&resp, "304");

    // 4. quick_response rejects: HEAD on the web interface (405) and a GET
    //    for a mirror host outside allowed_mirrors (403).
    let resp = client().head(server.url("/")).send().expect("405 request");
    assert_eq!(resp.status(), 405);
    assert_via(&resp, "405 method-not-allowed");

    let resp = proxy
        .get("http://deb.debian.invalid/debian/dists/bookworm/Release")
        .send()
        .expect("403 request");
    assert_eq!(resp.status(), 403);
    assert_via(&resp, "403 disallowed-mirror");

    // 5. 502 Bad Gateway: uncached resource whose upstream closes immediately.
    let resp = proxy
        .get(upstream.url("/debian/pool/main/o/other/other_1.0_amd64.deb"))
        .send()
        .expect("502 request");
    assert_eq!(resp.status(), 502);
    assert_via(&resp, "502 upstream-error");
    assert_eq!(resp.text().expect("body"), "Upstream Error");
}

// ---------------------------------------------------------------------------
// Upstream request headers
// ---------------------------------------------------------------------------

/// The `Host` of the single request the mock received.
fn upstream_host_header(upstream: &MockUpstream) -> String {
    upstream
        .only_request()
        .header("host")
        .expect("upstream request carries a Host header")
        .to_owned()
}

/// The `Host:` sent upstream is rebuilt from the request-target authority
/// the ACL and cache key were derived from -- never the client's own header,
/// which could select a different vhost on the same server and poison the
/// cache entry of the allow-listed host.
#[test]
fn upstream_host_header_comes_from_request_target_not_client_header() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"deb body"));
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/h/hello/hello_1.0_amd64.deb");
    let payload =
        format!("GET {url} HTTP/1.1\r\nHost: other-vhost.example\r\nConnection: close\r\n\r\n");
    let response = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    assert_eq!(status_of(&response), 200);

    assert_eq!(
        upstream_host_header(&upstream),
        format!("127.0.0.1:{}", upstream.port())
    );
}

/// Same rule on the uncached passthrough path.
#[test]
fn passthrough_host_header_comes_from_request_target_not_client_header() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"readme"));
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README.txt");
    let payload =
        format!("GET {url} HTTP/1.1\r\nHost: other-vhost.example\r\nConnection: close\r\n\r\n");
    let response = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    assert_eq!(status_of(&response), 200);

    assert_eq!(
        upstream_host_header(&upstream),
        format!("127.0.0.1:{}", upstream.port())
    );
}

/// The uncached passthrough builds its upstream request from scratch, like
/// the cache fetch: none of the client's own headers reach the mirror.
/// Forwarding them leaked proxy credentials (`Proxy-Authorization`),
/// forwarded hop-by-hop fields (`Connection` and the fields it nominates),
/// and sent a client `Content-Length` with the stripped (empty) body, which
/// desynchronises the pooled upstream connection for the next request.
#[test]
fn passthrough_forwards_no_client_headers_upstream() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"readme"));
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README.txt");
    let payload = format!(
        "GET {url} HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Proxy-Authorization: Basic c2VjcmV0OnNlY3JldA==\r\n\
         Authorization: Bearer client-token\r\n\
         Cookie: session=client\r\n\
         X-Hop: nominated\r\n\
         X-Custom: client-value\r\n\
         Connection: close, X-Hop\r\n\
         Content-Length: 5\r\n\
         \r\n\
         hello"
    );
    let response = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    assert_eq!(status_of(&response), 200);

    let request = upstream.only_request();
    for leaked in [
        "proxy-authorization",
        "authorization",
        "cookie",
        "x-hop",
        "x-custom",
        "content-length",
    ] {
        assert!(
            request.header(leaked).is_none(),
            "client header `{leaked}` was forwarded upstream: {request:?}"
        );
    }
    let user_agent = request.header("user-agent");
    assert!(
        user_agent.is_some_and(|ua| ua.starts_with("apt-cacher-rs")),
        "upstream User-Agent is the proxy's own: {request:?}"
    );
}
