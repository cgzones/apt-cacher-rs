//! Request-line and URL surface: methods, schemes, encodings, host headers and the error bodies they produce.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

// ---------------------------------------------------------------------------
// HTTP methods
// ---------------------------------------------------------------------------

/// A request head far past what either backend buffers is refused with 431
/// (RFC 6585 section 5): both backends stop at 8 KiB, and hyper's read
/// buffer is capped at `buffer_size` plus 16 KiB (48 KiB at the default).
/// The ~200 KiB head stays below hyper's ~400 KiB default, which served it
/// before either cap.
#[test]
fn oversized_request_head_is_refused() {
    let server = TestServer::start();
    let pad = "a".repeat(1000);
    // 50 long lines, not 200 short ones: hyper also refuses a head with more
    // than 100 header fields, which would pass this test without the cap.
    let long_pad = "a".repeat(4000);
    let pad_lines = format!("X-Pad: {long_pad}\r\n").repeat(50);
    let head = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{pad_lines}\r\n");

    let status = status_of(&raw_exchange(
        server.port,
        head.as_bytes(),
        ReadMode::Single,
    ));
    assert_eq!(
        status,
        431,
        "a {} byte request head must be refused",
        head.len()
    );

    // A head within both caps is still served.
    let small = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}\r\n\r\n");
    assert_eq!(
        status_of(&raw_exchange(
            server.port,
            small.as_bytes(),
            ReadMode::Single
        )),
        200
    );
}

/// The sendfile backend's 8 KiB request-head cap is exact: a head of 8192
/// bytes is served and one of 8193 refused, though its terminator arrives in
/// the same read as the overflow (the cap used to be checked only after a
/// read that found no terminator). Empty lines before the request line do
/// not count against it.
#[cfg(feature = "sendfile")]
#[test]
fn sendfile_request_head_cap_is_exact() {
    const CAP: usize = 8192;
    let server = TestServer::start();
    let head = |len: usize| {
        let preamble = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: \r\n\r\n".len();
        let head = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(len - preamble)
        );
        assert_eq!(head.len(), len);
        head
    };
    for (len, status) in [(CAP, 200), (CAP + 1, 431)] {
        for leading in ["", "\r\n\r\n"] {
            let request = format!("{leading}{}", head(len));
            assert_eq!(
                status_of(&raw_exchange(
                    server.port,
                    request.as_bytes(),
                    ReadMode::Single
                )),
                status,
                "a {len} byte head after {} leading bytes",
                leading.len()
            );
        }
    }
}

/// hyper's request-head cap matches the sendfile backend's: a head of 8192
/// bytes is served and one of 8193 refused with 431, though both fit hyper's
/// read buffer, and the refusal is logged as a gated client refusal, not a
/// daemon error. Unlike sendfile, hyper counts empty lines before the
/// request line against the cap.
#[cfg(not(feature = "sendfile"))]
#[test]
fn hyper_request_head_cap_matches_sendfile() {
    const CAP: usize = 8192;
    let server = TestServer::start();
    let preamble = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: \r\n\r\n".len();
    for (leading, len, status) in [
        ("", CAP, 200),
        ("", CAP + 1, 431),
        ("\r\n", CAP - 2, 200),
        ("\r\n", CAP - 1, 431),
    ] {
        let head = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(len - preamble)
        );
        assert_eq!(head.len(), len);
        let request = format!("{leading}{head}");
        assert_eq!(
            status_of(&raw_exchange(
                server.port,
                request.as_bytes(),
                ReadMode::Single
            )),
            status,
            "a {len} byte head after {} leading bytes",
            leading.len()
        );
    }
    server.expect_log_count(
        "returning 431 and closing the connection",
        2,
        Duration::from_secs(5),
    );
    let lines = server.log_snapshot();
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("Failed to serve connection")),
        "a refused head is no connection error: {lines:?}"
    );
    // Gated: the first refusal warns, the next is INFO.
    let refusals: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("returning 431 and closing the connection"))
        .collect();
    assert!(
        refusals[0].contains(" WARN ") && refusals[1].contains(" INFO "),
        "{refusals:?}"
    );
    // Counted like any answered request, as the client 4xx it is.
    assert_eq!(metric_cell(&dashboard(&server), "Client 4xx"), "2");
}

/// Every method HTTP defines other than GET (and CONNECT, see `connect.rs`)
/// is refused with 405 and the same body (a HEAD response carries no body of
/// its own).
#[test]
fn non_get_methods_return_405() {
    let server = TestServer::start();
    let client = client();
    assert_eq!(
        client.head(server.url("/")).send().expect("HEAD").status(),
        405
    );
    for (method, resp) in [
        ("PUT", client.put(server.url("/")).send()),
        ("POST", client.post(server.url("/")).send()),
        ("DELETE", client.delete(server.url("/")).send()),
        ("PATCH", client.patch(server.url("/")).send()),
    ] {
        let resp = resp.expect("request failed");
        assert_eq!(resp.status(), 405, "{method}");
        assert_eq!(
            resp.text().expect("failed to read body"),
            "Method not supported",
            "{method}"
        );
    }
}

/// A method the proxy does not recognize is refused with 501 (RFC 9110
/// section 15.6.2), not the 405 reserved for a known method the target does
/// not support. Methods are case-sensitive, so a lowercase `get` is one.
#[test]
fn unknown_methods_return_501() {
    let server = TestServer::start();
    for method in ["BREW", "PROPFIND", "get"] {
        let raw = raw_exchange(
            server.port,
            format!("{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
            ReadMode::Drain,
        );
        assert_eq!(status_of(&raw), 501, "{method}");
        let resp = String::from_utf8_lossy(&raw);
        assert!(
            resp.ends_with("\r\n\r\nMethod not implemented"),
            "{method}: {resp}"
        );
    }
}

/// The method preflight runs before any lookup: a HEAD for a cached pool
/// package is a 405 carrying the RFC 9110 mandatory `Allow: GET`, and the
/// cached body is never touched. The sendfile backend closes after every
/// rejection; hyper's `quick_response` keeps the connection alive.
#[test]
fn head_on_a_cached_pool_url_is_405_with_allow_get() {
    let server = TestServer::start();
    server.seed_cache(
        "deb.debian.invalid/debian/head_1.0_amd64.deb",
        b"cached deb body",
    );
    // No `Connection: close` on the request (it would mask the response
    // header this test pins); the 405 is a single write, which one read
    // captures. A HEAD response is head-only, so parse the head by hand.
    let raw = raw_exchange(
        server.port,
        b"HEAD http://deb.debian.invalid/debian/pool/main/h/head/head_1.0_amd64.deb HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ReadMode::Single,
    );
    let resp = String::from_utf8_lossy(&raw);
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .expect("a complete response head");
    assert_eq!(status_of(&raw), 405, "{resp}");
    let header_lines: Vec<String> = head.lines().skip(1).map(str::to_ascii_lowercase).collect();
    assert!(
        header_lines.iter().any(|line| line == "allow: get"),
        "a 405 must carry `Allow: GET`: {resp}"
    );
    assert!(
        !body.contains("cached deb body"),
        "a HEAD must not ship the cached body: {resp}"
    );
    #[cfg(feature = "sendfile")]
    assert!(
        header_lines.iter().any(|line| line == "connection: close"),
        "the sendfile rejection path closes the connection: {resp}"
    );
}

/// All three sendfile error paths retain the error representation's length
/// for HEAD, but only a non-HEAD request receives its bytes. Read through
/// EOF so a body written separately from the headers cannot escape detection.
#[cfg(feature = "sendfile")]
#[test]
fn sendfile_head_errors_keep_content_length_without_a_body() {
    let server = TestServer::start();
    for (headers, status, message) in [
        (
            "Host: localhost\r\n\r\n".to_owned(),
            405,
            "Method not supported",
        ),
        ("\r\n".to_owned(), 400, "Missing Host header"),
        (
            format!("Host: localhost\r\nX-Pad: {}", "a".repeat(9000)),
            431,
            "Request header fields too large",
        ),
    ] {
        for method in ["POST", "HEAD"] {
            // No Connection: close: these rejection paths close themselves.
            // Leading empty lines also exercise HEAD detection after trimming.
            let request = format!("\r\n\r\n{method} / HTTP/1.1\r\n{headers}");
            let raw = raw_exchange(server.port, request.as_bytes(), ReadMode::Eof);
            assert_eq!(status_of(&raw), status, "{method}: {message}");
            // The generic response parser expects Content-Length body bytes,
            // which HEAD deliberately omits; inspect the wire directly.
            let response = std::str::from_utf8(&raw).expect("ASCII error response");
            let (head, body) = response.split_once("\r\n\r\n").expect("response head");
            let content_length = head.lines().skip(1).find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then_some(value.trim())
            });
            assert_eq!(
                content_length,
                Some(message.len().to_string().as_str()),
                "{method}: {response}"
            );
            assert_eq!(body, if method == "HEAD" { "" } else { message });
        }
    }
}

/// With sendfile disabled, Hyper normalizes TE+CL before header preflight.
/// Both that ambiguous request and plain chunked requests must end the
/// connection before a pipelined successor can be dispatched.
#[cfg(all(feature = "hyper", not(feature = "sendfile")))]
#[test]
fn hyper_transfer_coded_requests_close_before_pipelined_successors() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"successor was serviced"));
    let server = TestServer::for_mock("");
    let content = b"first cached response";
    server.seed_cache(&upstream.cache_rel("debian/first_1.0_amd64.deb"), content);
    let first = upstream.url("/debian/pool/main/f/first/first_1.0_amd64.deb");
    let successor = upstream.url("/must-not-be-served");
    for content_length in ["", "Content-Length: 0\r\n"] {
        let request = format!(
            "GET {first} HTTP/1.1\r\nHost: localhost\r\n\
             Transfer-Encoding: chunked\r\n{content_length}\r\n0\r\n\r\n\
             GET {successor} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        // Eof rejects timeouts; parse_http_response rejects a second response
        // or even a partial successor. A close header alone is insufficient.
        let raw = raw_exchange(server.port, request.as_bytes(), ReadMode::Eof);
        let response = parse_http_response(&raw);
        assert_eq!(response.status, 200, "{content_length:?}");
        assert_eq!(response.body, content, "{content_length:?}");
        assert_eq!(response.header("connection"), Some("close"));
        assert!(
            upstream.recorded_paths().is_empty(),
            "the successor must not reach the upstream: {:?}",
            upstream.recorded_paths()
        );
    }
}

// ---------------------------------------------------------------------------
// Percent-encoding: decoded fields find the cache entry, encoded separators do not
// ---------------------------------------------------------------------------

/// A package name with `+` reaches the cache under its decoded form: the
/// `%2B%2B` request and the literal `++` request both serve the seeded
/// `libstdc++6` flat entry (`classify_request` decodes the filename after
/// the path structure is known).
#[test]
fn percent_encoded_plus_in_a_pool_filename_hits_the_cache() {
    let server = TestServer::start();
    let content = b"libstdc++6 cached body";
    server.seed_cache(
        "deb.debian.invalid/debian/libstdc++6_1.0_amd64.deb",
        content,
    );
    for (label, path) in [
        (
            "encoded",
            "/debian/pool/main/libs/libstdc%2B%2B6/libstdc%2B%2B6_1.0_amd64.deb",
        ),
        (
            "literal",
            "/debian/pool/main/libs/libstdc++6/libstdc++6_1.0_amd64.deb",
        ),
    ] {
        let response = parse_http_response(&raw_exchange(
            server.port,
            &request_payload(&[&format!("GET http://deb.debian.invalid{path} HTTP/1.1")]),
            ReadMode::Drain,
        ));
        assert_eq!(response.status, 200, "{label}: {path}");
        assert_eq!(response.body, content, "{label}: {path}");
    }
}

/// RFC 3986 keeps `%2F` distinct from `/`: `pool%2Fmain` is one segment, so
/// the request is not the canonical pool URL of the seeded package. The
/// structural parse leaves it a flat-repository candidate whose decoded
/// mirror path fails validation, so it is refused as an unsupported request
/// and neither the cache entry nor the upstream is consulted.
#[test]
fn percent_encoded_slash_does_not_alias_a_pool_cache_entry() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"upstream body"));
    let server = TestServer::for_mock("");
    let content = b"canonical pool body";
    server.seed_cache(
        &upstream.cache_rel("debian/libstdc++6_1.0_amd64.deb"),
        content,
    );
    assert_served(
        &server,
        upstream.url("/debian/pool/main/libs/libstdc++6/libstdc++6_1.0_amd64.deb"),
        content,
    );
    assert_eq!(
        upstream.connection_count(),
        0,
        "the canonical URL is a cache hit"
    );

    let encoded = upstream.url("/debian/pool%2Fmain/libs/libstdc++6/libstdc++6_1.0_amd64.deb");
    let response = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[&format!("GET {encoded} HTTP/1.1")]),
        ReadMode::Drain,
    ));
    assert_eq!(response.status, 400, "{encoded}");
    assert_eq!(response.body, b"Unsupported request", "{encoded}");
    assert_eq!(
        upstream.connection_count(),
        0,
        "an encoded separator must not reach the upstream either"
    );
}

/// Regression (cache poisoning): on a cached route the upstream is asked for
/// the path as sent while the cache name comes from the validated fields
/// alone. Dot segments in the pool or `by-hash` directories (which name no
/// part of the cache entry) used to fetch one resource and cache it under
/// another's name, where every later canonical request was served it. They
/// must be refused before the upstream is contacted, and nothing cached.
#[test]
fn dot_segments_on_a_cached_route_are_refused_before_the_upstream() {
    const DIGEST: &str = "4f8878062744fae5ff91f1ad0f3efecc760514381bf029d06bdf7023cfc379ba";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"attacker-chosen body"));
    let server = TestServer::for_mock("");
    for path in [
        "/debian/pool/updates/../../../victim_1.0_amd64.deb".to_owned(),
        "/debian/pool/main/%2e%2e/%2e%2e/victim_1.0_amd64.deb".to_owned(),
        format!("/debian/dists/../../evil/by-hash/SHA256/{DIGEST}"),
    ] {
        let target = upstream.url(&path);
        let response = parse_http_response(&raw_exchange(
            server.port,
            &request_payload(&[&format!("GET {target} HTTP/1.1")]),
            ReadMode::Drain,
        ));
        assert_eq!(response.status, 400, "{target}");
        assert_eq!(response.body, b"Unsupported request", "{target}");
    }
    assert!(
        upstream.recorded_paths().is_empty(),
        "no traversal may reach the upstream: {:?}",
        upstream.recorded_paths()
    );
    let mirror_dir = server.cache_dir().join(upstream.cache_rel(""));
    assert!(
        !mirror_dir.exists(),
        "nothing may be cached: {:?}",
        walkdir(&mirror_dir)
    );
}

// ---------------------------------------------------------------------------
// Request targets rejected with 400
// ---------------------------------------------------------------------------

/// Request lines the proxy must reject with 400 before contacting anything.
/// One server, one raw request per case; the label names the rule under test.
#[test]
fn malformed_request_targets_return_400() {
    let server = TestServer::start();
    // The dists/ component is validated by `valid_path_segment` *after*
    // percent-decoding, so the encoded forms below are what a client can
    // actually smuggle past its own normaliser.
    for (label, request_line) in [
        // `//../etc/passwd` collapses to `/../etc/passwd`; normalisation must
        // not weaken the `is_unsafe_proxy_path` traversal check.
        (
            "double-slash traversal",
            "GET http://deb.debian.invalid/debian//../etc/passwd HTTP/1.1",
        ),
        (
            "encoded dot-dot component",
            "GET http://deb.debian.invalid/debian/dists/%2e%2e/Release HTTP/1.1",
        ),
        (
            "double-encoded dot-dot component",
            "GET http://deb.debian.invalid/debian/dists/%252e%252e/Release HTTP/1.1",
        ),
        (
            "single dot component",
            "GET http://deb.debian.invalid/debian/dists/%2e/Release HTTP/1.1",
        ),
        (
            "dot-dot before an encoded slash",
            "GET http://deb.debian.invalid/debian/dists/bookworm/..%2Fevil/Release HTTP/1.1",
        ),
        (
            "encoded slash before dot-dot",
            "GET http://deb.debian.invalid/debian/dists/%2F../Release HTTP/1.1",
        ),
        (
            "encoded slash in the distribution",
            "GET http://deb.debian.invalid/debian/dists/book%2Fworm/Release HTTP/1.1",
        ),
        // Underscores are allowed in a distribution name, but not first.
        (
            "leading underscore in the distribution",
            "GET http://deb.debian.invalid/debian/dists/_bookworm/Release HTTP/1.1",
        ),
        // A truncated percent-escape (%E0%A) is not valid UTF-8.
        (
            "truncated percent-escape",
            "GET http://deb.debian.invalid/debian/dists/%E0%A/Release HTTP/1.1",
        ),
        (
            "NUL byte",
            "GET http://deb.debian.invalid/debian/dists/bookworm%00evil/Release HTTP/1.1",
        ),
        (
            "encoded LF",
            "GET http://deb.debian.invalid/debian/dists/bookworm%0Aevil/Release HTTP/1.1",
        ),
        (
            "encoded CR",
            "GET http://deb.debian.invalid/debian/dists/bookworm%0Devil/Release HTTP/1.1",
        ),
        (
            "encoded backslash",
            "GET http://deb.debian.invalid/debian/dists/bookworm%5Cevil/Release HTTP/1.1",
        ),
        (
            "encoded space",
            "GET http://deb.debian.invalid/debian/dists/book%20worm/Release HTTP/1.1",
        ),
        (
            "encoded question mark",
            "GET http://deb.debian.invalid/debian/dists/bookworm%3Fevil/Release HTTP/1.1",
        ),
        (
            "encoded hash",
            "GET http://deb.debian.invalid/debian/dists/bookworm%23evil/Release HTTP/1.1",
        ),
        // Only http:// is proxied; every other scheme is refused outright.
        (
            "https scheme",
            "GET https://deb.debian.invalid/debian/dists/bookworm/Release HTTP/1.1",
        ),
        (
            "ftp scheme",
            "GET ftp://deb.debian.invalid/debian/pool/main/f/foo/foo_1.0.deb HTTP/1.1",
        ),
        ("file scheme", "GET file:///etc/passwd HTTP/1.1"),
        // Unrecognized (uncacheable, passthrough-bound) paths go through
        // `is_unsafe_proxy_path`, which decodes before splitting.
        (
            "unrecognized path, traversal",
            "GET http://deb.debian.invalid/debian/../etc/passwd HTTP/1.1",
        ),
        (
            "unrecognized path, encoded traversal",
            "GET http://deb.debian.invalid/debian/..%2Fetc/passwd HTTP/1.1",
        ),
        (
            "unrecognized path, NUL byte",
            "GET http://deb.debian.invalid/debian/README%00evil HTTP/1.1",
        ),
        (
            "unrecognized path, control characters",
            "GET http://deb.debian.invalid/debian/README%0D%0Aevil HTTP/1.1",
        ),
        (
            "unrecognized path, dot segment",
            "GET http://deb.debian.invalid/debian/./README HTTP/1.1",
        ),
    ] {
        assert_eq!(
            send_raw_request(server.port, request_line),
            400,
            "{label}: {request_line}"
        );
    }

    // A distribution name past the length cap, built rather than spelled out.
    let long_dist = "a".repeat(200);
    assert_eq!(
        send_raw_request(
            server.port,
            &format!("GET http://deb.debian.invalid/debian/dists/{long_dist}/Release HTTP/1.1"),
        ),
        400,
        "over-long distribution name"
    );
}

/// An authority-form target (`host:port`, the shape of a `CONNECT` target)
/// on a `GET` names no path. It used to be classified as a passthrough whose
/// upstream URI could not be rebuilt, and the resulting panic aborts the
/// whole daemon under the release profile. It must be refused before
/// anything is dialled, and the daemon must keep serving.
#[test]
fn authority_form_get_is_refused_with_400() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"never relayed"));
    let server = TestServer::for_mock("");
    let authority = format!("127.0.0.1:{}", upstream.port());
    let payload =
        format!("GET {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let response = parse_http_response(&raw_exchange(
        server.port,
        payload.as_bytes(),
        ReadMode::Drain,
    ));
    assert_eq!(response.status, 400);
    assert_eq!(response.body, b"Invalid request target");
    assert!(
        upstream.recorded_paths().is_empty(),
        "the upstream must not be contacted: {:?}",
        upstream.recorded_paths()
    );

    // The daemon is still up and serving.
    assert_eq!(send_raw_request(server.port, "GET / HTTP/1.1"), 200);
}

// ---------------------------------------------------------------------------
// Error body for port zero
// ---------------------------------------------------------------------------

#[test]
fn port_zero_error_body() {
    let server = TestServer::start();
    // Keep Host valid so this reaches request-target port validation.
    // reqwest copies :0 into Host, which the header preflight rejects first.
    let response = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid:0/debian/dists/bookworm/Release HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));
    assert_eq!(response.status, 400);
    assert_eq!(response.body, b"Invalid port");
}

// ---------------------------------------------------------------------------
// HTTP/1.0 and keep-alive
// ---------------------------------------------------------------------------

#[test]
fn http10_request_gets_valid_response() {
    let server = TestServer::start();
    let status = send_raw_request(server.port, "GET / HTTP/1.0");
    assert_eq!(status, 200);
}

// ---------------------------------------------------------------------------
// ByHash edge cases
// ---------------------------------------------------------------------------

#[test]
fn byhash_short_hash_not_matched() {
    // A 40-char (SHA1-length) tail must NOT match the by-hash classifier
    // (which requires 64 or 128 hex chars). The request should fall through
    // to the simple proxy uncached.
    let body = b"passthrough body for short-hash";
    let upstream = MockUpstream::status(200, body);

    let server = TestServer::for_mock("");

    let short_hash = "0000000000000000000000000000000000000000"; // 40 chars (SHA1-length)
    let url = upstream.url(&format!(
        "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA1/{short_hash}"
    ));
    let resp = server.get(&url);
    assert_eq!(resp.status(), 200);
    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..], "body content mismatch");
    assert_eq!(
        upstream.connection_count(),
        1,
        "short-hash path should be proxied to upstream, not classified as by-hash"
    );

    // The file should NOT be cached (unrecognized paths are not cached).
    let cache_dir = server.cache_dir();
    let has_byhash = walkdir(&cache_dir)
        .iter()
        .any(|p| p.to_string_lossy().contains("by-hash"));
    assert!(
        !has_byhash,
        "short-hash by-hash path should not be cached in {cache_dir:?}"
    );
}

// ---------------------------------------------------------------------------
// Missing Host header
// ---------------------------------------------------------------------------

#[test]
fn http11_without_host_header_rejected() {
    let server = TestServer::start();
    let status = status_of(&raw_exchange(
        server.port,
        b"GET / HTTP/1.1\r\n\r\n",
        ReadMode::Single,
    ));
    assert_eq!(status, 400, "HTTP/1.1 without Host should be rejected");
}

#[test]
fn http10_without_host_header_allowed() {
    // HTTP/1.0 did not require a Host header; the web interface should still be served.
    let server = TestServer::start();
    let status = status_of(&raw_exchange(
        server.port,
        b"GET / HTTP/1.0\r\n\r\n",
        ReadMode::Single,
    ));
    assert_eq!(status, 200, "HTTP/1.0 without Host should be allowed");
}

// ---------------------------------------------------------------------------
// 400 error bodies
// ---------------------------------------------------------------------------

/// The rejection reason reaches the client as the response body, not just as
/// a status code.
#[test]
fn rejected_request_error_bodies() {
    let server = TestServer::start();
    for (request_line, expected_body) in [
        (
            "GET http://deb.debian.invalid/debian/dists/_bookworm/Release HTTP/1.1",
            "Unsupported request",
        ),
        (
            "GET http://deb.debian.invalid/debian/dists/%E0%A/Release HTTP/1.1",
            "Unsupported URL encoding",
        ),
        (
            "GET ftp://deb.debian.invalid/debian/dists/bookworm/Release HTTP/1.1",
            "Unsupported URI scheme",
        ),
    ] {
        let response = parse_http_response(&raw_exchange(
            server.port,
            &request_payload(&[request_line]),
            ReadMode::Drain,
        ));
        assert_eq!(response.status, 400, "{request_line}");
        let body = String::from_utf8_lossy(&response.body);
        assert!(
            body.contains(expected_body),
            "{request_line}: expected `{expected_body}` in body {body:?}"
        );
    }
}

/// `.diff/Index` is not a recognized cacheable shape (only the timestamped
/// `.diff/T-...` patch files are cached, or refused with 410 when
/// `reject_pdiff_requests` is set), so these requests pass through the
/// simple proxy and the upstream's 404 is relayed.
#[test]
fn diff_index_files_relay_the_upstream_404() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(404, Vec::new()));
    let server = TestServer::for_mock("");
    for (i, path) in [
        "/debian/dists/bookworm/main/binary-amd64/Packages.diff/Index",
        "/debian/dists/bookworm/main/source/Sources.diff/Index",
        "/debian/dists/bookworm/main/i18n/Translation-en.diff/Index",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(server.get(upstream.url(path)).status(), 404, "{path}");
        assert_eq!(upstream.connection_count(), i + 1, "{path}");
    }
}

// ---------------------------------------------------------------------------
// Missing Host header error body verification
// ---------------------------------------------------------------------------

#[test]
fn missing_host_header_error_body() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        ReadMode::Drain,
    );
    let response = String::from_utf8_lossy(&raw);
    assert!(
        response.contains("400"),
        "expected 400 in response: {response}"
    );
    assert!(
        response.contains("Missing Host header"),
        "expected 'Missing Host header' in: {response}"
    );
}

// ---------------------------------------------------------------------------
// Unsupported URI scheme
// ---------------------------------------------------------------------------

/// Verify the sendfile backend itself rejects non-HTTP schemes for pool .deb
/// requests, rather than falling through to the hyper handler.  The sendfile
/// error path always responds with `Connection: close`, while hyper's
/// `quick_response` uses `Connection: keep-alive`.
#[test]
fn bad_scheme_rejected_by_sendfile_backend() {
    let server = TestServer::start();
    // No `Connection: close` on the request (it would mask the response
    // header this test pins), so a drain would only end on the idle timeout;
    // the error response is a single write, which one read captures.
    let raw = raw_exchange(
        server.port,
        b"GET ftp://deb.debian.invalid/debian/pool/main/f/foo/foo_1.0.deb HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ReadMode::Single,
    );
    let resp = String::from_utf8_lossy(&raw);
    assert!(resp.contains("400"), "expected 400 status: {resp}");
    assert!(
        resp.contains("Unsupported URI scheme"),
        "expected unsupported scheme error body: {resp}"
    );
    // Actually verify the documented discriminator, not just the status/body
    // (which hyper's fallback would produce as well).
    #[cfg(feature = "sendfile")]
    assert!(
        resp.to_ascii_lowercase().contains("connection: close"),
        "expected the sendfile error path's Connection: close: {resp}"
    );
}

#[test]
#[cfg(feature = "sendfile")]
fn http2_request_returns_505() {
    let server = TestServer::start();
    let raw = raw_exchange(
        server.port,
        b"GET / HTTP/2.0\r\nHost: localhost\r\n\r\n",
        ReadMode::Single,
    );
    let resp = String::from_utf8_lossy(&raw);
    assert!(
        resp.contains("505"),
        "HTTP/2.0 request should return 505 HTTP Version Not Supported, got: {resp}"
    );
}

// ---------------------------------------------------------------------------
// Pdiff patches: cached by default, rejected with 410 when configured
// ---------------------------------------------------------------------------

/// A timestamped `.diff/T-...` patch URL hits the dedicated reject path,
/// returning 410 without contacting the mirror.
#[test]
fn pdiff_urls_rejected_with_410() {
    // The 410 fires before any upstream contact, so the deb.debian.invalid URLs
    // stay hermetic.
    let server = TestServer::start_with_config("reject_pdiff_requests = true");
    for url in [
        "http://deb.debian.invalid/debian/dists/sid/main/binary-amd64/\
             Packages.diff/T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        "http://deb.debian.invalid/debian/dists/sid/main/i18n/\
             Translation-en.diff/T-2024-10-03-0804.49-F-2024-10-02-2011.04.gz",
        "http://deb.debian.invalid/debian/dists/sid/main/source/\
             Sources.diff/T-2024-10-03-1409.04-F-2024-10-03-1409.04.gz",
    ] {
        assert_eq!(server.get(url).status(), 410, "{url}");
    }
}

/// A strict patch name is cached as a permanent entry: after the volatile
/// freshness window a hit still never asks the mirror, and leaves the file's
/// mtime (the cleanup age reference) alone.
#[test]
fn pdiff_patch_is_cached_and_served_from_cache() {
    const PATCH: &[u8] = b"fake ed patch";
    let path = "/debian/dists/sid/main/binary-amd64/Packages.diff/\
                T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, PATCH));
    let server = TestServer::for_mock("");
    assert_served(&server, upstream.url(path), PATCH);
    let cached = server.wait_for_cached(
        &upstream.cache_rel(
            "debian/dists/sid_main_binary-amd64_Packages.diff_\
             T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        ),
        PATCH.len(),
    );
    // The rename precedes the download's retirement: wait for the
    // completion line, or the next request could join the finished
    // download instead of reading the cache.
    server.expect_log_any(
        &["Finished download of", "via splice"],
        Duration::from_secs(10),
    );
    // Past the 30 s volatile freshness window: only a permanent entry is
    // still served without asking the mirror.
    backdate(&cached, Duration::from_mins(2));
    let mtime = std::fs::metadata(&cached)
        .expect("stat")
        .modified()
        .expect("mtime");
    assert_served(&server, upstream.url(path), PATCH);
    assert_eq!(
        upstream.recorded_paths(),
        [path],
        "the hit must not go upstream"
    );
    assert_eq!(
        std::fs::metadata(&cached)
            .expect("stat")
            .modified()
            .expect("mtime"),
        mtime
    );
}

/// A NUL and a traversal segment are rejected. A literal backslash in a
/// passthrough path must never be rewritten as a directory separator.
#[test]
fn proxy_preserves_path_boundaries() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"forwarded"));
    let server = TestServer::for_mock("");
    let request = |path| {
        let line = format!("GET {} HTTP/1.1", upstream.url(path));
        let raw = raw_exchange(server.port, &request_payload(&[&line]), ReadMode::Eof);
        status_of(&raw)
    };
    assert_eq!(request("/debian/\x00/dists/sid/InRelease"), 400);
    assert_eq!(request("/debian/../etc/passwd"), 400);
    assert_eq!(upstream.connection_count(), 0);

    let path = r"/debian\..\etc/passwd";
    assert_eq!(request(path), 200);
    assert_eq!(upstream.recorded_paths(), [path]);
}

/// Use a different suite for each request so all three headers exercise
/// a download, even if the previous response is already cached.
#[test]
fn invalid_ranges_and_excess_etags_serve_the_full_download() {
    let body = b"InRelease body";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, body));
    let server = TestServer::for_mock("");
    let host = format!("127.0.0.1:{}", upstream.port());
    let etags = format!("If-None-Match: {}", vec!["\"x\""; 70].join(","));
    let cases = [
        ("/debian/dists/sid/InRelease", "Range: bytes=foo-bar"),
        ("/debian/dists/trixie/InRelease", "Range: bytes=500-100"),
        ("/debian/dists/bookworm/InRelease", &etags),
    ];
    for (path, header) in cases {
        let request = format!(
            "GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n{header}\r\nConnection: close\r\n\r\n"
        );
        let raw = raw_exchange(server.port, request.as_bytes(), ReadMode::Eof);
        let response = parse_http_response(&raw);
        assert_eq!(response.status, 200, "{header}");
        assert_eq!(response.body, body, "{header}");
    }
    assert_eq!(upstream.recorded_paths(), cases.map(|(path, _)| path));
}

/// Empty lines before a request line are skipped (RFC 9112 §2.2), and the
/// request behind them is answered exactly once. The sendfile backend used
/// to advance its buffer past the first `LF LF` only, so each pair of the
/// leading empty lines replayed the (keep-alive) request -- for a cache miss
/// or a pass-through, one more upstream fetch each.
#[test]
fn leading_empty_lines_do_not_replay_a_request() {
    let server = TestServer::start();
    let content = b"leading empty lines body";
    server.seed_cache("deb.debian.invalid/debian/lel_1.0_amd64.deb", content);
    let request = "GET http://deb.debian.invalid/debian/pool/main/l/lel/lel_1.0_amd64.deb HTTP/1.1\r\n\
                   Host: deb.debian.invalid\r\n";
    for prefix in ["\n\n\n\n\n\n", "\r\n\r\n\r\n", "\r\n\n\r\n\n"] {
        // A keep-alive request behind the empty lines, then a final
        // `Connection: close` one so the server ends the exchange.
        let payload = format!("{prefix}{request}\r\n{prefix}{request}Connection: close\r\n\r\n");
        let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
        let (responses, leftover) = parse_http_responses(&raw);
        assert_eq!(
            responses.iter().map(|r| r.status).collect::<Vec<_>>(),
            [200, 200],
            "prefix {prefix:?}: one response per request expected"
        );
        assert!(responses.iter().all(|r| r.body == content));
        assert!(leftover.is_empty(), "prefix {prefix:?}: {leftover:?}");
    }
}

/// The same for requests that go upstream (a pass-through, which a
/// hyper-less-splice build relays itself and a sendfile build hands to
/// hyper together with the buffered successor): one upstream fetch per
/// request, however many empty lines precede it.
#[test]
fn leading_empty_lines_do_not_replay_an_upstream_fetch() {
    let upstream = MockUpstream::serve(|_, _| Reply::Linger(ResponseSpec::new(200, b"readme")));
    let server = TestServer::for_mock("");
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\n",
        upstream.url("/debian/README")
    );
    let prefix = "\n\n\n\n\n\n";
    let payload = format!("{prefix}{request}\r\n{prefix}{request}Connection: close\r\n\r\n");
    let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    let (responses, leftover) = parse_http_responses(&raw);
    assert_eq!(
        responses.iter().map(|r| r.status).collect::<Vec<_>>(),
        [200, 200],
        "one response per request expected"
    );
    assert!(leftover.is_empty(), "{leftover:?}");
    assert_eq!(
        upstream.recorded_paths().len(),
        2,
        "one upstream fetch per request expected"
    );
}

/// A request whose `Via` already names this proxy is a loop (the proxy
/// asked to fetch from itself): refuse it with 508 instead of forwarding.
#[test]
fn request_carrying_own_via_is_rejected_with_508() {
    let server = TestServer::start();
    let payload = b"GET http://deb.debian.invalid/debian/dists/sid/InRelease HTTP/1.1\r\nHost: deb.debian.invalid\r\nVia: 1.1 apt-cacher-rs\r\nConnection: close\r\n\r\n";
    let raw = raw_exchange(server.port, payload, ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 508);
    assert_eq!(response.body, b"Proxy loop detected");
}

/// Every refusal hyper answers ends the connection, as on the sendfile
/// backend -- the 405, 501, 508 and 400s used to keep a hyper connection
/// alive -- except the pdiff 410, which answers a well-formed request and
/// leaves the connection to the request's own `Connection` semantics.
///
/// Gated like `connect.rs`'s `hyper_tunnel_keeps_its_connection_slot`: the
/// pass-through GET of [`connection_served_by_hyper`] first hands a sendfile
/// connection to hyper.
#[cfg(not(feature = "splice"))]
#[test]
fn hyper_refusals_close_the_connection_except_pdiff() {
    use std::io::{Read as _, Write as _};

    use crate::connect::connection_served_by_hyper;

    let upstream = MockUpstream::serve(|_, _| Reply::Linger(ResponseSpec::new(200, b"readme")));
    let server = TestServer::for_mock("reject_pdiff_requests = true");
    let authority = format!("127.0.0.1:{}", upstream.port());

    let unsafe_path = upstream.url("/debian/pool/main/%2e%2e/%2e%2e/victim_1.0_amd64.deb");
    let readme = upstream.url("/debian/README");
    let refusals = [
        (format!("POST {readme} HTTP/1.1"), "", 405),
        (format!("BREW {readme} HTTP/1.1"), "", 501),
        (
            format!("GET ftp://{authority}/debian/README HTTP/1.1"),
            "",
            400,
        ),
        (format!("GET {unsafe_path} HTTP/1.1"), "", 400),
        (
            format!("GET {readme} HTTP/1.1"),
            "Via: 1.1 apt-cacher-rs\r\n",
            508,
        ),
    ];
    for (request_line, extra, status) in refusals {
        let mut stream = connection_served_by_hyper(&server, &upstream, Duration::from_secs(5));
        write!(stream, "{request_line}\r\nHost: {authority}\r\n{extra}\r\n")
            .expect("send the refused request");
        let mut raw = Vec::new();
        let read = stream.read_to_end(&mut raw);
        assert!(
            read.is_ok(),
            "the proxy must close the connection after refusing `{request_line}` ({read:?}); \
             read so far: {:?}",
            String::from_utf8_lossy(&raw)
        );
        let refusal = parse_http_response(&raw);
        assert_eq!(refusal.status, status, "`{request_line}`: {refusal:?}");
        assert_eq!(
            refusal.header("connection"),
            Some("close"),
            "`{request_line}`: {refusal:?}"
        );
    }

    // The pdiff refusal keeps the connection: the request pipelined behind
    // it is answered on the same socket.
    let pdiff = upstream.url(
        "/debian/dists/bookworm/main/binary-amd64/\
         Packages.diff/T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
    );
    let mut stream = connection_served_by_hyper(&server, &upstream, Duration::from_secs(5));
    write!(
        stream,
        "GET {pdiff} HTTP/1.1\r\nHost: {authority}\r\n\r\n\
         GET {readme} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )
    .expect("send the pipelined requests");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read both responses");
    let (responses, leftover) = parse_http_responses(&raw);
    let statuses: Vec<u16> = responses.iter().map(|r| r.status).collect();
    assert_eq!(statuses, [410, 200], "{responses:?}, {leftover:?}");
    assert_ne!(
        responses[0].header("connection"),
        Some("close"),
        "{responses:?}"
    );
    assert_eq!(responses[1].body, b"readme", "{responses:?}");
}

/// The 508 gate only closes the loop if the proxy names itself in `Via` on
/// the requests it sends upstream. With `allowed_mirrors` covering the
/// proxy's own address, an absolute-form request for the proxy's listener
/// would otherwise arrive back as an origin-form request from the daemon's
/// own address and be answered by the web interface -- evaluated against
/// the ACL for that address, not the real client's.
#[test]
fn request_looping_through_own_listener_is_refused_with_508() {
    let server = TestServer::for_mock("");
    let payload = format!(
        "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n",
        port = server.port
    );
    let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(
        response.status, 508,
        "the looped hop must be refused, not served the web interface"
    );
    server.expect_log("already passed through this proxy", Duration::from_secs(5));
}

/// Every upstream request -- the cache fetch, its redirect follow and the
/// uncached passthrough -- carries `Via: 1.1 apt-cacher-rs` and asks for an
/// uncoded body (`Accept-Encoding: identity`).
#[test]
fn upstream_requests_carry_via_and_identity_encoding() {
    let deb_path = "/debian/pool/main/t/target/target_1.0_amd64.deb";
    let target = MockUpstream::fixed(ResponseSpec::deb(b"redirected deb body"));
    let upstream = MockUpstream::routing({
        let location = target.url(deb_path);
        move |req| {
            if req.is_get_of("original_1.0_amd64.deb") {
                ResponseSpec::new(302, Vec::new()).header(format!("Location: {location}"))
            } else {
                ResponseSpec::new(200, b"readme")
            }
        }
    });
    let server = TestServer::for_mock("");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/o/original/original_1.0_amd64.deb"),
        b"redirected deb body",
    );
    assert_served(&server, upstream.url("/debian/README.txt"), b"readme");

    let mut requests = upstream.recorded_requests();
    requests.extend(target.recorded_requests());
    assert_eq!(requests.len(), 3, "fetch, redirect follow, passthrough");
    for request in &requests {
        let headers = &request.headers;
        let via: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name == "via")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(via, ["1.1 apt-cacher-rs"], "{headers:?}");
        let accept_encoding: Vec<&str> = headers
            .iter()
            .filter(|(name, _)| name == "accept-encoding")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(accept_encoding, ["identity"], "{headers:?}");
    }
}

/// A request carrying a body is answered, then the connection closed with
/// that body unread (`compute_conn_action` forces `Close` rather than drain
/// it). Closing a socket with unread input sends RST, which discards the
/// response bytes still queued for the client; the served response must
/// arrive whole, so the close half-closes and drains first.
#[test]
fn response_to_a_request_with_a_body_arrives_whole() {
    assert_late_body_response_arrives_whole("", "");
}

/// hyper ends a connection on which any request carried `Upgrade` by handing
/// the stream over instead of flushing and shutting it down.
#[test]
fn response_to_an_upgrade_request_with_a_body_arrives_whole() {
    assert_late_body_response_arrives_whole("", "Connection: Upgrade\r\nUpgrade: h2c\r\n");
}

/// As [`response_to_an_upgrade_request_with_a_body_arrives_whole`]: the
/// `Upgrade` of an earlier request still applies.
#[test]
fn response_to_a_request_with_a_body_after_an_upgrade_request_arrives_whole() {
    assert_late_body_response_arrives_whole(
        "GET /healthcheck HTTP/1.1\r\n\
         Host: localhost\r\n\
         Connection: Upgrade\r\n\
         Upgrade: h2c\r\n\
         \r\n",
        "",
    );
}

/// Send `first`, when not empty a whole request, then a GET of a 16 MiB
/// cached package with the header lines `headers`, whose body follows only
/// halfway through the response, and check that the package arrives whole.
#[track_caller]
fn assert_late_body_response_arrives_whole(first: &str, headers: &str) {
    use std::io::{Read as _, Write as _};

    let server = TestServer::start();
    let content: Vec<u8> = (0u8..=250).cycle().take(16 * 1024 * 1024).collect();
    server.seed_cache("deb.debian.invalid/debian/bodyreq_1.0_amd64.deb", &content);

    let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{}", server.port))
        .expect("failed to connect to server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("failed to set read timeout");
    if !first.is_empty() {
        stream
            .write_all(first.as_bytes())
            .expect("failed to send the first request");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while parse_http_responses(&raw).0.is_empty() {
            let read = stream.read(&mut buf).expect("first response");
            assert!(read > 0, "server closed after the first request");
            raw.extend_from_slice(&buf[..read]);
        }
    }
    stream
        .write_all(
            format!(
                "GET http://deb.debian.invalid/debian/pool/main/b/bodyreq/bodyreq_1.0_amd64.deb HTTP/1.1\r\n\
                 Host: deb.debian.invalid\r\n\
                 {headers}\
                 Content-Length: 16\r\n\
                 \r\n"
            )
            .as_bytes(),
        )
        .expect("failed to send request head");
    let mut response = Vec::with_capacity(content.len() + 1024);
    let mut chunk = vec![0u8; 256 * 1024];
    // Send the body halfway through the response: by then hyper has given up
    // on it, and it stays in the kernel receive queue.
    while response.len() < content.len() / 2 {
        let read = stream.read(&mut chunk).expect("first half of the response");
        assert!(read > 0, "server closed during the first half");
        response.extend_from_slice(&chunk[..read]);
    }
    stream
        .write_all(b"0123456789abcdef")
        .expect("failed to send request body");
    // Read the announced length rather than to EOF: hyper keeps the
    // connection when the body arrived in time for it to be drained.
    let head_end = loop {
        let head_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|at| at + 4);
        if let Some(head_end) = head_end
            && response.len() >= head_end + content.len()
        {
            break head_end;
        }
        // A client slower than the server keeps response bytes queued when
        // the server closes; nothing can be lost otherwise.
        std::thread::sleep(Duration::from_millis(2));
        let read = stream.read(&mut chunk);
        assert!(
            matches!(read, Ok(1..)),
            "reading the response failed after {} bytes: {read:?}",
            response.len()
        );
        response.extend_from_slice(&chunk[..read.expect("asserted above")]);
    };
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{:?}",
        &response[..head_end]
    );
    assert_eq!(response.len() - head_end, content.len(), "body truncated");
    assert!(response[head_end..] == content[..], "body corrupted");
}

#[test]
fn invalid_host_and_framing_are_rejected_before_cache_hits() {
    let server = TestServer::start();
    server.seed_cache(crate::range::RANGE_DEB_CACHE, crate::range::RANGE_CONTENT);
    for headers in [
        "",
        "Host: a\r\nHost: b\r\n",
        "Host: user@host\r\n",
        "Host: localhost\r\nContent-Length: nope\r\n",
        "Host: localhost\r\nContent-Length: 0\r\nContent-Length: 1\r\n",
        // Hyper removes Content-Length when Transfer-Encoding is present.
        // Its serve-and-close behavior is covered by
        // hyper_transfer_coded_requests_close_before_pipelined_successors.
        #[cfg(feature = "sendfile")]
        "Host: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n",
    ] {
        let request = format!(
            "GET {} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n",
            crate::range::RANGE_DEB_URL
        );
        let response = raw_exchange(server.port, request.as_bytes(), ReadMode::Drain);
        assert_eq!(status_of(&response), 400, "{headers:?}");
    }
}

#[test]
fn ambiguous_transfer_encoding_cannot_keep_the_connection_alive() {
    let server = TestServer::start();
    server.seed_cache(crate::range::RANGE_DEB_CACHE, crate::range::RANGE_CONTENT);
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\nGET /healthcheck HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        crate::range::RANGE_DEB_URL
    );
    let raw = raw_exchange(server.port, request.as_bytes(), ReadMode::Eof);
    let (responses, leftover) = parse_http_responses(&raw);
    assert_eq!(responses.len(), 1, "the pipelined request must not run");
    assert!(leftover.is_empty(), "no bytes after the first response");
    assert_eq!(responses[0].header("connection"), Some("close"));
    // Hyper normalizes TE+CL before calling the service. RFC 9112 permits
    // processing by TE provided the connection then closes.
    let expected = if cfg!(feature = "sendfile") { 400 } else { 200 };
    assert_eq!(responses[0].status, expected);
}
