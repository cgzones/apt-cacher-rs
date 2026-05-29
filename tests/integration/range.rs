//! `Range` / `If-Range` on fully cached files (416/206/200 decisions).

use std::time::Duration;

use crate::conditional::{ETAG_DEB_CACHE, ETAG_DEB_URL};
use crate::mock_upstream::resume_test_body;
use crate::testbed::*;

// ---------------------------------------------------------------------------
// Range requests on cached files
// ---------------------------------------------------------------------------

#[test]
fn range_request_returns_206() {
    let server = TestServer::start();
    let content = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    // Pool .deb cache path is flattened: {cache}/{host}/{mirror_path}/{filename}
    // For URL /debian/pool/main/t/testpkg/test_1.0_amd64.deb:
    //   mirror_path = "debian", filename = "test_1.0_amd64.deb"
    server.seed_cache("deb.debian.invalid/debian/test_1.0_amd64.deb", content);
    let resp = get_with_header(
        &server,
        "http://deb.debian.invalid/debian/pool/main/t/testpkg/test_1.0_amd64.deb",
        "Range",
        "bytes=0-9",
    );
    assert_eq!(resp.status(), 206);
    assert_eq!(header_of(&resp, "content-range"), "bytes 0-9/26");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], &content[..10]);

    // Regression: the hyper buf path must bound its reader to the range
    // length; over-reading past the range end made the body Drop
    // accounting see transferred != size, logging "Aborted serving" and
    // skipping the delivery record despite a fully served response.
    server.expect_log("Served cached", Duration::from_secs(5));
    assert!(
        !server.log_has("Aborted serving"),
        "closed-range serve mis-accounted as aborted"
    );
}

// ---------------------------------------------------------------------------
// Category 1 — Range edge cases
// ---------------------------------------------------------------------------
pub(crate) const RANGE_CONTENT: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

pub(crate) const RANGE_DEB_CACHE: &str = "deb.debian.invalid/debian/rangedeb_1.0_amd64.deb";

pub(crate) const RANGE_DEB_URL: &str =
    "http://deb.debian.invalid/debian/pool/main/r/rangedeb/rangedeb_1.0_amd64.deb";

/// Every satisfiable `Range` shape on a fully cached 26-byte entity: the
/// status, the `Content-Range` and the exact slice served.
#[test]
fn cached_range_shapes_return_206() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    for (range, content_range, expected) in [
        ("bytes=0-0", "bytes 0-0/26", &b"A"[..]),
        ("bytes=25-25", "bytes 25-25/26", &b"Z"[..]),
        ("bytes=-1", "bytes 25-25/26", &b"Z"[..]),
        ("bytes=-10", "bytes 16-25/26", &b"QRSTUVWXYZ"[..]),
        // A suffix length past the entity size clamps to the whole entity.
        ("bytes=-1000", "bytes 0-25/26", RANGE_CONTENT),
        ("bytes=10-", "bytes 10-25/26", &b"KLMNOPQRSTUVWXYZ"[..]),
        // An end past the entity size clamps to the last byte.
        ("bytes=20-100", "bytes 20-25/26", &b"UVWXYZ"[..]),
    ] {
        let resp = get_with_header(&server, RANGE_DEB_URL, "Range", range);
        assert_eq!(resp.status(), 206, "{range}");
        assert_eq!(header_of(&resp, "content-range"), content_range, "{range}");
        let body = resp.bytes().expect("failed to read body");
        assert_eq!(&body[..], expected, "{range}");
    }
}

/// A 206 carries the length of the *slice* and still advertises range support.
#[test]
fn range_206_response_headers() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let resp = get_with_header(&server, RANGE_DEB_URL, "Range", "bytes=0-9");
    assert_eq!(resp.status(), 206);
    assert_eq!(header_of(&resp, "content-length"), "10");
    assert_eq!(header_of(&resp, "accept-ranges"), "bytes");
}

/// Conditions under which the `Range` header is ignored and the full entity
/// served with 200: an unusable range (RFC 9110 section 14.2 lets a server
/// ignore it) or a failed `If-Range` precondition (section 13.1.5 requires an
/// exact match against the cached representation's validator, and the seeded
/// file's mtime is now).
#[test]
fn ignored_range_serves_the_full_entity_with_200() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let client = proxy_client(&server);
    for (label, range, if_range) in [
        ("unparsable range", "bytes=invalid", None),
        // Multi-range is not supported; http_parse_range treats it as Invalid.
        ("multi-range", "bytes=0-9,20-25", None),
        (
            "If-Range date older than the mtime",
            "bytes=0-9",
            Some("Thu, 01 Jan 1970 00:00:00 GMT"),
        ),
        (
            "If-Range date in the future",
            "bytes=0-9",
            Some("Sun, 01 Jan 2090 00:00:00 GMT"),
        ),
        ("If-Range unparsable date", "bytes=0-9", Some("NOTADATE")),
        // A failed If-Range ignores the Range before its satisfiability is
        // judged (RFC 9110 section 13.2.2 step 5): 200, not 416.
        (
            "If-Range stale with an unsatisfiable range",
            "bytes=999999-",
            Some("Thu, 01 Jan 1970 00:00:00 GMT"),
        ),
    ] {
        let mut request = client.get(RANGE_DEB_URL).header("Range", range);
        if let Some(if_range) = if_range {
            request = request.header("If-Range", if_range);
        }
        let resp = request.send().expect("request failed");
        assert_eq!(resp.status(), 200, "{label}");
        assert!(
            resp.headers().get("content-range").is_none(),
            "{label}: a full-entity 200 must not carry Content-Range, got {:?}",
            resp.headers().get("content-range")
        );
        let body = resp.bytes().expect("failed to read body");
        assert_eq!(&body[..], RANGE_CONTENT, "{label}");
    }
    // The unusable `Range` (not the failed `If-Range`, an ordinary outcome)
    // is called out, once per call site (`warn_once_or_debug!`).
    // the ignored malformed Range must be warned about
    server.expect_log(
        "Ignoring malformed Range header `bytes=invalid` from client",
        Duration::from_secs(2),
    );
}

/// An If-Range HTTP-date only matches on exact equality with the cached
/// representation's Last-Modified (RFC 9110 §13.1.5). Learn the exact value
/// from a first full response, then range against it.
#[test]
fn if_range_exact_date_allows_range() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let client = proxy_client(&server);
    let resp = client.get(RANGE_DEB_URL).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    let last_modified = header_of(&resp, "last-modified").to_owned();

    let resp = client
        .get(RANGE_DEB_URL)
        .header("Range", "bytes=0-9")
        .header("If-Range", &last_modified)
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"ABCDEFGHIJ");
}

#[test]
fn large_range_on_cached_file() {
    let server = TestServer::start();
    let content = resume_test_body(100_000);
    server.seed_cache(
        "deb.debian.invalid/debian/largerange_1.0_amd64.deb",
        &content,
    );
    let resp = get_with_header(
        &server,
        "http://deb.debian.invalid/debian/pool/main/l/largerange/largerange_1.0_amd64.deb",
        "Range",
        "bytes=50000-99999",
    );
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 50_000);
    assert_eq!(&body[..], &content[50_000..]);
}

// ---------------------------------------------------------------------------
// Multiple range requests on same cached file
// ---------------------------------------------------------------------------

#[test]
fn sequential_range_requests_on_same_file() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);

    // First range: beginning of file.
    let resp = get_with_header(&server, RANGE_DEB_URL, "Range", "bytes=0-4");
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"ABCDE");

    // Second range: middle of file.
    let resp = get_with_header(&server, RANGE_DEB_URL, "Range", "bytes=10-14");
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"KLMNO");

    // Third range: end of file.
    let resp = get_with_header(&server, RANGE_DEB_URL, "Range", "bytes=20-25");
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"UVWXYZ");
}

// ---------------------------------------------------------------------------
// Range request on empty file
// ---------------------------------------------------------------------------

#[test]
fn unsatisfiable_ranges_return_416() {
    let server = TestServer::start();
    server.seed_cache("deb.debian.invalid/debian/empty_range_1.0_amd64.deb", b"");
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    for (label, url, range, size) in [
        (
            "any range on an empty file",
            "http://deb.debian.invalid/debian/pool/main/e/emptyrange/empty_range_1.0_amd64.deb",
            "bytes=0-0",
            0,
        ),
        (
            "first byte past the end",
            RANGE_DEB_URL,
            "bytes=100-200",
            RANGE_CONTENT.len(),
        ),
    ] {
        let resp = get_with_header(&server, url, "Range", range);
        assert_eq!(resp.status(), 416, "{label}");
        // `ResponseHead::range_not_satisfiable` is an `Error` head: the
        // unsatisfied-range form of `Content-Range` (RFC 9110 section
        // 14.4), `Server`, and an empty body.
        assert_eq!(
            header_of(&resp, "content-range"),
            format!("bytes */{size}"),
            "{label}"
        );
        assert_eq!(header_of(&resp, "content-length"), "0", "{label}");
        assert_eq!(header_of(&resp, "server"), "apt-cacher-rs", "{label}");
        assert!(
            resp.bytes().expect("failed to read body").is_empty(),
            "{label}: 416 response should have an empty body"
        );
    }
}

// ---------------------------------------------------------------------------
// Range request on volatile cached file
// ---------------------------------------------------------------------------

#[test]
fn range_request_on_volatile_file_returns_206() {
    let server = TestServer::start();
    let content = b"VOLATILE_RANGE_CONTENT_TEST";
    server.seed_fresh_volatile("deb.debian.invalid/debian/dists/bookworm_Release", content);
    let resp = get_with_header(
        &server,
        "http://deb.debian.invalid/debian/dists/bookworm/Release",
        "Range",
        "bytes=0-7",
    );
    assert_eq!(resp.status(), 206);
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"VOLATILE");
}

// ---------------------------------------------------------------------------
// Concurrent range requests on same file
// ---------------------------------------------------------------------------

#[test]
fn concurrent_range_requests() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);

    let bodies = run_concurrently(5, |i| {
        let start = i * 5;
        let end = start + 4;
        let resp = get_with_header(
            &server,
            RANGE_DEB_URL,
            "Range",
            &format!("bytes={start}-{end}"),
        );
        assert_eq!(resp.status(), 206);
        resp.bytes().expect("failed to read body")
    });

    for (i, body) in bodies.into_iter().enumerate() {
        let start = i * 5;
        let end = start + 5;
        assert_eq!(&body[..], &RANGE_CONTENT[start..end]);
    }
}

/// `If-Range` against the cached entity's stored `ETag`: only a strong exact
/// match allows the range (RFC 9110 section 13.1.5); a weak or different
/// validator fails the precondition and the full entity is served.
#[test]
fn if_range_etag_decides_between_206_and_200() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, RANGE_CONTENT, "\"abc123\"");
    let client = proxy_client(&server);
    for (if_range, status, expected) in [
        ("\"abc123\"", 206u16, &b"ABCDEFGHIJ"[..]),
        ("W/\"abc123\"", 200, RANGE_CONTENT),
        ("\"different\"", 200, RANGE_CONTENT),
    ] {
        let resp = client
            .get(ETAG_DEB_URL)
            .header("Range", "bytes=0-9")
            .header("If-Range", if_range)
            .send()
            .expect("request failed");
        assert_eq!(resp.status(), status, "{if_range}");
        let body = resp.bytes().expect("failed to read body");
        assert_eq!(&body[..], expected, "{if_range}");
    }
}

#[test]
fn opaque_if_range_never_becomes_an_unconditional_range() {
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let mut request = format!(
        "GET {RANGE_DEB_URL} HTTP/1.1\r\nHost: deb.debian.invalid\r\nRange: bytes=1-3\r\nIf-Range: \""
    )
    .into_bytes();
    request.extend_from_slice(b"\xff\"\r\nConnection: close\r\n\r\n");
    let response = raw_exchange(server.port, &request, ReadMode::Drain);
    let response = parse_http_response(&response);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, RANGE_CONTENT);
}
