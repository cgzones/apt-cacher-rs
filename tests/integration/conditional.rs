//! Conditional requests on cached files: `If-Modified-Since`, `If-None-Match`, `ETag` and `Last-Modified` validators.

use std::time::Duration;

use crate::headers::assert_http_date;
use crate::mock_upstream::*;
use crate::range::{RANGE_CONTENT, RANGE_DEB_CACHE, RANGE_DEB_URL};
use crate::testbed::*;

// ---------------------------------------------------------------------------
// If-Modified-Since / 304
// ---------------------------------------------------------------------------

/// A fresh cached volatile file answers a future `If-Modified-Since` with an
/// empty 304, and a past or unparsable one with the full body. The
/// permanent-`.deb` path takes the same decision.
#[test]
fn if_modified_since_on_cached_files() {
    const FUTURE: &str = "Sun, 01 Jan 2090 00:00:00 GMT";
    const PAST: &str = "Thu, 01 Jan 1970 00:00:00 GMT";

    let server = TestServer::start();

    // Volatile files must be fresh (< 30 s) for the conditional path to apply.
    for (cache_rel, url, content) in [
        (
            "deb.debian.invalid/debian/dists/bookworm_Release",
            "http://deb.debian.invalid/debian/dists/bookworm/Release",
            &b"volatile file content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_InRelease",
            "http://deb.debian.invalid/debian/dists/bookworm/InRelease",
            &b"InRelease content"[..],
        ),
        (
            "deb.debian.invalid/debian/dists/bookworm_main_binary-amd64_Packages",
            "http://deb.debian.invalid/debian/dists/bookworm/main/binary-amd64/Packages",
            &b"uncompressed Packages"[..],
        ),
    ] {
        server.seed_fresh_volatile(cache_rel, content);
        let resp = get_with_header(&server, url, "If-Modified-Since", FUTURE);
        assert_eq!(resp.status(), 304, "{url}");
        assert!(
            resp.bytes().expect("failed to read body").is_empty(),
            "{url}: 304 response should have an empty body"
        );

        for stale in [PAST, "NOTADATE"] {
            let resp = get_with_header(&server, url, "If-Modified-Since", stale);
            assert_eq!(resp.status(), 200, "{url} with {stale}");
            let body = resp.bytes().expect("failed to read body");
            assert_eq!(&body[..], content, "{url} with {stale}");
        }
    }

    // A permanent pool .deb: its mtime is the validator just the same.
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let resp = get_with_header(&server, RANGE_DEB_URL, "If-Modified-Since", FUTURE);
    assert_eq!(resp.status(), 304);
    assert!(resp.bytes().expect("failed to read body").is_empty());
}

// ---------------------------------------------------------------------------
// ETag tests
// ---------------------------------------------------------------------------
pub(crate) const ETAG_DEB_CACHE: &str = "deb.debian.invalid/debian/etagdeb_1.0_amd64.deb";

pub(crate) const ETAG_DEB_URL: &str =
    "http://deb.debian.invalid/debian/pool/main/e/etagdeb/etagdeb_1.0_amd64.deb";

#[test]
fn etag_in_cached_response() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, b"etag deb content", "\"abc123\"");
    let resp = server.get(ETAG_DEB_URL);
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "etag"), "\"abc123\"");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"etag deb content");
}

#[test]
fn if_none_match_matching_returns_304() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, b"etag deb content", "\"abc123\"");
    let resp = get_with_header(&server, ETAG_DEB_URL, "If-None-Match", "\"abc123\"");
    assert_eq!(resp.status(), 304);
    assert_eq!(header_of(&resp, "etag"), "\"abc123\"");
    let body = resp.bytes().expect("failed to read body");
    assert!(body.is_empty(), "304 response should have empty body");
}

/// The remaining `If-None-Match` forms against the same stored `"abc123"`:
/// the wildcard and a list containing it match (304, empty body), weak
/// comparison matches too (RFC 9110 section 13.1.2), a different validator
/// does not.
#[test]
fn if_none_match_variants() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, b"etag deb content", "\"abc123\"");
    for (if_none_match, status, expected) in [
        ("*", 304u16, &b""[..]),
        ("\"x\", \"abc123\", \"y\"", 304, &b""[..]),
        ("W/\"abc123\"", 304, &b""[..]),
        ("\"different\"", 200, &b"etag deb content"[..]),
    ] {
        let resp = get_with_header(&server, ETAG_DEB_URL, "If-None-Match", if_none_match);
        assert_eq!(resp.status(), status, "{if_none_match}");
        let body = resp.bytes().expect("failed to read body");
        assert_eq!(&body[..], expected, "{if_none_match}");
    }
}

/// A satisfied precondition wins over `Range` (RFC 9110 section 13.2.2
/// evaluates `If-None-Match` / `If-Modified-Since` before `Range`): the
/// answer is a bare 304 with no body and none of the entity-framing headers
/// a 206 would carry.
#[test]
fn conditional_precedence_over_range() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, b"etag deb content", "\"abc123\"");
    let client = proxy_client(&server);
    for (name, value) in [
        ("If-None-Match", "\"abc123\""),
        ("If-Modified-Since", "Sun, 01 Jan 2090 00:00:00 GMT"),
    ] {
        let resp = client
            .get(ETAG_DEB_URL)
            .header(name, value)
            .header("Range", "bytes=0-9")
            .send()
            .expect("request failed");
        assert_eq!(resp.status(), 304, "{name} + Range");
        for absent in ["content-range", "content-length", "accept-ranges"] {
            assert!(
                resp.headers().get(absent).is_none(),
                "{name} + Range: a 304 must not carry {absent}, got {:?}",
                resp.headers().get(absent)
            );
        }
        assert!(
            resp.bytes().expect("failed to read body").is_empty(),
            "{name} + Range: 304 response should have an empty body"
        );
    }
}

#[test]
fn no_etag_xattr_no_header() {
    let server = TestServer::start();
    server.seed_cache(ETAG_DEB_CACHE, b"no etag content");
    let resp = server.get(ETAG_DEB_URL);
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("etag").is_none(),
        "should not have ETag header when no xattr"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], b"no etag content");
    // If-None-Match should be gracefully ignored
    let resp2 = get_with_header(&server, ETAG_DEB_URL, "If-None-Match", "\"abc123\"");
    assert_eq!(resp2.status(), 200);
    let body2 = resp2.bytes().expect("failed to read body");
    assert_eq!(&body2[..], b"no etag content");
}

#[test]
fn etag_forwarded_to_initial_client() {
    let body = resume_test_body(4096);
    let upstream =
        MockUpstream::fixed(ResponseSpec::deb(&body).header("ETag: \"upstream-etag-123\""));

    // http-only + no upgrade probing so the request counter stays exact (an
    // HTTPS-upgrade attempt against the plain-TCP mock would also be counted).
    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/e/etagfwd/etagfwd_1.0_amd64.deb");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        header_of(&resp, "etag"),
        "\"upstream-etag-123\"",
        "initial client should receive the upstream ETag"
    );
    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..]);
    assert_eq!(upstream.connection_count(), 1);
}

#[test]
fn invalid_upstream_etag_not_forwarded() {
    let body = resume_test_body(4096);
    // Unquoted ETag is invalid per RFC 9110
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body).header("ETag: invalid-no-quotes"));

    // See etag_forwarded_to_initial_client for the http-only rationale.
    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/i/invtag/invtag_1.0_amd64.deb");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("etag").is_none(),
        "invalid upstream ETag should not be forwarded to the client"
    );
    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..]);
    assert_eq!(upstream.connection_count(), 1);
}

/// A well-formed but oversized upstream `ETag` is discarded like a malformed
/// one, on every backend: it would otherwise be kept per cached file in the
/// metadata store (whose cap assumes short values) and relayed to clients.
/// The warn line reports its length, not the value.
#[test]
fn oversized_upstream_etag_is_discarded() {
    let body = resume_test_body(4096);
    let etag = format!("\"{}\"", "e".repeat(1998));
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body).header(format!("ETag: {etag}")));

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/b/bigtag/bigtag_1.0_amd64.deb");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("etag").is_none(),
        "an oversized upstream ETag must not be forwarded"
    );
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    // the discarded value must be reported by its length
    server.expect_log("sent a 2000 byte ETag", Duration::from_secs(5));

    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/bigtag_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.etag").expect("read xattr"),
        None,
        "an oversized ETag must not be persisted"
    );
    let hit = client.get(&url).send().expect("cache-hit request failed");
    assert_eq!(hit.status(), 200);
    assert!(
        hit.headers().get("etag").is_none(),
        "a cache hit must not serve an oversized ETag from the metadata store"
    );
    assert_eq!(&hit.bytes().expect("body")[..], &body[..]);
    assert_eq!(upstream.connection_count(), 1);
}

#[test]
fn malformed_last_modified_xattr_discarded_and_removed() {
    // A garbage `user.apt_cacher_rs.last_modified` xattr on a cached file must
    // be discarded (falling back to the file mtime for conditional requests)
    // and self-healed by removing the xattr.
    let server = TestServer::start();
    server.seed_cache(RANGE_DEB_CACHE, RANGE_CONTENT);
    let path = server.cache_dir().join(RANGE_DEB_CACHE);
    xattr::set(
        &path,
        "user.apt_cacher_rs.last_modified",
        b"not an http date",
    )
    .expect("set malformed xattr");

    // The file's mtime (now) is newer than the IMS date -> full 200 response.
    let resp = get_with_header(
        &server,
        RANGE_DEB_URL,
        "If-Modified-Since",
        "Wed, 01 Jan 2025 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 200);
    assert_eq!(&resp.bytes().expect("body")[..], RANGE_CONTENT);

    // malformed xattr should be warned about
    server.expect_log("Discarding malformed Last-Modified", Duration::from_secs(2));
    assert_eq!(
        xattr::get(&path, "user.apt_cacher_rs.last_modified").expect("read xattr"),
        None,
        "malformed xattr must be removed (self-healing)"
    );
}

/// An upstream `Last-Modified` that is not an HTTP-date is discarded before it
/// reaches the client response or the cache file's xattr, on every backend
/// (hyper and splice share `cache_metadata::check_upstream_validators`).
/// A garbage value must neither be echoed to the client nor persisted; the
/// well-formed `ETag` on the same response is kept.
#[test]
fn upstream_invalid_last_modified_discarded_before_xattr() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, &body)
            .header("Content-Type: application/vnd.debian.binary-package")
            .header("Last-Modified: not an http date")
            .header("ETag: \"kept\""),
    );

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/b/badlm/badlm_1.0_amd64.deb");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    // Both backends replace the discarded value with one synthesized from
    // the download file's creation date -- the value every later cache hit
    // of this file reports too (`CacheInfo::with_meta`), so the first client
    // holds a usable `If-Modified-Since` validator, never the garbage.
    let lm = header_of(&resp, "last-modified");
    assert_ne!(
        lm, "not an http date",
        "garbage upstream Last-Modified must not be forwarded to the client"
    );
    assert_http_date(lm, "synthesized Last-Modified");
    assert_eq!(
        header_of(&resp, "etag"),
        "\"kept\"",
        "the well-formed ETag on the same response is forwarded"
    );
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    assert_eq!(upstream.connection_count(), 1);

    // the discarded value must be warned about
    server.expect_log("sent an invalid Last-Modified", Duration::from_secs(5));

    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/badlm_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.last_modified").expect("read xattr"),
        None,
        "a malformed upstream Last-Modified must not be persisted"
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.etag").expect("read xattr"),
        Some(b"\"kept\"".to_vec()),
        "the well-formed ETag on the same response is persisted"
    );

    // Without a stored validator the conditional path falls back to the file
    // mtime (just now), so an If-Modified-Since in the future yields 304 on
    // every backend, exactly as after a hyper download.
    let resp = get_with_header(
        &server,
        &url,
        "If-Modified-Since",
        "Sat, 01 Jan 2050 00:00:00 GMT",
    );
    assert_eq!(resp.status(), 304);
    assert_eq!(
        upstream.connection_count(),
        1,
        "the conditional request must be answered from cache"
    );
}

// ---------------------------------------------------------------------------
// Upstream revalidation validators
// ---------------------------------------------------------------------------

/// Seed a stale volatile `Release` for `upstream`, request it through the
/// proxy and return the one revalidation request upstream
/// received. `etag`/`last_modified` are stored as the xattrs a previous
/// download would have left.
fn revalidation_request(etag: Option<&str>, last_modified: Option<&str>) -> MockRequest {
    let body = b"fresh release";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, body));
    let server = TestServer::for_mock("");

    let rel = upstream.cache_rel("debian/dists/bookworm_Release");
    // Not `seed_stale_volatile`, which stores a `Last-Modified` of its own.
    server.seed_cache(&rel, b"stale release");
    let path = server.cache_dir().join(&rel);
    backdate(&path, Duration::from_mins(2));
    if let Some(etag) = etag {
        xattr::set(&path, "user.apt_cacher_rs.etag", etag.as_bytes()).expect("set ETag xattr");
    }
    if let Some(last_modified) = last_modified {
        xattr::set(
            &path,
            "user.apt_cacher_rs.last_modified",
            last_modified.as_bytes(),
        )
        .expect("set Last-Modified xattr");
    }

    assert_served(
        &server,
        upstream.url("/debian/dists/bookworm/Release"),
        body,
    );
    upstream.only_request()
}

/// Revalidation asks the upstream about *its* representation: the
/// `If-Modified-Since` it sends is the stored upstream `Last-Modified`, not
/// the local file's mtime. The mtime only records when the copy was last
/// fetched or revalidated, which says nothing about the upstream's version:
/// a replayed or lagging copy dated by its fetch time would keep drawing
/// 304s from an upstream whose own `Last-Modified` is older than that.
#[test]
fn revalidation_sends_stored_last_modified_as_ims() {
    let stored = "Tue, 01 Oct 2024 10:00:00 GMT";
    let request = revalidation_request(Some("\"stored-etag\""), Some(stored));
    assert_eq!(
        request.header("if-modified-since"),
        Some(stored),
        "{request:?}"
    );
    assert_eq!(
        request.header("if-none-match"),
        Some("\"stored-etag\""),
        "{request:?}"
    );
}

/// Without a stored upstream `Last-Modified` there is no date to ask about:
/// no `If-Modified-Since` is sent, while a stored `ETag` still goes out as
/// `If-None-Match`.
#[test]
fn revalidation_without_stored_last_modified_sends_no_ims() {
    let request = revalidation_request(Some("\"stored-etag\""), None);
    assert_eq!(request.header("if-modified-since"), None, "{request:?}");
    assert_eq!(
        request.header("if-none-match"),
        Some("\"stored-etag\""),
        "{request:?}"
    );
}

#[test]
fn if_none_match_wildcard_matches_untagged_cached_representation() {
    let server = TestServer::start();
    server.seed_cache(ETAG_DEB_CACHE, b"untagged body");
    let response = get_with_header(&server, ETAG_DEB_URL, "If-None-Match", "*");
    assert_eq!(response.status(), 304);
    assert!(response.bytes().unwrap().is_empty());
}

#[test]
fn repeated_if_none_match_fields_include_later_matches() {
    let server = TestServer::start();
    server.seed_cache_with_etag(ETAG_DEB_CACHE, b"tagged body", "\"v1\"");
    let request = format!("GET {ETAG_DEB_URL} HTTP/1.1\r\nHost: deb.debian.invalid\r\nIf-None-Match: \"other,tag\"\r\nIf-None-Match: W/\"v1\"\r\nConnection: close\r\n\r\n").into_bytes();
    let response = parse_http_response(&raw_exchange(server.port, &request, ReadMode::Drain));
    assert_eq!(response.status, 304);
    assert_eq!(response.body, [] as [u8; 0]);
}

#[test]
fn revalidation_updates_stored_last_modified() {
    const UPDATED: &str = "Thu, 02 Jan 2025 00:00:00 GMT";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(304, b"")
            .header("ETag: \"v1\"")
            .header(format!("Last-Modified: {UPDATED}")),
    );
    let server = TestServer::for_mock("");
    let path = upstream.cache_rel("debian/dists/sid_Release");
    server.seed_cache_with_etag(&path, b"release", "\"v1\"");
    server.seed_stale_volatile(&path, b"release");
    let url = upstream.url("/debian/dists/sid/Release");
    for _ in 0..2 {
        let response = server.get(&url);
        assert_eq!(response.status(), 200);
        assert_eq!(header_of(&response, "last-modified"), UPDATED);
        assert_eq!(response.bytes().unwrap(), b"release"[..]);
    }
    assert_eq!(upstream.recorded_paths().len(), 1);
}

/// Invalid 304 validators must not replace the selected representation's
/// metadata in either the process-local store or its persistent xattrs.
#[test]
fn revalidation_discards_invalid_validators_before_publication() {
    const STORED_ETAG: &str = "\"stored\"";
    const BODY: &[u8] = b"release";

    for (case, etag, last_modified) in [
        (
            "malformed",
            "not-an-etag".to_owned(),
            "not-a-date".to_owned(),
        ),
        (
            "oversized",
            format!("\"{}\"", "a".repeat(2048)),
            "x".repeat(2048),
        ),
    ] {
        let upstream = MockUpstream::fixed(
            ResponseSpec::new(304, b"")
                .header(format!("ETag: {etag}"))
                .header(format!("Last-Modified: {last_modified}")),
        );
        let server = TestServerBuilder::new()
            .allowed_mirrors(&["127.0.0.1"])
            .config("http_only_mirrors = ['127.0.0.1']\nhttps_upgrade_mode = 'Never'\n")
            .start();
        let path = upstream.cache_rel("debian/dists/sid_Release");
        server.seed_cache_with_etag(&path, BODY, STORED_ETAG);
        server.seed_stale_volatile(&path, BODY);
        let url = upstream.url("/debian/dists/sid/Release");

        for phase in ["revalidated response", "warm cache hit"] {
            let response = server.get(&url);
            assert_eq!(response.status(), 200, "{case}: {phase}");
            assert_eq!(header_of(&response, "etag"), STORED_ETAG, "{case}: {phase}");
            assert_eq!(
                header_of(&response, "last-modified"),
                MOCK_LAST_MODIFIED,
                "{case}: {phase}"
            );
            assert_eq!(
                response.bytes().expect("cached body"),
                BODY,
                "{case}: {phase}"
            );
        }
        assert_eq!(
            upstream.recorded_paths().len(),
            1,
            "{case}: revalidate only once"
        );
        let cached = server.cache_dir().join(&path);
        for (name, expected) in [
            ("user.apt_cacher_rs.etag", STORED_ETAG),
            ("user.apt_cacher_rs.last_modified", MOCK_LAST_MODIFIED),
        ] {
            assert_eq!(
                xattr::get(&cached, name).expect("read persisted validator"),
                Some(expected.as_bytes().to_vec()),
                "{case}: published and persisted {name} agree"
            );
        }
    }
}
