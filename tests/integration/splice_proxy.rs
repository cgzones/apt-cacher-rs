//! The splice backend's download path: caching, volatile 304 handling, redirects, disconnects, HTTPS-upgrade counters.

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use crate::mock_upstream::*;
use crate::resume::reqwest_err_is_incomplete_message;
use crate::testbed::*;

/// splice proxy downloads a .deb file and caches it correctly
#[test]
fn splice_proxy_downloads_and_caches_deb() {
    let body = resume_test_body(8192);
    let upstream = MockUpstream::simple(&body, "application/vnd.debian.binary-package");

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/f/foo/foo_1.0_amd64.deb");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    // File should be cached
    server.assert_cached(&upstream.cache_rel("debian/foo_1.0_amd64.deb"), &body);

    // Second request should be served from cache
    assert_served(&server, &url, &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "second request should not hit upstream"
    );
}

/// splice proxy correctly serves a pre-cached .deb via sendfile (not splice proxy)
#[test]
fn splice_prefers_sendfile_for_cached_deb() {
    let body = b"cached deb content for splice test";
    let upstream = MockUpstream::simple(body, "application/vnd.debian.binary-package");

    let server = TestServer::for_mock("");

    // Pre-seed the cache
    let cache_rel = upstream.cache_rel("debian/bar_2.0_amd64.deb");
    server.seed_cache(&cache_rel, body);

    let url = upstream.url("/debian/pool/main/b/bar/bar_2.0_amd64.deb");
    assert_served(&server, &url, body);

    // Should not have contacted upstream at all
    assert_eq!(
        upstream.connection_count(),
        0,
        "cached file should not trigger upstream request"
    );
}

/// splice proxy serves volatile (Packages) files correctly
#[test]
fn splice_proxy_serves_volatile_packages() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::simple(&body, "application/octet-stream");

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/dists/bookworm/main/binary-amd64/Packages.gz");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    // Volatile file should be cached with flattened name
    server.assert_cached(
        &upstream.cache_rel("debian/dists/bookworm_main_binary-amd64_Packages.gz"),
        &body,
    );
}

/// splice proxy serves volatile Release files correctly
#[test]
fn splice_proxy_serves_volatile_release() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::simple(&body, "application/octet-stream");

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    server.assert_cached(&upstream.cache_rel("debian/dists/bookworm_Release"), &body);
}

/// splice proxy serves `ByHash` files correctly (permanent cache)
#[test]
fn splice_proxy_serves_byhash() {
    let body = resume_test_body(2048);
    let upstream = MockUpstream::simple(&body, "application/octet-stream");

    let server = TestServer::for_mock("");

    // ByHash digests must be exactly 64 (SHA256) or 128 (SHA512) hex chars.
    // The URL digest must match the body so the proxy's checksum verification
    // accepts the download and caches it.
    let hash = sha256_hex(&body);
    let url = upstream.url(&format!(
        "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{hash}"
    ));
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    // ByHash is permanent — second request should be served from cache
    assert_served(&server, &url, &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "second ByHash request should not hit upstream"
    );

    server.assert_cached(
        &upstream.cache_rel(&format!("debian/dists/by-hash/{hash}")),
        &body,
    );
}

/// The destination directory is created at commit time (on the `rename`'s
/// `ENOENT`), not eagerly per download. `ByHash` is the sharpest case: its
/// entry directory is a sibling of the `tmp/` the `.partial` lives in, so
/// nothing before the rename can have created it. Two downloads into the
/// same directory cover both arms -- the first takes the `ENOENT` fallback,
/// the second the plain-rename fast path.
#[test]
fn splice_proxy_creates_the_entry_directory_at_commit() {
    let first = resume_test_body(2048);
    let second: Vec<u8> = (0u8..=255).rev().cycle().take(3072).collect();
    let second_hash = sha256_hex(&second);
    let bodies = [first.clone(), second.clone()];
    let upstream = MockUpstream::routing(move |req| {
        let idx = usize::from(req.line.contains(&second_hash));
        ResponseSpec::new(200, &bodies[idx]).header("Content-Type: application/octet-stream")
    });

    let server = TestServer::for_mock("");

    let entry_dir = server
        .cache_dir()
        .join(upstream.cache_rel("debian/dists/by-hash"));
    assert!(
        !entry_dir.exists(),
        "the entry directory must not exist before the first download: `{}`",
        entry_dir.to_string_lossy()
    );

    for body in [&first, &second] {
        let hash = sha256_hex(body);
        let url = upstream.url(&format!(
            "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/{hash}"
        ));
        assert_served(&server, &url, body);

        server.assert_cached(
            &upstream.cache_rel(&format!("debian/dists/by-hash/{hash}")),
            body,
        );
    }
}

/// A commit that fails after the response went out (here: the final
/// `rename(2)` finds a directory squatting on the entry path, `EISDIR`) is
/// an inner ERROR naming the on-disk paths, not a connection failure: the
/// client got its whole 200 body, the next pipelined request on the same
/// socket is answered, nothing is cached and no completion line (hence no
/// `Download`/`Delivery` row) is written.
///
/// The planted directory is only the means: it stands for any rename that
/// fails after the body went out (a full or read-only disk), which the
/// daemon must handle whatever `docs/threat-model.md` says about outside
/// changes. It is planted only once the download is under way: the entry
/// path is also what the serve path would `stat` for a cache hit, so it
/// must not exist when the request is classified. `rename(2)` onto a
/// directory fails for root too, so no permission games and no skip.
#[test]
fn splice_post_body_rename_failure_keeps_the_connection_alive() {
    const FOLLOWUP: &[u8] = b"the next response";
    let body = resume_test_body(4 * 1024 * 1024);
    // ~2.6 MB/s: the body takes ~1.6 s, ample time to plant the directory
    // after the first upstream chunk landed and before the rename.
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(25));
    let server = TestServer::for_mock("http_timeout = 60");
    server.seed_cache(
        &upstream.cache_rel("debian/followup_1.0_amd64.deb"),
        FOLLOWUP,
    );
    let entry_path = server
        .cache_dir()
        .join(upstream.cache_rel("debian/squat_1.0_amd64.deb"));
    assert!(!entry_path.exists());

    let url = upstream.url("/debian/pool/main/s/squat/squat_1.0_amd64.deb");
    let followup = upstream.url("/debian/pool/main/f/followup/followup_1.0_amd64.deb");
    let mut stream =
        TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(30) * timing_scale()))
        .expect("read timeout");
    write!(
        stream,
        "GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n\
         GET {followup} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .expect("write pipelined requests");

    // The head is out once the first body chunk left the mock; from here on
    // the entry path is only touched by the commit's rename.
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || upstream
            .sent_bytes()
            > 0),
        "the download must have started"
    );
    std::fs::create_dir_all(&entry_path).expect("plant a directory on the entry path");

    let mut raw = Vec::new();
    std::io::Read::read_to_end(&mut stream, &mut raw).expect("drain pipeline");
    let (responses, trailing) = parse_http_responses(&raw);
    assert_eq!(
        responses.len(),
        2,
        "both responses must be complete on the surviving connection"
    );
    assert!(trailing.is_empty(), "no extra response bytes");
    assert_eq!(responses[0].status, 200);
    assert_eq!(responses[0].body, body, "the client gets the whole body");
    assert_eq!(responses[1].status, 200);
    assert_eq!(responses[1].body, FOLLOWUP);
    assert_eq!(upstream.connection_count(), 1);

    let report = server.wait_for_log_line(
        "Failed to rename temp file",
        Duration::from_secs(10) * timing_scale(),
    );
    assert!(report.contains("ERROR"), "{report}");
    assert!(
        report.contains(&format!("to `{}`", entry_path.to_string_lossy())),
        "the ERROR must name the on-disk cache path: {report}"
    );
    let logs = server.log_snapshot();
    assert!(
        !logs
            .iter()
            .any(|line| line.contains("Served and cached file")),
        "an uncommitted download has no completion line and no DB rows:\n{}",
        logs.join("\n")
    );
    assert!(
        entry_path.is_dir(),
        "nothing may be cached at `{}`",
        entry_path.to_string_lossy()
    );
    // The complete `.partial` is kept for a later resume rather than thrown
    // away with the failed rename.
    // the failed commit keeps the partial
    server.expect_log(
        "Keeping partial download file",
        Duration::from_secs(10) * timing_scale(),
    );
    let partial = test_partial_path(server.cache_dir(), &upstream, "squat_1.0_amd64.deb");
    assert_eq!(
        std::fs::read(&partial).expect("read the kept partial"),
        body,
        "the kept partial holds the whole body"
    );
}

/// splice proxy serves Sources.gz files correctly
#[test]
fn splice_proxy_serves_sources() {
    let body = resume_test_body(2048);
    let upstream = MockUpstream::simple(&body, "application/octet-stream");

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/dists/bookworm/main/source/Sources.gz");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    server.assert_cached(
        &upstream.cache_rel("debian/dists/bookworm_main_Sources.gz"),
        &body,
    );
}

/// splice proxy sends correct upstream path for volatile resource types
#[test]
fn splice_proxy_sends_correct_upstream_path_volatile() {
    let body = resume_test_body(2048);
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body));

    let server = TestServer::for_mock("");

    // InRelease file
    let url = upstream.url("/debian/dists/bookworm/InRelease");
    assert_served(&server, &url, &body);

    // Packages file
    let url = upstream.url("/debian/dists/bookworm/main/binary-amd64/Packages.xz");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 2);

    let paths = upstream.recorded_paths();
    assert_eq!(paths.len(), 2, "expected two upstream requests");
    assert_eq!(
        paths[0], "/debian/dists/bookworm/InRelease",
        "InRelease path must be preserved"
    );
    assert_eq!(
        paths[1], "/debian/dists/bookworm/main/binary-amd64/Packages.xz",
        "Packages path must be preserved"
    );
    drop(paths);
}

/// sendfile serves a fresh volatile file from cache without hitting upstream
#[test]
fn splice_sendfile_serves_fresh_volatile_from_cache() {
    let body = b"fresh volatile content via sendfile";
    let upstream = MockUpstream::simple(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    // Pre-seed a volatile Release file and touch it so it's fresh (< 30s)
    let cache_rel = upstream.cache_rel("debian/dists/bookworm_Release");
    server.seed_fresh_volatile(&cache_rel, body);

    let url = upstream.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, body);

    // Should not have contacted upstream — file is fresh in cache
    assert_eq!(
        upstream.connection_count(),
        0,
        "fresh volatile file should be served from cache without upstream request"
    );
}

/// sendfile treats a stale (>30s) volatile file as a cache miss
#[test]
fn splice_sendfile_stale_volatile_fetches_upstream() {
    let stale_body = b"stale content";
    let fresh_body = resume_test_body(2048);
    let upstream = MockUpstream::simple(&fresh_body, "application/octet-stream");

    let server = TestServer::for_mock("");

    // Pre-seed a volatile file backdated past the 30 s freshness window.
    server.seed_stale_volatile(
        &upstream.cache_rel("debian/dists/bookworm_Release"),
        stale_body,
    );

    // Should serve the fresh upstream content.
    let url = upstream.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, &fresh_body);

    // Should have contacted upstream since the cached file is stale
    assert_eq!(
        upstream.connection_count(),
        1,
        "stale volatile file should trigger upstream fetch"
    );
}

/// splice proxy sends If-Modified-Since and If-None-Match headers for stale volatile files
#[test]
fn splice_stale_volatile_sends_conditional_headers() {
    let body = b"volatile content for header check";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    // A volatile Release file with both stored validators, stale so it is
    // revalidated.
    let cache_rel = upstream.cache_rel("debian/dists/bookworm_Release");
    server.seed_cache_with_etag(&cache_rel, body, "\"test-etag-123\"");
    server.seed_stale_volatile(&cache_rel, body);

    let url = upstream.url("/debian/dists/bookworm/Release");
    let resp = server.get(&url);
    // 304 from upstream → proxy serves cached content as 200
    assert_eq!(resp.status(), 200);

    assert_eq!(
        upstream.connection_count(),
        1,
        "should have contacted upstream exactly once"
    );

    let request = upstream.only_request();
    assert_eq!(
        request.header("if-modified-since"),
        Some(MOCK_LAST_MODIFIED)
    );
    assert_eq!(request.header("if-none-match"), Some("\"test-etag-123\""));
}

/// splice proxy returns cached content when upstream returns 304 for stale volatile
#[test]
fn splice_stale_volatile_304_serves_cached_content() {
    let body = b"cached volatile body for 304 test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&upstream.cache_rel("debian/dists/bookworm_Release"), body);

    // A 200 with the original cached content, not the raw 304.
    let url = upstream.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, body);

    assert_eq!(
        upstream.connection_count(),
        1,
        "should have contacted upstream exactly once"
    );
}

/// Regression: the splice path must follow an upstream redirect BEFORE its
/// 304/resume/passthrough handling. A stale volatile index whose mirror answers
/// the conditional GET with a 301 to a second endpoint — which then returns 304
/// to the (redirect-carried) conditional request — must be served FROM CACHE as
/// a 200, not relayed as a bare 304 to a client that made an unconditional GET.
#[test]
fn splice_redirect_then_304_serves_cached_content() {
    let body = b"cached volatile body behind a redirect";

    // Redirect target: returns 304 when the conditional headers are present
    // (they are carried across the redirect), else 200 with the body.
    let target = MockUpstream::conditional(body, "application/octet-stream");

    // Initial mirror: always 301 -> the redirect target, regardless of headers.
    let location = target.url("/debian/dists/bookworm/Release");
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(301, Vec::new()).header(format!("Location: {location}")),
    );

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&mirror.cache_rel("debian/dists/bookworm_Release"), body);

    // A 200 with the cached content, not the target's relayed (empty) 304.
    let url = mirror.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, body);

    assert_eq!(
        mirror.connection_count(),
        1,
        "should have contacted the redirecting mirror exactly once"
    );
    assert_eq!(
        target.connection_count(),
        1,
        "should have followed the redirect to the target exactly once"
    );
}

/// After a 304, the volatile file's freshness is refreshed so a second request
/// within 30s is served from cache without contacting upstream again.
#[test]
fn splice_stale_volatile_304_refreshes_freshness() {
    let body = b"volatile body for freshness refresh test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&upstream.cache_rel("debian/dists/bookworm_Release"), body);

    let url = upstream.url("/debian/dists/bookworm/Release");

    // First request: stale → upstream 304 → serve cached + update mtime
    assert_served(&server, &url, body);

    // Second request: should be fresh (< 30s since mtime was just updated)
    assert_served(&server, &url, body);

    assert_eq!(
        upstream.connection_count(),
        1,
        "second request should be served from cache without upstream contact"
    );
}

/// splice proxy sends only If-Modified-Since (no If-None-Match) when cached file
/// has no `ETag`, and the 304 flow still works correctly.
#[test]
fn splice_stale_volatile_304_no_etag_still_works() {
    let body = b"volatile content without etag";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&upstream.cache_rel("debian/dists/bookworm_Release"), body);

    let url = upstream.url("/debian/dists/bookworm/Release");
    assert_served(&server, &url, body);

    assert_eq!(upstream.connection_count(), 1);

    let request = upstream.only_request();
    assert_eq!(
        request.header("if-modified-since"),
        Some(MOCK_LAST_MODIFIED)
    );
    assert_eq!(request.header("if-none-match"), None);
}

/// splice proxy: when upstream returns 304 and client sent If-Modified-Since
/// in the future, proxy should return 304 to the client instead of 200.
#[test]
fn splice_304_with_client_if_modified_since_returns_304() {
    let body = b"volatile body for client IMS 304 test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&upstream.cache_rel("debian/dists/bookworm_Release"), body);

    let url = upstream.url("/debian/dists/bookworm/Release");

    // Client sends If-Modified-Since far in the future → 304
    let resp = get_with_header(
        &server,
        &url,
        "If-Modified-Since",
        "Sun, 01 Jan 2090 00:00:00 GMT",
    );

    assert_eq!(
        resp.status(),
        304,
        "client IMS in the future should get 304"
    );
    let resp_body = resp.bytes().expect("body");
    assert!(resp_body.is_empty(), "304 response should have empty body");
}

/// splice proxy: when upstream returns 304 and client sent If-Modified-Since
/// in the past, proxy should return 200 with the cached body.
#[test]
fn splice_304_with_client_if_modified_since_past_returns_200() {
    let body = b"volatile body for client IMS past test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    server.seed_stale_volatile(&upstream.cache_rel("debian/dists/bookworm_Release"), body);

    let url = upstream.url("/debian/dists/bookworm/Release");

    // Client sends If-Modified-Since in the past → 200 with body
    let resp = get_with_header(
        &server,
        &url,
        "If-Modified-Since",
        "Thu, 01 Jan 1970 00:00:00 GMT",
    );

    assert_eq!(resp.status(), 200, "client IMS in the past should get 200");
    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], body);
}

/// splice proxy: when upstream returns 304 and client sent matching
/// If-None-Match, proxy should return 304 to the client.
#[test]
fn splice_304_with_client_if_none_match_returns_304() {
    let body = b"volatile body for client INM 304 test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    let cache_rel = upstream.cache_rel("debian/dists/bookworm_Release");
    server.seed_cache_with_etag(&cache_rel, body, "\"splice-304-etag\"");
    backdate(&server.cache_dir().join(&cache_rel), Duration::from_mins(2));

    let url = upstream.url("/debian/dists/bookworm/Release");

    // Client sends matching If-None-Match → 304
    let resp = get_with_header(&server, &url, "If-None-Match", "\"splice-304-etag\"");

    assert_eq!(resp.status(), 304, "matching If-None-Match should get 304");
    let resp_body = resp.bytes().expect("body");
    assert!(resp_body.is_empty(), "304 response should have empty body");
}

/// splice proxy: when upstream returns 304 and client sent non-matching
/// If-None-Match, proxy should return 200 with the cached body.
#[test]
fn splice_304_with_client_if_none_match_mismatch_returns_200() {
    let body = b"volatile body for client INM mismatch test";
    let upstream = MockUpstream::conditional(body, "application/octet-stream");

    let server = TestServer::for_mock("");

    let cache_rel = upstream.cache_rel("debian/dists/bookworm_Release");
    server.seed_cache_with_etag(&cache_rel, body, "\"splice-304-etag\"");
    backdate(&server.cache_dir().join(&cache_rel), Duration::from_mins(2));

    let url = upstream.url("/debian/dists/bookworm/Release");

    // Client sends non-matching If-None-Match → 200 with body
    let resp = get_with_header(&server, &url, "If-None-Match", "\"different-etag\"");

    assert_eq!(
        resp.status(),
        200,
        "non-matching If-None-Match should get 200"
    );
    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], body);
}

/// splice proxy: concurrent clients get correct data and only 1 upstream request
#[test]
fn splice_proxy_concurrent_single_upstream() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/s/slow/slow_1.0_amd64.deb");

    let results = concurrent_get(&server, &url, 3);

    let expected_body = resume_test_body(10_000);

    for (i, (status, body)) in results.into_iter().enumerate() {
        assert_eq!(status, 200, "client {i} got unexpected status");
        assert_eq!(body.len(), 10_000, "client {i} got wrong body length");
        assert_eq!(body, expected_body, "client {i} got wrong body content");
    }

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request should be made"
    );
}

/// splice proxy: response has correct headers
#[test]
fn splice_proxy_response_headers() {
    let body = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let upstream = MockUpstream::simple(&body, "application/vnd.debian.binary-package");

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/h/hdr/hdr_1.0_amd64.deb");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);

    assert_eq!(
        header_of(&resp, "content-length"),
        "4",
        "Content-Length should match body size"
    );
    assert_eq!(header_of(&resp, "via"), "1.1 apt-cacher-rs");
    assert_eq!(header_of(&resp, "last-modified"), MOCK_LAST_MODIFIED);

    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..]);
    assert_eq!(upstream.connection_count(), 1);
}

/// Regression: the splice proxy must send the full original URI path to the
/// upstream server (e.g. `/debian/pool/main/f/foo/foo_1.0_amd64.deb`), not a
/// truncated `/{mirror_path}/{debname}` form that loses the pool directory
/// structure and causes 404s.
#[test]
fn splice_proxy_sends_correct_upstream_path() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body));

    let server = TestServer::for_mock("");

    // Use a deep pool path — the regression sent only `/debian/foo_1.0_amd64.deb`
    // instead of the full `/debian/pool/main/f/foo/foo_1.0_amd64.deb`.
    let url = upstream.url("/debian/pool/main/f/foo/foo_1.0_amd64.deb");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    let received_path = {
        let paths = upstream.recorded_paths();
        assert_eq!(paths.len(), 1, "expected exactly one upstream request");
        paths[0].clone()
    };
    assert_eq!(
        received_path, "/debian/pool/main/f/foo/foo_1.0_amd64.deb",
        "splice proxy must send the full original URI path to upstream"
    );
}

/// Regression: same as above but with a deeper, more realistic pool path
/// that includes the source package name directory nesting.
#[test]
fn splice_proxy_sends_correct_upstream_path_deep() {
    let body = resume_test_body(2048);
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/contrib/liba/libapt/libapt_2.0_amd64.deb");
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 1);

    let received_path = {
        let paths = upstream.recorded_paths();
        assert_eq!(paths.len(), 1);
        paths[0].clone()
    };
    assert_eq!(
        received_path, "/debian/pool/contrib/liba/libapt/libapt_2.0_amd64.deb",
        "deep pool path must be preserved"
    );
}

// ---------------------------------------------------------------------------
// Splice proxy: client disconnect mid-download regression
// ---------------------------------------------------------------------------

/// Regression: when the entire response body fits in the same upstream read
/// as the response headers (`splice_count == 0`), the splice loop never runs
/// and its EPIPE-on-tee detection cannot demote the client. The fix in
/// `splice_proxy` extends the cache-write-before-client-write
/// ordering from commit 984ec4d1 to this no-splice-loop case, and latches
/// `prefix_client_failed` so a swallowed prefix-write error is converted
/// into `SpliceProxyOutcome::ClientLost` at the end — closing the
/// connection rather than returning `Served` for a body that the client
/// never received in full.
///
/// This test focuses on the cache-durability invariant: a small body that
/// lands entirely in `body_prefix`, with the client gone before any of the
/// pre-loop work completes, must still produce a complete cache file.
/// (The close-connection path is hard to trigger from an integration test
/// because tiny writes succeed into the local kernel send buffer even when
/// the peer socket is gone, so the swallow branch usually does not fire.)
#[test]
fn splice_proxy_pre_loop_disconnect_caches_full_body() {
    // 64 bytes is small enough that upstream's single `write_all` lands in
    // one read on the proxy side, putting the full body into `body_prefix`.
    let body: Vec<u8> = (0u8..=63).collect();

    // Headers and body in a single write so the proxy reads them as one
    // chunk (`body_prefix` then holds the whole body), delayed so the
    // client's FIN is processed by the proxy's kernel before the proxy
    // attempts the prefix client write.
    let mut response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Length: {}\r\n\
         Content-Type: application/vnd.debian.binary-package\r\n\
         Last-Modified: {MOCK_LAST_MODIFIED}\r\n\
         \r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    let upstream = MockUpstream::serve(move |_, _| {
        std::thread::sleep(Duration::from_millis(300));
        Reply::Raw(response.clone())
    });

    let server = TestServer::for_mock("");

    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{}", server.port)
        .parse()
        .expect("proxy addr");
    let sock = TcpStream::connect(proxy_addr).expect("connect proxy");
    let url = upstream.url("/debian/pool/main/p/preb/preb_1.0_amd64.deb");
    let req = format!(
        "GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Connection: keep-alive\r\n\r\n",
        port = upstream.port()
    );
    (&sock).write_all(req.as_bytes()).expect("send request");
    // FIN-close: the proxy's local writes succeed into the kernel send
    // buffer, so the body_prefix branch runs to completion and the cache
    // write happens. (RST-close would fail the headers write before the
    // cache write — testing a different path.)
    drop(sock);

    // Cache file must hold the full upstream body despite the disconnect.
    server.assert_cached(&upstream.cache_rel("debian/preb_1.0_amd64.deb"), &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "exactly one upstream request expected"
    );
}

/// The HTTPS-upgrade counters from the web-interface stats page, joined as
/// `attempted / succeeded / reverted / failed, scheme-cache-removed`.
///
/// Each counter is its own cell on the page; joining them here keeps the
/// call sites asserting the whole `ATTEMPTED == SUCCEEDED + REVERTED +
/// FAILED` identity in one string rather than five separate equalities,
/// which is the property these tests exist to guard.
pub(crate) fn https_upgrade_stats_cell(stats: &str) -> String {
    format!(
        "{} / {} / {} / {}, {}",
        metric_cell(stats, "HTTPS Upgrade Attempted"),
        metric_cell(stats, "HTTPS Upgrade Succeeded"),
        metric_cell(stats, "HTTPS Upgrade Reverted"),
        metric_cell(stats, "HTTPS Upgrade Failed"),
        metric_cell(stats, "Scheme-Cache Removals"),
    )
}

#[test]
fn splice_https_upgrade_reverted_moves_counters() {
    // Auto mode against a plain-HTTP mock: splice probes HTTPS on the same port,
    // the TLS handshake fails against the plain listener (it reads the binary
    // ClientHello as a bad request and closes), and the one-shot fallback
    // connects over HTTP -- so the identity resolves to REVERTED, not SUCCEEDED.
    let body = b"reverted deb content";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, &body[..])
            .header("Content-Type: application/vnd.debian.binary-package"),
    );
    // No http_only_mirrors entry, so Auto actually attempts the upgrade.
    let server = TestServer::start_with_config(
        "allowed_mirrors = ['127.0.0.1']\nhttps_upgrade_mode = 'Auto'",
    );

    let url = upstream.url("/debian/pool/main/r/rt/rt_1.0_amd64.deb");
    assert_served(&server, &url, &body[..]);

    let stats = dashboard(&server);
    assert_eq!(
        https_upgrade_stats_cell(&stats),
        "1 / 0 / 1 / 0, 0",
        "attempted=1 succeeded=0 reverted=1 failed=0, scheme-cache-removed=0"
    );
}

/// A 206 whose `Content-Range` matches the resume but whose `Content-Length`
/// disagrees with that range's span is a planner reject
/// (`RejectReason::InconsistentContentRange`): a 502 with the reason's body,
/// nothing committed, and no retry.
#[test]
fn splice_resume_206_with_inconsistent_content_length_returns_502() {
    let body = resume_test_body(20_000);
    let partial_len = 5_000;
    let upstream_body = body.clone();
    let upstream = MockUpstream::routing(move |req| {
        // Answer only a resume with the inconsistent framing; a plain GET
        // gets the whole file, so a resume that never happened fails the
        // status assertion instead of masquerading as the reject.
        if req.header("range").is_some() {
            ResponseSpec::new(206, &upstream_body[partial_len..])
                .header(format!(
                    "Content-Range: bytes {partial_len}-{}/{}",
                    upstream_body.len() - 1,
                    upstream_body.len()
                ))
                .header("ETag: \"resume-fixed\"")
                .announced_len(1_000)
        } else {
            ResponseSpec::deb(&upstream_body)
        }
    });

    let server = TestServer::for_mock("");

    // An ETag-tagged partial: the only shape the proxy resumes with `Range`.
    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..partial_len],
        Some("\"resume-fixed\""),
    );

    assert_served_status(
        &server,
        deb_url(&upstream),
        502,
        "Inconsistent Content-Range",
    );
    // the reject must be logged
    server.expect_log(
        "Content-Length 1000 disagrees with Content-Range span 15000; returning 502",
        Duration::from_secs(5),
    );

    assert!(
        !server
            .cache_dir()
            .join(upstream.cache_rel("debian/resume_1.0_amd64.deb"))
            .exists(),
        "a rejected response must not produce a cache file"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "the reject is final: no refetch after the inconsistent 206"
    );
}

/// A 200 announcing `Content-Length: 0` is a planner reject for either
/// flavor (`RejectReason::ZeroContentLength`): 502 with the reason's body,
/// and nothing on disk -- no entry file and no `.partial`.
#[test]
fn splice_zero_content_length_returns_502_and_leaves_no_files() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b""));
    let server = TestServer::for_mock("");

    assert_served_status(&server, deb_url(&upstream), 502, "Zero Content-Length");
    // the reject must be logged
    server.expect_log(": Content-Length 0; returning 502", Duration::from_secs(5));

    assert!(
        !server
            .cache_dir()
            .join(upstream.cache_rel("debian/resume_1.0_amd64.deb"))
            .exists(),
        "a rejected response must not produce a cache file"
    );
    let partials = find_partial_files(server.cache_dir());
    assert!(
        partials.is_empty(),
        "a rejected response must not leave a partial: {partials:?}"
    );
    assert_eq!(upstream.connection_count(), 1);
}

/// A trickling upstream must keep the `.partial` current, not leave it a
/// whole batch behind.
///
/// The body loop batches its cache writes through `pipe_B` and deliberately
/// does *not* flush when it parks waiting for upstream -- that park is the one
/// that would give the batching back. A client joining mid-download reads the
/// file's current size, though, so an unbounded batch would hide up to a whole
/// `CacheBatch::FLUSH_THRESHOLD` (1 MiB) of already-received data from it
/// until the next threshold flush, EOF or timeout. `CacheBatch::MAX_BATCH_AGE`
/// bounds that: a batch older than it is flushed before the loop parks.
///
/// The pacing is what makes this observable. Each piece is smaller than the
/// flush threshold, so nothing but the eager first flush is due; with a gap
/// longer than the batch age between pieces, every one of them is written out
/// at the following park. Without the age flush the file sits at the first
/// batch until the download ends and the partial is renamed away.
#[test]
fn splice_trickling_upstream_keeps_the_partial_current() {
    /// Bytes per flushed piece, well under `CacheBatch::FLUSH_THRESHOLD`.
    const PIECE: usize = 4_000;
    const PIECES: usize = 24;
    /// Bytes the partial must hold while the upstream is still trickling.
    const WANT: u64 = (PIECE * 5) as u64;

    // Longer than `CacheBatch::MAX_BATCH_AGE` (200 ms), so every inter-piece
    // park sees a stale batch. Scaled, and the assertion deadline with it, so
    // the whole scenario keeps its proportions under coverage instrumentation.
    let delay = Duration::from_millis(250) * timing_scale();

    let body = resume_test_body(PIECE * PIECES);
    let spec = ResponseSpec::deb(&body).header("ETag: \"trickling-upstream\"");
    // `lead` puts the pause before each piece, so the head read completes with
    // an empty body prefix and every byte travels through the body loop.
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: PIECE,
        delay,
        lead: true,
    });

    // 100 B/s keeps the rate gate out of the way of the pacing; the default
    // 10 kB/s floor would fail the transfer once `delay` is scaled up.
    let server = TestServer::for_mock("min_download_rate = '100'\nrate_check_timeframe = 5");
    let url = deb_url(&upstream);
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");

    // Drain the body on a helper thread: an unread response would back-pressure
    // the client socket, and a client park is a flush point in its own right.
    let client = proxy_client(&server);
    let reader = std::thread::spawn(move || match client.get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    });

    // Half the download's duration for a fifth of its bytes: enough slack for
    // a slow machine, far enough from the end that a passing run cannot be one
    // that simply raced the final flush.
    let deadline = delay * 12;
    assert!(
        wait_until(deadline, || {
            std::fs::metadata(&partial_path).is_ok_and(|mdata| mdata.len() >= WANT)
        }),
        "the partial should have reached {WANT} bytes while the upstream was still \
         trickling, found {:?}",
        std::fs::metadata(&partial_path).map(|mdata| mdata.len())
    );

    reader.join().expect("client thread panicked");
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
}

// ---------------------------------------------------------------------------
// Upstream connection pool
// ---------------------------------------------------------------------------

/// A keep-alive upstream is asked for the second file over the connection
/// the first one came on.
#[test]
fn splice_reuses_pooled_upstream_connection() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Linger(spec.clone()));

    let server = TestServer::for_mock("");

    for name in ["one", "two"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/p/pool{name}/pool{name}_1.0_amd64.deb"
        ));
        assert_served(&server, &url, &body);
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/pool{name}_1.0_amd64.deb")),
            body.len(),
        );
    }

    assert_eq!(
        upstream.connection_count(),
        1,
        "the second download must ride on the pooled connection"
    );
    assert_eq!(upstream.recorded_paths().len(), 2);
    // the second completion line should carry the reused marker
    server.expect_log("(reused)", Duration::from_secs(5));
}

/// An upstream that closes after every response leaves a dead entry in the
/// pool; the liveness probe must see the close and dial fresh without
/// wasting a request on the dead socket or mistaking the FIN for data.
#[test]
fn splice_pooled_connection_closed_by_upstream_is_detected() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body).header("Connection: keep-alive"));

    let server = TestServer::for_mock("");

    for name in ["one", "two"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/d/dead{name}/dead{name}_1.0_amd64.deb"
        ));
        assert_served(&server, &url, &body);
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/dead{name}_1.0_amd64.deb")),
            body.len(),
        );
    }

    assert_eq!(upstream.connection_count(), 2);
    // the probe should report the peer's close
    server.expect_log("closed by peer", Duration::from_secs(5));
    let logs = server.log_snapshot();
    assert!(
        !logs.iter().any(|l| l.contains("has unexpected data")),
        "a plain FIN must not be reported as unexpected data:\n{}",
        logs.join("\n")
    );
    assert!(
        !logs
            .iter()
            .any(|l| l.contains("pooled connection") && l.contains("failed")),
        "no request may be spent on the dead socket:\n{}",
        logs.join("\n")
    );
}

/// A malformed head on a *pooled* connection may be a previous answer's
/// stray bytes, so it is retried once over a fresh connection; an upstream
/// that answers malformed there too gets its 502 without a third try.
#[test]
fn splice_pooled_connection_protocol_violation_is_retried_once_fresh() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |req, _| {
        if req.path().contains("good") {
            Reply::Linger(spec.clone())
        } else {
            Reply::Raw(b"HTTP/1.1 garbage\r\n\r\n".to_vec())
        }
    });

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/g/good/good_1.0_amd64.deb");
    assert_served(&server, &url, &body);
    server.wait_for_cached(&upstream.cache_rel("debian/good_1.0_amd64.deb"), body.len());

    let url = upstream.url("/debian/pool/main/b/bad/bad_1.0_amd64.deb");
    assert_eq!(server.get(&url).status(), 502);

    assert_eq!(
        upstream.connection_count(),
        2,
        "the pooled connection's malformed answer is retried over one fresh connection"
    );
    assert_eq!(upstream.recorded_paths().len(), 3, "and no more");
    server.expect_log("answered unparsably, opening fresh", Duration::from_secs(5));
}

/// A redirect that stays on the same host: the small 3xx body is drained and
/// the connection reused for the target, instead of being thrown away.
#[test]
fn splice_same_host_redirect_reuses_the_upstream_connection() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let upstream = MockUpstream::serve_on(listener, move |req, _| {
        if req.path().contains("target") {
            Reply::Linger(spec.clone())
        } else {
            Reply::Linger(ResponseSpec::new(301, b"moved\n").header(format!(
                "Location: http://127.0.0.1:{port}/debian/pool/main/t/target/target_1.0_amd64.deb"
            )))
        }
    });

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/r/redir/redir_1.0_amd64.deb");
    assert_served(&server, &url, &body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/redir_1.0_amd64.deb"),
        body.len(),
    );

    assert_eq!(
        upstream.recorded_paths(),
        vec![
            "/debian/pool/main/r/redir/redir_1.0_amd64.deb".to_owned(),
            "/debian/pool/main/t/target/target_1.0_amd64.deb".to_owned(),
        ]
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "the redirect target must be fetched over the connection the 301 came on"
    );
}

/// A 416 on a stale partial: the empty 416 body is drained and the fresh
/// full fetch reuses the connection.
#[test]
fn splice_416_retry_reuses_the_upstream_connection() {
    let body = resume_test_body(10_000);
    let full = ResponseSpec::deb(&body)
        .header("ETag: \"resume-fixed\"")
        .header("Accept-Ranges: bytes");
    let total = body.len();
    let upstream = MockUpstream::serve(move |req, _| {
        if req.header("range").is_some() {
            Reply::Linger(
                ResponseSpec::new(416, Vec::new())
                    .header("ETag: \"resume-fixed\"")
                    .header(format!("Content-Range: bytes */{total}")),
            )
        } else {
            Reply::Linger(full.clone())
        }
    });

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &resume_test_body(15_000),
        Some("\"resume-fixed\""),
    );

    assert_served(&server, &url, &body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );

    assert_eq!(
        upstream.recorded_paths().len(),
        2,
        "the Range probe and the fresh fetch"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "the fresh fetch must reuse the connection the 416 came on"
    );
}

/// `integrity.rs::packages_matching_release_digest_is_cached` with the
/// `Packages` response served **chunked**, so it takes the splice backend's
/// buffered volatile path instead of the streaming one.
///
/// Regression test for a streamed digest being finalised over no input:
/// `prepare_cache_target` used to mint a `StreamHasher` from the resource kind
/// alone, but `volatile.rs` writes its buffered body straight to the temp file
/// and feeds no hasher, so the commit compared SHA-256-of-nothing against the
/// Release digest -- rejecting valid content and arming the verify throttle.
/// The hasher is now a `prepare_cache_target` parameter and this path passes
/// `None`.
#[test]
fn chunked_packages_matching_release_digest_is_cached() {
    let packages_body: &[u8] =
        b"Package: bar\nFilename: pool/main/b/bar/bar_1_amd64.deb\nSHA256: 1111111111111111111111111111111111111111111111111111111111111111\n";
    let packages_sha = sha256_hex(packages_body);

    let release_path = "/debian/dists/sid/Release";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let release_body = format!(
        "Origin: Test\nSHA256:\n {packages_sha} {} main/binary-amd64/Packages\n",
        packages_body.len(),
    );

    // Hand-rolled responder rather than `MockUpstream::routes()`: the Release
    // needs a normal `Content-Length` body, while the `Packages` must arrive
    // chunked to reach the buffered path at all.
    let mock = MockUpstream::serve(move |req, _| {
        if req.path() == release_path {
            Reply::Linger(
                ResponseSpec::new(200, release_body.as_bytes()).header("Connection: keep-alive"),
            )
        } else if req.path() == packages_path {
            Reply::Linger(
                ResponseSpec::chunked(200, &[packages_body]).header("Connection: keep-alive"),
            )
        } else {
            Reply::Respond(ResponseSpec::new(404, Vec::new()).header("Connection: close"))
        }
    });

    let server = TestServer::for_mock("");

    let r1 = server.get(mock.url(release_path));
    assert_eq!(r1.status(), 200);
    let _drained = r1.bytes().expect("drain release body");
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    assert_served(&server, mock.url(packages_path), packages_body);

    // The load-bearing assertion: it must land in the cache. A digest computed
    // over an empty stream fails verification, so the file is discarded and
    // this wait times out.
    server.assert_cached(
        &mock.cache_rel("debian/dists/sid_main_binary-amd64_Packages"),
        packages_body,
    );
    assert!(
        !server.log_has("Checksum mismatch"),
        "a correct body must not be reported as a checksum mismatch:\n{}",
        server.log_snapshot().join("\n")
    );
}

/// A chunked index takes the buffered volatile path, which serves the client
/// from memory while a spawned tail commits: the file still lands in the
/// cache, and the tail still logs the fused completion line once the
/// connection has handed it the client's fate.
///
/// A guard for the tail's outcomes, not for the order: it passes as well
/// with the commit awaited before serving, and nothing outside the daemon
/// can tell the two apart (the commit of a small body never loses a race
/// against the response by a margin a test could bound).
#[test]
fn chunked_volatile_index_is_cached_and_reports_its_client() {
    let release_path = "/debian/dists/sid/Release";
    let release_body: &[u8] = b"Origin: Test\nSuite: sid\n";
    let mock = MockUpstream::serve(move |req, _| {
        if req.path() == release_path {
            Reply::Linger(
                ResponseSpec::chunked(200, &[release_body]).header("Connection: keep-alive"),
            )
        } else {
            Reply::Respond(ResponseSpec::new(404, Vec::new()).header("Connection: close"))
        }
    });

    let server = TestServer::for_mock("");
    assert_served(&server, mock.url(release_path), release_body);

    server.assert_cached(&mock.cache_rel("debian/dists/sid_Release"), release_body);
    // the tail must report the served client
    server.expect_log(
        "Served and cached volatile file",
        Duration::from_secs(10) * timing_scale(),
    );
    assert!(
        server.log_has("buffered volatile download of"),
        "a chunked index must take the buffered path:\n{}",
        server.log_snapshot().join("\n")
    );
}

/// A 3xx without `Content-Length` or chunked framing is close-delimited: its
/// connection can never go back to the pool, so following the redirect must
/// not wait for the upstream to close it (the mock holds it open for 5 s).
#[test]
fn splice_close_delimited_redirect_is_followed_without_draining() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let upstream = MockUpstream::serve_on(listener, move |req, _| {
        if req.path().contains("target") {
            Reply::Linger(spec.clone())
        } else {
            Reply::Linger(
                ResponseSpec::new(301, b"moved\n")
                    .without_content_length()
                    .header(format!(
                        "Location: http://127.0.0.1:{port}/debian/pool/main/t/target/target_1.0_amd64.deb"
                    )),
            )
        }
    });

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/r/redir/redir_1.0_amd64.deb");
    let started = std::time::Instant::now();
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    let elapsed = started.elapsed();
    server.wait_for_cached(
        &upstream.cache_rel("debian/redir_1.0_amd64.deb"),
        body.len(),
    );

    assert_eq!(
        upstream.connection_count(),
        2,
        "a close-delimited 301 cannot be pooled: the target is fetched over a fresh connection"
    );
    // The failure mode is a wait for the upstream's close (the mock's 5 s
    // linger timeout); a redirect plus a 4 KiB download is milliseconds.
    assert!(
        elapsed < Duration::from_secs(3),
        "following the redirect took {elapsed:?}: the proxy waited for the upstream to close the close-delimited 301"
    );
}

/// A 416 on a stale partial *after* a redirect: the refetch must reuse the
/// connection the 416 came on, over the scheme that connection used, rather
/// than re-deciding the target's scheme and dialling afresh.
#[test]
fn splice_416_retry_after_redirect_reuses_the_target_connection() {
    let body = resume_test_body(10_000);
    let full = ResponseSpec::deb(&body)
        .header("ETag: \"resume-fixed\"")
        .header("Accept-Ranges: bytes");
    let total = body.len();
    let target = MockUpstream::serve(move |req, _| {
        if req.header("range").is_some() {
            Reply::Linger(
                ResponseSpec::new(416, Vec::new())
                    .header("ETag: \"resume-fixed\"")
                    .header(format!("Content-Range: bytes */{total}")),
            )
        } else {
            Reply::Linger(full.clone())
        }
    });
    // The redirect names the target by a host other than the mirror's, so
    // the refetch runs against the redirect target's own pool key.
    let location = format!(
        "http://localhost:{}/debian/pool/main/r/resume/resume_1.0_amd64.deb",
        target.port()
    );
    let upstream = MockUpstream::serve(move |_, _| {
        Reply::Linger(ResponseSpec::new(301, b"moved\n").header(format!("Location: {location}")))
    });

    let server = TestServer::start_with_config(
        "allowed_mirrors = ['127.0.0.1', 'localhost']\n\
         http_only_mirrors = ['127.0.0.1', 'localhost']\n\
         https_upgrade_mode = 'Never'\n",
    );
    let url = deb_url(&upstream);

    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &resume_test_body(15_000),
        Some("\"resume-fixed\""),
    );

    assert_served(&server, &url, &body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );

    assert_eq!(upstream.recorded_paths().len(), 1, "the 301 is asked once");
    assert_eq!(
        target.recorded_paths().len(),
        2,
        "the Range probe and the fresh fetch"
    );
    assert_eq!(
        target.connection_count(),
        1,
        "the fresh fetch must reuse the connection the 416 came on"
    );
}

/// A 304 that arrives with body bytes behind it: the cached copy is still
/// served (the head is a valid revalidation), but those bytes would be read
/// as the head of the next response on that connection, so it is not pooled.
#[test]
fn splice_304_with_stray_body_bytes_is_served_but_not_pooled() {
    let body = b"cached volatile body behind a junk 304";
    let upstream = MockUpstream::serve(move |req, _| {
        if req.header("if-modified-since").is_some() {
            // `Content-Length: 4` plus the four bytes, in the head's segment.
            Reply::Linger(ResponseSpec::new(304, b"junk").header("Connection: keep-alive"))
        } else {
            Reply::Linger(
                ResponseSpec::new(200, body).header("Content-Type: application/octet-stream"),
            )
        }
    });

    let server = TestServer::for_mock("");
    for name in ["bookworm", "trixie"] {
        server.seed_stale_volatile(
            &upstream.cache_rel(&format!("debian/dists/{name}_Release")),
            body,
        );
    }

    // The cached copy is served on the 304.
    for name in ["bookworm", "trixie"] {
        assert_served(
            &server,
            upstream.url(&format!("/debian/dists/{name}/Release")),
            body,
        );
    }

    assert_eq!(upstream.recorded_paths().len(), 2);
    assert_eq!(
        upstream.connection_count(),
        2,
        "the connection carrying junk behind the 304 must not serve the next request"
    );
    // the stray bytes are reported
    server.expect_log("bytes after a 304", Duration::from_secs(5));
}

/// `MockUpstream::resumable`'s schedule counts *requests*: on a pooled
/// connection the second request is request 2, whatever connection it rides.
/// The truncation therefore hits the second download, and the proxy resumes
/// it with a `Range` over a fresh connection.
#[test]
fn splice_resumable_schedule_counts_requests_on_a_pooled_connection() {
    let body = resume_test_body(20_000);
    let upstream = MockUpstream::resumable(&body, &[(2, 5_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let first = upstream.url("/debian/pool/main/f/first/first_1.0_amd64.deb");
    assert_served(&server, &first, &body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/first_1.0_amd64.deb"),
        body.len(),
    );

    // Request 2 rides the pooled connection and is cut off after 5000 bytes.
    let second = upstream.url("/debian/pool/main/s/second/second_1.0_amd64.deb");
    match client.get(&second).send() {
        Ok(resp) => {
            let len = resp.bytes().unwrap_or_default().len();
            assert!(
                len < body.len(),
                "request 2 must be truncated, got {len} bytes"
            );
        }
        Err(err) if err.is_request() && reqwest_err_is_incomplete_message(&err) => {}
        Err(err) => panic!("unexpected error: {err} -- {err:?}"),
    }
    std::thread::sleep(Duration::from_millis(500));
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "second_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(5), || partial_path.exists()),
        "partial file should exist at {partial_path:?}"
    );

    assert_served(&server, &second, &body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/second_1.0_amd64.deb"),
        body.len(),
    );

    let requests = upstream.recorded_requests();
    assert_eq!(requests.len(), 3, "full, truncated, resumed");
    assert_eq!(
        requests[2].header("range"),
        Some("bytes=5000-"),
        "request 3 resumes from the truncated partial"
    );
    assert_eq!(
        upstream.connection_count(),
        2,
        "the pooled connection and the resume's fresh one"
    );
}

/// Draining a discarded redirect body is optional: a stalled body must
/// not delay contact with the healthy target.
#[test]
fn splice_redirect_body_drain_has_a_deadline() {
    assert_redirect_drain_deadline(ResponseSpec::new(301, b"x"), Duration::from_secs(4));
}

/// A total drain budget must expire even while bytes continue arriving
/// within the per-read timeout, including chunked framing bytes.
#[test]
fn splice_chunked_redirect_drain_has_a_total_deadline() {
    assert_redirect_drain_deadline(
        ResponseSpec::chunked(301, &[b"a discarded redirect body"]),
        Duration::from_millis(150),
    );
}

fn assert_redirect_drain_deadline(redirect: ResponseSpec, delay: Duration) {
    let body = resume_test_body(4096);
    let full = ResponseSpec::deb(&body);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let redirect = redirect.header(format!(
        "Location: http://127.0.0.1:{port}/debian/pool/main/t/target/target_1.0_amd64.deb"
    ));
    let upstream = MockUpstream::serve_on(listener, move |req, _| {
        if req.path().contains("target") {
            Reply::Linger(full.clone())
        } else {
            Reply::Paced {
                spec: redirect.clone(),
                chunk: 1,
                delay: delay * timing_scale(),
                lead: true,
            }
        }
    });
    let server = TestServer::for_mock("");
    let started = std::time::Instant::now();
    let response = server.get(upstream.url("/debian/pool/main/r/redir/redir_1.0_amd64.deb"));
    assert_eq!(response.status(), 200, "redirect target must succeed");
    assert_eq!(
        response.bytes().expect("body").as_ref(),
        body.as_slice(),
        "target body must be intact"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2) * timing_scale(),
        "redirect waited for optional body drain: {elapsed:?}"
    );
    server.wait_for_cached(
        &upstream.cache_rel("debian/redir_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(
        upstream.connection_count(),
        2,
        "a partial drain must discard the connection"
    );
    assert_eq!(
        upstream.recorded_paths().len(),
        2,
        "one request per endpoint"
    );
}

/// A reset before response headers used to prevent the body prefix from
/// reaching the cache. A failed header write must retain the download.
#[test]
fn splice_reset_before_response_headers_still_caches() {
    let body = resume_test_body(64);
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |_, _| {
        std::thread::sleep(Duration::from_millis(300));
        Reply::Respond(spec.clone())
    });
    let server = TestServer::for_mock("");
    let url = upstream.url("/debian/pool/main/r/reset/reset_1.0_amd64.deb");
    let mut client = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    write!(client, "GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    assert!(wait_until(Duration::from_secs(5), || upstream
        .connection_count()
        == 1));
    socket2::SockRef::from(&client)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(client);
    server.assert_cached(&upstream.cache_rel("debian/reset_1.0_amd64.deb"), &body);
    assert_eq!(upstream.connection_count(), 1);
}

/// A non-2xx cache-fetch answer whose malformed headers cannot be relayed to the
/// client is answered 502 -- and counted once, as that 502, not also as the
/// upstream's status nor as a relay that never happened.
#[test]
fn unrelayable_passthrough_head_counts_one_client_status() {
    // DEL is an invalid control byte; non-ASCII obs-text is valid and relayed.
    let upstream =
        MockUpstream::raw(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nX-Note: \x7f\r\n\r\n");
    let server = TestServer::for_mock("");

    assert_served_status(
        &server,
        upstream.url("/debian/pool/main/n/note/note_1.0_amd64.deb"),
        502,
        b"Upstream Error",
    );

    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Client 4xx"), "0");
    // The class mixes causes and only warns; the code row names this one.
    assert_eq!(
        metric_cell(&page, "Client 5xx"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&page, "Client 502 Bad Gateway"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Client 500 Internal Server Error"), "0");
    assert_eq!(metric_cell(&page, "Client 503 Service Unavailable"), "0");
}

/// A mirror refusing or failing a cached path must be visible without debug
/// logging; a 404 is routine.
#[test]
fn splice_logs_a_relayed_upstream_failure() {
    const PATH: &str = "/debian/pool/main/g/gone/gone_1.0_amd64.deb";

    for (status, forwarded) in [(403, true), (404, false)] {
        let upstream = MockUpstream::fixed(ResponseSpec::new(status, &b"no"[..]));
        let server = TestServer::for_mock("");
        assert_served_status(&server, upstream.url(PATH), status, "no");
        server.expect_log(
            &format!("with path `{PATH}` failed with status {status}"),
            Duration::from_secs(5),
        );
        assert_eq!(
            server.log_has("; forwarding the response to the client"),
            forwarded,
            "{status}"
        );
    }
}

/// A cache-path request whose upstream status is relayed uncached ships its
/// body through `relay_passthrough`, which counts as an active client
/// download like every other body sent to a client.
#[test]
fn splice_relayed_status_counts_as_a_client_download() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(404, &b"no such package"[..]));
    let server = TestServer::for_mock("");

    assert_served_status(
        &server,
        upstream.url("/debian/pool/main/g/gone/gone_1.0_amd64.deb"),
        404,
        "no such package",
    );
    let page = dashboard(&server);
    let cell = metric_cell(&page, "Active Client Downloads");
    assert!(
        cell.ends_with("<span class=\"peak\">peak 1</span>"),
        "{cell}"
    );
}
