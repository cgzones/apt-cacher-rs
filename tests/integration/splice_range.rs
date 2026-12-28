//! `Range` requests on files the splice backend is still downloading (uncached or partial).

use std::time::Duration;

use crate::headers::assert_http_date;
use crate::mock_upstream::*;
use crate::testbed::*;

#[test]
fn range_request_on_uncached_file_returns_206() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/r/range/range_1.0_amd64.deb");

    // Request a Range on an uncached file — the proxy should download the full
    // file from upstream but return only the requested range to the client.
    let resp = get_with_header(&server, &url, "Range", "bytes=100-199");

    assert_eq!(resp.status(), 206, "expected 206 Partial Content");

    let content_range = header_of(&resp, "content-range");
    assert_eq!(content_range, "bytes 100-199/10000");

    let content_length: u64 = header_of(&resp, "content-length")
        .parse()
        .expect("Content-Length not a number");
    assert_eq!(content_length, 100);

    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 100, "body should be exactly 100 bytes");

    let expected_body = resume_test_body(10_000);
    assert_eq!(&body[..], &expected_body[100..200], "body content mismatch");

    // The full file should be cached on disk despite the partial response.
    server.assert_cached(
        &upstream.cache_rel("debian/range_1.0_amd64.deb"),
        &expected_body,
    );

    // A subsequent request without Range should return 200 with the full body.
    assert_served(&server, &url, &expected_body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "second request should be served from cache"
    );
}

#[test]
fn unsatisfiable_range_returns_416() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/u/unsat/unsat_1.0_amd64.deb");

    // Request a range entirely beyond the file size — proxy should return
    // 416 Range Not Satisfiable per RFC 7233 §4.4.
    let resp = get_with_header(&server, &url, "Range", "bytes=20000-30000");

    assert_eq!(resp.status(), 416, "unsatisfiable range should return 416");

    let content_range = header_of(&resp, "content-range");
    assert_eq!(content_range, "bytes */10000");

    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 0, "416 response should have empty body");

    // The fetch that revealed the file size goes on without the client.
    server.assert_cached(
        &upstream.cache_rel("debian/unsat_1.0_amd64.deb"),
        resume_test_body(10_000),
    );
    assert_eq!(upstream.connection_count(), 1);
}

#[test]
fn suffix_range_returns_last_bytes() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/s/suffix/suffix_1.0_amd64.deb");

    // Suffix range: request the last 100 bytes.
    let resp = get_with_header(&server, &url, "Range", "bytes=-100");

    assert_eq!(resp.status(), 206, "suffix range should return 206");

    let content_range = header_of(&resp, "content-range");
    assert_eq!(content_range, "bytes 9900-9999/10000");

    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 100, "body should be exactly 100 bytes");

    let expected_body = resume_test_body(10_000);
    assert_eq!(
        &body[..],
        &expected_body[9900..10000],
        "suffix range body content mismatch"
    );
    assert_eq!(upstream.connection_count(), 1);
}

/// The synthesized `Last-Modified` (no upstream one) is the `If-Range`
/// validator of the download it names: a retry that resumes the `.partial`
/// with the date its truncated first attempt sent gets its `206` (RFC 9110
/// §13.1.5 matches an HTTP-date only on exact equality), and one with any
/// other date gets the whole file.
#[test]
fn if_range_with_synthesized_date_resumes_partial() {
    let body = resume_test_body(20_000);
    // Fail on request #1 after sending 5000 bytes, creating a partial file;
    // the upstream sends no Last-Modified.
    let upstream = MockUpstream::resumable_undated(&body, &[(1, 5_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = deb_url(&upstream);

    let resp1 = client
        .get(&url)
        .send()
        .expect("first request should connect");
    assert_eq!(resp1.status(), 200);
    let last_modified = header_of(&resp1, "last-modified").to_owned();
    assert_http_date(&last_modified, "synthesized Last-Modified");
    assert_ne!(
        last_modified, MOCK_LAST_MODIFIED,
        "the upstream sent none; the proxy synthesized this one"
    );
    let body1 = resp1.bytes().unwrap_or_default();
    assert!(
        body1.len() < body.len(),
        "first request should be truncated, got len={}",
        body1.len()
    );

    // See `range_request_on_resumed_download` for the sleep.
    std::thread::sleep(Duration::from_millis(500));
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(5), || partial_path.exists()),
        "partial file should exist at {partial_path:?}"
    );

    // A stale date: the Range is ignored and the whole file served.
    let resp2 = client
        .get(&url)
        .header("Range", "bytes=4000-5999")
        .header("If-Range", "Thu, 01 Jan 1970 00:00:00 GMT")
        .send()
        .expect("stale If-Range request failed");
    assert_eq!(
        resp2.status(),
        200,
        "a stale If-Range date serves the full file"
    );
    assert_eq!(
        header_of(&resp2, "last-modified"),
        last_modified,
        "the resumed partial keeps its first attempt's Last-Modified"
    );
    let body2 = resp2.bytes().expect("failed to read body");
    assert_eq!(
        &body2[..],
        &body[..],
        "full body expected after a failed If-Range"
    );

    // The full file is now cached; the next request goes through the
    // cached-serve path, whose validator is the same date.
    server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );
    let resp3 = client
        .get(&url)
        .header("Range", "bytes=4000-5999")
        .header("If-Range", &last_modified)
        .send()
        .expect("matching If-Range request failed");
    assert_eq!(
        resp3.status(),
        206,
        "the synthesized Last-Modified matches itself on the cache hit"
    );
    assert_eq!(header_of(&resp3, "content-range"), "bytes 4000-5999/20000");
    assert_eq!(
        &resp3.bytes().expect("failed to read body")[..],
        &body[4000..6000]
    );
    assert_eq!(upstream.connection_count(), 2);
}

/// Same as [`if_range_with_synthesized_date_resumes_partial`], with the
/// matching date sent on the resume itself: the range is honoured while the
/// rest of the file is still being fetched.
#[test]
fn if_range_with_synthesized_date_matches_on_resume() {
    let body = resume_test_body(20_000);
    let upstream = MockUpstream::resumable_undated(&body, &[(1, 5_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = deb_url(&upstream);

    let resp1 = client
        .get(&url)
        .send()
        .expect("first request should connect");
    assert_eq!(resp1.status(), 200);
    let last_modified = header_of(&resp1, "last-modified").to_owned();
    assert_ne!(
        last_modified, MOCK_LAST_MODIFIED,
        "the upstream sent none; the proxy synthesized this one"
    );
    let body1 = resp1.bytes().unwrap_or_default();
    assert!(
        body1.len() < body.len(),
        "first request should be truncated"
    );

    // See `range_request_on_resumed_download` for the sleep.
    std::thread::sleep(Duration::from_millis(500));
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(5), || partial_path.exists()),
        "partial file should exist at {partial_path:?}"
    );

    let resp2 = client
        .get(&url)
        .header("Range", "bytes=4000-5999")
        .header("If-Range", &last_modified)
        .send()
        .expect("range request on resume failed");
    assert_eq!(
        resp2.status(),
        206,
        "the date the first attempt sent must match on the resume"
    );
    assert_eq!(header_of(&resp2, "content-range"), "bytes 4000-5999/20000");
    assert_eq!(
        header_of(&resp2, "last-modified"),
        last_modified,
        "the resumed partial keeps its first attempt's Last-Modified"
    );
    let body2 = resp2.bytes().expect("failed to read body");
    assert_eq!(
        &body2[..],
        &body[4000..6000],
        "body content mismatch for resumed range"
    );

    server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(upstream.connection_count(), 2);
}

/// Range request on a file that has a partial download from a previous failed attempt.
/// The proxy should resume from upstream while still returning only the client's requested range.
#[test]
fn range_request_on_resumed_download() {
    let body = resume_test_body(20_000);
    // Fail on request #1 after sending 5000 bytes — creates a partial file.
    let upstream = MockUpstream::resumable(&body, &[(1, 5_000)]);

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    // First request triggers the download and fails partway through.
    let resp1 = server.get(&url);
    let status1 = resp1.status();
    let body1 = resp1.bytes().unwrap_or_default();
    assert!(
        status1 != 200 || body1.len() < body.len(),
        "first request should fail or be truncated, got status={status1} len={}",
        body1.len()
    );

    // Let the failed download finish retiring before the resume request, so
    // it cannot join the dying download instead of resuming from the partial
    // (nothing observable marks that retirement, hence the sleep), then poll
    // for the partial the resume needs.
    std::thread::sleep(Duration::from_millis(500));
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(5), || partial_path.exists()),
        "partial file should exist at {partial_path:?}"
    );

    // Second request: Range that spans both the already-cached portion and the
    // part that needs resuming from upstream.  The partial is 5000 bytes, so
    // request bytes 4000-5999 (straddles the boundary).
    let resp2 = get_with_header(&server, &url, "Range", "bytes=4000-5999");

    assert_eq!(
        resp2.status(),
        206,
        "expected 206 Partial Content on resumed range"
    );

    let content_range = header_of(&resp2, "content-range");
    assert_eq!(content_range, "bytes 4000-5999/20000");

    let content_length: u64 = header_of(&resp2, "content-length")
        .parse()
        .expect("Content-Length not a number");
    assert_eq!(content_length, 2000);

    let resp_body = resp2.bytes().expect("failed to read body");
    assert_eq!(resp_body.len(), 2000, "body should be exactly 2000 bytes");
    assert_eq!(
        &resp_body[..],
        &body[4000..6000],
        "body content mismatch for resumed range"
    );

    // The full file should be cached.
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);

    // Upstream should have received exactly 2 requests (initial + resume).
    assert_eq!(upstream.connection_count(), 2);
}

/// Verify 416 response has correct Content-Range header for various file sizes.
#[test]
fn unsatisfiable_range_content_range_header_format() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    // The slow upstream serves 10000-byte files.
    // Test 1: Range starting beyond file size
    let url = upstream.url("/debian/pool/main/c/cr416/cr416a_1.0_amd64.deb");
    let resp = get_with_header(&server, &url, "Range", "bytes=10000-10100");

    assert_eq!(
        resp.status(),
        416,
        "range at exact file size should return 416"
    );
    let cr = header_of(&resp, "content-range");
    assert_eq!(
        cr, "bytes */10000",
        "Content-Range must follow RFC 7233 section 4.4 format"
    );
    let content_length: Option<u64> = resp
        .headers()
        .get("content-length")
        .map(|value| value.to_str().unwrap().parse().unwrap());
    assert!(
        content_length.is_none_or(|len| len == 0),
        "416 response body must be empty"
    );
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(body.len(), 0, "416 response should have empty body");

    // Test 2: Completely unparsable range syntax. Per RFC 9110 §14.2 a server
    // MAY ignore the Range header and serve the full entity; that is what
    // http_parse_range's Invalid arm does.
    let url2 = upstream.url("/debian/pool/main/c/cr416/cr416b_1.0_amd64.deb");
    let resp2 = get_with_header(&server, &url2, "Range", "bytes=abc-xyz");
    assert_eq!(resp2.status(), 200, "unparsable range falls back to 200");
    assert!(resp2.headers().get("content-range").is_none());
    let body2 = resp2.bytes().expect("failed to read body");
    let expected_body = resume_test_body(10_000);
    assert_eq!(&body2[..], &expected_body[..], "full body content mismatch");
    assert_eq!(upstream.connection_count(), 2);
}

/// The splice body loop accumulates upstream bytes in `pipe_A` before it
/// fans them out, so a burst larger than the requested range would otherwise
/// arrive as one chunk straddling both range edges. The batch cap stops each
/// batch at the next edge; this test forces the case by making the upstream
/// pause before the head is answered (`lead`) and then flush 8 KiB at once,
/// far more than the 4 KB range, and asserts the client still gets exactly
/// the requested bytes and the cache the whole file.
#[test]
fn range_inside_a_single_upstream_burst_returns_exact_bytes() {
    let expected_body = resume_test_body(20_000);
    let spec =
        ResponseSpec::new(200, &expected_body).header("Content-Type: application/octet-stream");
    // `lead` puts the pause *before* each chunk so the proxy's head read
    // completes with an empty body prefix and the whole 8 KiB burst has to
    // travel through the splice body loop.
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: 8192,
        delay: Duration::from_millis(150),
        lead: true,
    });

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/b/burst/burst_1.0_amd64.deb");

    // 1000..5000 sits strictly inside the first 8 KiB burst, so both the
    // skip edge and the range end fall in the middle of one burst.
    let resp = get_with_header(&server, &url, "Range", "bytes=1000-4999");

    assert_eq!(resp.status(), 206, "expected 206 Partial Content");
    assert_eq!(header_of(&resp, "content-range"), "bytes 1000-4999/20000");
    assert_eq!(header_of(&resp, "content-length"), "4000");

    let body = resp.bytes().expect("failed to read body");
    assert_eq!(
        &body[..],
        &expected_body[1000..5000],
        "range body content mismatch"
    );

    // The bytes before, inside and after the range all have to land in the
    // cache file, each from its own batch.
    server.assert_cached(
        &upstream.cache_rel("debian/burst_1.0_amd64.deb"),
        &expected_body,
    );

    assert_served(&server, &url, &expected_body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "second request should be served from cache"
    );
}

/// A prefix-range response followed by another request must preserve the
/// response boundaries and leave the entire upstream object cached.
#[test]
fn splice_prefix_range_preserves_pipeline_and_caches_whole_download() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    let body = resume_test_body(4 * 1024 * 1024);
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(40));
    let server = TestServer::for_mock("");
    let followup_body = b"next response after the requested prefix";
    server.seed_cache(
        &upstream.cache_rel("debian/next_1.0_amd64.deb"),
        followup_body,
    );
    let url = upstream.url("/debian/pool/main/p/prefix/prefix_1.0_amd64.deb");
    let followup = upstream.url("/debian/pool/main/n/next/next_1.0_amd64.deb");
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(stream, "GET {url} HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-1023\r\n\r\nGET {followup} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .expect("both pipelined responses");
    let (responses, trailing) = parse_http_responses(&raw);
    assert_eq!(responses.len(), 2);
    assert_eq!(trailing, [] as [u8; 0]);
    assert_eq!(responses[0].status, 206);
    assert_eq!(responses[0].body, body[..1024]);
    assert_eq!(responses[1].status, 200);
    assert_eq!(responses[1].body, followup_body);
    server.assert_cached(&upstream.cache_rel("debian/prefix_1.0_amd64.deb"), &body);
    assert_eq!(upstream.connection_count(), 1);
}
