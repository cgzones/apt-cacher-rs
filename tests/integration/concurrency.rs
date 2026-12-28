//! Several clients on one slow download: joiners, disconnects, rate limits, pipelining.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::mock_upstream::*;
use crate::testbed::*;

/// A joiner waiting for more file bytes must retain the writer's upstream
/// timeout, without reporting a downstream stall or a client disconnect.
#[test]
fn upstream_timeout_is_preserved_for_joining_delivery() {
    const JOINERS: usize = 3;
    let scale = timing_scale();
    let upstream = MockUpstream::paced(
        ResponseSpec::deb(vec![0xAC; 128 * 1024]),
        64 * 1024,
        Duration::from_secs(8) * scale,
    );
    let server = TestServer::for_mock(&format!(
        "http_timeout = {}\nmin_download_rate = '0'",
        3 * scale
    ));
    let url = upstream.url("/debian/pool/main/t/timeout/timeout_1.0_amd64.deb");
    let client = proxy_client(&server);

    // Receiving the first body byte proves the download has entered its body
    // phase; keep reading so neither request creates downstream backpressure.
    let mut origin = client.get(&url).send().expect("origin response");
    origin.read_exact(&mut [0; 1]).expect("first origin byte");
    let origin = std::thread::spawn(move || {
        let mut body = Vec::new();
        origin.read_to_end(&mut body)
    });
    let joiners: Vec<_> = std::iter::repeat_with(|| {
        let response = client.get(&url).send().expect("joiner response");
        assert_eq!(response.status(), 200);
        std::thread::spawn(move || {
            let err = response
                .bytes()
                .expect_err("upstream timeout must truncate the body");
            assert!(
                !err.is_timeout(),
                "proxy must close before the test client's deadline"
            );
        })
    })
    .take(JOINERS)
    .collect();
    for joiner in joiners {
        joiner.join().expect("joiner reader");
    }
    assert!(origin.join().expect("origin reader").is_err());
    server.expect_log_count(
        "Aborted serving in-flight file timeout_1.0_amd64.deb",
        JOINERS,
        Duration::from_secs(5) * scale,
    );
    let lines = server.log_snapshot();
    let aborts: Vec<_> = lines
        .iter()
        .filter(|line| {
            line.contains("Aborted serving in-flight file")
                && line.contains("upstream download aborted:")
        })
        .collect();
    assert!(aborts.len() >= JOINERS, "missing joiner aborts: {lines:?}");
    for line in aborts {
        assert!(line.contains("timed out"), "original timeout lost: {line}");
        assert!(
            line.contains("delivery stopped after"),
            "missing neutral progress: {line}"
        );
        assert!(
            !line.contains("client disconnected"),
            "wrong disconnect attribution: {line}"
        );
        assert!(
            !line.contains("client write timed out"),
            "wrong timeout attribution: {line}"
        );
    }
    assert_eq!(
        upstream.connection_count(),
        1,
        "joiner must share the failed download"
    );

    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Timeouts (read)"),
        "<span class=\"warn\">1</span>",
        "one upstream timeout must not be counted again by each joiner"
    );
    assert_eq!(
        metric_cell(&stats, "Downloads Aborted"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Aborted (upstream failure)"),
        "<span class=\"warn\">1</span>",
        "the upstream failed this download"
    );
    // Only the sendfile and splice writers count client write timeouts.
    if cfg!(feature = "sendfile") {
        assert_eq!(metric_cell(&stats, "Timeouts (client body write)"), "0");
    }
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "0");
}

/// The originating client follows the growing partial, so the download's
/// first progress ping must come after bytes it can read: a prefix smaller
/// than the write buffer reaches the client while the upstream stalls.
#[test]
fn origin_client_receives_the_first_bytes_of_a_stalled_download() {
    let body = resume_test_body(64 * 1024);
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: 4096,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("");
    let url = upstream.url("/debian/pool/main/s/stall/stall_1.0_amd64.deb");

    let mut response = proxy_client_with_timeout(&server, Duration::from_secs(20))
        .get(&url)
        .send()
        .expect("response");
    assert_eq!(response.status(), 200);
    let mut received = vec![0];
    response
        .read_exact(&mut received)
        .expect("first byte while the upstream holds the rest");
    gate.open();
    response.read_to_end(&mut received).expect("rest");
    assert!(received == body, "body corrupted");
}

#[test]
#[cfg(feature = "sendfile")]
fn cached_delivery_write_timeout_is_not_a_peer_disconnect() {
    let server = TestServer::start_with_config("http_timeout = 2\nmin_download_rate = '0'");
    server.seed_cache(
        "deb.debian.invalid/debian/timeout_1.0_amd64.deb",
        &vec![0xAC; 16_000_000],
    );
    let mut stream = throttled_stream(server.port, Duration::from_secs(15));
    stream.write_all(b"GET http://deb.debian.invalid/debian/pool/main/t/timeout/timeout_1.0_amd64.deb HTTP/1.1\r\nHost: deb.debian.invalid\r\n\r\n").expect("request");
    let mut head = [0; 4096];
    let n = stream.read(&mut head).expect("response");
    assert!(head[..n].starts_with(b"HTTP/1.1 200"));
    // Keep the socket open without reading until the proxy enforces its timer.
    let line = server.wait_for_log_line(
        "downstream timeout:  client write timed out",
        Duration::from_secs(15),
    );
    assert!(line.contains("Aborted serving cached file"), "{line}");
    assert!(line.contains("delivery stopped after"));
    assert!(!line.contains("client disconnected"));
    assert!(!line.contains("upstream download aborted"));

    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Timeouts (client body write)"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "0");
    // The Clients table names the stalled client.
    let cells = client_row_cells(&stats, "127.0.0.1").expect("the stalled client has a row");
    assert!(cells.len() > 6, "{cells:?}");
    assert_eq!(cells[5], "<span class=\"warn\">1</span>", "{cells:?}");
    assert_eq!(cells[6], "0", "a timeout is no disconnect: {cells:?}");
    assert_eq!(metric_cell(&stats, "Timeouts (read)"), "0");
    assert_eq!(metric_cell(&stats, "Downloads Aborted"), "0");
}

#[test]
fn slow_upstream_multiple_clients() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/s/slow/slow_1.0_amd64.deb");

    let results = concurrent_get(&server, &url, 5);

    let expected_body = resume_test_body(10_000);

    for (i, (status, body)) in results.into_iter().enumerate() {
        assert_eq!(status, 200, "client {i} got unexpected status");
        assert_eq!(body.len(), 10_000, "client {i} got wrong body length");
        assert_eq!(body, expected_body, "client {i} got wrong body content");
    }

    // Check the fetch count after the clients finish and again after a
    // cache hit. Scheduler delays on a busy runner cannot affect this count.
    server.assert_cached(
        &upstream.cache_rel("debian/slow_1.0_amd64.deb"),
        &expected_body,
    );
    assert_eq!(upstream.recorded_paths().len(), 1);
    assert_served(&server, &url, &expected_body);
    assert_eq!(upstream.recorded_paths().len(), 1);
}

#[test]
fn joining_client_range_on_downloading_file() {
    // Use a 256 KiB body so the download takes long enough for a joining client.
    let body_size = 256 * 1024;
    let expected_body = resume_test_body(body_size);
    let upstream = MockUpstream::trickle(&expected_body);

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/j/jointest/jointest_1.0_amd64.deb");

    // Client A: start the download in a background thread.
    let client_a = proxy_client(&server);
    let url_a = url.clone();
    let handle_a = std::thread::spawn(move || {
        let resp = client_a
            .get(&url_a)
            .send()
            .expect("client A request failed");
        assert_eq!(resp.status(), 200);
        resp.bytes().expect("client A body").to_vec()
    });

    // Wait until the upstream has actually delivered data, so client B joins
    // a download that is under way.
    assert!(
        wait_until(Duration::from_secs(5), || upstream.sent_bytes() >= 4096),
        "upstream did not start delivering before the joining client"
    );

    // Client B: join with a Range request for the first 1024 bytes.
    let resp_b = get_with_header(&server, &url, "Range", "bytes=0-1023");

    // Which backend answers is fixed at build time, not by timing: the
    // sendfile joiner (which `splice` builds on) honours a joiner's Range
    // (206), while hyper's growing-file joiner (`serve_unfinished_file`,
    // the `Channel` mechanism) ignores the client Range and streams the full
    // body (200).
    let status_b = resp_b.status();
    let body_b = resp_b.bytes().expect("client B body").to_vec();

    if cfg!(feature = "sendfile") {
        assert_eq!(status_b, 206, "sendfile joiner should get its range");
        assert_eq!(body_b.len(), 1024, "206 body should be exactly 1024 bytes");
        assert_eq!(
            &body_b[..],
            &expected_body[..1024],
            "206 body content mismatch"
        );
    } else {
        assert_eq!(status_b, 200, "hyper joiner gets the full body");
        assert_eq!(body_b.len(), body_size, "200 body length mismatch");
        assert_eq!(body_b, expected_body, "200 body content mismatch");
    }

    // Client A should get the full body.
    let body_a = handle_a.join().expect("client A thread panicked");
    assert_eq!(body_a.len(), body_size, "client A body length mismatch");
    assert_eq!(body_a, expected_body, "client A body content mismatch");

    // Only one upstream request should have been made.
    assert_eq!(
        upstream.connection_count(),
        1,
        "proxy should reuse the in-progress download, not fetch twice"
    );
}

#[test]
fn joining_client_full_request_on_downloading_file() {
    let body_size = 256 * 1024;
    let expected_body = resume_test_body(body_size);
    let upstream = MockUpstream::trickle(&expected_body);

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/j/joinful/joinful_1.0_amd64.deb");

    let clients: Vec<_> = std::iter::repeat_with(|| proxy_client(&server))
        .take(3)
        .collect();
    let results = run_concurrently(3, |i| {
        // Stagger clients slightly so one triggers the download first
        if i > 0 {
            std::thread::sleep(Duration::from_millis(100) * u32::try_from(i).expect("tiny"));
        }
        let resp = clients[i].get(&url).send().expect("proxy request failed");
        let status = resp.status();
        let body = resp.bytes().expect("failed to read body");
        (status, body.to_vec())
    });

    for (i, (status, body)) in results.into_iter().enumerate() {
        assert_eq!(status, 200, "client {i} got unexpected status");
        assert_eq!(body.len(), body_size, "client {i} got wrong body length");
        assert_eq!(body, expected_body, "client {i} got wrong body content");
    }

    // Only one upstream request should have been made.
    assert_eq!(
        upstream.connection_count(),
        1,
        "proxy should reuse the in-progress download"
    );
}

/// `max_upstream_downloads = 1`: while one download is in flight, an
/// origination for a DIFFERENT file is rejected with the canonical 503, while
/// a request for the SAME file joins the in-flight download. Enforcement
/// lives in `ActiveDownloads::lookup_or_insert`, so this must hold for
/// whichever backend (hyper or splice) serves the miss in the current build.
#[test]
fn max_upstream_downloads_rejects_second_origination() {
    let body_size = 400 * 1024;
    let expected_body = resume_test_body(body_size);
    let upstream = MockUpstream::trickle(&expected_body);

    let server = TestServer::for_mock("max_upstream_downloads = 1");

    let url_a = upstream.url("/debian/pool/main/a/apkg/apkg_1.0_amd64.deb");
    let url_b = upstream.url("/debian/pool/main/b/bpkg/bpkg_1.0_amd64.deb");

    // Originate the slow apkg download in the background.
    let client_a = proxy_client(&server);
    let url_a_bg = url_a.clone();
    let handle_a = std::thread::spawn(move || {
        let resp = client_a.get(&url_a_bg).send().expect("apkg request failed");
        assert_eq!(resp.status(), 200);
        resp.bytes().expect("apkg body").to_vec()
    });

    // The proxy registers the active download BEFORE dialing upstream, so the
    // mock having accepted the connection proves the slot is occupied.
    assert!(
        wait_until(Duration::from_secs(10), || upstream.connection_count() >= 1),
        "apkg download did not reach the mock upstream"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "apkg download must have reached the mock upstream"
    );

    // A different file cannot originate a second download.
    let resp_b = server.get(&url_b);
    assert_eq!(
        resp_b.status(),
        503,
        "second origination must be rejected at the cap"
    );
    let body_b = resp_b.text().expect("bpkg body");
    assert!(
        body_b.contains("Too many concurrent upstream downloads"),
        "expected the canonical cap body, got: {body_b}"
    );

    // The same file joins the in-flight download (no new upstream
    // connection) — exempt from the cap. Headers arriving proves acceptance;
    // drop the response without draining the trickling body.
    let resp_join = server.get(&url_a);
    assert_eq!(resp_join.status(), 200, "same-key request must join at cap");
    drop(resp_join);

    // The originator still completes with the full body.
    let body_a = handle_a.join().expect("apkg thread panicked");
    assert_eq!(body_a.len(), body_size, "apkg body length mismatch");
    assert_eq!(body_a, expected_body, "apkg body content mismatch");

    // Exactly one upstream connection: neither the rejected bpkg origination
    // nor the join may dial upstream.
    assert_eq!(
        upstream.connection_count(),
        1,
        "cap rejection and join must not reach upstream"
    );

    // The slot is released by the commit, which runs off the connection task
    // after the originator's response: the cached file is the sync point.
    server.wait_for_cached(&upstream.cache_rel("debian/apkg_1.0_amd64.deb"), body_size);
    let resp_b = server.get(&url_b);
    assert_eq!(
        resp_b.status(),
        200,
        "the slot freed by the finished download must admit the next origination"
    );
    assert_eq!(
        resp_b.bytes().expect("bpkg body").len(),
        body_size,
        "bpkg body length mismatch"
    );
    server.wait_for_cached(&upstream.cache_rel("debian/bpkg_1.0_amd64.deb"), body_size);
    assert_eq!(
        upstream.connection_count(),
        2,
        "the admitted origination dials upstream once"
    );

    // The Capacity gauge says the cap was hit and what share it refused:
    // two originations admitted, one refused.
    let page = dashboard(&server);
    let note = metric_note(&page, "Upstream Download Slots");
    assert!(
        note.is_some_and(
            |note| note.starts_with("at cap ") && note.ends_with("; refused 33.3% (1 of 3)")
        ),
        "{note:?}"
    );
}

/// `max_upstream_downloads = 1`: a download the upstream cuts off mid-body
/// must hand its slot back on the failure path, not only through the commit,
/// or one dead upstream would cap the proxy at zero for the rest of its life.
#[test]
fn max_upstream_downloads_slot_released_after_truncated_download() {
    let body_size = 400 * 1024;
    let body = resume_test_body(body_size);
    let spec = ResponseSpec::deb(&body)
        .header("ETag: \"cap-truncated\"")
        .header("Connection: close");
    let upstream = MockUpstream::serve(move |req, _| {
        if req.is_get_of("apkg_1.0_amd64.deb") {
            Reply::Truncate {
                spec: spec.clone(),
                send_bytes: 100 * 1024,
            }
        } else {
            Reply::Respond(spec.clone())
        }
    });

    let server = TestServer::for_mock("max_upstream_downloads = 1");
    let url_a = upstream.url("/debian/pool/main/a/apkg/apkg_1.0_amd64.deb");
    let url_b = upstream.url("/debian/pool/main/b/bpkg/bpkg_1.0_amd64.deb");

    // The upstream dies mid-body, so the client's outcome carries no
    // information; draining it is the sync point for the proxy giving up.
    match proxy_client(&server).get(&url_a).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }
    // the cut-off download should be retired
    server.expect_log(
        "Aborted downloading file apkg_1.0_amd64.deb",
        Duration::from_secs(10) * timing_scale(),
    );

    // The abort line is logged before the barrier chain that carries the slot
    // is dropped, so the first attempt may still meet the cap; the slot must
    // free up promptly once the download is retired.
    let mut last_status = 0;
    assert!(
        wait_until(Duration::from_secs(5) * timing_scale(), || {
            last_status = server.get(&url_b).status().as_u16();
            last_status == 200
        }),
        "the slot of the failed download must be released, last status {last_status}"
    );
    assert_served(&server, &url_b, &body);
    server.wait_for_cached(&upstream.cache_rel("debian/bpkg_1.0_amd64.deb"), body_size);
    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Downloads Aborted"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Aborted (upstream failure)"),
        "<span class=\"warn\">1</span>",
        "the upstream failed this download"
    );
}

/// When a client disconnects mid-range, the proxy should still cache the full file.
#[test]
fn client_disconnect_mid_range_still_caches_full_file() {
    let upstream = MockUpstream::slow();
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/d/disc/disc_1.0_amd64.deb");

    // Use a raw TCP connection through the proxy so we can disconnect mid-stream.
    let proxy_addr = format!("127.0.0.1:{}", server.port);
    let mut stream = TcpStream::connect(&proxy_addr).expect("connect to proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // Send a Range request via HTTP CONNECT-style proxy (absolute-form URI)
    let request = format!(
        "GET {url} HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Range: bytes=0-9999\r\n\
         Connection: close\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();

    // Read just the response head (plus whatever body rode along) to confirm
    // the status, then drop the connection.
    let mut header_buf = vec![0u8; 4096];
    let mut total_read = 0;
    loop {
        let n = stream
            .read(&mut header_buf[total_read..])
            .expect("read response head");
        if n == 0 {
            break;
        }
        total_read += n;
        // Check if we've read past the header boundary
        if header_buf[..total_read]
            .windows(4)
            .any(|w| w == b"\r\n\r\n")
        {
            break;
        }
    }
    // splice honours a client Range on a cache miss (206); hyper's cache-miss
    // path treats the header only as an upstream resume offset and streams
    // the full file (200).
    let expected_status = if cfg!(feature = "splice") { 206 } else { 200 };
    assert_eq!(
        status_of(&header_buf[..total_read]),
        expected_status,
        "unexpected response head: {}",
        String::from_utf8_lossy(&header_buf[..total_read])
    );

    // Drop the connection immediately — the proxy should continue caching.
    drop(stream);

    // The full file should still be cached despite the client disconnect.
    // The slow upstream needs ~2s (20 chunks x 100ms) plus the proxy's
    // finalize, so poll for the completed file rather than sleeping it out.
    server.assert_cached(
        &upstream.cache_rel("debian/disc_1.0_amd64.deb"),
        resume_test_body(10_000),
    );

    // Upstream should have received exactly 1 request (no retry needed).
    assert_eq!(upstream.connection_count(), 1);
}

#[test]
fn slow_upstream_multiple_clients_volatile() {
    let upstream = MockUpstream::slow();

    let server = TestServer::for_mock("");

    // Use a volatile dists/ path (Packages.gz) instead of a pool .deb.
    let url = upstream.url("/debian/dists/bookworm/main/binary-amd64/Packages.gz");

    // IMS header variants to mix into the concurrent requests.  We avoid a
    // future IMS here because a follower that races in after the initiator
    // has already renamed the cache file would legitimately be served a 304;
    // the past/invalid IMS variants cover the "in-flight IMS is ignored"
    // case without introducing that race.
    let ims_headers: &[Option<&str>] = &[
        None,                                  // plain GET
        None,                                  // plain GET
        Some("Thu, 01 Jan 1970 00:00:00 GMT"), // past IMS
        Some("Thu, 01 Jan 1970 00:00:00 GMT"), // past IMS
        Some("NOTADATE"),                      // invalid IMS
    ];
    let clients: Vec<_> = ims_headers.iter().map(|_| proxy_client(&server)).collect();

    let results = run_concurrently(ims_headers.len(), |i| {
        let mut req = clients[i].get(&url);
        if let Some(val) = ims_headers[i] {
            req = req.header("If-Modified-Since", val);
        }
        let resp = req.send().expect("proxy request failed");
        let status = resp.status();
        let body = resp.bytes().expect("failed to read body");
        (status, body.to_vec())
    });

    let expected_body = resume_test_body(10_000);

    for (i, (status, body)) in results.into_iter().enumerate() {
        assert_eq!(
            status, 200,
            "client {i} got unexpected status (in-flight IMS should be ignored)"
        );
        assert_eq!(body.len(), 10_000, "client {i} got wrong body length");
        assert_eq!(body, expected_body, "client {i} got wrong body content");
    }

    server.assert_cached(
        &upstream.cache_rel("debian/dists/bookworm_main_binary-amd64_Packages.gz"),
        &expected_body,
    );
    assert_eq!(upstream.recorded_paths().len(), 1);

    // All subsequent requests fall within the 30s freshness window.
    assert_served(&server, &url, &expected_body);
    assert_cached_volatile_ims(&proxy_client(&server), &url, &expected_body);
    assert_eq!(upstream.recorded_paths().len(), 1);
}

/// Assert IMS behaviour against a fresh volatile file already in cache.
fn assert_cached_volatile_ims(client: &reqwest::blocking::Client, url: &str, expected_body: &[u8]) {
    // Case 1: IMS in the future (after file mtime) → 304 Not Modified.
    let resp = client
        .get(url)
        .header("If-Modified-Since", "Sun, 01 Jan 2090 00:00:00 GMT")
        .send()
        .expect("IMS future request failed");
    assert_eq!(resp.status(), 304, "future IMS should return 304");
    let body = resp.bytes().expect("failed to read body");
    assert!(body.is_empty(), "304 response should have empty body");

    // Case 2: IMS in the past (before file mtime) → 200 with full body.
    let resp = client
        .get(url)
        .header("If-Modified-Since", "Thu, 01 Jan 1970 00:00:00 GMT")
        .send()
        .expect("IMS past request failed");
    assert_eq!(resp.status(), 200, "past IMS should return 200");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], expected_body, "past IMS body mismatch");

    // Case 3: IMS with invalid date → treated as no IMS → 200 with full body.
    let resp = client
        .get(url)
        .header("If-Modified-Since", "NOTADATE")
        .send()
        .expect("IMS invalid request failed");
    assert_eq!(resp.status(), 200, "invalid IMS should return 200");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], expected_body, "invalid IMS body mismatch");
}

/// A joining client arrives mid-download and still receives the full body.
///
/// The first client starts the download.  After the upstream has sent roughly
/// half the data, a second client connects.  Both must receive the complete,
/// correct body — and only a single upstream request should occur.
#[test]
fn slow_upstream_joiner() {
    let body = resume_test_body(10_000);
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(50));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/l/late/late_1.0_amd64.deb");

    // Start the first client.
    let client1 = proxy_client(&server);
    let url1 = url.clone();
    let h1 = std::thread::spawn(move || {
        let resp = client1.get(&url1).send().expect("client 1 request failed");
        let status = resp.status();
        let body = resp.bytes().expect("client 1 body");
        (status, body.to_vec())
    });

    // Wait until the upstream has sent at least 40% of the data.
    let threshold = body.len() * 40 / 100;
    assert!(
        wait_until(Duration::from_secs(5), || upstream.sent_bytes()
            >= threshold),
        "upstream didn't send enough data before joiner (sent {})",
        upstream.sent_bytes()
    );

    // Now start the joining second client.
    let client2 = proxy_client(&server);
    let h2 = std::thread::spawn(move || {
        let resp = client2.get(&url).send().expect("client 2 request failed");
        let status = resp.status();
        let body = resp.bytes().expect("client 2 body");
        (status, body.to_vec())
    });

    let (s1, b1) = h1.join().expect("client 1 panicked");
    let (s2, b2) = h2.join().expect("client 2 panicked");

    assert_eq!(s1, 200, "client 1 status");
    assert_eq!(b1.len(), body.len(), "client 1 body length");
    assert_eq!(b1, body, "client 1 body content");

    assert_eq!(s2, 200, "client 2 status");
    assert_eq!(b2.len(), body.len(), "client 2 body length");
    assert_eq!(b2, body, "client 2 body content");

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request expected"
    );
}

/// A joiner on a volatile resource counts as a refetch, like a joiner
/// on a permanent file counts as a miss, on every backend: two
/// requests, one upstream fetch, two refetches, one of them coalesced.
///
/// The upstream holds the rest of the body until the joiner has joined
/// (the coalesced count is bumped when it joins), so the download cannot
/// commit first and turn the second request into a fresh cache hit.
#[test]
fn volatile_joiner_counts_as_refetch() {
    const PREFIX: usize = 4_000;
    let body = resume_test_body(10_000);
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::new(200, &body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: PREFIX,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("");
    let url = upstream.url("/debian/dists/sid/Release");

    let fetch = |url: String| {
        let client = proxy_client(&server);
        std::thread::spawn(move || {
            client
                .get(&url)
                .send()
                .and_then(reqwest::blocking::Response::bytes)
        })
    };
    let origin = fetch(url.clone());
    assert!(
        wait_until(Duration::from_secs(10), || upstream.sent_bytes() >= PREFIX),
        "upstream didn't send the prefix before the joiner (sent {})",
        upstream.sent_bytes()
    );
    let joined = fetch(url);
    assert!(
        wait_until(Duration::from_secs(10), || metric_cell(
            &dashboard(&server),
            "Joiners (coalesced)"
        ) == "1"),
        "the second request did not join the download"
    );
    gate.open();

    let origin = origin
        .join()
        .expect("client 1 panicked")
        .expect("client 1 request");
    let joined = joined
        .join()
        .expect("client 2 panicked")
        .expect("client 2 request");
    assert_eq!(&origin[..], &body[..]);
    assert_eq!(&joined[..], &body[..]);
    assert_eq!(
        upstream.connection_count(),
        1,
        "one upstream fetch expected"
    );

    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Volatile Refetches"), "2");
    assert_eq!(metric_cell(&page, "Volatile Fetch Originators"), "1");
    assert_eq!(metric_cell(&page, "Volatile Fetch Joiners"), "1");
    assert_eq!(metric_cell(&page, "Volatile Admission Refused"), "0");
    let absent: u64 = metric_cell(&page, "Volatile Absent").parse().unwrap();
    #[cfg(not(feature = "sendfile"))]
    let in_flight = 0;
    #[cfg(feature = "sendfile")]
    let in_flight: u64 = metric_cell(&page, "Volatile Already In Flight")
        .parse()
        .unwrap();
    assert_eq!(
        absent + in_flight,
        2,
        "handoffs must not double-count misses"
    );
    assert_eq!(metric_cell(&page, "Revalidations (no validators)"), "0");

    assert_eq!(metric_cell(&page, "Joiners (coalesced)"), "1");
}

/// Staggered clients: three waves of clients join at different points during
/// the download.  All must receive the full, correct body.
#[test]
fn slow_upstream_staggered_clients() {
    let body = resume_test_body(20_000);
    // 40 chunks × 50 ms = ~2s total transfer.
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(50));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/s/stag/stag_1.0_amd64.deb");

    let mut handles = Vec::new();

    // Wave 1: two clients start immediately.
    for _ in 0..2 {
        let client = proxy_client(&server);
        let url = url.clone();
        handles.push(std::thread::spawn(move || {
            let resp = client.get(&url).send().expect("wave 1 request failed");
            (resp.status(), resp.bytes().expect("body").to_vec())
        }));
    }

    // Wait until ~25% sent.
    let q1 = body.len() / 4;
    assert!(
        wait_until(Duration::from_secs(5), || upstream.sent_bytes() >= q1),
        "upstream did not reach 25% before wave 2 (sent {})",
        upstream.sent_bytes()
    );

    // Wave 2: two more clients join at ~25%.
    for _ in 0..2 {
        let client = proxy_client(&server);
        let url = url.clone();
        handles.push(std::thread::spawn(move || {
            let resp = client.get(&url).send().expect("wave 2 request failed");
            (resp.status(), resp.bytes().expect("body").to_vec())
        }));
    }

    // Wait until ~75% sent.
    let q3 = body.len() * 3 / 4;
    assert!(
        wait_until(Duration::from_secs(5), || upstream.sent_bytes() >= q3),
        "upstream did not reach 75% before wave 3 (sent {})",
        upstream.sent_bytes()
    );

    // Wave 3: two more clients join near the end.
    for _ in 0..2 {
        let client = proxy_client(&server);
        let url = url.clone();
        handles.push(std::thread::spawn(move || {
            let resp = client.get(&url).send().expect("wave 3 request failed");
            (resp.status(), resp.bytes().expect("body").to_vec())
        }));
    }

    for (i, handle) in handles.into_iter().enumerate() {
        let (status, got) = handle.join().expect("client panicked");
        assert_eq!(status, 200, "client {i} status");
        assert_eq!(got.len(), body.len(), "client {i} body length");
        assert_eq!(got, body, "client {i} body content");
    }

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request expected for all staggered clients"
    );
}

/// A client that arrives *after* the download has fully committed must be
/// served from the on-disk cache (no new upstream request).
#[test]
fn slow_upstream_post_download_served_from_cache() {
    let body = resume_test_body(5_000);
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(50));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/p/post/post_1.0_amd64.deb");

    // First client: triggers the download through the proxy.
    assert_served(&server, &url, &body);
    assert_eq!(upstream.connection_count(), 1);

    // The commit runs off the connection task, so a finished response does
    // not yet make the second request a cache hit: wait for the rename first.
    server.wait_for_cached(&upstream.cache_rel("debian/post_1.0_amd64.deb"), body.len());

    // Second client: should be served entirely from cache.
    assert_served(&server, &url, &body);

    assert_eq!(
        upstream.connection_count(),
        1,
        "cached request must not hit upstream"
    );
    // The request-count guard rules out a refetch; the completion line pins
    // that the on-disk serve path answered, not a join of anything.
    // the second request should be served from the cache file
    server.expect_log("Served cached file", Duration::from_secs(5));
}

/// Multiple concurrent requests for different .deb files should each make
/// their own upstream request and all succeed independently.
#[test]
fn slow_upstream_concurrent_different_files() {
    let body_a: Vec<u8> = vec![0xAA; 5_000];
    let body_b: Vec<u8> = vec![0xBB; 5_000];
    let upstream_a = MockUpstream::metered(&body_a, 500, Duration::from_millis(50));
    let upstream_b = MockUpstream::metered(&body_b, 500, Duration::from_millis(50));

    let server = TestServer::for_mock("");

    let url_a = upstream_a.url("/debian/pool/main/a/aaa/aaa_1.0_amd64.deb");
    let url_b = upstream_b.url("/debian/pool/main/b/bbb/bbb_1.0_amd64.deb");

    let urls = [&url_a, &url_b];
    let clients: Vec<_> = urls.iter().map(|_| proxy_client(&server)).collect();
    let results = run_concurrently(2, |i| {
        let resp = clients[i].get(urls[i]).send().expect("file request");
        (resp.status(), resp.bytes().expect("body").to_vec())
    });
    let [(sa, body_resp_a), (sb, body_resp_b)] =
        <[_; 2]>::try_from(results).expect("one result per client");

    assert_eq!(sa, 200, "file A status");
    assert_eq!(body_resp_a, body_a, "file A content");
    assert_eq!(sb, 200, "file B status");
    assert_eq!(body_resp_b, body_b, "file B content");

    assert_eq!(upstream_a.connection_count(), 1, "file A upstream requests");
    assert_eq!(upstream_b.connection_count(), 1, "file B upstream requests");

    // Both should be cached.
    server.assert_cached(&upstream_a.cache_rel("debian/aaa_1.0_amd64.deb"), &body_a);
    server.assert_cached(&upstream_b.cache_rel("debian/bbb_1.0_amd64.deb"), &body_b);
}

/// One client drops its connection mid-download; the download should still
/// complete for the remaining concurrent clients and the file should be cached.
#[test]
fn slow_upstream_client_disconnect_mid_download() {
    /// Where a backend proves the disconnect: the sendfile and splice sinks
    /// see the failed write and render the disconnect segment on their
    /// abort/completion line; hyper exposes no per-frame write error, so its
    /// delivery line reads "delivery cancelled" and the attribution (with
    /// the counter bump) sits on the connection guard's line instead.
    const DISCONNECT_NEEDLES: &[&str] = &[
        "client disconnected after",
        "Connection to client 127.0.0.1 disconnected:",
    ];

    let body = resume_test_body(10_000);
    // 20 chunks × 100 ms = ~2s.
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(100));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/d/disc/disc_1.0_amd64.deb");

    let barrier = Arc::new(Barrier::new(3));

    // Client that will stay until completion.
    let stayer1_client = proxy_client(&server);
    let stayer1_url = url.clone();
    let b_stay = Arc::clone(&barrier);
    let stayer1 = std::thread::spawn(move || {
        b_stay.wait();
        let resp = stayer1_client
            .get(&stayer1_url)
            .send()
            .expect("stayer request");
        let status = resp.status();
        let body = resp.bytes().expect("stayer body");
        (status, body.to_vec())
    });

    // Another client that will also stay.
    let stayer2_client = proxy_client(&server);
    let stayer2_url = url.clone();
    let b_stay2 = Arc::clone(&barrier);
    let stayer2 = std::thread::spawn(move || {
        b_stay2.wait();
        let resp = stayer2_client
            .get(&stayer2_url)
            .send()
            .expect("stayer2 request");
        let status = resp.status();
        let body = resp.bytes().expect("stayer2 body");
        (status, body.to_vec())
    });

    // Client that hangs up as soon as the head is in. A raw socket closed
    // with a zero linger resets the connection at once; a dropped reqwest
    // response leaves its socket open until the client's runtime winds
    // down, long enough to receive this whole body and prove nothing.
    let dropper_url = url;
    let port = server.port;
    let b_drop = Arc::clone(&barrier);
    let dropper = std::thread::spawn(move || {
        b_drop.wait();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect dropper");
        write!(
            stream,
            "GET {dropper_url} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        .expect("dropper request");
        let mut head = [0; 4096];
        let n = stream.read(&mut head).expect("dropper response head");
        assert!(
            head[..n].starts_with(b"HTTP/1.1 200"),
            "dropper head: {:?}",
            String::from_utf8_lossy(&head[..n])
        );
        socket2::SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .expect("linger");
        drop(stream);
    });

    // Wait for the dropper to hang up.
    dropper.join().expect("dropper panicked");

    // The dropper hung up while the upstream was still sending: what the
    // proxy does with the disconnect is what is under test.
    assert!(
        upstream.sent_bytes() < body.len(),
        "upstream should still be sending (sent {})",
        upstream.sent_bytes()
    );

    // The remaining clients should still get the full body.
    let (s1, b1) = stayer1.join().expect("stayer panicked");
    let (s2, b2) = stayer2.join().expect("stayer2 panicked");

    assert_eq!(s1, 200, "stayer status");
    assert_eq!(b1.len(), body.len(), "stayer body length");
    assert_eq!(b1, body, "stayer body content");

    assert_eq!(s2, 200, "stayer2 status");
    assert_eq!(b2.len(), body.len(), "stayer2 body length");
    assert_eq!(b2, body, "stayer2 body content");

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request expected despite disconnect"
    );

    // File should still be cached despite the disconnect.
    server.assert_cached(&upstream.cache_rel("debian/disc_1.0_amd64.deb"), &body);

    // The proxy must have attributed the dropper's exit to a peer
    // disconnect, not a timeout or an upstream failure (see
    // `DISCONNECT_NEEDLES` for where each backend proves it).
    // the dropper's disconnect should be reported
    server.expect_log_any(DISCONNECT_NEEDLES, Duration::from_secs(10) * timing_scale());
    let logs = server.log_snapshot();
    let disconnects: Vec<_> = logs
        .iter()
        .filter(|line| {
            DISCONNECT_NEEDLES
                .iter()
                .any(|needle| line.contains(needle))
        })
        .collect();
    assert_eq!(
        disconnects.len(),
        1,
        "exactly one client disconnected: {disconnects:?}"
    );
    assert!(
        !server.log_has("client write timed out"),
        "a hang-up must not be attributed to a write timeout"
    );
    let stats = dashboard(&server);
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "1");
    assert_eq!(metric_cell(&stats, "Downloads Aborted"), "0");
}

/// Large body: tests the proxy with a body that spans many buffer-sized
/// chunks (> 1 MiB) — the splice loop when built with the splice feature,
/// the hyper streaming path under the default feature set.
#[test]
fn slow_upstream_large_body_concurrent() {
    // 2 MiB body, sent in 64 KiB chunks with 5 ms delay (32 chunks, ~160ms).
    let body = resume_test_body(2 * 1024 * 1024);
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(5));

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/b/big/big_1.0_amd64.deb");

    for (i, (status, got)) in concurrent_get(&server, &url, 3).into_iter().enumerate() {
        assert_eq!(status, 200, "client {i} status");
        assert_eq!(got.len(), body.len(), "client {i} body length");
        assert_eq!(got, body, "client {i} body content");
    }

    assert_eq!(upstream.connection_count(), 1);
}

/// Joiners on a download whose upstream EOFs mid-body -- neither a timeout
/// nor a rate abort, just a connection that closes short of its announced
/// `Content-Length`. Every client gets a short body, the originator reports the
/// failure once, and the `.partial` with everything received stays behind for
/// a later resume.
#[test]
fn joiners_share_upstream_eof_mid_body() {
    /// Body bytes the upstream flushes before it hangs up: well past the
    /// hyper download's 1 MiB follower-ping batch (`PING_BATCH_THRESHOLD`),
    /// or a client sees no byte at all before the EOF on that backend.
    const SENT: usize = 5 * PIECE;
    const ANNOUNCED: usize = 8 * PIECE;
    const PIECE: usize = 512 * 1024;
    const JOINERS: usize = 2;

    let body = resume_test_body(SENT);
    let spec = ResponseSpec::deb(&body)
        .announced_len(ANNOUNCED)
        .header("ETag: \"joiner-eof\"");
    // `lead` puts the pause before each piece, so the joiners join while
    // the body is still streaming.
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: PIECE,
        delay: Duration::from_millis(400),
        lead: true,
    });
    let server = TestServer::for_mock("min_download_rate = '0'");
    let url = upstream.url("/debian/pool/main/e/eof/eof_1.0_amd64.deb");
    let client = proxy_client(&server);

    // Receiving the first body byte proves the download has entered its body
    // phase; the joiners join behind it.
    let mut origin = client.get(&url).send().expect("origin response");
    assert_eq!(origin.status(), 200);
    origin.read_exact(&mut [0; 1]).expect("first origin byte");
    let origin = std::thread::spawn(move || {
        let mut received = vec![0];
        let result = origin.read_to_end(&mut received);
        (result, received)
    });
    assert!(
        upstream.sent_bytes() < SENT,
        "joiners must join while the upstream is still sending"
    );
    let joiners: Vec<_> = std::iter::repeat_with(|| {
        let response = client.get(&url).send().expect("joiner response");
        assert_eq!(response.status(), 200);
        std::thread::spawn(move || response.bytes())
    })
    .take(JOINERS)
    .collect();

    // The head announced ANNOUNCED bytes; nobody can receive more than SENT.
    let (result, received) = origin.join().expect("origin reader");
    assert!(
        result.is_err() || received.len() < ANNOUNCED,
        "origin must not receive a complete body, got {} bytes",
        received.len()
    );
    assert!(
        received.len() <= SENT,
        "origin cannot receive more than the upstream sent"
    );
    for (i, joiner) in joiners.into_iter().enumerate() {
        match joiner.join().expect("joiner reader") {
            Ok(bytes) => assert!(
                bytes.len() < ANNOUNCED,
                "joiner {i} must not receive a complete body, got {}",
                bytes.len()
            ),
            Err(err) => assert!(!err.is_timeout(), "joiner {i}: {err}"),
        }
    }

    // The originator reports the upstream EOF once; the joiners' delivery
    // summaries may repeat its cause without repeating the counters.
    server.expect_log(
        "Aborted downloading file eof_1.0_amd64.deb",
        Duration::from_secs(10) * timing_scale(),
    );
    let logs = server.log_snapshot();
    let source_reports: Vec<_> = logs
        .iter()
        .filter(|line| line.contains("Aborted downloading file eof_1.0_amd64.deb"))
        .collect();
    assert_eq!(source_reports.len(), 1, "{source_reports:?}");
    assert!(
        !server.log_has("Timeout occurred"),
        "an upstream EOF must not be reported as a timeout"
    );

    // The partial keeps everything the upstream delivered, for a resume.
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "eof_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial_path, SENT as u64, Duration::from_secs(10)),
        "the partial should hold all {SENT} bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );
    assert_eq!(
        find_partial_files(server.cache_dir()),
        vec![partial_path.clone()],
        "exactly the one partial survives"
    );
    assert_eq!(
        std::fs::read(&partial_path).expect("read partial")[..],
        body[..],
        "the partial should be the exact prefix the upstream sent"
    );

    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Downloads Aborted"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Aborted (upstream failure)"),
        "<span class=\"warn\">1</span>",
        "the upstream failed this download"
    );
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "0");
    assert_eq!(metric_cell(&stats, "Timeouts (read)"), "0");
    assert_eq!(
        upstream.connection_count(),
        1,
        "joiners share the failed download"
    );
}

/// When the upstream mirror is too slow, the proxy should detect the
/// insufficient rate and abort the transfer.  The client should see an
/// incomplete response (connection reset / error).
#[test]
fn rate_limit_upstream_too_slow() {
    // 50 KB announced, but only 1 byte per second -- far below any
    // reasonable rate limit -- for 20 s: long enough to outlast the rate
    // check even under heavy CPU contention (rate_check_timeframe=5s
    // below). The pause *precedes* each byte (`lead`) so the proxy's
    // RateChecker ring buffer does not get its first slot immediately at
    // t=0 (which would fill a timeframe-sized buffer one second early).
    let spec = ResponseSpec::new(200, vec![0xAA; 20])
        .announced_len(50_000)
        .header("Content-Type: application/octet-stream");
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: 1,
        delay: Duration::from_secs(1),
        lead: true,
    });

    // rate_check_timeframe=5: ring buffer needs 5 slots to fill.
    // Under heavy CPU load, coarsetime's cached clock can drift, making
    // the RateChecker push extra zero-gap slots — a timeframe of 5
    // tolerates up to 2 seconds of coarsetime drift while still
    // guaranteeing a minimum of ~3s before the abort fires.
    // min_download_rate=100: require at least 100 B/s
    // Upstream sends 1 B/s → 5 B over 5s ≪ 500 B threshold → triggers
    let server = TestServer::for_mock("min_download_rate = '100'\nrate_check_timeframe = 5");

    let url = upstream.url("/debian/pool/main/r/rateup/rateup_1.0_amd64.deb");

    let client = proxy_client(&server);
    let start = Instant::now();
    let resp = client
        .get(&url)
        .send()
        .expect("initial request should succeed");
    assert_eq!(resp.status(), 200, "should get 200 OK initially");

    let joiners: Vec<_> = std::iter::repeat_with(|| {
        let response = client.get(&url).send().expect("joining response");
        assert_eq!(response.status(), 200);
        std::thread::spawn(move || {
            let err = response.bytes().expect_err("shared download must fail");
            assert!(
                !err.is_timeout(),
                "proxy must terminate the joining response"
            );
        })
    })
    .take(2)
    .collect();
    let body_result = resp.bytes();
    let elapsed = start.elapsed();
    for joiner in joiners {
        joiner.join().expect("joining reader");
    }

    // The upstream sends 1 B/s.  After the rate check timeframe (5s) the ring
    // buffer fills and the proxy aborts the transfer.  The client sees an
    // incomplete body because the proxy drops the connection mid-stream.
    let err = body_result.expect_err("body read should fail due to rate limit abort");

    // Verify this is the proxy dropping the connection (not reqwest's own 30s timeout).
    assert!(
        !err.is_timeout(),
        "error should be from proxy rate-limit abort, not reqwest timeout: {err}"
    );
    assert!(
        elapsed >= Duration::from_secs(3),
        "rate limit should not trigger before the timeframe fills, took {elapsed:?}"
    );
    // Under heavy CPU contention, tokio timers and the proxy's poll loop can
    // be delayed significantly.  Budget generously — the real invariant is
    // that the proxy (not reqwest's 30s timeout) aborted the transfer.
    assert!(
        elapsed < Duration::from_secs(20),
        "upstream rate limit should trigger within the timeframe, took {elapsed:?}"
    );

    // The originator reports the upstream failure once; delivery summaries
    // may repeat its cause without repeating the source counters.
    server.expect_log(
        "Aborted downloading file rateup_1.0_amd64.deb",
        Duration::from_secs(10) * timing_scale(),
    );
    let logs = server.log_snapshot();
    let source_reports: Vec<_> = logs
        .iter()
        .filter(|line| line.contains("Aborted downloading file rateup_1.0_amd64.deb"))
        .collect();
    assert_eq!(source_reports.len(), 1);
    assert!(source_reports[0].contains("upstream download aborted"));
    assert!(source_reports[0].contains("Timeout occurred for upstream"));
    assert!(
        !server.log_has("splice proxy: client response delivery failed"),
        "an upstream rate abort must not be reported as a client delivery failure"
    );
    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (upstream)"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Downloads Aborted"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Aborted (upstream failure)"),
        "<span class=\"warn\">1</span>",
        "the upstream failed this download"
    );
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "0");
    #[cfg(feature = "splice")]
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (client)"),
        "0"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "joiners share the failed download"
    );
}

/// When the client reads too slowly from a cached file, the proxy should
/// detect the insufficient download rate and close the connection.
///
/// This test exercises the sendfile/splice paths which use periodic writable
/// timeouts to feed zero-byte samples into the rate checker during TCP
/// backpressure stalls.
#[test]
#[cfg(feature = "sendfile")]
fn rate_limit_slow_client() {
    // Use a high min_download_rate so that even a brief stall triggers the check.
    // rate_check_timeframe=3 means the ring buffer must fill with 3 seconds of
    // sub-threshold throughput before the rate check fires.
    let extra = "min_download_rate = '1000000'\nrate_check_timeframe = 3";
    let server = TestServer::start_with_config(extra);

    // Seed a large cached file so TCP send buffers fill up when the client
    // stops reading.  The file must be larger than the maximum auto-tuned
    // TCP send buffer (net.ipv4.tcp_wmem max, typically 4 MiB on Linux) plus
    // the receive buffer, to guarantee the server blocks on writable().
    let file_size = 16_000_000;
    let data = vec![0xBB; file_size];
    server.seed_cache("deb.debian.invalid/debian/slowclient_1.0_amd64.deb", &data);

    let mut stream = throttled_stream(server.port, Duration::from_secs(15));

    let request = b"GET http://deb.debian.invalid/debian/pool/main/s/slowclient/slowclient_1.0_amd64.deb HTTP/1.1\r\nHost: deb.debian.invalid\r\n\r\n";
    stream.write_all(request).expect("write request");

    // Read just enough to confirm the server starts sending.  The first read
    // may include binary body data (0xBB) after the headers, so only check the
    // status line prefix as raw bytes — do not require the entire buffer to be
    // valid UTF-8.
    let mut header_buf = vec![0u8; 4096];
    let n = stream.read(&mut header_buf).expect("read response");
    assert!(
        header_buf[..n].starts_with(b"HTTP/1.1 200"),
        "expected 200 OK, got: {:?}",
        String::from_utf8_lossy(&header_buf[..n.min(80)])
    );

    // Stop reading entirely.  The server will fill the TCP send+receive
    // buffers and block on socket.writable().  The periodic timeout-based
    // rate check should detect 0 B/s throughput and abort after
    // rate_check_timeframe seconds of zero-byte writable timeouts.  Poll for
    // the daemon's abort log rather than sleeping out the worst case: under
    // heavy CPU contention tokio's 1-second timeouts can fire late, so the
    // deadline stays generous while the common case costs ~3s.
    server.expect_log("Timeout occurred for client", Duration::from_secs(20));

    let start = Instant::now();

    // After the server aborts, drain whatever remains in kernel buffers.
    let mut total_body = 0usize;
    loop {
        let mut buf = [0u8; 8192];
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total_body += n,
        }
    }
    let elapsed = start.elapsed();

    // The server should have aborted due to the slow client rate check.
    // The client receives only what fit in the small TCP buffers, not the
    // entire file.
    assert!(
        total_body < file_size,
        "should not receive entire file ({total_body} vs {file_size} bytes)"
    );
    // Draining the small buffer should be nearly instant (not 15s from read_timeout).
    assert!(
        elapsed < Duration::from_secs(5),
        "draining remaining buffer took too long, server may not have aborted: {elapsed:?}"
    );

    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (client)"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (upstream)"),
        "0"
    );
    assert_eq!(metric_cell(&stats, "Downloads Aborted"), "0");
    assert_eq!(metric_cell(&stats, "Client Disconnected Mid-Body"), "0");
}

// ---------------------------------------------------------------------------
// HTTP/1.1 request pipelining (APT sends up to Acquire::http::Pipeline-Depth
// requests per connection in one burst; every request here goes out in a
// single write(2))
// ---------------------------------------------------------------------------

/// Two pipelined requests for already-cached files: the pure sendfile serve
/// path (or plain hyper keep-alive in hyper-only builds). Both responses must
/// arrive on the one connection, in request order, each with the right body.
#[test]
fn pipelined_cached_hits_served_in_order() {
    let server = TestServer::start();
    let body_one = b"pipeline-first-response-payload-AAAAAAAA";
    let body_two = b"pipeline-second-B";
    server.seed_cache("deb.debian.invalid/debian/pipeone_1.0_amd64.deb", body_one);
    server.seed_cache("deb.debian.invalid/debian/pipetwo_1.0_amd64.deb", body_two);

    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&[
            "GET http://deb.debian.invalid/debian/pool/main/p/pipeone/pipeone_1.0_amd64.deb HTTP/1.1",
            "GET http://deb.debian.invalid/debian/pool/main/p/pipetwo/pipetwo_1.0_amd64.deb HTTP/1.1",
        ]),
        ReadMode::Drain,
    ));

    assert_eq!(
        responses.len(),
        2,
        "expected both pipelined responses; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert!(leftover.is_empty(), "trailing garbage after responses");
    assert_eq!(responses[0].status, 200, "first response status");
    assert_eq!(responses[1].status, 200, "second response status");
    assert_eq!(
        responses[0].body, body_one,
        "first response must carry the FIRST request's body"
    );
    assert_eq!(
        responses[1].body, body_two,
        "second response must carry the SECOND request's body"
    );
    assert_eq!(
        responses[0].header("content-length"),
        Some(body_one.len().to_string().as_str())
    );
    assert_eq!(
        responses[1].header("content-length"),
        Some(body_two.len().to_string().as_str())
    );

    // In sendfile builds both hits must go through the sendfile fast path
    // (no NotApplicable handoff), pinning the keep-alive `buf.advance` /
    // `find_header_end` request-boundary handling for pipelined input.
    if cfg!(all(feature = "sendfile", feature = "hyper")) {
        let count_served = || {
            server
                .log_snapshot()
                .iter()
                .filter(|line| line.contains("Served cached file") && line.contains("via sendfile"))
                .count()
        };
        // The drainer thread lags the daemon slightly; poll for both
        // completion lines instead of asserting on a snapshot.
        assert!(
            wait_until(Duration::from_secs(5), || count_served() >= 2),
            "both pipelined hits must be served via sendfile"
        );
        assert_eq!(
            count_served(),
            2,
            "exactly two sendfile serves expected for two pipelined hits"
        );
        assert!(
            !server.log_has("Falling back to hyper"),
            "cached hits must not hand off to hyper"
        );
    }
}

/// A pipelined pair where the FIRST request is an unrecognized/passthrough
/// path: in default (sendfile, non-splice) builds the sendfile fast path
/// answers `NotApplicable` and hands that request to hyper with the SECOND
/// request already sitting in the read buffer. A bodiless HTTP/1.1
/// keep-alive request is handed over alone: the second request is held back
/// from hyper and served by sendfile once the connection comes back.
#[test]
fn pipelined_handoff_returns_buffered_request_to_sendfile() {
    let upstream_body = b"upstream-passthrough-payload";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, upstream_body.as_slice()));
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");
    let cached_body = b"cached-after-handoff";
    server.seed_cache(
        &upstream.cache_rel("debian/cachedhit_1.0_amd64.deb"),
        cached_body,
    );

    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&[
            &format!("GET http://127.0.0.1:{upstream_port}/unknown/path.txt HTTP/1.1"),
            &format!(
                "GET http://127.0.0.1:{upstream_port}/debian/pool/main/c/cachedhit/cachedhit_1.0_amd64.deb HTTP/1.1"
            ),
        ]),
        ReadMode::Drain,
    ));

    assert_eq!(
        responses.len(),
        2,
        "expected both pipelined responses; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert!(leftover.is_empty(), "trailing garbage after responses");
    assert_eq!(responses[0].status, 200, "passthrough response status");
    assert_eq!(
        responses[0].body, upstream_body,
        "first response must carry the upstream passthrough body"
    );
    assert_eq!(responses[1].status, 200, "cached-hit response status");
    assert_eq!(
        responses[1].body, cached_body,
        "second response must carry the cached body"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "only the passthrough request may reach upstream"
    );

    // Pin that the handoff actually happened with the second request
    // buffered, and that the second request came back to sendfile, so this
    // test cannot silently degrade into plain keep-alive on either backend.
    if cfg!(all(
        feature = "sendfile",
        feature = "hyper",
        not(feature = "splice")
    )) {
        server.expect_log("Served cached file", Duration::from_secs(5));
        let log = server.log_snapshot();
        assert!(
            server.log_has("Handing request #1 from client"),
            "expected the single-request handoff log"
        );
        assert!(
            log.iter()
                .any(|line| line.contains("Served cached file") && line.contains("via sendfile")),
            "the buffered second request must be served by sendfile"
        );
        assert!(
            !server.log_has("Falling back to hyper"),
            "a bodiless HTTP/1.1 keep-alive request must not take the whole connection"
        );
    }
}

/// The whole-connection handoff and its `MaybePrependedStream` seam: an
/// HTTP/1.0 keep-alive request is not handed over alone (hyper's HTTP/1.0
/// keep-alive fix-up may close the connection), so hyper keeps the
/// connection and must parse the pipelined second request out of the
/// prepended buffer.
#[cfg(all(feature = "sendfile", feature = "hyper", not(feature = "splice")))]
#[test]
fn pipelined_http10_handoff_carries_buffered_request_to_hyper() {
    let upstream_body = b"upstream-passthrough-payload";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, upstream_body.as_slice()));
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");
    let cached_body = b"cached-after-handoff";
    server.seed_cache(
        &upstream.cache_rel("debian/cachedhit_1.0_amd64.deb"),
        cached_body,
    );

    let first_request = format!(
        "GET http://127.0.0.1:{upstream_port}/unknown/path.txt HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut payload = first_request.clone().into_bytes();
    payload.extend_from_slice(&request_payload(&[&format!(
        "GET http://127.0.0.1:{upstream_port}/debian/pool/main/c/cachedhit/cachedhit_1.0_amd64.deb HTTP/1.1"
    )]));
    let (responses, leftover) =
        parse_http_responses(&raw_exchange(server.port, &payload, ReadMode::Drain));

    assert_eq!(
        responses.len(),
        2,
        "expected both pipelined responses; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert!(leftover.is_empty(), "trailing garbage after responses");
    assert_eq!(responses[0].status, 200, "passthrough response status");
    assert_eq!(responses[0].body, upstream_body);
    assert_eq!(responses[1].status, 200, "cached-hit response status");
    assert_eq!(responses[1].body, cached_body);

    // The handoff debug line reports the byte count carried into the
    // prepend buffer: it must exceed the first request's own bytes, i.e. the
    // buffered second request rode along (both requests left in one
    // write(2) over loopback, so the server's header read picks them up
    // together).
    let handoff_line = server.wait_for_log_line("Falling back to hyper", Duration::from_secs(5));
    let buffered: usize = handoff_line
        .split_once(" bytes buffered)")
        .expect("handoff line carries the buffered byte count")
        .0
        .rsplit_once('(')
        .expect("byte count is parenthesised")
        .1
        .parse()
        .expect("buffered byte count parses");
    assert!(
        buffered > first_request.len(),
        "handoff buffer must still hold the pipelined second request \
         (buffered {buffered} bytes <= first request {} bytes)",
        first_request.len()
    );
}

/// Three-deep pipeline: cache hit, cache miss (mock upstream download), cache
/// hit. In default builds the miss is handed to hyper alone, with the third
/// request held back until the connection returns to sendfile; all three
/// responses must arrive in order and the mock must see exactly one
/// connection.
#[test]
fn pipelined_hit_miss_hit_order_and_single_fetch() {
    let miss_body = b"downloaded-miss-deb-payload-XYZXYZ";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, miss_body.as_slice()));
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");
    let hit_one = b"pipelined-hit-number-one";
    let hit_three = b"pipelined-hit-number-three-CCC";
    server.seed_cache(&upstream.cache_rel("debian/hitone_1.0_amd64.deb"), hit_one);
    server.seed_cache(
        &upstream.cache_rel("debian/hitthree_1.0_amd64.deb"),
        hit_three,
    );

    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&[
            &format!(
                "GET http://127.0.0.1:{upstream_port}/debian/pool/main/h/hitone/hitone_1.0_amd64.deb HTTP/1.1"
            ),
            &format!(
                "GET http://127.0.0.1:{upstream_port}/debian/pool/main/m/miss/miss_1.0_amd64.deb HTTP/1.1"
            ),
            &format!(
                "GET http://127.0.0.1:{upstream_port}/debian/pool/main/h/hitthree/hitthree_1.0_amd64.deb HTTP/1.1"
            ),
        ]),
        ReadMode::Drain,
    ));

    assert_eq!(
        responses.len(),
        3,
        "expected all three pipelined responses; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert!(leftover.is_empty(), "trailing garbage after responses");
    assert_eq!(responses[0].status, 200, "hit #1 status");
    assert_eq!(responses[1].status, 200, "miss status");
    assert_eq!(responses[2].status, 200, "hit #3 status");
    assert_eq!(
        responses[0].body, hit_one,
        "response #1 must carry the first cached body"
    );
    assert_eq!(
        responses[1].body, miss_body,
        "response #2 must carry the downloaded body"
    );
    assert_eq!(
        responses[2].body, hit_three,
        "response #3 must carry the second cached body"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "exactly one upstream connection (the miss) expected"
    );

    // The miss must have landed in the cache under its structured pool name.
    server.assert_cached(&upstream.cache_rel("debian/miss_1.0_amd64.deb"), miss_body);
}

/// Ten-deep pipeline of cache hits — APT's default `Acquire::http::
/// Pipeline-Depth` is 10, so this is the real-world worst case burst. Every
/// response must come back in order with its own request's body.
#[test]
fn pipelined_ten_deep_cached_hits() {
    let server = TestServer::start();
    let bodies: Vec<String> = (0..10)
        .map(|i| format!("pipeline-depth-ten-body-{i}-{}", "x".repeat(i * 7)))
        .collect();
    for (i, body) in bodies.iter().enumerate() {
        server.seed_cache(
            &format!("deb.debian.invalid/debian/depth{i}_1.0_amd64.deb"),
            body.as_bytes(),
        );
    }
    let request_lines: Vec<String> = (0..10)
        .map(|i| {
            format!(
                "GET http://deb.debian.invalid/debian/pool/main/d/depth{i}/depth{i}_1.0_amd64.deb HTTP/1.1"
            )
        })
        .collect();
    let request_refs: Vec<&str> = request_lines.iter().map(String::as_str).collect();

    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&request_refs),
        ReadMode::Drain,
    ));

    assert_eq!(
        responses.len(),
        10,
        "expected all ten pipelined responses; got {} (leftover {} bytes)",
        responses.len(),
        leftover.len()
    );
    assert!(leftover.is_empty(), "trailing garbage after responses");
    for (i, (resp, body)) in responses.iter().zip(&bodies).enumerate() {
        assert_eq!(resp.status, 200, "response #{i} status");
        assert_eq!(
            resp.body,
            body.as_bytes(),
            "response #{i} must carry request #{i}'s body"
        );
    }
}

// ---------------------------------------------------------------------------
// Global connection cap
// ---------------------------------------------------------------------------

/// `max_connections` bounds the accepted-connection count across all source
/// IPs: an excess connection is closed at accept time, and the slot is free
/// again once a connection goes away.
#[test]
fn max_connections_cap_closes_excess_connection() {
    let server = TestServer::start_with_config("max_connections = 2");
    let addr = format!("127.0.0.1:{}", server.port);

    let first = TcpStream::connect(&addr).expect("first connection");
    let second = TcpStream::connect(&addr).expect("second connection");

    // Third: accepted by the kernel, closed by the daemon without a byte.
    let mut third = TcpStream::connect(&addr).expect("third connection");
    third
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut buf = [0u8; 16];
    let n = third
        .read(&mut buf)
        .expect("expected EOF from the over-cap connection, not a read timeout");
    assert_eq!(
        n, 0,
        "over-cap connection must be closed without a response"
    );
    // the rejection must be logged
    server.expect_log("`max_connections` (2) reached", Duration::from_secs(2));

    // Releasing one slot admits a new connection that gets a real response.
    // The daemon frees the slot when its handler observes the close, so
    // retry until a probe gets through instead of asserting the first one.
    drop(first);
    let admitted = wait_until(Duration::from_secs(5), || {
        let Ok(mut probe) = TcpStream::connect(&addr) else {
            return false;
        };
        probe
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        if probe
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .is_err()
        {
            return false;
        }
        let mut head = [0u8; 64];
        matches!(probe.read(&mut head), Ok(n) if n > 0 && head[..n].starts_with(b"HTTP/1.1 200"))
    });
    assert!(admitted, "a freed slot must admit a new connection");
    drop(second);
}

/// The connect/head gate is per upstream host: a second down host's first
/// failure is a WARN of its own, not demoted by the first host's outage.
#[test]
fn down_mirror_gate_is_per_host() {
    let first = RefusedPort::reserve();
    let second = RefusedPort::reserve();
    let server = TestServer::for_mock("upstream_retry_budget = 1");
    let client = proxy_client(&server);
    for (port, name) in [
        (first.port, "hosta"),
        (first.port, "hosta"),
        (second.port, "hostb"),
    ] {
        let response = client
            .get(format!(
                "http://127.0.0.1:{port}/debian/pool/main/h/{name}/{name}_1.0_amd64.deb"
            ))
            .send()
            .expect("response");
        assert_eq!(response.status(), 502);
    }
    server.expect_log_count(
        "Aborted downloading file host",
        3,
        Duration::from_secs(10) * timing_scale(),
    );
    let lines: Vec<_> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| line.contains("Aborted downloading file host"))
        .collect();
    let warns_for = |name: &str| {
        lines
            .iter()
            .filter(|line| line.contains(&format!("file {name}_")) && line.contains(" WARN "))
            .count()
    };
    assert_eq!(warns_for("hosta"), 1, "{lines:?}");
    assert_eq!(warns_for("hostb"), 1, "{lines:?}");
}

/// A down mirror is reported once at WARN, then at INFO: the connect/head
/// gate belongs to the condition, not to the request that hit it. Identity
/// (file, mirror), the exhausted attempt budget and the consequence stay on
/// every line, demoted level included.
#[test]
fn down_mirror_fan_out_is_once_gated() {
    const CLIENTS: usize = 4;
    // A reserved, never-listening port is refused, not filtered: every
    // connect attempt fails at once, so the retry budget is the only wait,
    // and the reservation keeps a parallel test from answering on it.
    let refused = RefusedPort::reserve();
    let port = refused.port;
    let server = TestServer::for_mock("upstream_retry_budget = 1");
    let client = proxy_client(&server);
    for i in 0..CLIENTS {
        let response = client
            .get(format!(
                "http://127.0.0.1:{port}/debian/pool/main/d/down/down_1.{i}_amd64.deb"
            ))
            .send()
            .expect("response");
        assert_eq!(response.status(), 502);
    }
    server.expect_log_count(
        "Aborted downloading file down_1.",
        CLIENTS,
        Duration::from_secs(10) * timing_scale(),
    );
    let lines: Vec<_> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| line.contains("Aborted downloading file down_1."))
        .collect();
    let warns = lines.iter().filter(|line| line.contains(" WARN ")).count();
    let infos = lines.iter().filter(|line| line.contains(" INFO ")).count();
    assert_eq!(warns, 1, "{lines:?}");
    assert_eq!(infos, CLIENTS - 1, "{lines:?}");
    for line in &lines {
        assert!(line.contains(&format!("mirror 127.0.0.1:{port}")), "{line}");
        assert!(
            line.contains("connection attempts ("),
            "attempt context lost: {line}"
        );
        assert!(
            line.contains("; returning 502"),
            "consequence clause lost: {line}"
        );
    }
}

/// A download whose upstream holds back even the response head, with the
/// client that started it and one that joined it.
struct HeldDownload {
    upstream: MockUpstream,
    gate: Gate,
    server: TestServer,
    originator: TcpStream,
    joiner: std::thread::JoinHandle<(reqwest::StatusCode, Vec<u8>)>,
}

impl HeldDownload {
    /// `headers` are the originator's own, each line with its CRLF.
    fn start(spec: ResponseSpec, path: &str, headers: &str) -> Self {
        let gate = Gate::default();
        let reply_gate = gate.clone();
        let upstream = MockUpstream::serve(move |_, _| {
            reply_gate.wait();
            Reply::Respond(spec.clone())
        });
        let server = TestServer::for_mock("");
        let url = upstream.url(path);

        let mut originator =
            TcpStream::connect(("127.0.0.1", server.port)).expect("connect originator");
        write!(
            originator,
            "GET {url} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n"
        )
        .expect("originator request");
        assert!(
            wait_until(Duration::from_secs(10), || upstream.connection_count() == 1),
            "the first request did not reach the upstream"
        );

        let client = proxy_client(&server);
        let joiner = std::thread::spawn(move || {
            let response = client.get(url).send().expect("joiner request");
            (response.status(), response.bytes().expect("body").to_vec())
        });
        assert!(
            wait_until(Duration::from_secs(10), || metric_cell(
                &dashboard(&server),
                "Joiners (coalesced)"
            ) == "1"),
            "the second request did not join the download"
        );
        Self {
            upstream,
            gate,
            server,
            originator,
            joiner,
        }
    }

    /// Hang up the originator. If its backend `watches` the client while it
    /// waits for the upstream, return only once it has noticed.
    fn originator_leaves(&mut self, watches: bool) {
        self.originator
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown");
        if watches {
            self.originator
                .set_read_timeout(Some(Duration::from_secs(10) * timing_scale()))
                .expect("read timeout");
            let read = self.originator.read(&mut [0; 1]).expect("the proxy closes");
            assert_eq!(read, 0, "nothing is answered before the head");
        }
    }

    /// The joiner gets `body` out of the one fetch, which is cached at
    /// `cache_rel`.
    fn expect_joiner_served(self, body: &[u8], cache_rel: &str) {
        let (status, received) = self.joiner.join().expect("joiner panicked");
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&received));
        assert!(received == body, "joiner body corrupted");
        self.server
            .assert_cached(&self.upstream.cache_rel(cache_rel), body);
        assert_eq!(self.upstream.connection_count(), 1);
    }
}

/// The client that started a download may leave before the upstream answered;
/// one that joined it still gets the file.
#[test]
fn joiner_outlives_an_originator_that_leaves_before_the_head() {
    let body = resume_test_body(64 * 1024);
    for headers in ["", "Connection: close\r\n"] {
        let mut download = HeldDownload::start(
            ResponseSpec::deb(&body),
            "/debian/pool/main/l/leave/leave_1.0_amd64.deb",
            headers,
        );
        // With sendfile, hyper sees the client only on a request that closes.
        let watches = cfg!(not(feature = "splice"))
            && (cfg!(not(feature = "sendfile")) || !headers.is_empty());
        download.originator_leaves(watches);

        download.gate.open();
        download.expect_joiner_served(&body, "debian/leave_1.0_amd64.deb");
    }
}

/// An answer nobody is left to take is no delivery, not even an empty one.
#[cfg(not(feature = "splice"))]
#[test]
fn a_relay_for_an_originator_that_left_is_not_counted_as_served() {
    let mut download = HeldDownload::start(
        ResponseSpec::new(404, b""),
        "/debian/pool/main/g/gone/gone_1.0_amd64.deb",
        "Connection: close\r\n",
    );
    download.originator_leaves(true);
    download.gate.open();

    let (status, _body) = download.joiner.join().expect("joiner panicked");
    assert_eq!(status, 404);
    let server = download.server;
    server.expect_log("failed with status 404", Duration::from_secs(5));
    // The answer holds the relay's slot, so once that is free it is gone.
    assert!(
        wait_until(Duration::from_secs(10), || {
            metric_cell(&dashboard(&server), "Relays").starts_with("0 ")
        }),
        "the relay did not end"
    );
    let page = dashboard(&server);
    let relays = metric_cell(&page, "relay Requests \u{2192} Served");
    assert!(relays.starts_with("0 \u{2192} 0"), "{relays}");
}

/// An unsatisfiable `Range` is between the proxy and the client that sent it.
/// One that joined its download still gets the file, whether the body is
/// streamed or buffered first (a chunked index, on the splice backend).
#[test]
fn joiner_is_served_despite_an_unsatisfiable_range_of_the_originator() {
    let body = resume_test_body(64 * 1024);
    for (spec, path, cache_rel) in [
        (
            ResponseSpec::deb(&body),
            "/debian/pool/main/r/range/range_1.0_amd64.deb",
            "debian/range_1.0_amd64.deb",
        ),
        (
            ResponseSpec::chunked(200, &[&body]),
            "/debian/dists/sid/InRelease",
            "debian/dists/sid_InRelease",
        ),
    ] {
        let mut download = HeldDownload::start(spec, path, "Range: bytes=99999999-\r\n");
        download.gate.open();

        let mut head = [0; 4096];
        let received = download.originator.read(&mut head).expect("response");
        // hyper answers a miss with the whole file, whatever the `Range`.
        let expected = if cfg!(feature = "splice") { 416 } else { 200 };
        assert_eq!(status_of(&head[..received]), expected, "{path}");
        download.expect_joiner_served(&body, cache_rel);
    }
}

/// hyper streams a cache miss to the client that started it through the
/// same channel body a joiner gets; its completion line must still name
/// a plain client, since "joining client" marks joiners only.
#[cfg(not(feature = "splice"))]
#[test]
fn hyper_originating_client_is_not_a_joiner() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body));
    let server = TestServer::for_mock("");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/o/origin/origin_1.0_amd64.deb"),
        &body,
    );

    let completion = server.wait_for_log_line("Served in-flight file", Duration::from_secs(10));
    let log = server.log_snapshot();
    assert!(
        completion.contains("for client 127.0.0.1"),
        "unexpected completion line: {completion}"
    );
    assert!(
        !log.iter().any(|line| line.contains("joining client")),
        "a lone client was reported as a joiner:\n{}",
        log.join("\n")
    );
}
