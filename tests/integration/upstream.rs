//! Proxying a cache miss through a mock upstream: quota, size and protocol checks, passthrough, retries, metrics.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// The cache mirror survives a redirect, but the error must also
/// identify the target whose connection or response head actually failed.
#[test]
fn failed_redirect_reports_attempted_target() {
    let broken_head = MockUpstream::raw(b"invalid response\r\n\r\n");
    let path = "/debian/pool/main/t/target/target_1.0_amd64.deb";
    // Held for the whole loop: a bound-then-dropped port could be taken by a
    // concurrent test's mock before the redirect reaches it.
    let refused = RefusedPort::reserve();
    for target in [
        format!("http://127.0.0.1:{}{path}", refused.port),
        broken_head.url(path),
    ] {
        let upstream = MockUpstream::fixed(
            ResponseSpec::new(302, Vec::new()).header(format!("Location: {target}")),
        );
        let server = TestServer::for_mock("upstream_retry_budget = 1");
        assert_served_status(
            &server,
            upstream.url("/debian/pool/main/o/original/original_1.0_amd64.deb"),
            502,
            "Upstream Error",
        );
        let report = server.wait_for_log_line("Aborted downloading file", Duration::from_secs(5));
        assert!(report.contains(&target), "{report}");
        assert!(report.contains("original_1.0_amd64.deb"), "{report}");
        assert!(
            report.contains(&format!("from mirror 127.0.0.1:{}", upstream.port())),
            "{report}"
        );
    }
}

/// A request whose upstream never connects counts one Connect Failure, not
/// one per retried attempt, on the download path and on the passthrough
/// relay alike; a connected upstream that hangs up before its head counts one
/// Head Failure instead.
#[test]
fn upstream_pre_response_failures_count_once_per_request() {
    let refused = RefusedPort::reserve();
    let server = TestServer::for_mock("upstream_retry_budget = 1");
    let base = format!("http://127.0.0.1:{}", refused.port);
    assert_served_status(
        &server,
        format!("{base}/debian/pool/main/c/conn/conn_1.0_amd64.deb"),
        502,
        "Upstream Error",
    );
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Connect Failures"),
        "<span class=\"warn\">1</span>"
    );
    // A bad-sign counter says when it last moved; one that never did, not.
    let last = metric_last(&page, "Connect Failures");
    assert!(
        last.is_some_and(|note| note.starts_with("last: <time datetime=\"")
            && (note.ends_with(" ago</time>") || note.ends_with(">just now</time>"))),
        "{last:?}"
    );
    assert_eq!(metric_last(&page, "Head Failures"), None);
    // The collapsed Metrics header says there is something to look at.
    assert!(
        page.contains("id=\"metrics-head\">Metrics</h2> <span class=\"count\">0 alerts / <span class=\"warn\">"),
        "the Metrics badge should count the warnings"
    );
    assert_ne!(
        metric_cell(&page, "Retries"),
        "0",
        "the connect was retried"
    );
    assert_served_status(
        &server,
        format!("{base}/debian/README"),
        502,
        "Upstream Error",
    );
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Connect Failures"),
        "<span class=\"warn\">2</span>"
    );
    assert_eq!(metric_cell(&page, "Head Failures"), "0");
    // The Mirrors table names the mirror that failed. The download counts;
    // the passthrough names no mirror and does not. Never having answered,
    // the mirror has no persisted row, so its row is appended.
    let refused_mirror = format!("127.0.0.1:{}/debian", refused.port);
    let row = mirror_row(&page, &refused_mirror);
    assert!(
        row.is_some_and(|row| row.contains(
            "<span class=\"dot warn\" title=\"Upstream failures since start: 1 unreachable\">"
        )),
        "{row:?}"
    );

    let closing = MockUpstream::serve(|_, _| Reply::Close);
    assert_served_status(
        &server,
        closing.url("/debian/pool/main/h/head/head_1.0_amd64.deb"),
        502,
        "Upstream Error",
    );
    assert_served_status(
        &server,
        closing.url("/debian/README"),
        502,
        "Upstream Error",
    );
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Head Failures"),
        "<span class=\"warn\">2</span>"
    );
    let row = mirror_row(&page, &closing.cache_rel("debian"));
    assert!(
        row.is_some_and(
            |row| row.contains("title=\"Upstream failures since start: 1 unreachable\"")
        ),
        "{row:?}"
    );
    assert_eq!(
        metric_cell(&page, "Connect Failures"),
        "<span class=\"warn\">2</span>"
    );
}

/// A followed redirect whose body is too large to drain for connection reuse
/// just leaves that connection unpooled: nothing failed, so no body limit
/// counts.
#[test]
fn undrainable_redirect_body_counts_no_body_limit() {
    let target = "/debian/pool/main/m/moved/moved_1.0_amd64.deb";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let location = format!(
        "Location: http://127.0.0.1:{}{target}",
        listener.local_addr().expect("local addr").port()
    );
    let upstream = MockUpstream::serve_on(listener, move |req, _| {
        if req.path() == target {
            Reply::Respond(ResponseSpec::deb(b"moved package"))
        } else {
            Reply::Linger(ResponseSpec::new(302, vec![b'r'; 100 * 1024]).header(location.clone()))
        }
    });
    let server = TestServer::for_mock("");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/o/orig/orig_1.0_amd64.deb"),
        b"moved package",
    );
    assert_eq!(metric_cell(&dashboard(&server), "Body Size Limits"), "0");
}

/// A followed redirect whose body breaks its framing is abandoned too: the
/// connection is not pooled, the request succeeds, and no protocol
/// violation counts.
#[test]
fn undrainable_malformed_redirect_body_counts_no_protocol_violation() {
    let target = "/debian/pool/main/m/moved/moved_1.0_amd64.deb";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let port = listener.local_addr().expect("local addr").port();
    // A chunked body whose first size line is not hex.
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}{target}\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nbroken\r\n0\r\n\r\n"
    );
    let upstream = MockUpstream::serve_on(listener, move |req, _| {
        if req.path() == target {
            Reply::Respond(ResponseSpec::deb(b"moved package"))
        } else {
            Reply::Raw(redirect.clone().into_bytes())
        }
    });
    let server = TestServer::for_mock("");

    assert_served(
        &server,
        upstream.url("/debian/pool/main/o/orig/orig_1.0_amd64.deb"),
        b"moved package",
    );
    assert_eq!(metric_cell(&dashboard(&server), "Protocol Violations"), "0");
}

/// An upstream that closes after half its announced body broke the HTTP
/// contract: a protocol violation, charged to the mirror, in every backend
/// (splice detects the short read itself, hyper through its body decoder).
#[test]
fn short_upstream_body_is_a_protocol_violation() {
    const ANNOUNCED: usize = 100_000;
    const SENT: usize = 50_000;
    let spec = ResponseSpec::deb(resume_test_body(SENT)).announced_len(ANNOUNCED);
    let upstream = MockUpstream::serve(move |_, _| Reply::Truncate {
        spec: spec.clone(),
        send_bytes: SENT,
    });
    let server = TestServer::for_mock("");

    // The body ends short one way or another; draining is only the sync
    // point for the download's end.
    match proxy_client(&server).get(deb_url(&upstream)).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }
    server.expect_log("Aborted downloading file", Duration::from_secs(10));
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Protocol Violations"),
        "<span class=\"warn\">1</span>"
    );
    let row = mirror_row(&page, &upstream.cache_rel("debian"));
    assert!(
        row.is_some_and(
            |row| row.contains("title=\"Upstream failures since start: 1 protocol error\"")
        ),
        "{row:?}"
    );
    #[cfg(feature = "hyper")]
    assert_eq!(metric_cell(&page, "hyper Failures (body)"), "0");
}

#[test]
fn unknown_length_body_cap_is_not_a_protocol_violation() {
    let body = vec![b'x'; 1024 * 1024 + 1];
    let upstream = MockUpstream::fixed(ResponseSpec::chunked(200, &[&body]));
    let server = TestServer::for_mock("min_download_rate = '0'");
    // Hyper can start streaming before reaching the cap; splice buffers the
    // volatile response. Drain either response to drive the whole download.
    let response = server.get(upstream.url("/debian/dists/bookworm/InRelease"));
    drop(response.bytes());
    server.expect_log("upstream body limit", Duration::from_secs(5));
    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Body Size Limits"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(metric_cell(&stats, "Protocol Violations"), "0");
}

/// An unknown-length (chunked or close-delimited) volatile body that turns
/// out empty is the end-of-body twin of the planner's `Content-Length: 0`
/// reject: hyper fails the download instead of committing a 0-byte file, so
/// the client never gets a complete 200 and the next request goes upstream
/// again. Splice buffers such a body and answers a 502 instead
/// (`splice_passthrough.rs`), so this pins the hyper download path only.
#[cfg(not(feature = "splice"))]
#[test]
fn hyper_does_not_cache_an_empty_unknown_length_volatile_body() {
    for (framing, spec) in [
        // Both announce the close, or the second request may reuse the
        // closing connection.
        (
            "chunked",
            ResponseSpec::chunked(200, &[]).header("Connection: close"),
        ),
        (
            "close-delimited",
            ResponseSpec::new(200, b"")
                .header("Connection: close")
                .without_content_length(),
        ),
    ] {
        let upstream = MockUpstream::fixed(spec);
        let server = TestServer::for_mock("");
        let url = upstream.url("/debian/dists/bookworm/main/binary-amd64/Packages");

        for attempt in 1..=2 {
            let raw = raw_exchange(
                server.port,
                &request_payload(&[&format!("GET {url} HTTP/1.1")]),
                ReadMode::Drain,
            );
            // Either the streamed 200 is cut short (no terminating chunk,
            // which parses as no response) or the client got a 5xx.
            let (responses, _) = parse_http_responses(&raw);
            assert!(
                responses.iter().all(|response| response.status >= 500),
                "{framing}, attempt {attempt}: an empty body must not complete as a 200: {responses:?}"
            );
            assert!(
                server.wait_for_log_count(
                    "empty body without Content-Length",
                    attempt,
                    Duration::from_secs(5)
                ),
                "{framing}, attempt {attempt}: the failed download must be reported"
            );
            // Failure publication precedes the writer releasing its registry
            // lease. The retry must not join that aborted download.
            assert!(
                wait_until(Duration::from_secs(5) * timing_scale(), || {
                    metric_cell(&dashboard(&server), "Active Downloads")
                        .ends_with("<span class=\"peak\">0 entries</span>")
                }),
                "{framing}, attempt {attempt}: the failed download must be retired"
            );
        }

        assert_eq!(
            upstream.recorded_paths().len(),
            2,
            "{framing}: nothing was cached, so the second request goes upstream again"
        );
        assert!(
            !server
                .cache_dir()
                .join(upstream.cache_rel("debian/dists/bookworm_main_binary-amd64_Packages"))
                .exists(),
            "{framing}: an empty body must not be cached"
        );
    }
}

// ---------------------------------------------------------------------------
// Disk quota enforcement
// ---------------------------------------------------------------------------

#[test]
fn disk_quota_reached_returns_503() {
    // Mock upstream serves a body of >1 byte; with disk_quota = '1' the
    // quota check must reject the download after receiving response headers
    // (Content-Length tells the quota check the download won't fit).
    let body = b"too large for a 1-byte quota";
    let upstream = MockUpstream::status(200, body);

    let server = TestServer::for_mock("disk_quota = '1'\n");

    let url = upstream.url("/debian/pool/main/t/test/test_1.0_amd64.deb");
    assert_served_status(&server, &url, 503, "Disk quota reached");
    assert_eq!(
        upstream.connection_count(),
        1,
        "upstream should be contacted; quota rejects after response headers arrive"
    );
}

#[test]
fn startup_warns_when_quota_cannot_fit_a_new_entry() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"x"));
    let initial = mock_config("");
    let server = TestServer::start_with_config(&initial);

    assert_served(
        &server,
        upstream.url("/debian/pool/main/t/test/test_1.0_amd64.deb"),
        b"x",
    );
    server.wait_for_cached(&upstream.cache_rel("debian/test_1.0_amd64.deb"), 1);
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));

    let mut server = server;
    for (quota, state) in [
        (1024, "exceeds disk quota"),
        (4096, "fills disk quota"),
        (4097, "fills disk quota"),
    ] {
        server = TestServerBuilder::new()
            .config(&mock_config(&format!("disk_quota = '{quota}'")))
            .restart(server);
        let warning = server.wait_for_log_line(
            "New cache entries will receive 503 Disk quota reached",
            Duration::from_secs(5),
        );
        assert!(warning.contains(state), "{quota}: {warning}");
        assert_served_status(
            &server,
            upstream.url("/debian/pool/main/t/test/test_2.0_amd64.deb"),
            503,
            "Disk quota reached",
        );
        let refusal = server.wait_for_log_line(
            "Disk quota reached while reserving space for test_2.0_amd64.deb",
            Duration::from_secs(5),
        );
        assert!(refusal.contains("INFO"), "{refusal}");
    }
}

#[test]
fn startup_warns_about_packages_left_by_a_disallowed_mirror() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"x"));
    let server = TestServer::for_mock("");

    for (url_path, cache_path) in [
        (
            "/debian/pool/main/t/test/test_1.0_amd64.deb",
            "debian/test_1.0_amd64.deb",
        ),
        (
            "/flat-repo/test_2.0_amd64.deb",
            "flat/flat-repo/test_2.0_amd64.deb",
        ),
    ] {
        assert_served(&server, upstream.url(url_path), b"x");
        server.wait_for_cached(&upstream.cache_rel(cache_path), 1);
    }
    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));

    let mut server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("disk_quota = '2Gi'\nallowed_mirror_ports = [80, 443]")
        .restart(server);
    let warning = server.wait_for_log_line(
        "The packages count towards cache size and any disk quota",
        Duration::from_secs(5),
    );
    let host_dir = server
        .cache_dir()
        .join(format!("127.0.0.1:{}", upstream.port()));
    assert!(
        warning.contains(&format!(
            "8.19kB of packages in `{}` for mirror 127.0.0.1:{}",
            host_dir.to_string_lossy(),
            upstream.port()
        )),
        "{warning}"
    );
    assert!(
        warning.contains("delete the directory to reclaim the space"),
        "{warning}"
    );

    // An allowed alias still serves the directory: no deletion advice.
    server = TestServerBuilder::new()
        .allowed_mirrors(&["localhost"])
        .config("aliases = [['127.0.0.1', ['localhost']]]")
        .restart(server);
    server.expect_log("Startup cache size", Duration::from_secs(5));
    assert!(!server.log_has("of packages in"));
}

/// A download that dies mid-body keeps its `.partial` for a later resume, and
/// those bytes are disk usage: they stay accounted against `disk_quota` until
/// the partial is resumed or reaped. A failed download used to revert its
/// whole reservation, so an upstream aborting just short of the end of large
/// bodies filled the disk while the quota read empty.
#[test]
fn kept_partial_counts_against_the_disk_quota() {
    const ANNOUNCED: usize = 600_000;
    const SENT: usize = 500_000;

    let truncated = ResponseSpec::deb(resume_test_body(SENT))
        .announced_len(ANNOUNCED)
        .header("ETag: \"quota-partial\"");
    let other = ResponseSpec::deb(vec![0x55; 200_000]);
    let upstream = MockUpstream::serve(move |req, _| {
        if req.line.contains("resume_1.0_amd64.deb") {
            Reply::Truncate {
                spec: truncated.clone(),
                send_bytes: SENT,
            }
        } else {
            Reply::Respond(other.clone())
        }
    });
    // Room for the truncated download's reservation, but not for its kept
    // partial plus the second file.
    let server = TestServer::for_mock("disk_quota = '650000'\n");

    // The upstream dies mid-body; draining is only the sync point.
    match proxy_client(&server).get(deb_url(&upstream)).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }
    let partial = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial, SENT as u64, Duration::from_secs(10)),
        "the partial should hold the {SENT} delivered bytes"
    );
    // The failed download's reservation has ended (trace line).
    server.expect_log("Reverting quota reservation", Duration::from_secs(10));

    let resp = server.get(upstream.url("/debian/pool/main/o/other/other_1.0_amd64.deb"));
    assert_eq!(
        resp.status(),
        503,
        "500000 kept + 200000 new exceeds the 650000 quota"
    );
    assert_eq!(resp.text().expect("body"), "Disk quota reached");
}

/// The quota counts what files occupy on disk, not their lengths: every file
/// takes whole 4 KiB blocks, so two tiny debs fill a two-block quota. The
/// cleanup scan counts the same way, so its reconcile finds nothing to
/// repair.
#[test]
fn tiny_files_are_charged_whole_blocks() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"ten bytes!"));
    let server = TestServer::for_mock("disk_quota = '8192'\n");

    for (letter, name) in [("o", "one"), ("t", "two")] {
        let url = upstream.url(&format!(
            "/debian/pool/main/{letter}/{name}/{name}_1.0_amd64.deb"
        ));
        assert_served(&server, url, b"ten bytes!");
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/{name}_1.0_amd64.deb")),
            10,
        );
    }
    let resp = server.get(upstream.url("/debian/pool/main/t/three/three_1.0_amd64.deb"));
    assert_eq!(
        resp.status(),
        503,
        "two blocks of an 8192-byte quota are taken"
    );
    assert_eq!(resp.text().expect("body"), "Disk quota reached");

    server.wait_for_mirror_registered(&upstream.cache_rel("debian"));
    server.run_cleanup(1);
    assert!(
        !server.log_has("Repaired cache size discrepancy"),
        "{}",
        server.log_snapshot().join("\n")
    );
}

/// `min_disk_free` is a floor downloads may not dig into, not only a health
/// signal: a cache miss that would leave less free space on the cache
/// filesystem is refused like one over `disk_quota`, and without any quota
/// configured. No test machine has an exabyte free.
#[test]
fn low_disk_space_returns_503() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"no room for this"));
    let server = TestServer::for_mock("min_disk_free = '1000000000000000000'\n");
    server.expect_log("free with min_disk_free set to", Duration::from_secs(5));

    assert_served_status(
        &server,
        upstream.url("/debian/pool/main/t/test/test_1.0_amd64.deb"),
        503,
        "Disk quota reached",
    );
    let refusal = server.wait_for_log_line(
        "Low disk space while reserving space for test_1.0_amd64.deb",
        Duration::from_secs(5),
    );
    assert!(refusal.contains("INFO"), "{refusal}");
}

/// `disk_quota = '0'` means unlimited: a cache miss is admitted, served and
/// committed without ever being measured against a quota.
#[test]
fn disk_quota_zero_allows_all() {
    let body = b"quota test content";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(body));
    let server = TestServer::for_mock("disk_quota = '0'\n");
    // a zero quota must be reported as unlimited at startup
    server.expect_log("(quota=unlimited, ", Duration::from_secs(3));

    let url = upstream.url("/debian/pool/main/q/quota/quota_1.0_amd64.deb");
    assert_served(&server, &url, body);
    server.wait_for_cached(
        &upstream.cache_rel("debian/quota_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(upstream.connection_count(), 1);
}

#[test]
fn oversize_content_length_rejected() {
    // Upstream declares a 2 MiB body; the proxy is configured with a 1 MiB
    // max_object_size, so the download must be rejected with 502 before any
    // bytes are cached. 1 MiB is the smallest accepted max_object_size
    // (`VOLATILE_UNKNOWN_CONTENT_LENGTH_UPPER`).
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, vec![b'x'; 2 * 1024 * 1024])
            .header("Content-Type: application/octet-stream"),
    );
    let server = TestServer::for_mock("max_object_size = '1Mi'");

    let url = upstream.url("/debian/pool/main/o/over/over_1.0_amd64.deb");
    let resp = server.get(&url);
    assert_eq!(
        resp.status(),
        502,
        "oversize Content-Length must be rejected with 502"
    );
    assert_eq!(
        resp.text().expect("body"),
        "Upstream resource too large",
        "the planner's rejection body (`ResponseRejection::body`)"
    );

    let cached = server
        .cache_dir()
        .join(upstream.cache_rel("debian/over_1.0_amd64.deb"));
    assert!(!cached.exists(), "oversize download must not be cached");
}

/// When If-Range carries a date older than the upstream Last-Modified, the
/// condition fails and the server must ignore the Range, returning 200 with
/// the full body (RFC 7233 §3.2).
#[test]
fn if_range_mismatch_returns_full_200() {
    // A recent Last-Modified so the client's stale If-Range date triggers the
    // mismatch path; paced delivery keeps the download streaming long enough
    // for the proxy to take the streaming path rather than a single read.
    let body = resume_test_body(10_000);
    let upstream = MockUpstream::paced(
        ResponseSpec::new(200, &body)
            .header("Content-Type: application/octet-stream")
            .header("Last-Modified: Sat, 01 Mar 2025 00:00:00 GMT"),
        500,
        Duration::from_millis(50),
    );

    let server = TestServer::for_mock("");

    // If-Range date is older than upstream's Last-Modified (2025-03-01),
    // so the condition fails -- server must return 200 with the full body.
    let resp = proxy_client(&server)
        .get(upstream.url("/debian/pool/main/i/ifmismatch/ifmismatch_1.0_amd64.deb"))
        .header("Range", "bytes=0-99")
        .header("If-Range", "Mon, 01 Jan 2024 00:00:00 GMT")
        .send()
        .expect("proxy request failed");

    assert_eq!(
        resp.status(),
        200,
        "If-Range mismatch should fall back to 200"
    );
    assert!(
        resp.headers().get("content-range").is_none(),
        "200 response must not include Content-Range"
    );

    let content_length: u64 = header_of(&resp, "content-length")
        .parse()
        .expect("Content-Length not a number");
    assert_eq!(
        content_length, 10_000,
        "200 response should have full Content-Length"
    );

    let received = resp.bytes().expect("failed to read body");
    assert_eq!(
        received.len(),
        body.len(),
        "body should be delivered in full"
    );
    assert_eq!(&received[..], &body[..], "body content mismatch");
}

/// When the upstream closes the connection before sending a response, the
/// passthrough must return 502 Bad Gateway with body "Upstream Error".
/// Behavior unified across hyper and splice/sendfile backends.
#[test]
fn passthrough_upstream_error_returns_502() {
    // The mock accepts every connection and closes it without writing a byte.
    // The proxy sees an upstream EOF before response headers and must report
    // 502 to the client.
    let upstream = MockUpstream::serve(|_, _| Reply::Close);
    let server = TestServer::for_mock("");

    assert_served_status(
        &server,
        upstream.url("/debian/README"),
        502,
        "Upstream Error",
    );
}

/// Upstream returning 206 to a non-Range request is a protocol violation and
/// a potential cache-poisoning vector: the partial body would be written to
/// offset 0 and marked complete at the partial length. The proxy must reject
/// with 502 and bump both `UPSTREAM_PROTOCOL_VIOLATION` and the dedicated
/// `UPSTREAM_UNSOLICITED_206` telemetry counter.
#[test]
fn upstream_unsolicited_206_returns_502_and_bumps_metric() {
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(206, &b"0123456789"[..])
            .header("Content-Range: bytes 0-9/100")
            .header("Connection: close"),
    );

    let server = TestServer::for_mock("");
    let proxy = proxy_client(&server);

    let url = upstream.url("/debian/pool/main/x/xpkg/xpkg_1.0_amd64.deb");
    let resp = proxy.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 502);

    let body = resp.text().expect("body");
    assert!(
        body.contains("Unsolicited 206"),
        "502 body should mention Unsolicited 206, got: {body}"
    );

    let cache_path = server
        .cache_dir()
        .join(upstream.cache_rel("debian/xpkg_1.0_amd64.deb"));
    assert!(
        !cache_path.exists(),
        "no cache file should be created on unsolicited 206 reject (path: {})",
        cache_path.to_string_lossy()
    );

    let dashboard = dashboard(&server);
    // The label is rendered unconditionally; assert on the rendered *value*
    // so the test fails if the counter was never bumped (`WarnNonzero` wraps
    // nonzero values in a warn span).
    assert_eq!(
        metric_cell(&dashboard, "Unsolicited 206"),
        "<span class=\"warn\">1</span>",
        "dashboard should show the Unsolicited 206 counter at 1"
    );
    // A refused answer is the mirror's protocol error, and its row says so.
    let row = mirror_row(&dashboard, &upstream.cache_rel("debian"));
    assert!(
        row.is_some_and(
            |row| row.contains("title=\"Upstream failures since start: 1 protocol error\"")
        ),
        "{row:?}"
    );
}

/// Both backends retry connection failures without surfacing them to the client.
#[test]
fn upstream_connect_refused_retries_until_listener_appears() {
    let server = TestServer::for_mock("");
    let refused = RefusedPort::reserve();
    let port = refused.port;

    let proxy = proxy_client(&server);
    let url = format!("http://127.0.0.1:{port}/debian/pool/main/r/rt/rt_1.0_amd64.deb");
    let handle = std::thread::spawn(move || {
        let resp = proxy.get(&url).send().expect("proxied request");
        (resp.status().as_u16(), resp.bytes().expect("body").to_vec())
    });

    // Wait until at least one connect attempt has failed and been scheduled
    // for retry, then bring the upstream up on the reserved port.
    server.expect_log("will retry in", Duration::from_secs(10));
    let listener = refused.into_listener();
    let upstream = MockUpstream::fixed_on(
        listener,
        ResponseSpec::new(200, &b"retried deb content"[..])
            .header("Content-Type: application/vnd.debian.binary-package"),
    );

    let (status, body) = handle.join().expect("client thread panicked");
    assert_eq!(status, 200, "request must succeed after the retry");
    assert_eq!(body, b"retried deb content");
    assert_eq!(
        upstream.connection_count(),
        1,
        "exactly one upstream request once the listener is up"
    );

    server.assert_cached(
        &upstream.cache_rel("debian/rt_1.0_amd64.deb"),
        b"retried deb content",
    );
}

/// An obs-text (non-ASCII) upstream `ETag` is discarded and reported with
/// the same warn on every backend; hyper's `to_str` used to drop it
/// silently. The value is logged through `escape_debug`, so a C1 control
/// (here CSI, U+009B) cannot reach a terminal raw.
#[test]
fn obs_text_upstream_etag_is_reported() {
    let body = b"obs-text etag body".to_vec();
    let upstream =
        MockUpstream::fixed(ResponseSpec::new(200, &body).header("ETag: \"caffe\u{e9}\u{9b}\""));
    let server = TestServer::for_mock("");

    let resp = server.get(upstream.url("/debian/pool/main/o/obstext/obstext_1.0_amd64.deb"));
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("etag").is_none(),
        "the obs-text ETag must not reach the client"
    );
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    // the discarded obs-text ETag must be reported
    server.expect_log(
        "sent an invalid ETag `\\\"caffe\u{e9}\\u{9b}\\\"`",
        Duration::from_secs(5),
    );
}

/// A query string is forwarded upstream but is no part of the cache name,
/// so caching the answer to `foo.deb?x=1` used to serve whatever the
/// upstream returned for that variant to every later plain `foo.deb`
/// request. Such a request is relayed uncached; the plain request that
/// follows must go upstream and cache the plain body.
#[test]
fn query_string_on_a_cacheable_url_is_relayed_uncached() {
    const PATH: &str = "/debian/pool/main/q/query/query_1.0_amd64.deb";
    let upstream = MockUpstream::routing(|req| {
        if req.path().contains('?') {
            ResponseSpec::deb(b"query variant body")
        } else {
            ResponseSpec::deb(b"plain body")
        }
    });
    let server = TestServer::for_mock("");

    assert_served(
        &server,
        upstream.url(&format!("{PATH}?x=1")),
        b"query variant body",
    );
    assert!(
        dashboard(&server).contains(PATH),
        "dashboard should list the uncacheable path"
    );

    assert_served(&server, upstream.url(PATH), b"plain body");
    server.assert_cached(
        &upstream.cache_rel("debian/query_1.0_amd64.deb"),
        b"plain body",
    );
    assert_eq!(
        upstream.recorded_paths(),
        [format!("{PATH}?x=1"), PATH.to_owned()],
        "both requests must reach the upstream"
    );
}

/// Every field of a `dists/` cache name is within its own length cap, but
/// joined they can exceed the file system's 255-byte `NAME_MAX`: the cache
/// open then failed with `ENAMETOOLONG`, logged at ERROR (without flood
/// control) and answered 500. Such a request is relayed uncached instead.
#[test]
fn over_long_cache_name_is_relayed_uncached() {
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, b"long name body"));
    let server = TestServer::for_mock("");
    let path = format!(
        "/debian/dists/{}/{}/binary-{}/Release",
        "a".repeat(128),
        "b".repeat(128),
        "c".repeat(120)
    );

    assert_served(&server, upstream.url(&path), b"long name body");
    assert_eq!(upstream.recorded_paths(), [path]);
    // the uncached relay must be reported
    server.expect_log("forwarding it upstream uncached", Duration::from_secs(5));
    assert!(
        !server.log_has(" ERROR "),
        "an over-long cache name is no daemon failure"
    );
    assert!(
        !server
            .cache_dir()
            .join(format!("127.0.0.1:{}", upstream.port()))
            .exists(),
        "nothing may be cached"
    );
}

/// A passthrough mints an `origins` row only where a cached request would:
/// from a 2xx answer, for a path the classifier accepts. The uncacheable
/// `.../Packages/` (trailing slash), answered 302 or 200, used to mint a
/// structured mirror named `flat`, which disables flat caching for the whole
/// host, persistently.
#[test]
fn passthrough_of_an_uncacheable_index_path_mints_no_origin() {
    const REDIRECTED: &str = "/flat/dists/a/b/binary-x/Packages/";
    const ANSWERED: &str = "/flat/dists/c/d/binary-y/Packages.gz/";
    const FLAT_DEB: &str = "/myrepo/pkg_1.0_amd64.deb";
    let upstream = MockUpstream::routing(|req| match req.path() {
        REDIRECTED => ResponseSpec::new(302, Vec::new()).header("Location: /elsewhere"),
        ANSWERED => ResponseSpec::new(200, b"not an index"),
        FLAT_DEB => ResponseSpec::deb(b"flat deb body"),
        _ => ResponseSpec::new(404, Vec::new()),
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");

    for (path, statuses) in [(REDIRECTED, [302, 404]), (ANSWERED, [200, 200])] {
        let payload = request_payload(&[&format!("GET {} HTTP/1.1", upstream.url(path))]);
        let response = parse_http_response(&raw_exchange(server.port, &payload, ReadMode::Drain));
        assert!(
            statuses.contains(&response.status),
            "{path}: expected one of {statuses:?} relayed, got {}",
            response.status
        );
    }
    server.expect_next_db_flush(Duration::from_secs(10));

    // Flat caching for the host still works.
    assert_served(&server, upstream.url(FLAT_DEB), b"flat deb body");
    server.wait_for_cached(
        &upstream.cache_rel("flat/myrepo/pkg_1.0_amd64.deb"),
        b"flat deb body".len(),
    );
    assert!(
        !server.log_has("flat caching disabled"),
        "no structured `flat` mirror may be registered"
    );
}

#[test]
fn passthrough_relays_the_first_redirect_without_contacting_its_target() {
    let target = MockUpstream::status(200, b"too far");
    let location = target.url("/next?version=1");
    let first = MockUpstream::fixed(
        ResponseSpec::new(302, b"first redirect").header(format!("Location: {location}")),
    );
    let server = TestServer::for_mock("");
    let response = server.get(first.url("/README.txt"));
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], location);
    assert_eq!(response.bytes().expect("relay").as_ref(), b"first redirect");
    assert_eq!(target.connection_count(), 0);

    // The completion line names where the relayed answer came from.
    let host = format!("127.0.0.1:{}", first.port());
    server.expect_log(
        &format!("relay: relayed /README.txt from endpoint {host} for client"),
        Duration::from_secs(5),
    );
}

/// A query makes both index requests passthroughs. Only the direct 200
/// proves that the requested mirror serves the index for that distribution.
#[test]
fn passthrough_registers_only_direct_index_successes() {
    let target = MockUpstream::status(200, b"redirected index");
    let location = target.url("/index");
    let upstream = MockUpstream::routing(move |req| {
        if req.path().contains("/redirected/") {
            ResponseSpec::new(302, b"").header(format!("Location: {location}"))
        } else {
            ResponseSpec::new(200, b"direct index")
        }
    });
    let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
    let index = |dist: &str| {
        upstream.url(&format!(
            "/debian/dists/{dist}/main/binary-amd64/Packages?x=1"
        ))
    };
    assert_served_status(&server, index("redirected"), 302, b"");
    assert_eq!(target.connection_count(), 0);
    assert_served(&server, index("direct"), b"direct index");
    server.expect_next_db_flush(Duration::from_secs(10));

    // Both paths also appear in the dashboard's uncached requests.
    let page = dashboard(&server);
    let origins = page
        .split_once("id=\"origins-head\"")
        .and_then(|(_, rest)| rest.split_once("id=\"clients-head\""))
        .map(|(section, _)| section)
        .expect("Origins section");
    assert!(origins.contains(">direct<"), "{origins}");
    assert!(!origins.contains(">redirected<"), "{origins}");
}

#[test]
fn uncacheable_passthrough_listed_on_dashboard() {
    // An unrecognized resource path is proxied uncached and recorded in the
    // uncacheables ring buffer, which the dashboard renders.
    let upstream = MockUpstream::status(200, b"opaque data");
    let upstream_port = upstream.port();
    let server = TestServer::for_mock("");

    assert_served(&server, upstream.url("/weird/nonsense.bin"), b"opaque data");
    assert_eq!(upstream.connection_count(), 1);

    let dashboard = dashboard(&server);
    assert!(
        dashboard.contains("/weird/nonsense.bin"),
        "dashboard should list the uncacheable path"
    );
    // Nothing may be cached for the unrecognized path.
    assert!(
        !server
            .cache_dir()
            .join(format!("127.0.0.1:{upstream_port}"))
            .exists(),
        "passthrough must not create cache entries"
    );
}

/// A passthrough pulls its body from upstream, so it counts toward "Bytes
/// Downloaded" on every backend (hyper relays once counted it nowhere) --
/// and counting it must not cost the relayed response its length: hyper
/// re-frames a relay from the body's size hint.
#[test]
fn passthrough_counts_upstream_bytes() {
    let upstream = MockUpstream::status(200, b"opaque data");
    let server = TestServer::for_mock("");

    let resp = server.get(upstream.url("/weird/nonsense.bin"));
    assert_eq!(resp.status(), 200);
    assert_eq!(
        header_of(&resp, "content-length"),
        "11",
        "the relayed response must keep its Content-Length"
    );
    assert_eq!(&resp.bytes().expect("body")[..], b"opaque data");

    assert_eq!(metric_cell(&dashboard(&server), "Bytes Downloaded"), "11B");
}

/// `max_passthrough_relays` bounds concurrent uncached relays on every
/// backend: with the cap at 1 and one slow passthrough in flight, a second
/// is answered 503 with the canonical body and counted; once the first has
/// finished, the slot is free again.
#[test]
fn relays_are_capped() {
    let body = vec![b'p'; 64 * 1024];
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::new(200, &body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: 4096,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("max_passthrough_relays = 1");
    let url = upstream.url("/weird/slow.bin");

    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let resp = server.get(&url);
            (
                resp.status().as_u16(),
                resp.bytes().expect("first body").to_vec(),
            )
        });
        assert!(
            wait_until(Duration::from_secs(10), || upstream.sent_bytes() > 0),
            "the first relay never started"
        );

        let refused = server.get(upstream.url("/weird/second.bin"));
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.text().expect("body"), "Too many concurrent relays");

        gate.open();
        let (status, got) = first.join().expect("first relay thread");
        assert_eq!(status, 200);
        assert_eq!(got, body, "the admitted relay is unaffected");
    });

    // the refusal must be logged
    server.expect_log(
        "Max passthrough relays (1) exceeded for `http://127.0.0.1:",
        Duration::from_secs(5),
    );
    assert_eq!(
        metric_cell(&dashboard(&server), "Relays Rejected (cap)"),
        "<span class=\"warn\">1</span>"
    );
    // Released with the finished relay: the next one is admitted.
    assert!(
        wait_until(Duration::from_secs(5), || {
            server.get(upstream.url("/weird/third.bin")).status() == 200
        }),
        "the slot must be released once the first relay finished"
    );
}

/// A hyper-served passthrough client that stops reading gives its relay slot
/// back after `http_timeout`: hyper stops polling a body whose client does
/// not drain, so without the write-stall bound it held the slot (and the
/// upstream connection) for good. The splice backend relays passthroughs
/// itself, bounded by its own rated writes.
#[cfg(all(feature = "hyper", not(feature = "splice")))]
#[test]
fn a_stalled_passthrough_client_releases_its_relay_slot() {
    use std::io::{Read as _, Write as _};

    let upstream = MockUpstream::fixed(ResponseSpec::new(200, vec![b'p'; 12_000_000]));
    let server = TestServer::for_mock(
        "max_passthrough_relays = 1\nhttp_timeout = 1\nmin_download_rate = '0'",
    );
    let url = upstream.url("/weird/big.bin");
    let mut stalled = throttled_stream(server.port, Duration::from_secs(30));
    stalled
        .write_all(format!("GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
        .expect("send request");
    let mut head = [0u8; 1024];
    let n = stalled.read(&mut head).expect("read head");
    assert_eq!(status_of(&head[..n]), 200);

    // Never read again, but keep the socket open.
    assert_eq!(
        server.get(upstream.url("/weird/second.bin")).status(),
        503,
        "the stalled relay holds the only slot"
    );
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || {
            server.get(upstream.url("/weird/third.bin")).status() == 200
        }),
        "the stalled relay must release its slot"
    );
    server.expect_log("timed out; closing the connection", Duration::from_secs(5));
    drop(stalled);
}

/// A cache fetch relays a non-200 upstream answer uncached, and gives its
/// download slot back before that body streams, so on every backend the
/// relay is bounded by `max_passthrough_relays` instead: with the cap at 1
/// and one slow relayed 404 in flight, a second cache miss relayed the same
/// way is refused.
#[test]
fn cache_fetch_relays_are_capped() {
    let body = vec![b'n'; 64 * 1024];
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::new(404, &body);
    let upstream = MockUpstream::serve(move |_, _| Reply::Held {
        spec: spec.clone(),
        send_bytes: 4096,
        gate: reply_gate.clone(),
    });
    let server = TestServer::for_mock("max_passthrough_relays = 1");
    let url = upstream.url("/debian/pool/main/r/relayone/relayone_1.0_amd64.deb");

    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            let resp = server.get(&url);
            (
                resp.status().as_u16(),
                resp.bytes().expect("first body").to_vec(),
            )
        });
        assert!(
            wait_until(Duration::from_secs(10), || upstream.sent_bytes() > 0),
            "the first relay never started"
        );

        let refused =
            server.get(upstream.url("/debian/pool/main/r/relaytwo/relaytwo_1.0_amd64.deb"));
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.text().expect("body"), "Too many concurrent relays");

        gate.open();
        let (status, got) = first.join().expect("first relay thread");
        assert_eq!(status, 404);
        assert_eq!(got, body, "the admitted relay is unaffected");
    });

    assert_eq!(
        metric_cell(&dashboard(&server), "Relays Rejected (cap)"),
        "<span class=\"warn\">1</span>"
    );
}

// ---------------------------------------------------------------------------
// Volatile-refetch parent/subset metric domination
// ---------------------------------------------------------------------------

/// Two stale volatile files are revalidated against upstream: one answered
/// 304 (up-to-date), one answered with a fresh 200 body (out-of-date). The
/// dashboard's refetch counter must dominate the subset counters and show
/// the exact per-scenario counts.
#[test]
fn volatile_refetch_metrics_dominate_subsets() {
    let stale_body = b"stale volatile index";
    let fresh_body: &[u8] = b"fresh volatile index content";

    // Upstream: bookworm revalidations are answered 304, trixie always gets
    // a fresh 200 body.
    let upstream = MockUpstream::routing(move |req| {
        if req.path().contains("bookworm") {
            ResponseSpec::new(304, Vec::new())
                .header("Connection: keep-alive")
                .without_content_length()
        } else {
            ResponseSpec::new(200, fresh_body)
                .header("Content-Type: application/octet-stream")
                .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}"))
        }
    });

    let server = TestServer::for_mock("");

    // Seed both volatile files backdated past VOLATILE_CACHE_MAX_AGE.
    server.seed_stale_volatile(
        &upstream.cache_rel("debian/dists/bookworm_Release"),
        stale_body,
    );
    server.seed_stale_volatile(
        &upstream.cache_rel("debian/dists/trixie_Release"),
        stale_body,
    );

    let proxy = proxy_client(&server);

    // Refetch 1: upstream 304 -> cached content served, UPTODATE subset.
    let resp = proxy
        .get(upstream.url("/debian/dists/bookworm/Release"))
        .send()
        .expect("bookworm request");
    assert_eq!(resp.status(), 200);
    assert_eq!(&resp.bytes().expect("body")[..], stale_body);

    // Refetch 2: upstream 200 -> fresh content served, OUTOFDATE subset.
    let resp = proxy
        .get(upstream.url("/debian/dists/trixie/Release"))
        .send()
        .expect("trixie request");
    assert_eq!(resp.status(), 200);
    assert_eq!(&resp.bytes().expect("body")[..], fresh_body);

    assert_eq!(
        upstream.connection_count(),
        2,
        "each stale volatile file should be revalidated exactly once"
    );

    // The dashboard renders each counter in its own cell.
    let dashboard = dashboard(&server);
    let hits = metric_cell(&dashboard, "Volatile Hits");
    let refetched = metric_cell(&dashboard, "Volatile Refetches");
    let uptodate = metric_cell(&dashboard, "Refetch Up-to-Date (304)");
    let outofdate = metric_cell(&dashboard, "Refetch Body Returned (200/206)");

    // Exact scenario counts: no fresh hits, two refetches, one 304, one 200.
    // A `<span class=\"warn\">` wrapper on the refetch count would mean the
    // subsets overran the parent counter, and would fail the parse below.
    assert_eq!(
        (hits, refetched, uptodate, outofdate),
        ("0 (0.0%)", "2", "1", "1"),
        "unexpected volatile refetch counters"
    );

    // Parse the numbers and assert the parent/subset domination invariant.
    let refetched: u64 = refetched.parse().expect("refetched not a number");
    let uptodate: u64 = uptodate.parse().expect("uptodate not a number");
    let outofdate: u64 = outofdate.parse().expect("outofdate not a number");
    assert!(
        refetched >= uptodate + outofdate,
        "VOLATILE_REFETCHED ({refetched}) must dominate its subsets ({uptodate} + {outofdate})"
    );
}

/// Both backends keep at most four idle upstream connections per host: the
/// splice pool always did, the hyper client kept every connection it ever
/// opened. Eight downloads held open together leave eight connections behind;
/// eight more held together can then reuse at most four of them, so the
/// mock accepts 12 to 15 connections. With no reuse it would accept 16.
#[test]
fn idle_upstream_connections_are_capped_per_host() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BATCH: usize = 8;
    // Every connection a finished download hands back to its pool: the
    // hyper-util client logs each `put` (TRACE), splice each `pool_return`
    // (DEBUG), whether the connection is then kept or dropped at the cap.
    const POOL_RETURNED: [&str; 2] = [
        "put; add idle connection for",
        "splice proxy: returned connection to pool for",
    ];
    let arrived = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&arrived);
    let upstream = MockUpstream::serve(move |req, _| {
        // Hold every response until the whole batch has arrived, so the
        // batch occupies BATCH connections at once.
        let now = seen.fetch_add(1, Ordering::SeqCst) + 1;
        let batch_end = now.div_ceil(BATCH) * BATCH;
        let _complete = wait_until(Duration::from_secs(10), || {
            seen.load(Ordering::SeqCst) >= batch_end
        });
        Reply::Linger(ResponseSpec::deb(req.path().as_bytes()))
    });
    let server = TestServer::for_mock("");

    let path = |i: usize| format!("/debian/pool/main/p/pool{i}/pool{i}_1.0_amd64.deb");
    for batch in 0..2 {
        let statuses = run_concurrently(BATCH, |i| {
            server
                .get(upstream.url(&path(batch * BATCH + i)))
                .status()
                .as_u16()
        });
        assert_eq!(statuses, vec![200; BATCH], "batch {batch}");
        for i in 0..BATCH {
            let p = path(batch * BATCH + i);
            let name = p.rsplit('/').next().expect("a leaf");
            server.wait_for_cached(&upstream.cache_rel(&format!("debian/{name}")), p.len());
        }
        // Every finished connection must have reached its pool before the
        // next batch checks out: one still in flight would force a fresh
        // connection and inflate the count even without the cap.
        server.expect_log_any_count(&POOL_RETURNED, (batch + 1) * BATCH, Duration::from_secs(10));
    }
    assert_eq!(arrived.load(Ordering::SeqCst), 2 * BATCH);
    let connections = upstream.connection_count();
    assert!(
        (BATCH + BATCH / 2..2 * BATCH).contains(&connections),
        "expected reuse of one to four idle connections, opened {connections} for {} requests",
        2 * BATCH
    );
}

/// An upstream response head larger than the proxy buffers is refused with
/// 502 on every backend: splice stops at 8 KiB, the hyper client's read
/// buffer at 128 KiB (it accepted up to its ~400 KiB default before).
#[test]
fn oversized_upstream_response_head_is_refused() {
    let body = resume_test_body(1024);
    let upstream = MockUpstream::fixed(
        ResponseSpec::deb(&body).header(format!("X-Pad: {}", "p".repeat(200 * 1024))),
    );
    let server = TestServer::for_mock("");

    let resp = server.get(upstream.url("/debian/pool/main/h/hugehead/hugehead_1.0_amd64.deb"));
    assert_eq!(resp.status(), 502);
    assert_eq!(resp.text().expect("body"), "Upstream Error");
    // The upstream's fault, not the transport's, counted once.
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Protocol Violations"),
        "<span class=\"warn\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Head Failures"), "0");
}

/// A volatile file whose mtime lies in the future is stale, not fresh
/// forever: every backend refetches it. Serving it as fresh would let one
/// clock slip (or a planted mtime) freeze an `InRelease` indefinitely.
#[test]
fn future_mtime_volatile_is_refetched() {
    let frozen_body = b"frozen content";
    let fresh_body = b"fresh content";
    let upstream = MockUpstream::fixed(ResponseSpec::new(200, fresh_body));
    let server = TestServer::for_mock("");

    let rel = upstream.cache_rel("debian/dists/bookworm_InRelease");
    server.seed_cache(&rel, frozen_body);
    std::fs::set_times(
        server.cache_dir().join(&rel),
        std::fs::FileTimes::new()
            .set_modified(std::time::SystemTime::now() + Duration::from_hours(24 * 365)),
    )
    .expect("failed to set mtime");

    assert_served(
        &server,
        upstream.url("/debian/dists/bookworm/InRelease"),
        fresh_body,
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "a future-mtime volatile file must be revalidated upstream"
    );
}

/// `https_upgrade_mode = 'Auto'` probes a mirror it knows nothing about over
/// HTTPS and falls back to plain HTTP when that fails -- a rejected
/// certificate included, since many mirrors answer on 443 with another
/// host's certificate. The fallback warns, naming the knob that silences it,
/// and does not retry the handshake first. Same in every backend.
#[test]
fn auto_upgrade_falls_back_after_rejecting_an_unproven_certificate() {
    // The mock's self-signed certificate is not trusted by the proxy.
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Auto'")
        .start();
    assert_served(&server, deb_url(&upstream), b"package");
    server.expect_log(
        "failed verification; falling back to plain HTTP",
        Duration::from_secs(5),
    );
    assert!(server.log_has("`http_only_mirrors`"));
    assert_eq!(
        upstream.recorded_paths(),
        ["/debian/pool/main/r/resume/resume_1.0_amd64.deb"],
        "the request reached the mirror over plain HTTP"
    );
    assert_eq!(
        upstream.connection_count(),
        2,
        "one rejected TLS handshake, then the plain connection"
    );
    // The fallback connected: the request did not fail, so nothing counts;
    // the plain-HTTP dial was one attempt past the first.
    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Connect Failures"), "0");
    assert_eq!(metric_cell(&page, "Retries"), "1");
}

/// A resume anomaly (416) after a followed redirect refetches from the
/// redirect target with the target's `Host`, on every backend: hyper once
/// re-sent the original mirror's `Host` with the redirected URI, which a
/// virtual-hosted target answers from the wrong site.
#[test]
fn resume_anomaly_after_redirect_refetches_with_the_target_host() {
    let body = resume_test_body(10_000);
    let target_body = body.clone();
    let target = MockUpstream::routing(move |req| {
        if req.header("range").is_some() {
            ResponseSpec::new(416, Vec::new())
        } else {
            ResponseSpec::deb(&target_body)
        }
    });
    let target_port = target.port();
    let redirector = MockUpstream::routing(move |req| {
        ResponseSpec::new(302, Vec::new()).header(format!(
            "Location: http://127.0.0.1:{target_port}{}",
            req.path()
        ))
    });
    let server = TestServer::for_mock("");

    // An oversized partial with a strong ETag: the proxy resumes with Range,
    // the target answers 416, and the proxy refetches fresh.
    seed_partial(
        &server,
        &redirector,
        "vhost_1.0_amd64.deb",
        &vec![0u8; 15_000],
        Some("\"vhost-fixed\""),
    );

    assert_served(
        &server,
        redirector.url("/debian/pool/main/v/vhost/vhost_1.0_amd64.deb"),
        &body,
    );

    assert_eq!(
        redirector.connection_count(),
        1,
        "the refetch must go directly to the target"
    );
    assert_eq!(target.connection_count(), 2);
    let requests = target.recorded_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].header("range"), Some("bytes=15000-"));
    assert_eq!(requests[1].header("range"), None);
    let target_host = format!("127.0.0.1:{target_port}");
    for request in requests {
        assert_eq!(request.header("host"), Some(target_host.as_str()));
    }
}

/// The mirror only redirects the full GET. The target must receive neither
/// the old Range nor its validator, and the original cache key still wins.
#[test]
fn resume_refetch_follows_a_redirect_and_caches_the_whole_file() {
    let body = b"the complete replacement";
    let target = MockUpstream::fixed(ResponseSpec::deb(body));
    // An absolute Location can start its query immediately after the authority.
    let location = target.url("?mirror=2");
    let mirror = MockUpstream::routing(move |req| {
        if req.header("range").is_some() {
            ResponseSpec::new(416, b"")
        } else {
            ResponseSpec::new(302, b"moved").header(format!("Location: {location}"))
        }
    });
    let server = TestServer::for_mock("");
    let name = "resume_1.0_amd64.deb";
    let partial = seed_partial(&server, &mirror, name, b"stale", Some("\"old\""));

    assert_served(&server, deb_url(&mirror), body);
    server.assert_cached(&mirror.cache_rel(&format!("debian/{name}")), body);
    assert!(!partial.exists());
    let requests = mirror.recorded_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].header("range"), Some("bytes=5-"));
    assert_eq!(requests[0].header("if-range"), Some("\"old\""));
    let redirected = target.only_request();
    assert_eq!(redirected.path(), "/?mirror=2");
    let host = format!("127.0.0.1:{}", target.port());
    assert_eq!(redirected.header("host"), Some(host.as_str()));
    for request in [&requests[1], &redirected] {
        assert_eq!(request.header("range"), None);
        assert_eq!(request.header("if-range"), None);
    }
}

/// The refetch keeps the mirror's HTTP scheme only for its first GET.
/// The redirected request to localhost gets its own Auto upgrade.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn resume_refetch_redirect_uses_the_targets_upgrade_policy() {
    let target = MockUpstream::tls_fixed(TlsOpts::default(), ResponseSpec::deb(b"package"));
    let port = target.port();
    let mirror = MockUpstream::routing(move |req| {
        if req.header("range").is_some() {
            ResponseSpec::new(416, b"")
        } else {
            ResponseSpec::new(302, b"").header(format!("Location: http://localhost:{port}/moved"))
        }
    });
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1", "localhost"])
        .config("http_only_mirrors = ['127.0.0.1']\nhttps_upgrade_mode = 'Auto'")
        .trust_ca(target.ca_pem())
        .start();
    seed_partial(
        &server,
        &mirror,
        "resume_1.0_amd64.deb",
        b"part",
        Some("\"old\""),
    );

    assert_served(&server, deb_url(&mirror), b"package");
    assert_eq!(mirror.recorded_requests().len(), 2);
    assert_eq!(target.only_request().path(), "/moved");
}

/// One hop for the resume and one for the full GET. A further redirect
/// belongs to the client, even when its destination would be permitted.
#[test]
fn resume_refetch_gets_its_own_single_redirect() {
    let last = MockUpstream::status(200, b"too far");
    let stop = MockUpstream::fixed(
        ResponseSpec::new(307, b"client redirect")
            .header(format!("Location: {}", last.url("/last"))),
    );
    let next = stop.url("/stop");
    let target = MockUpstream::routing(move |req| {
        if req.header("range").is_some() {
            // A 206 with a missing Content-Range also requires a full GET.
            ResponseSpec::new(206, b"invalid")
        } else {
            ResponseSpec::new(308, b"retry redirect").header(format!("Location: {next}"))
        }
    });
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(301, b"resume redirect")
            .header(format!("Location: {}", target.url("/moved?version=1"))),
    );
    let server = TestServer::for_mock("");
    seed_partial(
        &server,
        &mirror,
        "resume_1.0_amd64.deb",
        b"part",
        Some("\"old\""),
    );

    let response = server.get(deb_url(&mirror));
    assert_eq!(response.status(), 307);
    assert_eq!(response.headers()["location"], last.url("/last"));
    assert_eq!(
        response.bytes().expect("relay").as_ref(),
        b"client redirect"
    );
    assert_eq!(mirror.only_request().header("range"), Some("bytes=4-"));
    assert_eq!(target.recorded_paths(), ["/moved?version=1"; 2]);
    let requests = target.recorded_requests();
    assert_eq!(requests[0].header("if-range"), Some("\"old\""));
    assert_eq!(requests[1].header("range"), None);
    assert_eq!(stop.only_request().path(), "/stop");
    assert_eq!(last.connection_count(), 0);
}

/// Compare both ends after scheme selection. An HTTP Location can upgrade
/// straight back to the HTTPS endpoint that answered.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn redirect_at_the_same_address_uses_the_scheme_that_answered() {
    for (upgrade, scheme, follow) in [
        ("Never", "https", true),
        ("Never", "http", false),
        ("Always", "https", false),
        ("Always", "http", false),
        ("Auto", "http", false),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let path = "/debian/pool/main/p/package/package_1_amd64.deb";
        let location = format!("{scheme}://127.0.0.1:{port}{path}");
        let upstream = MockUpstream::tls_on(
            listener,
            TlsOpts {
                also_plain: true,
                ..TlsOpts::default()
            },
            move |_req, number| {
                if number == 1 {
                    Reply::Respond(
                        ResponseSpec::new(302, Vec::new()).header(format!("Location: {location}")),
                    )
                } else {
                    Reply::Respond(ResponseSpec::new(200, b"package"))
                }
            },
        );
        let server = TestServerBuilder::new()
            .allowed_mirrors(&["127.0.0.1"])
            .config(&format!("https_upgrade_mode = '{upgrade}'"))
            .trust_ca(upstream.ca_pem())
            .start();
        let response = server.get(upstream.url(path));
        if follow {
            assert_eq!(response.status(), 200);
            assert_eq!(response.bytes().expect("body").as_ref(), b"package");
            server.wait_for_cached(&upstream.cache_rel("debian/package_1_amd64.deb"), 7);
            assert_eq!(upstream.connection_count(), 2);
        } else {
            assert_eq!(response.status(), 302, "{upgrade}, {scheme}");
            assert_eq!(upstream.connection_count(), 1);
        }
    }
}

/// An explicit HTTPS redirect bypasses the scheme cache. A fresh GET after
/// the 416 must still use TLS even when the host is listed as HTTP-only.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn resume_refetch_keeps_an_explicit_https_redirect() {
    let target = MockUpstream::tls(TlsOpts::default(), |request, _| {
        Reply::Respond(if request.header("range").is_some() {
            ResponseSpec::new(416, b"")
        } else {
            ResponseSpec::deb(b"whole package")
        })
    });
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, b"").header(format!(
        "Location: https://127.0.0.1:{}/moved?version=1",
        target.port()
    )));
    let server = TestServerBuilder::new()
        .config(&mock_config(""))
        .trust_ca(target.ca_pem())
        .start();
    seed_partial(
        &server,
        &mirror,
        "resume_1.0_amd64.deb",
        b"part",
        Some("\"old\""),
    );

    assert_served(&server, deb_url(&mirror), b"whole package");
    assert_eq!(target.recorded_paths(), ["/moved?version=1"; 2]);
    let requests = target.recorded_requests();
    assert_eq!(requests[0].header("range"), Some("bytes=4-"));
    assert_eq!(requests[1].header("range"), None);
    assert_eq!(requests[1].header("if-range"), None);
}

/// A redirect `Location` naming a permitted host in another case is
/// followed: DNS names are case-insensitive, and the target is checked
/// against `allowed_mirrors` as the host it names, not as raw text.
#[test]
fn a_redirect_to_an_uppercase_permitted_host_is_followed() {
    let path = "/debian/pool/main/c/case/case_1.0_amd64.deb";
    let target = MockUpstream::fixed(ResponseSpec::deb(b"package"));
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: http://LOCALHOST:{}{path}",
        target.port()
    )));
    let server = TestServerBuilder::new()
        .config(
            "allowed_mirrors = ['127.0.0.1', 'localhost']\n\
             http_only_mirrors = ['127.0.0.1', 'localhost']\n\
             https_upgrade_mode = 'Never'\n",
        )
        .start();
    assert_served(&server, mirror.url(path), b"package");
    assert_eq!(target.recorded_paths(), [path]);
}

/// A redirect to a permitted host on a port outside `allowed_mirror_ports`
/// is relayed, not followed: an upstream must not steer the proxy to
/// another service on an allowed host.
#[test]
fn a_redirect_to_a_port_outside_allowed_mirror_ports_is_not_followed() {
    let path = "/debian/pool/main/r/redir/redir_1.0_amd64.deb";
    let target = MockUpstream::fixed(ResponseSpec::deb(b"package"));
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: http://127.0.0.1:{}{path}",
        target.port()
    )));
    let server = TestServerBuilder::new()
        .config(&format!(
            "allowed_mirrors = ['127.0.0.1']\n\
             http_only_mirrors = ['127.0.0.1']\n\
             https_upgrade_mode = 'Never'\n\
             allowed_mirror_ports = [{}]\n",
            mirror.port()
        ))
        .start();
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&format!("GET {} HTTP/1.1", mirror.url(path))]),
        ReadMode::Drain,
    );
    let resp = parse_http_response(&raw);
    assert_eq!(resp.status, 302, "the redirect is relayed to the client");
    assert!(target.recorded_paths().is_empty(), "and not followed");
}

/// A redirect to a host the parser refuses is relayed, not followed, and
/// both backends name the reason in a warning.
#[test]
fn a_redirect_to_an_invalid_host_is_reported_with_its_reason() {
    let path = "/debian/pool/main/i/invalid/invalid_1.0_amd64.deb";
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(302, Vec::new())
            .header(format!("Location: http://deb_ian.example{path}")),
    );
    let server = TestServer::for_mock("");
    let raw = raw_exchange(
        server.port,
        &request_payload(&[&format!("GET {} HTTP/1.1", mirror.url(path))]),
        ReadMode::Drain,
    );
    assert_eq!(
        parse_http_response(&raw).status,
        302,
        "relayed, not followed"
    );
    server.expect_log(
        "invalid redirect host `deb_ian.example` (not a valid DNS name or IP address)",
        Duration::from_secs(5),
    );
}

/// A redirect target named `http://` is decided like any other upstream, so
/// its HTTPS probe falls back past a rejected certificate the same way.
#[test]
fn auto_upgrade_redirect_target_falls_back_after_rejecting_an_unproven_certificate() {
    let path = "/debian/pool/main/r/redirected/redirected_1.0_amd64.deb";
    let target = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(301, Vec::new()).header(format!("Location: {}", target.url(path))),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Auto'")
        .start();
    assert_served(&server, mirror.url(path), b"package");
    server.expect_log(
        &format!(
            "certificate of endpoint 127.0.0.1:{} failed verification; falling back to plain HTTP",
            target.port()
        ),
        Duration::from_secs(5),
    );
    assert_eq!(
        target.recorded_paths(),
        [path],
        "the redirect target was reached over plain HTTP"
    );
}

/// HTTPS to a DNS mirror names it in SNI, lowercased like every host the
/// proxy keys on, and verifies the certificate against that name; the IP
/// literal counterpart is `ipv6::https_to_an_ipv6_mirror_verifies_its_ip_and_sends_no_sni`.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn https_to_a_dns_mirror_sends_its_name_as_sni() {
    let path = "/debian/pool/main/s/sni/sni_1.0_amd64.deb";
    let upstream = MockUpstream::tls_fixed(TlsOpts::default(), ResponseSpec::deb(b"package"));
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["localhost"])
        .config("https_upgrade_mode = 'Always'")
        .trust_ca(upstream.ca_pem())
        .start();

    assert_served(
        &server,
        format!("http://LOCALHOST:{}{path}", upstream.port()),
        b"package",
    );
    assert_eq!(
        upstream.recorded_server_names(),
        [Some("localhost".to_owned())],
        "a DNS mirror is named in SNI, in its canonical lowercase form"
    );
}

/// Trust on first use: once HTTPS to a mirror verified, `Auto` never falls
/// back to plain HTTP for it on a rejected certificate -- that is what an
/// interceptor presents. Every later request fails with 502 without a
/// plaintext attempt, and the remembered HTTPS scheme is not evicted, so the
/// third request is refused like the second.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn auto_upgrade_never_falls_back_once_https_verified() {
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            impostor_from: Some(2),
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Auto'")
        .trust_ca(upstream.ca_pem())
        .start();

    let path = |version: &str| format!("/debian/pool/main/t/tofu/tofu_{version}_amd64.deb");
    assert_served(&server, upstream.url(&path("1.0")), b"package");
    for version in ["2.0", "3.0"] {
        assert_served_status(&server, upstream.url(&path(version)), 502, "Upstream Error");
    }
    server.expect_log(
        "failed verification; not falling back to plain HTTP",
        Duration::from_secs(5),
    );
    assert!(!server.log_has("; falling back to plain HTTP"));
    assert_eq!(
        upstream.recorded_paths(),
        [path("1.0")],
        "no request reached the mirror in plaintext"
    );
    assert_eq!(
        upstream.connection_count(),
        3,
        "one TLS handshake per request, none retried"
    );
}

/// A mirror stops accepting TLS after one verified exchange but would
/// still serve plain HTTP. Neither the failed request nor the next one
/// may fall back, even after the connection retries run out.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn auto_keeps_verified_https_across_connection_failures() {
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            accept_tls: Some(std::sync::Arc::new(|n| n == 1)),
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Auto'\nupstream_retry_budget = 1")
        .trust_ca(upstream.ca_pem())
        .start();

    let url = |v| upstream.url(&format!("/debian/pool/main/f/foo/foo_{v}_amd64.deb"));
    assert_served(&server, url(1), b"package");
    for v in [2, 3] {
        assert_served_status(&server, url(v), 502, "Upstream Error");
    }
    assert_eq!(upstream.recorded_paths().len(), 1);
    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "Scheme-Cache Removals"), "0");
    assert_eq!(metric_cell(&page, "HTTPS Upgrade Attempted"), "1");
}

/// Hold the first handshake until a second request has verified HTTPS.
/// Even though both requests started uncached, the first must no longer
/// fall back when its handshake and all its retries fail.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn auto_probe_rechecks_verified_https_before_falling_back() {
    let gate = Gate::default();
    let first = gate.clone();
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            accept_tls: Some(std::sync::Arc::new(move |n| {
                if n == 1 {
                    first.wait();
                }
                n == 2
            })),
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Auto'\nupstream_retry_budget = 5")
        .trust_ca(upstream.ca_pem())
        .start();

    let url = |v| upstream.url(&format!("/debian/pool/main/f/foo/foo_{v}_amd64.deb"));
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| server.get(url(1)));
        assert!(wait_until(Duration::from_secs(5), || upstream
            .connection_count()
            == 1));
        assert_served(&server, url(2), b"package");
        gate.open();
        assert_eq!(pending.join().unwrap().status(), 502);
    });
    // Hyper considers fallback only on the third failed attempt. Include
    // the successful racing connection when checking we reached that point.
    #[cfg(not(feature = "splice"))]
    assert!(upstream.connection_count() >= 4);
    assert_eq!(upstream.recorded_paths().len(), 1);
    assert_eq!(
        metric_cell(&dashboard(&server), "HTTPS Upgrade Reverted"),
        "0"
    );
}

/// A redirect to an `https://` target fixes that fetch's scheme without
/// deciding anything for the host: it must not teach the scheme cache HTTPS
/// for it, or a later plain request to an `http_only_mirrors` host under
/// `https_upgrade_mode = 'Never'` would be dialled over TLS. The second
/// handshake to the mock presents an untrusted certificate, so a TLS dial
/// there fails the request.
#[cfg(not(feature = "webpki-roots"))]
#[test]
fn https_redirect_target_does_not_teach_the_scheme_cache() {
    let target = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            impostor_from: Some(2),
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let path = "/debian/pool/main/t/target/target_1.0_amd64.deb";
    let mirror = MockUpstream::fixed(ResponseSpec::new(302, Vec::new()).header(format!(
        "Location: https://127.0.0.1:{}{path}",
        target.port()
    )));
    let server = TestServerBuilder::new()
        .config(&mock_config(""))
        .trust_ca(target.ca_pem())
        .start();

    assert_served(
        &server,
        mirror.url("/debian/pool/main/o/orig/orig_1.0_amd64.deb"),
        b"package",
    );
    assert_served(
        &server,
        target.url("/debian/pool/main/p/plain/plain_1.0_amd64.deb"),
        b"package",
    );
    assert_eq!(
        metric_cell(&dashboard(&server), "Scheme-Cache Removals"),
        "0"
    );
}

/// A host `http_only_mirrors` lists is dialled over plain HTTP by the
/// configuration, which learns nothing: remembered, it would take a slot in
/// the full scheme cache from a learned fallback.
#[test]
fn an_http_only_host_is_not_remembered_in_the_scheme_cache() {
    let upstream = MockUpstream::fixed(ResponseSpec::deb(b"package"));
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("http_only_mirrors = ['127.0.0.1']")
        .start();
    assert_served(&server, deb_url(&upstream), b"package");
    let page = dashboard(&server);
    let entries = metric_cell(&page, "Scheme Cache");
    assert!(
        entries.ends_with("<span class=\"peak\">0 / 1024 entries</span>"),
        "{entries}"
    );
}

/// `https_upgrade_mode = 'Always'` never falls back: a rejected certificate
/// is one handshake, then 502, and the log names the remedy.
#[test]
fn always_upgrade_rejected_certificate_is_terminal_and_names_the_remedy() {
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            also_plain: true,
            ..TlsOpts::default()
        },
        ResponseSpec::deb(b"package"),
    );
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Always'")
        .start();
    assert_served_status(&server, deb_url(&upstream), 502, "Upstream Error");
    server.expect_log(
        "failed verification; not falling back to plain HTTP",
        Duration::from_secs(5),
    );
    assert!(server.log_has("`http_only_mirrors`"));
    assert_eq!(upstream.recorded_paths(), [] as [String; 0]);
    assert_eq!(upstream.connection_count(), 1, "one rejected TLS handshake");
}

/// Host names are case-insensitive, and so is the upstream scheme decision:
/// a request naming an `http_only_mirrors` host in upper case is still
/// dialled over plain HTTP, even under `https_upgrade_mode = 'Always'`,
/// instead of being keyed on the raw spelling, missing the http-only entry
/// and upgraded to HTTPS against a plain-HTTP mirror.
#[test]
fn uppercase_host_honours_http_only_mirrors() {
    let body = b"http-only deb";
    let upstream = MockUpstream::fixed(ResponseSpec::deb(body));
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["localhost"])
        .config("http_only_mirrors = ['localhost']\nhttps_upgrade_mode = 'Always'\nupstream_retry_budget = 1")
        .start();

    // Raw request: an HTTP client library would lowercase the host itself.
    let path = "/debian/pool/main/u/upper/upper_1.0_amd64.deb";
    let payload = format!(
        "GET http://LOCALHOST:{port}{path} HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nConnection: close\r\n\r\n",
        port = upstream.port()
    );
    let raw = raw_exchange(server.port, payload.as_bytes(), ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, body);
    assert_eq!(
        upstream.recorded_paths(),
        [path],
        "one plain-HTTP request, no HTTPS probe"
    );
}

// ---------------------------------------------------------------------------
// Relayed heads: the client is told the framing the proxy applies
// ---------------------------------------------------------------------------

/// Serve the raw upstream `reply` for `path` to one `Connection: close`
/// client and return the one response that client read.
fn relay_raw_reply(path: &str, reply: &[u8]) -> RawResponse {
    let upstream = MockUpstream::raw(reply);
    let server = TestServer::for_mock("");
    let payload = request_payload(&[&format!("GET {} HTTP/1.1", upstream.url(path))]);
    let raw = raw_exchange(server.port, &payload, ReadMode::Drain);
    let (mut responses, leftover) = parse_http_responses(&raw);
    assert_eq!(
        responses.len(),
        1,
        "exactly one response expected via {path}, got {responses:?} + {:?}",
        String::from_utf8_lossy(&leftover)
    );
    assert!(
        leftover.is_empty(),
        "no trailing bytes expected via {path}, got {:?}",
        String::from_utf8_lossy(&leftover)
    );
    responses.pop().expect("asserted above")
}

/// An upstream head whose framing headers could be read two ways is refused
/// with 502 "Upstream Error" by every backend, on every route that fetches
/// it: the passthrough path, the cache path's relay of a non-200 and a cache
/// download. Hyper's client accepts `Transfer-Encoding: gzip` +
/// `Transfer-Encoding: chunked` + `Content-Length`, and its relay used to
/// copy all three lines into a response its own server then refused to
/// write -- the client got a closed connection instead of an answer.
#[test]
fn ambiguous_upstream_framing_is_refused_on_every_route() {
    let forged: &[u8] = b"0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPWNED!";
    for (path, status) in [
        ("/debian/README.txt", 200),
        ("/debian/pool/main/f/framing/framing_1.0_amd64.deb", 404),
        ("/debian/pool/main/f/framing/framing_1.0_amd64.deb", 200),
    ] {
        let mut reply = format!(
            "HTTP/1.1 {status} X\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n",
            forged.len()
        )
        .into_bytes();
        reply.extend_from_slice(forged);
        let response = relay_raw_reply(path, &reply);
        assert_eq!(
            response.status, 502,
            "a {status} with ambiguous framing via {path} must be refused: {response:?}"
        );
        assert_eq!(response.body, b"Upstream Error");
    }
}

/// A relayed response carries none of the upstream's hop-by-hop headers --
/// neither the fixed set nor the names its `Connection:` nominates -- and
/// exactly one framing header, the one the proxy frames the body with.
#[test]
fn relayed_response_drops_upstream_hop_by_hop_headers() {
    const HOP_BY_HOP: [&str; 7] = [
        "x-foo",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "trailer",
        "te",
        "proxy-authenticate",
    ];
    for (path, status) in [
        ("/debian/README.txt", 200),
        ("/debian/pool/main/h/hop/hop_1.0_amd64.deb", 404),
    ] {
        for (framing, body) in [
            ("Content-Length: 5", &b"hello"[..]),
            (
                "Transfer-Encoding: chunked",
                &b"5\r\nhello\r\n0\r\n\r\n"[..],
            ),
        ] {
            let mut reply = format!(
                "HTTP/1.1 {status} X\r\nConnection: X-Foo, keep-alive\r\nX-Foo: 1\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nUpgrade: h2c\r\nTrailer: X-Bar\r\nTE: trailers\r\nProxy-Authenticate: Basic realm=\"up\"\r\nX-Kept: yes\r\n{framing}\r\n\r\n"
            )
            .into_bytes();
            reply.extend_from_slice(body);
            let response = relay_raw_reply(path, &reply);
            let what = format!("{framing} via {path}: {response:?}");
            assert_eq!(response.status, status, "{what}");
            assert_eq!(response.body, b"hello", "{what}");
            assert_eq!(response.header("x-kept"), Some("yes"), "{what}");
            for name in HOP_BY_HOP {
                assert_eq!(
                    response.header(name),
                    None,
                    "{name} must not be relayed: {what}"
                );
            }
            assert!(
                response
                    .headers
                    .iter()
                    .filter(|(name, _)| name == "connection")
                    .all(|(_, value)| !value.to_ascii_lowercase().contains("x-foo")),
                "{what}"
            );
            let framing_lines = response
                .headers
                .iter()
                .filter(|(name, _)| name == "content-length" || name == "transfer-encoding")
                .count();
            assert_eq!(framing_lines, 1, "{what}");
        }
    }
}

/// A miss the sendfile backend hands to hyper takes only that request with
/// it: the connection comes back, so the cached hit pipelined behind the miss
/// is served by sendfile, and a later miss can be handed off again (here a
/// `Connection: close` one, which hyper keeps to the end).
#[cfg(all(feature = "sendfile", feature = "hyper", not(feature = "splice")))]
#[test]
fn handed_off_miss_returns_the_connection_to_sendfile() {
    let body = b"handed-off miss";
    // Announces its close, or the second miss may reuse the closing connection.
    let upstream = MockUpstream::routing(move |_| ResponseSpec::deb(body));
    let server = TestServer::for_mock("");
    let cached = b"cached behind the miss";
    server.seed_cache(&upstream.cache_rel("debian/cached_1.0_amd64.deb"), cached);

    let first_miss = upstream.url("/debian/pool/main/h/handoff/handoff_1.0_amd64.deb");
    let hit = upstream.url("/debian/pool/main/c/cached/cached_1.0_amd64.deb");
    let last_miss = upstream.url("/debian/pool/main/l/later/later_1.0_amd64.deb");
    let raw = raw_exchange(
        server.port,
        &request_payload(&[
            &format!("GET {first_miss} HTTP/1.1"),
            &format!("GET {hit} HTTP/1.1"),
            &format!("GET {last_miss} HTTP/1.1"),
        ]),
        ReadMode::Drain,
    );
    let (responses, rest) = parse_http_responses(&raw);
    let answers: Vec<(u16, &[u8])> = responses
        .iter()
        .map(|resp| (resp.status, resp.body.as_slice()))
        .collect();
    assert_eq!(
        answers,
        [(200, &body[..]), (200, &cached[..]), (200, &body[..])],
        "every pipelined request answered in order"
    );
    assert!(rest.is_empty(), "no stray bytes after the pipeline");

    server.expect_log("Served cached file", Duration::from_secs(5));
    let log = server.log_snapshot();
    assert!(
        server.log_has("Handing request #1 from client"),
        "the first miss is a single-request handoff"
    );
    let hit_line = log
        .iter()
        .find(|line| line.contains("Served cached file"))
        .expect("waited for above");
    assert!(
        hit_line.contains("via sendfile"),
        "the hit behind the miss is back on sendfile: {hit_line}"
    );
    assert!(
        log.iter()
            .any(|line| line.contains("Falling back to hyper") && line.contains("request #3")),
        "the closing miss keeps the whole-connection handoff"
    );
}

/// An HTTP/1.0 upstream answer without `Content-Length` is relayed
/// close-delimited: the client learns the body ended only from the FIN. A
/// single-request handoff must therefore not hand that connection back to
/// sendfile (which would wait for a next request), or the client hangs until
/// `client_idle_timeout`.
#[cfg(all(feature = "sendfile", feature = "hyper", not(feature = "splice")))]
#[test]
fn close_delimited_http10_passthrough_ends_with_eof() {
    assert_http10_passthrough_ends_with_eof(
        b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        b"close-delimited passthrough body",
    );
}

/// An HTTP/1.0 upstream answer with a `Content-Length` is length-framed, and
/// for the HTTP/1.1 request hyper would keep the connection open. The
/// handoff still ends it (the client sees an HTTP/1.0 response without
/// `keep-alive`), and must end hyper's side too: left keep-alive, hyper
/// idles on the handoff's gated read, which never wakes it, until
/// `client_idle_timeout`, holding the client's connection slot.
#[cfg(all(feature = "sendfile", feature = "hyper", not(feature = "splice")))]
#[test]
fn length_delimited_http10_passthrough_ends_with_eof() {
    let body = b"length-delimited passthrough body";
    assert_http10_passthrough_ends_with_eof(
        format!(
            "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
        body,
    );
}

/// Relay `head` + `body` from an upstream through a keep-alive HTTP/1.1
/// request (the single-request handoff path) and require the proxy to end
/// the connection right after the body.
#[cfg(all(feature = "sendfile", feature = "hyper", not(feature = "splice")))]
fn assert_http10_passthrough_ends_with_eof(head: &[u8], body: &'static [u8]) {
    use std::io::{Read as _, Write as _};

    let mut raw = head.to_vec();
    raw.extend_from_slice(body);
    let upstream = MockUpstream::raw(&raw);
    // Far above the EOF bound below, so a hang cannot pass as slow EOF.
    let server = TestServer::for_mock("client_idle_timeout = 60");

    let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{}", server.port))
        .expect("connect to proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("set_read_timeout");
    // A keep-alive HTTP/1.1 request: the single-request handoff path.
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        upstream.url("/unknown/path.txt")
    );
    let started = std::time::Instant::now();
    stream
        .write_all(request.as_bytes())
        .expect("send the request");
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .expect("the proxy ends the connection after the HTTP/1.0 response");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(10),
        "EOF took {elapsed:?}: the connection was kept open after an HTTP/1.0 body"
    );
    let text = String::from_utf8_lossy(&reply);
    assert!(text.starts_with("HTTP/1."), "a response arrived: {text:?}");
    assert!(reply.ends_with(body), "the whole body arrived: {text:?}");
}
