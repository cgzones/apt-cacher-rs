//! Resuming interrupted downloads from `.partial` files.

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

#[test]
fn rejected_partial_symlink_reports_full_cache_path() {
    let upstream = MockUpstream::status(200, b"package content");
    let server = TestServer::for_mock("");
    let path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    std::fs::create_dir_all(path.parent().expect("partial parent")).expect("create partial dir");
    // A dangling link suffices: the no-follow open must reject the link itself.
    std::os::unix::fs::symlink("missing-target", &path).expect("symlink partial");
    assert_served_status(&server, deb_url(&upstream), 500, "Cache Access Failure");
    let report = server.wait_for_log_line("Aborted downloading file", Duration::from_secs(5));
    assert!(
        report.contains(&path.to_string_lossy().into_owned()),
        "{report}"
    );
    assert!(report.contains("open partial file"), "{report}");
    let errno = std::io::Error::from_raw_os_error(nix::libc::ELOOP).to_string();
    assert_eq!(report.matches(&errno).count(), 1, "{report}");
    // The refused symlink is a non-regular entry, not a failed syscall.
    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Non-Regular Files"),
        "<span class=\"alert\">1</span>"
    );
    assert_eq!(metric_cell(&page, "Cache I/O Failures"), "0");
}

/// The `Range` header the mock recorded on its `n`-th (1-based) request, or
/// `None` when that request carried none. Panics if fewer requests arrived.
fn recorded_range(upstream: &MockUpstream, n: usize) -> Option<String> {
    let recorded = upstream.recorded_requests();
    assert!(
        recorded.len() >= n,
        "upstream recorded only {} requests, wanted #{n}",
        recorded.len()
    );
    recorded[n - 1].header("range").map(str::to_owned)
}

/// Whether a `reqwest` request error is an upstream mid-body disconnect
/// (hyper `IncompleteMessage`). `hyper`-less daemon builds cannot name hyper's
/// error type directly, so there we accept any request-layer error — the test
/// only needs to tell a transport failure apart from a well-formed response.
#[cfg(feature = "hyper")]
pub(crate) fn reqwest_err_is_incomplete_message(err: &reqwest::Error) -> bool {
    use std::error::Error as _;

    err.source().is_some_and(|src| {
        src.downcast_ref::<hyper_util::client::legacy::Error>()
            .is_some_and(|hyper_util_err| {
                hyper_util_err.source().is_some_and(|src| {
                    src.downcast_ref::<hyper::Error>()
                        .is_some_and(hyper::Error::is_incomplete_message)
                })
            })
    })
}

#[cfg(not(feature = "hyper"))]
pub(crate) fn reqwest_err_is_incomplete_message(_err: &reqwest::Error) -> bool {
    true
}

/// A failed transfer can close the client connection while the partial is
/// still syncing. Wait for the claim and registry entry to be released.
#[track_caller]
fn wait_for_failed_resume_download(server: &TestServer, count: usize) {
    server.expect_log_count(
        "Retired failed download of resume_1.0_amd64.deb ",
        count,
        Duration::from_secs(5),
    );
}

/// Resume download after upstream failure: partial is kept, second request resumes.
#[test]
fn resume_download_after_failure() {
    let body = resume_test_body(20_000);
    // Fail on request #1 after sending 10000 bytes of body
    let upstream = MockUpstream::resumable(&body, &[(1, 10_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = deb_url(&upstream);

    // First request should fail (upstream cuts off). reqwest surfaces the
    // mid-body disconnect as either a transport error or a response whose
    // body ends up truncated, depending on whether the proxy managed to
    // send any headers before the upstream hung up; accept either outcome.
    match client.get(&url).send() {
        Ok(resp) => {
            assert_eq!(resp.status(), 200);
            let body1 = resp.bytes().unwrap_or_default();
            assert!(
                body1.len() < body.len(),
                "first request should be truncated, got len={}",
                body1.len()
            );
        }
        Err(err) if err.is_request() && reqwest_err_is_incomplete_message(&err) => {
            // Transport error (IncompleteMessage, etc.) — the upstream
            // cut off before the proxy could stream a complete response.
        }
        Err(err) => panic!("unexpected error: {err} -- {err:?}"),
    }

    wait_for_failed_resume_download(&server, 1);
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        partial_path.exists(),
        "partial file should exist at {partial_path:?}"
    );

    // Second request should succeed via resume
    assert_served(&server, &url, &body);

    // Guard against the resume path silently degrading into a fresh
    // download (all other assertions here pass either way).
    // proxy log should show a resume attempt
    server.expect_log("will attempt resume", Duration::from_secs(5));

    // Upstream should have received exactly 2 requests
    assert_eq!(upstream.connection_count(), 2);

    // File should be cached
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);

    // The resume's 206 has a row of its own, so the upstream 2xx class
    // (200 + 206 here) does not read as a counting bug.
    let page = dashboard(&server);
    assert_eq!(metric_cell(&page, "206 Partial Content"), "1");
    assert_eq!(metric_cell(&page, "2xx"), "2");
}

/// When server doesn't support Range, proxy discards partial and downloads fresh.
#[test]
fn resume_fallback_when_range_unsupported() {
    let body = resume_test_body(20_000);
    let partial_data = &body[..10_000];

    // Start a no-range upstream (always returns 200 with full body, ignores Range header)
    let upstream = MockUpstream::fixed(ResponseSpec::deb(&body));

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    let partial_path = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        partial_data,
        Some("\"resume-fixed\""),
    );

    // Request through proxy: it finds partial, sends Range, gets 200 (no range support),
    // discards partial and serves the full file from the fresh 200 response.
    assert_served(&server, &url, &body);

    // Only 1 upstream request (the initial Range request got 200, no retry needed)
    assert_eq!(upstream.connection_count(), 1);

    // Synchronise on the committed file first: the commit runs on a spawned
    // task in every backend, so a finished response proves nothing about the
    // cache file, and the partial-gone assertion below is negative -- it would
    // pass vacuously before the rename has even run.
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);

    // Partial file should have been removed (renamed to final cache path)
    assert!(
        !partial_path.exists(),
        "partial file should be removed after 200 fallback"
    );
}

/// A resume the upstream refuses still earns the request its `Origin` row:
/// the download is re-planned as a fresh one (a `200` to an ignored `Range`,
/// or an unconditional refetch after a `416`), and that answer is the
/// upstream's. A by-hash index is the resumable resource that carries an
/// origin, and the only index shape an `Acquire-By-Hash: yes` mirror sends,
/// so a row lost here leaves cleanup without a reference set. Hyper once
/// recorded the row only when the first plan succeeded.
#[test]
fn refused_resume_of_a_byhash_index_still_records_its_origin() {
    let body = b"Package: probe\nFilename: pool/main/p/probe/probe_1_all.deb\n\n";
    for (distribution, refuse_range) in [
        ("origin-range-ignored", false),
        ("origin-range-refetch", true),
    ] {
        // `routing` announces the close: the 416 refetch must not reuse the
        // connection the mock closes after answering.
        let upstream = MockUpstream::routing(move |req| {
            if refuse_range && req.header("range").is_some() {
                ResponseSpec::new(416, b"")
            } else {
                ResponseSpec::new(200, body).header("ETag: \"new\"")
            }
        });
        let server = TestServer::for_mock("db_batch_flush_interval_secs = 1");
        // The digest has to match, or the body is rejected before it can be
        // an answer.
        let hex = sha256_hex(body);
        seed_partial(&server, &upstream, &hex, &body[..10], Some("\"old\""));
        let req_path =
            format!("/debian/dists/{distribution}/main/binary-amd64/by-hash/SHA256/{hex}");
        assert_served(&server, upstream.url(&req_path), body);
        // The resume was attempted, and refused the way this case means.
        assert_eq!(recorded_range(&upstream, 1).as_deref(), Some("bytes=10-"));
        assert_eq!(
            upstream.recorded_paths().len(),
            if refuse_range { 2 } else { 1 },
            "{distribution}"
        );
        server.assert_cached(
            &upstream.cache_rel(&format!("debian/dists/by-hash/{hex}")),
            body,
        );

        // The row is queued on the request path, but the mirror row it joins
        // against is written by the DB task: both land at the end of a full
        // flush tick.
        server.wait_for_first_delivery_rows();
        let page = dashboard(&server);
        let origins = page
            .split_once("id=\"origins-head\"")
            .and_then(|(_, rest)| rest.split_once("id=\"clients-head\""))
            .map(|(section, _)| section)
            .expect("the dashboard renders an Origins section ahead of Clients");
        assert!(
            origins.contains(distribution),
            "a refused resume must still register origin {distribution}:\n{origins}"
        );
    }
}

/// Volatile files (e.g. `InRelease`) should NOT create .partial files on failure.
#[test]
fn volatile_files_no_partial() {
    // Use a body that will fail mid-download
    let body = resume_test_body(20_000);
    let upstream = MockUpstream::resumable(&body, &[(1, 10_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    // Request a volatile file (InRelease is volatile)
    let url = upstream.url("/debian/dists/bookworm/InRelease");
    drop(client.get(&url).send());
    // The assertion below is a negative, so first wait for the positive
    // marker that the download has been retired: only then is "no partial"
    // a statement about what the proxy did rather than about how far it got.
    // the cut-off volatile download should be reported as aborted
    server.expect_log(
        "Aborted downloading file",
        Duration::from_secs(5) * timing_scale(),
    );

    // No .partial file should exist anywhere in the cache
    let partials = find_partial_files(server.cache_dir());
    assert!(
        partials.is_empty(),
        "volatile files should NOT create .partial files, found: {partials:?}"
    );
}

/// Multiple sequential failures should accumulate partial data correctly.
#[test]
fn resume_after_multiple_failures() {
    let body = resume_test_body(30_000);
    // fail_schedule entries are (request_number, bytes_of_response_body_to_send).
    // These are bytes of the *response body for that specific request*, not cumulative file bytes.
    //
    // Request 1 (fresh): body=30000 bytes, sends 7500 then cuts off → partial=7500 (25%)
    // Request 2 (resume from 7500): body=22500 bytes (Range: bytes=7500-),
    //   sends 15000 of those 22500 then cuts off → partial=7500+15000=22500 (75%)
    // Request 3 (resume from 22500): body=7500 bytes, completes → final=30000
    let upstream = MockUpstream::resumable(&body, &[(1, 7_500), (2, 15_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = deb_url(&upstream);

    // Request 1: fails at 25% (7500 of 30000 bytes)
    drop(client.get(&url).send());
    wait_for_failed_resume_download(&server, 1);

    // Request 2: resumes from byte 7500, receives 15000 of 22500 remaining, fails at 75% total
    drop(client.get(&url).send());
    wait_for_failed_resume_download(&server, 2);

    // Request 3: resumes from where request 2 left off, completes
    assert_served(&server, &url, &body);

    assert_eq!(upstream.connection_count(), 3);
    // Every assertion above also holds for three fresh downloads; the resume
    // offsets pin that each retry picked up where the previous one stopped.
    assert_eq!(recorded_range(&upstream, 1), None, "request 1 is fresh");
    assert_eq!(
        recorded_range(&upstream, 2).as_deref(),
        Some("bytes=7500-"),
        "request 2 should resume from the first partial"
    );
    assert_eq!(
        recorded_range(&upstream, 3).as_deref(),
        Some("bytes=22500-"),
        "request 3 should resume from the accumulated partial"
    );
}

/// An empty .partial file (0 bytes) should be treated as no partial — fresh download.
#[test]
fn resume_ignores_empty_partial() {
    let body = resume_test_body(10_000);
    let upstream = MockUpstream::resumable(&body, &[]);

    let server = TestServer::for_mock("");

    // An empty .partial carries no resume state, even with the ETag that
    // would otherwise open the resume gate (see `seed_partial`).
    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        b"",
        Some("\"resume-fixed\""),
    );

    let url = deb_url(&upstream);
    assert_served(&server, &url, &body);

    // Only 1 upstream request, and a fresh one: no Range from a 0-byte offset.
    assert_eq!(upstream.connection_count(), 1);
    assert_eq!(
        recorded_range(&upstream, 1),
        None,
        "an empty partial must not turn into a Range request"
    );
}

/// Concurrent clients during a resumed download: second client joins ongoing download.
#[test]
fn resume_concurrent_clients() {
    let body = resume_test_body(20_000);
    // Fail request #1 after 10000 bytes, request #2 succeeds
    let upstream = MockUpstream::resumable(&body, &[(1, 10_000)]);

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    // First request fails
    let client1 = proxy_client(&server);
    drop(client1.get(&url).send());
    wait_for_failed_resume_download(&server, 1);

    // Now launch two clients simultaneously for the resume
    for (i, (status, received)) in concurrent_get(&server, &url, 2).into_iter().enumerate() {
        assert_eq!(status, 200, "client {i} status");
        assert_eq!(received.len(), body.len(), "client {i} body length");
        assert_eq!(&received[..], &body[..], "client {i} body content");
    }

    // Should have 2 upstream requests: the initial failed one + the resume.
    // Second concurrent client joins the ongoing download, not a new upstream request.
    assert_eq!(upstream.connection_count(), 2);
    assert_eq!(
        recorded_range(&upstream, 2).as_deref(),
        Some("bytes=10000-"),
        "the second upstream request should resume from the partial"
    );
}

/// Partial file path is deterministic and uses mirror directory to prevent collisions.
#[test]
fn resume_partial_path_deterministic() {
    let body = resume_test_body(20_000);
    // Two upstreams on different ports (= different mirrors)
    let upstream1 = MockUpstream::resumable(&body, &[(1, 10_000)]);
    let upstream2 = MockUpstream::resumable(&body, &[(1, 10_000)]);

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url1 = deb_url(&upstream1);
    let url2 = deb_url(&upstream2);

    // Both fail, each leaving a .partial at its own deterministic path.
    let partial1 = test_partial_path(server.cache_dir(), &upstream1, "resume_1.0_amd64.deb");
    let partial2 = test_partial_path(server.cache_dir(), &upstream2, "resume_1.0_amd64.deb");
    drop(client.get(&url1).send());
    assert!(
        wait_until(Duration::from_secs(5), || partial1.exists()),
        "partial file for mirror 1 should exist at {partial1:?}"
    );
    drop(client.get(&url2).send());
    assert!(
        wait_until(Duration::from_secs(5), || partial2.exists()),
        "partial file for mirror 2 should exist at {partial2:?}"
    );
    // Different mirrors → different directories
    assert_ne!(
        partial1.parent(),
        partial2.parent(),
        "partial files should be in different directories"
    );
}

/// A `.partial` the daemon itself left behind, synced when its download
/// failed, survives a restart on the same cache directory and drives a
/// resume.
///
/// The second daemon runs on the very directory the first one wrote, so
/// the inode and the xattrs the resume gate keys on (the synced length
/// included) are the daemon's own; a hand-seeded partial would only re-test
/// the siblings.
#[test]
fn resume_survives_restart() {
    let body = resume_test_body(20_000);
    let upstream = MockUpstream::resumable(&body, &[(1, 10_000)]);
    let extra = mock_config("");

    let server = TestServer::start_with_config(&extra);
    let url = deb_url(&upstream);

    // Let the failed transfer save the synced length before restarting.
    match proxy_client(&server).get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }
    wait_for_failed_resume_download(&server, 1);
    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert_eq!(
        std::fs::metadata(&partial_path)
            .expect("kept partial")
            .len(),
        10_000,
        "partial length before restart"
    );

    let server2 = TestServerBuilder::new().config(&extra).restart(server);
    let partial_path = test_partial_path(server2.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        partial_path.exists(),
        "the restarted daemon must not remove a mirror's partial at startup"
    );

    assert_served(&server2, &url, &body);

    // Total: 1 failed + 1 resumed = 2 upstream requests, the second picking
    // up from the daemon's own partial.
    assert_eq!(upstream.connection_count(), 2);
    assert_eq!(
        recorded_range(&upstream, 2).as_deref(),
        Some("bytes=10000-"),
        "the request after the restart should resume from the surviving partial"
    );
    server2.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
    assert!(
        !partial_path.exists(),
        "the partial should be consumed by the resumed download"
    );
}

/// A `206` that repeats neither validator still answered `If-Range: <stored
/// ETag>`, so it proves the representation unchanged (RFC 9110 §13.1.5;
/// §15.3.7 does not require `Last-Modified` in a `206`). The resumed download
/// keeps the partial's `ETag` and `Last-Modified` -- on the wire, on the
/// cached file and on the next cache hit -- rather than dropping the `ETag`
/// (a second interruption could no longer resume) and replacing the date
/// with a synthesized one.
#[test]
fn resume_206_without_validators_keeps_the_partials() {
    const STORED_ETAG: &str = "\"stored-etag\"";
    const STORED_LM: &str = "Thu, 01 Jan 2004 00:00:00 GMT";
    let body = resume_test_body(20_000);
    let upstream = MockUpstream::resumable_without_validators(&body);
    let server = TestServer::for_mock("");
    let partial_path = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..10_000],
        Some(STORED_ETAG),
    );
    xattr::set(
        &partial_path,
        "user.apt_cacher_rs.last_modified",
        STORED_LM.as_bytes(),
    )
    .expect("failed to set Last-Modified xattr on partial");
    let url = deb_url(&upstream);

    let resp = server.get(&url);
    assert_eq!(resp.status(), 200);
    assert_eq!(header_of(&resp, "etag"), STORED_ETAG, "resumed response");
    assert_eq!(
        header_of(&resp, "last-modified"),
        STORED_LM,
        "resumed response"
    );
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    assert_eq!(
        recorded_range(&upstream, 1).as_deref(),
        Some("bytes=10000-"),
        "the download must resume the seeded partial"
    );

    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.etag").expect("read ETag xattr"),
        Some(STORED_ETAG.as_bytes().to_vec()),
        "the cached file keeps the partial's ETag"
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.last_modified").expect("read Last-Modified xattr"),
        Some(STORED_LM.as_bytes().to_vec()),
        "the cached file keeps the partial's Last-Modified"
    );

    let hit = server.get(&url);
    assert_eq!(hit.status(), 200);
    assert_eq!(header_of(&hit, "etag"), STORED_ETAG, "cache hit");
    assert_eq!(header_of(&hit, "last-modified"), STORED_LM, "cache hit");
    assert_eq!(&hit.bytes().expect("body")[..], &body[..]);
    assert_eq!(
        upstream.connection_count(),
        1,
        "the second request is a hit"
    );
}

/// An upstream that ignores `If-Range` answers the resume with a 206 of a
/// representation the partial does not hold, naming its own `ETag`. The
/// proxy must discard the partial and fetch the whole file afresh rather
/// than append the new tail to the old prefix.
#[test]
fn resume_206_with_a_different_etag_refetches_fresh() {
    let old = resume_test_body(20_000);
    let body: Vec<u8> = old.iter().map(|b| b.wrapping_add(1)).collect();
    let upstream = MockUpstream::ignoring_if_range(&body, "\"new-etag\"");
    let server = TestServer::for_mock("");
    let partial_path = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &old[..10_000],
        Some("\"old-etag\""),
    );
    let url = deb_url(&upstream);

    assert_served(&server, &url, &body);
    // the mismatch should be reported
    server.expect_log(
        "naming an ETag other than the If-Range one",
        Duration::from_secs(5),
    );
    assert_eq!(
        upstream.recorded_requests().len(),
        2,
        "resume, then refetch"
    );
    assert_eq!(
        recorded_range(&upstream, 1).as_deref(),
        Some("bytes=10000-"),
        "request 1 resumes the seeded partial"
    );
    assert_eq!(
        recorded_range(&upstream, 2),
        None,
        "request 2 fetches the whole file"
    );

    let cached = server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.etag").expect("read ETag xattr"),
        Some(b"\"new-etag\"".to_vec()),
        "the cached file carries the refetched representation's ETag"
    );
    // Checked after `assert_cached`: the refetch reused the path and its
    // commit renamed it away.
    assert!(
        !partial_path.exists(),
        "the partial is consumed by the refetched download"
    );
}

/// A resumed 206 whose remainder is chunked carries no `Content-Length`.
/// The proxy must discard the partial and fetch the whole file afresh: splice
/// used to copy `Content-Range`'s span of raw chunk framing into the cache.
#[test]
fn resume_chunked_206_refetches_fresh() {
    let body = resume_test_body(20_000);
    let whole = body.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        let start = parse_range_start(req);
        let spec = if let Some(start) = start {
            ResponseSpec::chunked(206, &[&whole[start..]]).header(format!(
                "Content-Range: bytes {start}-{}/{}",
                whole.len() - 1,
                whole.len()
            ))
        } else {
            ResponseSpec::new(200, &whole)
        };
        Reply::Respond(
            spec.header("ETag: \"etag\"")
                .header("Content-Type: application/vnd.debian.binary-package")
                .header("Connection: close"),
        )
    });
    let server = TestServer::for_mock("");
    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..10_000],
        Some("\"etag\""),
    );
    let url = deb_url(&upstream);

    assert_served(&server, &url, &body);
    // the unframed remainder should be reported
    server.expect_log("206 without a Content-Length", Duration::from_secs(5));
    assert_eq!(
        upstream.recorded_requests().len(),
        2,
        "resume, then refetch"
    );
    assert_eq!(
        recorded_range(&upstream, 2),
        None,
        "request 2 fetches the whole file"
    );
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
}

/// The refetch that follows a resume anomaly is a new upstream response and
/// must be validated like the first: an upstream whose resumed 206 names
/// another `ETag` and whose refetched 200 carries a malformed one. The
/// malformed tag must be discarded before it reaches the client, the xattr
/// or the published metadata, so the cache hit afterwards serves no `ETag`
/// either (splice validated only the first response, so its store published
/// the tag the xattr write refused).
#[test]
fn refetch_after_resume_anomaly_discards_malformed_validators() {
    let old = resume_test_body(20_000);
    let body: Vec<u8> = old.iter().map(|b| b.wrapping_add(1)).collect();
    let refetched = body.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        let start = parse_range_start(req);
        let spec = if let Some(start) = start {
            ResponseSpec::new(206, &refetched[start..])
                .header(format!(
                    "Content-Range: bytes {start}-{}/{}",
                    refetched.len() - 1,
                    refetched.len()
                ))
                .header("ETag: \"new-etag\"")
        } else {
            ResponseSpec::new(200, &refetched).header("ETag: not-quoted")
        };
        Reply::Respond(
            spec.header("Content-Type: application/vnd.debian.binary-package")
                .header("Connection: close"),
        )
    });
    let server = TestServer::for_mock("");
    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &old[..10_000],
        Some("\"old-etag\""),
    );
    let url = deb_url(&upstream);

    let resp = server.get(&url);
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get("etag").is_none(),
        "the malformed ETag must not reach the client"
    );
    assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
    assert_eq!(
        upstream.recorded_requests().len(),
        2,
        "resume, then refetch"
    );
    // the refetched response's malformed ETag must be discarded and reported
    server.expect_log("sent an invalid ETag `not-quoted`", Duration::from_secs(5));

    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/resume_1.0_amd64.deb"),
        body.len(),
    );
    assert_eq!(
        xattr::get(&cached, "user.apt_cacher_rs.etag").expect("read ETag xattr"),
        None,
        "no ETag is persisted"
    );
    let hit = server.get(&url);
    assert_eq!(hit.status(), 200);
    assert!(
        hit.headers().get("etag").is_none(),
        "the published metadata must agree with the xattr: no ETag on the hit"
    );
    assert_eq!(&hit.bytes().expect("body")[..], &body[..]);
    assert_eq!(
        upstream.recorded_requests().len(),
        2,
        "the second request is a hit"
    );
}

/// When the partial file is larger than the upstream file (stale), server returns 416.
/// Proxy should discard the stale partial and download fresh.
#[test]
fn resume_416_stale_partial() {
    let body = resume_test_body(10_000);
    // No fail schedule — all requests served normally
    let upstream = MockUpstream::resumable(&body, &[]);

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    // A partial larger than the upstream file: the Range request it triggers
    // gets a 416 Range Not Satisfiable back.
    let partial_path = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &resume_test_body(15_000),
        Some("\"resume-fixed\""),
    );

    // Request through proxy: finds oversized partial, sends Range, gets 416,
    // discards partial, retries fresh, succeeds.
    assert_served(&server, &url, &body);

    // 2 upstream requests: first with Range (416), second fresh (200)
    assert_eq!(upstream.connection_count(), 2);

    // File should be cached correctly. Synchronise on the committed file
    // first: the partial-gone assertion below is negative, so it would pass
    // vacuously before the discard-and-refetch has even run.
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);

    // Stale partial should have been removed
    assert!(
        !partial_path.exists(),
        "stale partial file should be removed after 416"
    );
}

/// 206 resume must be rejected when the Content-Range total exceeds
/// `max_object_size`. Mirrors `oversize_content_length_rejected` (200 path) but
/// drives the 206 branch by seeding an ETag-tagged partial. Without the cap
/// check inside the 206 arm of `serve_new_file`, an upstream serving a 206
/// whose total has grown past the cap since the partial was cached could
/// complete a write that exceeds the cap. Regression guard for the hyper
/// 206-resume oversize gap closed alongside this test.
#[test]
fn resume_206_oversize_rejected() {
    let body = resume_test_body(2 * 1024 * 1024);
    let upstream = MockUpstream::resumable(&body, &[]);

    // 1 MiB cap, 2 MiB total — 206 resume must be rejected with 502. 1 MiB
    // is the smallest accepted max_object_size
    // (`VOLATILE_UNKNOWN_CONTENT_LENGTH_UPPER`).
    let extra = format!("{}\nmax_object_size = '1Mi'", mock_config(""));
    let server = TestServer::start_with_config(&extra);
    let url = deb_url(&upstream);

    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..1024 * 1024],
        Some("\"resume-fixed\""),
    );

    // A 206-resume whose Content-Range total exceeds max_object_size is
    // rejected with the planner's oversize 502 body.
    assert_served_status(&server, &url, 502, "Upstream resource too large");

    let cached = server
        .cache_dir()
        .join(upstream.cache_rel("debian/resume_1.0_amd64.deb"));
    assert!(
        !cached.exists(),
        "oversize 206-resume must not produce a cached file"
    );
    assert_eq!(
        upstream.connection_count(),
        1,
        "oversize 206-resume should make a single upstream request"
    );
}

/// When the upstream entity changed since the partial was written, the
/// `If-Range` validator misses and the upstream answers the Range request
/// with a plain 200 carrying the whole new body. The proxy discards the
/// stale partial and serves that fresh 200 correctly.
#[test]
fn resume_if_range_miss_serves_fresh_200() {
    let body_v1 = resume_test_body(20_000);
    // v2 is a completely different file (shifted pattern)
    let body_v2: Vec<u8> = (128u8..=255)
        .chain(0u8..=127)
        .cycle()
        .take(20_000)
        .collect();
    assert_ne!(body_v1, body_v2);

    // The old entity's ETag that the partial was originally downloaded with.
    // The proxy uses the partial's stored upstream-ETag xattr as the
    // If-Range value (see `prepare_partial_resume` in src/partial_file.rs).
    let old_etag = "\"resume-v1\"";

    // Start upstream that always serves v2 with a new ETag.
    // If the proxy sends If-Range: <old_etag>, server returns 200 (full v2).
    let upstream = MockUpstream::changed(&body_v2, old_etag);

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    // A partial from a previously interrupted download of v1, carrying v1's
    // ETag -- the validator the resume path sends as If-Range.
    let partial_path = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body_v1[..10_000],
        Some(old_etag),
    );

    // Request through proxy: finds partial (10000 bytes), sends Range + If-Range,
    // server returns 200 with full v2 body (Last-Modified changed → If-Range stale),
    // proxy discards partial and serves v2 fresh.
    assert_served(&server, &url, &body_v2);

    // 1 upstream request: the Range+If-Range request that got 200 back
    assert_eq!(upstream.connection_count(), 1);

    // Cached file should contain v2. Synchronise on the committed file
    // first: the partial-gone assertion below is negative, so it would pass
    // vacuously before the discard-and-refetch has even run.
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body_v2);

    // Stale partial should have been removed
    assert!(
        !partial_path.exists(),
        "stale partial should be removed after 200 fallback"
    );
}

/// A truncated download must keep every byte it actually consumed in the
/// `.partial`, not just those that happened to be fanned out before the read
/// that ended the transfer.
///
/// The splice body loop accumulates upstream bytes in `pipe_A` and batches the
/// cache write through `pipe_B`, so a terminal EOF or error mid-batch could
/// otherwise strand up to two pipes' worth of already-received data and make
/// the resume re-download it. `resume_download_after_failure` only asserts the
/// partial exists, which a zero-byte one satisfies.
///
/// The pacing matters: a single burst would land in one batch and be covered
/// by the eager first cache flush. Announcing more than is sent makes the
/// upstream die mid-body after several batches, so all but the first are still
/// deferred in `pipe_B` when the terminal read arrives.
#[test]
fn truncated_download_keeps_every_consumed_byte_in_the_partial() {
    /// Body bytes the upstream flushes before it hangs up.
    const SENT: usize = 10_000;
    /// Bytes per flushed piece: small enough that the transfer needs several
    /// batches, large enough to stay well above `min_download_rate`.
    const PIECE: usize = 2_000;

    let body = resume_test_body(SENT);
    let spec = ResponseSpec::deb(&body)
        .announced_len(20_000)
        .header("ETag: \"resume-truncated\"");
    // `lead` puts the pause before each piece, so the proxy's head read
    // completes with an empty body prefix and every byte travels through the
    // body loop.
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: PIECE,
        delay: Duration::from_millis(60),
        lead: true,
    });

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);
    let url = deb_url(&upstream);

    // The upstream dies mid-body, so the client's response is truncated either
    // way and its outcome carries no information here.
    drop(client.get(&url).send());

    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial_path, SENT as u64, Duration::from_secs(10)),
        "the partial should hold all {SENT} bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );

    let partial = std::fs::read(&partial_path).expect("read partial");
    assert_eq!(
        partial[..],
        body[..],
        "the partial should be the exact prefix the upstream sent"
    );
}

/// The last bytes and the EOF arriving together: the mock writes the whole
/// truncated body and closes at once, so the body loop reads the bytes and
/// the EOF in one batch. Landing that batch depends on `pipe_A` being staged
/// for salvage *before* the accumulation, not after a successful one -- staged
/// after, the loop returns on the EOF without ever staging, and the `.partial`
/// comes up one batch short. The paced test above cannot pin this: its EOF
/// usually arrives in a batch of its own.
///
/// The body has to exceed the head read's body prefix, or nothing reaches the
/// body loop at all.
#[test]
fn truncated_burst_keeps_its_last_batch_in_the_partial() {
    const SENT: usize = 600_000;

    let body = resume_test_body(SENT);
    let spec = ResponseSpec::deb(&body)
        .announced_len(1_000_000)
        .header("ETag: \"resume-truncated-burst\"");
    let upstream = MockUpstream::serve(move |_, _| Reply::Truncate {
        spec: spec.clone(),
        send_bytes: SENT,
    });

    let server = TestServer::for_mock("");
    let url = deb_url(&upstream);

    // The upstream dies mid-body, so the client's outcome carries no
    // information; draining it is the sync point for the proxy giving up.
    match proxy_client(&server).get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }

    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial_path, SENT as u64, Duration::from_secs(10)),
        "the partial should hold all {SENT} bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );
    let partial = std::fs::read(&partial_path).expect("read partial");
    assert_eq!(
        partial[..],
        body[..],
        "the partial should be the exact prefix the upstream sent"
    );
}

/// The same guarantee when `min_download_rate` aborts the transfer.
///
/// The abort consumes the download barrier, so this is the exit where the
/// salvage must not touch it; and the client rate checker, which watches the
/// same byte stream, trips first, so the demotion flush runs on the way. Both
/// are reasons this path used to need its own care.
#[test]
fn rate_aborted_download_keeps_every_consumed_byte_in_the_partial() {
    // 50 KB announced, one byte per second: far below `min_download_rate`, so
    // the gate aborts once the rate window fills. `lead` puts the pause before
    // each byte, matching `rate_limit_upstream_too_slow`.
    let spec = ResponseSpec::deb(vec![0xAA; 20])
        .announced_len(50_000)
        .header("ETag: \"resume-rate-abort\"");
    let upstream = MockUpstream::serve(move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: 1,
        delay: Duration::from_secs(1),
        lead: true,
    });

    let server = TestServer::for_mock("min_download_rate = '100'\nrate_check_timeframe = 5");
    let url = deb_url(&upstream);

    // Draining the body blocks until the proxy aborts the transfer and hangs
    // up, which is the sync point; the client's own outcome carries no
    // information here.
    match proxy_client(&server).get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }

    // The mock stops once the proxy hangs up, but it may have flushed one more
    // byte into the closed socket that the proxy never consumed -- hence the
    // one-byte slack rather than an exact match.
    let sent = upstream.sent_bytes() as u64;
    let floor = sent.saturating_sub(1);
    assert!(
        floor > 1,
        "the upstream should have delivered more than the eagerly-written \
         first byte before the rate gate fired, sent {sent}"
    );

    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_until(Duration::from_secs(5), || {
            std::fs::metadata(&partial_path).is_ok_and(|m| m.len() >= floor)
        }),
        "the partial should hold the {floor}+ bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );
}

/// The reachable half of the same guarantee: an upstream that delivers a while
/// and then goes silent. No client I/O happens during the stall, so the client
/// rate checker never trips and the demotion flush above never runs; the
/// transfer dies in the rated park inside the batch loop instead. Every byte
/// it consumed still belongs in the `.partial`.
///
/// The body has to straddle a `CacheBatch::FLUSH_THRESHOLD` boundary for the
/// remainder to be deferred at all -- 1.9 MiB leaves ~0.9 MiB in `pipe_B`
/// after the eager first flush and the one threshold flush.
#[test]
fn stalled_download_keeps_every_consumed_byte_in_the_partial() {
    const SENT: usize = 1_900_000;

    let body = resume_test_body(SENT);
    // Announce more than is sent and never close: the proxy waits for the
    // rest of the body until `http_timeout` fires in the rated park.
    let spec = ResponseSpec::deb(&body)
        .announced_len(3_000_000)
        .header("ETag: \"resume-stalled\"");
    let upstream = MockUpstream::serve(move |_, _| Reply::Linger(spec.clone()));

    let server = TestServer::for_mock("http_timeout = 2");
    let url = deb_url(&upstream);

    // Draining the body blocks until the proxy gives up and hangs up.
    match proxy_client(&server).get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }

    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial_path, SENT as u64, Duration::from_secs(10)),
        "the partial should hold all {SENT} bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );
}

/// Losing the originator while it reads the existing partial must not cancel
/// fetching the missing suffix or force concurrent readers to refetch.
#[cfg(feature = "splice")]
#[test]
fn splice_resume_prefix_disconnect_keeps_download_and_joiner_alive() {
    use std::io::{Read as _, Write as _};
    const PREFIX: usize = 8 * 1024 * 1024;
    let body = resume_test_body(PREFIX + 1024 * 1024);
    let suffix = body[PREFIX..].to_vec();
    let total = body.len();
    let upstream = MockUpstream::serve(move |req, _| {
        assert_eq!(
            req.header("range"),
            Some(format!("bytes={PREFIX}-").as_str())
        );
        Reply::Paced {
            spec: ResponseSpec::new(206, &suffix)
                .header("Content-Type: application/vnd.debian.binary-package")
                .header(format!(
                    "Content-Range: bytes {PREFIX}-{}/{total}",
                    total - 1
                ))
                .header("ETag: \"resume-fixed\""),
            chunk: 64 * 1024,
            delay: Duration::from_millis(40),
            lead: true,
        }
    });
    let server = TestServer::for_mock("");
    seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..PREFIX],
        Some("\"resume-fixed\""),
    );
    let url = deb_url(&upstream);
    let mut originator = throttled_stream(server.port, Duration::from_secs(10));
    write!(originator, "GET {url} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut head = [0; 4096];
    let n = originator
        .read(&mut head)
        .expect("response head and partial prefix");
    assert!(head[..n].starts_with(b"HTTP/1.1 200"));
    assert!(
        upstream.sent_bytes() < total - PREFIX,
        "suffix must still be downloading"
    );
    socket2::SockRef::from(&originator)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(originator);

    assert_served(&server, &url, &body);
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "client reset must not force an upstream retry"
    );
}

/// A partial changed underneath the daemon while its download runs is outside
/// what the proxy promises to serve through: it must fail that download
/// cleanly, say why in the log, and keep working. Here the partial turns
/// unreadable once the resume is under way, so the read handle the download's
/// joiners would share cannot be opened.
#[cfg(feature = "splice")]
#[test]
fn a_partial_made_unreadable_mid_resume_fails_the_download_cleanly() {
    use std::os::unix::fs::PermissionsExt as _;

    const PREFIX: usize = 100_000;

    if nix::unistd::geteuid().is_root() {
        eprintln!("Skipping: root can read a mode-000 partial file");
        return;
    }
    let body = resume_test_body(PREFIX + 150_000);
    let total = body.len();
    let suffix = body[PREFIX..].to_vec();
    // The mock holds the response head until the test has made the partial
    // unreadable, so the prefix is delivered from an unreadable pathname.
    let head_gate = Gate::default();
    let mock_gate = head_gate.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        if req.header("range").is_some() {
            // A timeout answers anyway: the test's own assertions then
            // report what actually went wrong.
            mock_gate.wait();
        }
        Reply::Respond(
            ResponseSpec::new(206, &suffix)
                .header("Content-Type: application/vnd.debian.binary-package")
                .header(format!(
                    "Content-Range: bytes {PREFIX}-{}/{total}",
                    total - 1
                ))
                .header("ETag: \"resume-fixed\""),
        )
    });
    let server = TestServer::for_mock("");
    let partial = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..PREFIX],
        Some("\"resume-fixed\""),
    );
    let url = deb_url(&upstream);
    let client = proxy_client(&server);
    let request_url = url.clone();
    let handle = std::thread::spawn(move || {
        let response = client.get(&request_url).send()?;
        let status = response.status();
        Ok::<_, reqwest::Error>((status, response.bytes()?))
    });

    // The mock records a request before its responder runs, so the recorded
    // Range header means the proxy has opened the partial and the head is
    // now being held.
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || upstream
            .recorded_requests()
            .iter()
            .any(|request| request.header("range").is_some())),
        "proxy should have sent the resume Range request"
    );
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    head_gate.open();

    let (status, answer) = handle
        .join()
        .expect("client thread")
        .expect("the proxy answers the request");
    assert_eq!(
        status, 500,
        "nothing was sent yet, so the failure is the answer"
    );
    assert_eq!(&answer[..], b"Cache Access Failure");
    assert!(
        server.wait_for_log(
            "open download file for readers",
            Duration::from_secs(10) * timing_scale()
        ),
        "the log names the failed step"
    );

    // The daemon is unharmed and the partial is kept: once it is readable
    // again, the next request resumes from it and commits.
    std::fs::set_permissions(&partial, std::fs::Permissions::from_mode(0o640)).expect("restore");
    assert_served(&server, &url, &body);
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
}

/// A hard link made while the upstream answers the resume (a `cp -al`
/// backup) must not see the resumed bytes: the download fails before writing
/// and the next one discards the partial's own name, leaving the backup as
/// it was.
#[test]
fn a_partial_linked_during_the_resume_exchange_is_left_unchanged() {
    const PREFIX: usize = 100_000;

    let body = resume_test_body(PREFIX + 150_000);
    let total = body.len();
    let full = body.clone();
    let suffix = body[PREFIX..].to_vec();
    let head_gate = Gate::default();
    let mock_gate = head_gate.clone();
    let upstream = MockUpstream::serve(move |req, _| {
        let spec = if req.header("range").is_some() {
            mock_gate.wait();
            ResponseSpec::new(206, &suffix).header(format!(
                "Content-Range: bytes {PREFIX}-{}/{total}",
                total - 1
            ))
        } else {
            ResponseSpec::new(200, &full)
        };
        Reply::Respond(
            spec.header("Content-Type: application/vnd.debian.binary-package")
                .header("ETag: \"resume-fixed\""),
        )
    });
    let server = TestServer::for_mock("");
    let partial = seed_partial(
        &server,
        &upstream,
        "resume_1.0_amd64.deb",
        &body[..PREFIX],
        Some("\"resume-fixed\""),
    );
    let backup = server
        .cache_dir()
        .parent()
        .expect("cache dir has a parent")
        .join("backup.partial");
    let url = deb_url(&upstream);
    let client = proxy_client(&server);
    let request_url = url.clone();
    let handle = std::thread::spawn(move || {
        let response = client.get(&request_url).send()?;
        let status = response.status();
        Ok::<_, reqwest::Error>((status, response.bytes()?))
    });

    // The recorded Range header means the partial passed inspection and the
    // head is being held.
    assert!(
        wait_until(Duration::from_secs(10) * timing_scale(), || upstream
            .recorded_requests()
            .iter()
            .any(|request| request.header("range").is_some())),
        "proxy should have sent the resume Range request"
    );
    std::fs::hard_link(&partial, &backup).expect("link the partial");
    head_gate.open();

    let (status, answer) = handle
        .join()
        .expect("client thread")
        .expect("the proxy answers the request");
    assert_eq!(status, 500, "nothing was sent yet");
    assert_eq!(&answer[..], b"Cache Access Failure");
    server.expect_log(
        "validate resumed partial links",
        Duration::from_secs(10) * timing_scale(),
    );

    assert_served(&server, &url, &body);
    server.expect_log(
        "has 2 hard links instead of one",
        Duration::from_secs(10) * timing_scale(),
    );
    server.assert_cached(&upstream.cache_rel("debian/resume_1.0_amd64.deb"), &body);
    assert_eq!(
        std::fs::read(&backup).expect("read the backup"),
        &body[..PREFIX],
        "the backup keeps the prefix it linked"
    );
}
