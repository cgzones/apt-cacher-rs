//! Splice through a TLS mock upstream, trusting the mock CA via `SSL_CERT_FILE`.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// An untrusted certificate is permanent and skips retries, with either TLS
/// backend.
#[test]
fn permanent_tls_failure_reports_stop_without_retry_exhaustion() {
    let upstream = MockUpstream::tls_fixed(TlsOpts::default(), ResponseSpec::new(200, b"package"));
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Always'")
        .start();
    assert_served_status(&server, deb_url(&upstream), 502, "Upstream Error");
    let report = server.wait_for_log_line("Aborted downloading file", Duration::from_secs(5));
    assert!(
        report.contains("permanent failure; not retrying"),
        "{report}"
    );
    assert!(!report.contains("attempt cap reached"), "{report}");
    assert!(!report.contains("budget exhausted"), "{report}");
    assert!(
        report.contains(&format!("https://127.0.0.1:{}", upstream.port())),
        "{report}"
    );
    assert_eq!(upstream.connection_count(), 1);
}

/// rustls logs through the `log` crate. Its records reach the daemon's log
/// without the fields the `log` bridge attaches when the subscriber does not
/// unwrap them (`log.target`, `log.module_path`, `log.file`, `log.line`), and
/// the dashboard's `/logs`, the one layer printing targets, shows rustls's
/// own target instead of `log`.
#[cfg(feature = "tls_rustls")]
#[test]
fn bridged_dependency_log_records_carry_no_bridge_fields() {
    // An upstream answering the ClientHello with a warning alert
    // (no_renegotiation), then a fatal handshake_failure: rustls logs the
    // warning at WARN, the level the dashboard keeps.
    const ALERTS: [u8; 14] = [
        0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x64, 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28,
    ];
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("alerting upstream");
    let port = listener.local_addr().expect("local addr").port();
    let alerter = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("the daemon connects");
        let mut hello = [0; 4096];
        assert!(conn.read(&mut hello).expect("ClientHello") > 0);
        conn.write_all(&ALERTS).expect("send the alerts");
    });
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("https_upgrade_mode = 'Always'")
        .start();
    assert_served_status(
        &server,
        format!("http://127.0.0.1:{port}/debian/pool/main/h/hello/hello_1.0_amd64.deb"),
        502,
        "Upstream Error",
    );
    alerter.join().expect("alerting upstream");

    let line = server.wait_for_log_line("TLS alert warning received", Duration::from_secs(5));
    assert!(
        !line.contains("log."),
        "bridge fields on a rustls record: {line}"
    );
    let bridged: Vec<String> = server
        .log_snapshot()
        .into_iter()
        .filter(|line| line.contains("log.target="))
        .collect();
    assert!(bridged.is_empty(), "bridge fields on: {bridged:#?}");

    let logs = webif_body(&server, "/logs");
    assert!(
        logs.contains("rustls::common_state: TLS alert warning received"),
        "the dashboard should show rustls's own target: {logs}"
    );
    assert!(
        !logs.contains("log.target="),
        "bridge fields on /logs: {logs}"
    );
}

/// Regression: the splice path must fetch a redirect target over the scheme the
/// `Location` header specifies, not one re-derived from the target host. Here a
/// plain-HTTP mirror (listed in `http_only_mirrors`) 301-redirects to an
/// `https://` endpoint. The OLD code discarded the redirect's scheme and
/// re-derived HTTP for the target host (because it too is in `http_only_mirrors`),
/// connecting plaintext to the TLS mock and failing. With the fix the redirect's
/// `https` scheme wins unconditionally, so the target is reached over TLS.
#[test]
fn splice_redirect_honors_https_location_scheme() {
    let body = b"body served over TLS after an http->https redirect";

    // Redirect TARGET: a TLS mock serving 200 with the body.
    let tls = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(200, body)
            .header("Content-Type: application/octet-stream")
            .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}")),
    );
    let tls_port = tls.port();

    // Initial mirror: plain HTTP, always 301 -> the https:// target.
    let location = format!("https://127.0.0.1:{tls_port}/debian/dists/bookworm/Release");
    let mirror = MockUpstream::fixed(
        ResponseSpec::new(301, Vec::new()).header(format!("Location: {location}")),
    );

    // `http_only_mirrors = ['127.0.0.1']` is the crux: the OLD code would
    // re-derive plaintext for the redirect target and fail against the TLS mock.
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config("http_only_mirrors = ['127.0.0.1']\nhttps_upgrade_mode = 'Never'")
        .trust_ca(tls.ca_pem())
        .start();

    let client = splice_tls_proxy_client(&server);
    let url = mirror.url("/debian/dists/bookworm/Release");
    let resp = client.get(&url).send().expect("request failed");

    assert_eq!(
        resp.status(),
        200,
        "proxy should serve 200 from the https redirect target"
    );
    assert_eq!(
        resp.bytes().expect("body").as_ref(),
        body.as_slice(),
        "should serve the TLS target's body"
    );

    assert_eq!(
        mirror.connection_count(),
        1,
        "should have contacted the redirecting mirror exactly once"
    );
    assert_eq!(
        tls.connection_count(),
        1,
        "should have reached the redirect target over TLS exactly once"
    );
}

/// One listener accepts both HTTP and TLS: the scheme is the only change.
#[test]
fn splice_follows_same_port_scheme_change_but_rejects_same_scheme_loop() {
    for scheme_change in [true, false] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        let path = "/debian/pool/main/p/package/package_1_amd64.deb";
        let scheme = if scheme_change { "https" } else { "http" };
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
            .config("https_upgrade_mode = 'Never'\nhttp_only_mirrors = ['127.0.0.1']")
            .trust_ca(upstream.ca_pem())
            .start();
        let response = server.get(upstream.url(path));
        if scheme_change {
            assert_eq!(response.status(), 200);
            assert_eq!(response.bytes().expect("body").as_ref(), b"package");
            server.wait_for_cached(&upstream.cache_rel("debian/package_1_amd64.deb"), 7);
            assert_eq!(upstream.connection_count(), 2);
        } else {
            assert_eq!(response.status(), 302);
            assert_eq!(upstream.connection_count(), 1);
        }
    }
}

/// The converse: an `http://` redirect target is not dialled in plaintext
/// just because the `Location` says so. Its scheme is decided like any other
/// upstream's, so under `https_upgrade_mode = 'Always'` it is upgraded to
/// TLS, as the hyper backend does. Here both mirrors are TLS-only: a
/// plaintext dial of the target fails the handshake and never records a
/// request.
#[test]
fn splice_redirect_to_http_location_honors_https_upgrade() {
    let body = b"body served over TLS after an https->http redirect";

    let target = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(200, body)
            .header("Content-Type: application/octet-stream")
            .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}")),
    );
    let location = format!(
        "http://127.0.0.1:{}/debian/dists/bookworm/Release",
        target.port()
    );
    let mirror = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(301, Vec::new()).header(format!("Location: {location}")),
    );

    let ca_bundle = format!("{}{}", mirror.ca_pem(), target.ca_pem());
    let server = tls_trusting_server(&ca_bundle);

    let client = splice_tls_proxy_client(&server);
    let resp = client
        .get(mirror.url("/debian/dists/bookworm/Release"))
        .send()
        .expect("request failed");
    assert_eq!(resp.status(), 200, "the upgraded redirect target serves");
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());

    assert_eq!(
        target.recorded_paths(),
        ["/debian/dists/bookworm/Release"],
        "the redirect target must be reached over TLS"
    );
}

// ---------------------------------------------------------------------------
// Splice path with TLS upstream (`splice_proxy_body_tls`)
//
// A TLS upstream is read in userspace and fanned out with tee+splice by
// `splice_proxy_body_tls()`. Both TLS backends run these:
//
//     cargo nextest run --no-default-features --features tls_rustls,sendfile,splice
//     cargo nextest run --no-default-features --features tls_hyper,sendfile,splice
//
// The bodies are sized at ≥2 MiB so the upstream HTTP body cannot all sit in
// the proxy's 8 KiB header read-ahead buffer; the read loop in
// `splice_proxy_body_tls` therefore actually iterates rather than the entire
// body being short-circuited via the body-prefix path.
//
// Note on coverage: tarpaulin's LLVM source-based coverage does not always
// attribute hits inside heavy `async fn` state machines back to the original
// source lines (verified for `splice_proxy_body_tls` via in-source `eprintln!`
// in a debugging session); these tests still exercise the function and are
// retained for behavioural correctness.
// ---------------------------------------------------------------------------

#[test]
fn splice_tls_downloads_and_caches_deb() {
    // Body larger than the proxy's read-ahead buffer so the body cannot all
    // fit in the header prefix — forces the splice/userspace-TLS read loop.
    let body = resume_test_body(2 * 1024 * 1024);
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");

    let client = splice_tls_proxy_client(&server);
    let url = upstream.url("/debian/pool/main/t/tls/tls_1.0_amd64.deb");

    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());

    assert_eq!(upstream.connection_count(), 1);

    server.assert_cached(&upstream.cache_rel("debian/tls_1.0_amd64.deb"), &body);
}

#[test]
fn splice_tls_serves_volatile_packages_gz() {
    // A volatile index over HTTPS — exercises the same TLS read loop with a
    // .gz response, tipping the proxy through the volatile cache pathway.
    // The 1.5 MB size far exceeds the 8 KiB header read-ahead buffer, so the
    // body cannot be consumed as a pure header-prefix read.
    let body: Vec<u8> = (0u8..=200).cycle().take(1_500_000).collect();
    let (server, upstream) = splice_tls_setup(&body, "application/x-gzip");

    let client = splice_tls_proxy_client(&server);
    let url = upstream.url("/debian/dists/sid/main/binary-amd64/Packages.gz");

    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());

    server.assert_cached(
        &upstream.cache_rel("debian/dists/sid_main_binary-amd64_Packages.gz"),
        &body,
    );
}

#[test]
fn splice_tls_serves_range_request() {
    // A Range request whose start/end fall inside chunked TLS records puts
    // the splice loop through the boundary-chunk arm: read into userspace,
    // pwrite the full chunk to the cache, then send only the range slice to
    // the client. The body is sized well above the proxy's read buffer so
    // splice_count > 0 and `splice_proxy_body_tls` actually runs.
    let body = resume_test_body(2 * 1024 * 1024);
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");

    let client = splice_tls_proxy_client(&server);
    let url = upstream.url("/debian/pool/main/r/rng/rng_1.0_amd64.deb");

    // Pick offsets that fall mid-chunk: the prefix arm fills with the
    // earliest bytes and the splice loop then has to copy chunks where
    // start_offset and end_offset both straddle a chunk boundary.
    let start = 50_000_u64;
    let end = 1_500_000_u64;
    let resp = client
        .get(&url)
        .header("Range", format!("bytes={start}-{end}"))
        .send()
        .expect("range request failed");
    assert_eq!(resp.status(), 206);
    let received = resp.bytes().expect("body");
    let usize_start = usize::try_from(start).expect("fits");
    let usize_end = usize::try_from(end).expect("fits");
    assert_eq!(
        received.as_ref(),
        &body[usize_start..=usize_end],
        "range body mismatch"
    );

    // The full file must end up on disk despite the partial response.
    server.assert_cached(&upstream.cache_rel("debian/rng_1.0_amd64.deb"), &body);
}

#[test]
fn splice_tls_concurrent_clients_share_download() {
    // Multiple concurrent clients hitting the same in-flight HTTPS download
    // must all receive the full body while the upstream is contacted exactly
    // once (the second client joins, exercising the active-download barrier
    // alongside the TLS read loop). 2 MB body forces splice_count > 0.
    let body = resume_test_body(2 * 1024 * 1024);
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");

    let url = upstream.url("/debian/pool/main/c/conc/conc_1.0_amd64.deb");
    for (status, received) in concurrent_get_with_timeout(&server, &url, 4, Duration::from_mins(1))
    {
        assert_eq!(status, 200);
        assert_eq!(received, body, "all clients must see the same bytes");
    }

    assert_eq!(upstream.connection_count(), 1, "upstream must be hit once");
}

#[test]
fn splice_tls_handles_client_disconnect() {
    // Exercise the cache-only branch: the client drops mid-stream while the
    // upstream is still pumping bytes through the TLS read loop. The proxy
    // must continue writing to cache and finish the file on disk. 4 MB body
    // ensures the splice loop iterates for several chunks before the client
    // disconnect is observed.
    let body = resume_test_body(4 * 1024 * 1024);
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");
    let upstream_port = upstream.port();
    let url = upstream.url("/debian/pool/main/d/disc/disc_1.0_amd64.deb");

    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{}", server.port)
        .parse()
        .expect("proxy addr");
    let mut sock = TcpStream::connect(proxy_addr).expect("connect proxy");
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    sock.write_all(
        format!(
            "GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\
             Connection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("send request");
    let mut buf = [0u8; 4096];
    let _read: usize = sock.read(&mut buf).unwrap_or(0);
    drop(sock); // disconnect mid-body

    // Wait for the proxy's spawned download task to finish caching.
    server.assert_cached(&upstream.cache_rel("debian/disc_1.0_amd64.deb"), &body);
}

#[test]
fn splice_tls_serves_from_cache_on_repeat() {
    // First request goes through the TLS upstream path; the second is served
    // from the cache via sendfile, with no further upstream hit.
    let body = resume_test_body(2 * 1024 * 1024);
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");

    let client = splice_tls_proxy_client(&server);
    let url = upstream.url("/debian/pool/main/r/repeat/repeat_1.0_amd64.deb");

    let resp = client.get(&url).send().expect("first request");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());
    let first_count = upstream.connection_count();

    server.wait_for_cached(
        &upstream.cache_rel("debian/repeat_1.0_amd64.deb"),
        body.len(),
    );

    let resp = client.get(&url).send().expect("second request");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());
    let second_count = upstream.connection_count();

    assert_eq!(
        first_count, second_count,
        "second request must come from cache"
    );
}

#[test]
fn splice_https_upgrade_succeeded_moves_counters() {
    use crate::splice_proxy::https_upgrade_stats_cell;

    // Always mode against a TLS upstream the proxy trusts (via SSL_CERT_FILE):
    // splice's upgrade connects over HTTPS, so the ATTEMPTED == SUCCEEDED +
    // REVERTED + FAILED identity resolves to SUCCEEDED. Guards the splice side
    // of the identity, which the Never-mode retry tests leave inert.
    let body = b"upgraded deb content".to_vec();
    let (server, upstream) = splice_tls_setup(&body, "application/vnd.debian.binary-package");

    let url = upstream.url("/debian/pool/main/t/tls/tls_1.0_amd64.deb");
    let resp = splice_tls_proxy_client(&server)
        .get(&url)
        .send()
        .expect("proxied request");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("body").as_ref(), body.as_slice());

    let stats = dashboard(&server);
    assert_eq!(
        https_upgrade_stats_cell(&stats),
        "1 / 1 / 0 / 0, 0",
        "attempted=1 succeeded=1 reverted=0 failed=0, scheme-cache-removed=0"
    );
}

// ---------------------------------------------------------------------------
// Ported from the former kTLS suite: behaviours that belong to any TLS
// upstream, now exercised deterministically on the userspace-TLS loop.
// ---------------------------------------------------------------------------

/// A TLS 1.2-only upstream is negotiated and served like any other.
#[test]
fn splice_tls_serves_tls12_only_upstream() {
    let body = resume_test_body(0x10000);
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            versions: &[&rustls::version::TLS12],
            ..TlsOpts::default()
        },
        ResponseSpec::deb(&body),
    );
    let server = tls_trusting_server(upstream.ca_pem());

    let url = upstream.url("/debian/pool/main/t/tls-v12/tls-v12_1.0_amd64.deb");
    assert_served(&server, &url, &body);
    assert_eq!(upstream.connection_count(), 1);
    wait_for_transfers(&server, 1);
}

/// A TLS 1.3-only upstream (post-handshake `NewSessionTicket`s interleaved
/// with the response) is negotiated and served like any other.
#[test]
fn splice_tls_serves_tls13_only_upstream() {
    let body = resume_test_body(0x10000);
    let upstream = MockUpstream::tls_fixed(
        TlsOpts {
            versions: &[&rustls::version::TLS13],
            ..TlsOpts::default()
        },
        ResponseSpec::deb(&body),
    );
    let server = tls_trusting_server(upstream.ca_pem());

    let url = upstream.url("/debian/pool/main/t/tls-v13/tls-v13_1.0_amd64.deb");
    assert_served(&server, &url, &body);
    assert_eq!(upstream.connection_count(), 1);
    wait_for_transfers(&server, 1);
}

/// Bodies around the TLS record size and the head-read buffer: one byte, a
/// page, exactly one record, one record plus a byte, and several records.
/// Every completion line carries the upstream and client rate segments.
#[test]
fn splice_tls_serves_various_body_sizes() {
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        ("tls-1b", vec![0x42u8; 1]),
        ("tls-4k", resume_test_body(4096)),
        ("tls-recbnd", resume_test_body(0x4000)),
        ("tls-recplus", resume_test_body(0x4001)),
        ("tls-64k", resume_test_body(64 * 1024)),
    ];
    let upstream = MockUpstream::tls(TlsOpts::default(), deb_by_name_reply(bodies.clone()));
    let server = tls_trusting_server(upstream.ca_pem());

    for (name, body) in &bodies {
        let url = upstream.url(&format!("/debian/pool/main/t/{name}/{name}_1.0_amd64.deb"));
        assert_served(&server, &url, body);
    }
    assert_eq!(upstream.connection_count(), bodies.len());

    let logs = wait_for_transfers(&server, bodies.len());
    let completions: Vec<&String> = logs
        .iter()
        .filter(|line| line.contains("via splice (TLS"))
        .collect();
    assert_eq!(
        completions.len(),
        bodies.len(),
        "one splice completion per file:\n{}",
        logs.join("\n")
    );
    for line in completions {
        assert!(
            line.contains("upstream ") && line.contains("client ") && line.contains(" at "),
            "completion line lacks a rate segment: {line}"
        );
    }
}

/// A non-200 upstream status over TLS is relayed to the client, not turned
/// into a proxy error, and costs exactly one upstream request.
#[test]
fn splice_tls_relays_upstream_404() {
    let error_body = b"<html>404 Not Found</html>";
    let upstream = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(404, error_body).header("Content-Type: text/html"),
    );
    let server = tls_trusting_server(upstream.ca_pem());

    let url = upstream.url("/debian/pool/main/n/nonexist/nonexist_1.0_amd64.deb");
    assert_served_status(&server, &url, 404, error_body);
    assert_eq!(upstream.connection_count(), 1);
}

/// A 301 without a `Location` the proxy could follow is relayed as-is.
#[test]
fn splice_tls_relays_upstream_301_without_location() {
    let redirect_body = b"Moved Permanently";
    let upstream = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(301, redirect_body).header("Content-Type: text/plain"),
    );
    let server = tls_trusting_server(upstream.ca_pem());

    let resp = server.get(upstream.url("/debian/pool/main/r/redir/redir_1.0_amd64.deb"));
    assert_eq!(resp.status(), 301);
    assert!(
        resp.headers().get("location").is_none(),
        "no Location may be invented for the relayed 301"
    );
    assert_eq!(
        resp.bytes().expect("body").as_ref(),
        redirect_body,
        "the upstream's 301 body is relayed unchanged"
    );
    assert_eq!(upstream.connection_count(), 1);
}

/// The parallel-download nudge hands a TLS upstream to the detached
/// download, which finishes the userspace-TLS loop client-less and commits.
#[test]
fn splice_tls_parallel_hack_nudge_completes_detached() {
    let body = resume_test_body(0x10000);
    let upstream = MockUpstream::tls_fixed(TlsOpts::default(), ResponseSpec::deb(&body));
    let server = tls_trusting_server_with_config(
        upstream.ca_pem(),
        "experimental_parallel_hack_enabled = true\n\
         experimental_parallel_hack_retryafter = 1\n\
         experimental_parallel_hack_minsize = '1Ki'\n\
         experimental_parallel_hack_maxparallel = 4\n",
    );

    let url = upstream.url("/debian/pool/main/t/tls-nudge/tls-nudge_1.0_amd64.deb");
    let nudge = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[&format!("GET {url} HTTP/1.1")]),
        ReadMode::Drain,
    ));
    assert_eq!(nudge.status, 429, "the request must be nudged");
    assert_eq!(nudge.body, b"Download in progress");

    server.assert_cached(&upstream.cache_rel("debian/tls-nudge_1.0_amd64.deb"), &body);

    let logs = wait_for_transfers(&server, 1);
    assert!(
        logs.iter()
            .any(|line| line.contains("Finished download of file")
                && line.contains("via splice (TLS")),
        "the detached download must complete on the TLS splice loop:\n{}",
        logs.join("\n")
    );
}

/// A truncated download over userspace TLS must keep every byte it consumed
/// in the `.partial`, including the batch the EOF arrived in.
///
/// The TLS body loop accumulates a batch in its read buffer before writing
/// it, and reports a read error the moment it sees one; the batch in hand
/// reaches the cache file at the loop's single exit instead. The mock writes
/// the truncated body and closes at once, so the last bytes and the EOF are
/// read together. Without the exit salvage the `.partial` ends one batch
/// short.
#[test]
fn splice_tls_truncated_download_keeps_every_consumed_byte_in_the_partial() {
    const SENT: usize = 600_000;

    let body = resume_test_body(SENT);
    let spec = ResponseSpec::deb(&body)
        .announced_len(1_000_000)
        .header("ETag: \"tls-truncated\"");
    let upstream = MockUpstream::tls(TlsOpts::default(), move |_, _| Reply::Truncate {
        spec: spec.clone(),
        send_bytes: SENT,
    });
    let server = tls_trusting_server(upstream.ca_pem());
    let url = deb_url(&upstream);

    // The upstream dies mid-body, so the client's outcome carries no
    // information; draining it is the sync point for the proxy giving up.
    match splice_tls_proxy_client(&server).get(&url).send() {
        Ok(resp) => drop(resp.bytes()),
        Err(_transport_error) => {}
    }

    let partial_path = test_partial_path(server.cache_dir(), &upstream, "resume_1.0_amd64.deb");
    assert!(
        wait_for_file_len(&partial_path, SENT as u64, Duration::from_secs(10)),
        "the partial should hold all {SENT} bytes the upstream delivered, found {:?}",
        std::fs::metadata(&partial_path).map(|m| m.len())
    );
    assert_eq!(
        std::fs::read(&partial_path).expect("read partial")[..],
        body[..],
        "the partial should be the exact prefix the upstream sent"
    );
}

/// The demote branch on the userspace-TLS body loop: `splice_proxy_body_tls`
/// hands a slow client to a file-serve task while the upstream stays healthy.
///
/// The recipe is `splice_passthrough::splice_slow_client_is_demoted_to_file_serve`,
/// whose doc explains why only a tail `Range` makes demotion fire: every
/// byte before `skip` goes to the cache alone, so the upstream rate checker
/// fills with the healthy fetch rate while the client checker records
/// nothing, and the first client write then back-fills that silence with
/// zeros and trips `DemoteRequested` on its own. The TLS loop reads the
/// body in userspace and delivers the range slice from its buffer, so the
/// adjudication has to run on that loop, not the zero-copy one.
#[test]
fn splice_tls_slow_client_is_demoted_to_file_serve() {
    use crate::splice_passthrough::DEMOTE_NEEDLE;

    const SKIP: usize = 6 * 1024 * 1024;
    let body = resume_test_body(8 * 1024 * 1024);
    // ~2.6 MB/s: the 6 MiB skip takes ~2.5 s, more than the two seconds the
    // client's rate window needs to fill with back-filled zeros.
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::tls(TlsOpts::default(), move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: 64 * 1024,
        delay: Duration::from_millis(25),
        lead: false,
    });
    let server = tls_trusting_server_with_config(
        upstream.ca_pem(),
        "min_download_rate = '700000'\nrate_check_timeframe = 2\nhttp_timeout = 60",
    );

    let url = upstream.url("/debian/pool/main/t/tls-demote/tls-demote_1.0_amd64.deb");
    let resp = splice_tls_proxy_client(&server)
        .get(&url)
        .header("Range", format!("bytes={SKIP}-"))
        .send()
        .expect("proxy request failed");
    assert_eq!(resp.status(), 206, "expected 206 Partial Content");
    assert_eq!(
        header_of(&resp, "content-range"),
        format!("bytes {SKIP}-{}/{}", body.len() - 1, body.len()),
    );
    let received = resp.bytes().expect("failed to read body").to_vec();
    assert_eq!(
        received.len(),
        body.len() - SKIP,
        "the demoted client must receive the whole requested range"
    );
    assert_eq!(received, body[SKIP..], "demoted-client range content");

    // the client must have been demoted to file-serve, not abandoned or aborted
    server.expect_log(DEMOTE_NEEDLE, Duration::from_secs(5) * timing_scale());
    assert_eq!(
        upstream.connection_count(),
        1,
        "demotion must not cause a refetch"
    );

    server.assert_cached(
        &upstream.cache_rel("debian/tls-demote_1.0_amd64.deb"),
        &body,
    );

    let logs = wait_for_transfers(&server, 1);
    assert!(
        logs.iter().any(|line| line.contains("via splice (TLS")),
        "the completion line must come from the TLS loop:\n{}",
        logs.join("\n")
    );
    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Clients Demoted (splice \u{2192} file-serve)"),
        "1",
        "the demote must be counted exactly once"
    );
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (client)"),
        "0",
        "a successful handoff to file-serve does not cancel the client delivery"
    );
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (upstream)"),
        "0"
    );
}

// ---------------------------------------------------------------------------
// Upstream connection pool over TLS
// ---------------------------------------------------------------------------

/// A keep-alive TLS upstream is asked for the second file over the session
/// the first one came on: no second handshake.
#[test]
fn splice_tls_reuses_pooled_connection() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::tls(TlsOpts::default(), move |_, _| Reply::Linger(spec.clone()));
    let server = tls_trusting_server(upstream.ca_pem());
    let client = splice_tls_proxy_client(&server);

    for name in ["one", "two"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/p/pool{name}/pool{name}_1.0_amd64.deb"
        ));
        let resp = client.get(&url).send().expect("request failed");
        assert_eq!(resp.status(), 200);
        assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/pool{name}_1.0_amd64.deb")),
            body.len(),
        );
    }

    assert_eq!(
        upstream.connection_count(),
        1,
        "the second download must ride on the pooled TLS session"
    );
    assert_eq!(upstream.recorded_paths().len(), 2);
    // the second completion line should carry the reused marker
    server.expect_log("(TLS, reused)", Duration::from_secs(5));
}

/// A TLS upstream that closes with `close_notify` after every response: the
/// liveness probe must see the close -- whether the alert is still on the
/// socket or was already read ahead into the TLS session -- and dial fresh
/// without spending a request on the dead session.
#[test]
fn splice_tls_pooled_connection_closed_by_peer_is_detected() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::deb(&body).header("Connection: keep-alive"),
    );
    let server = tls_trusting_server(upstream.ca_pem());
    let client = splice_tls_proxy_client(&server);

    for name in ["one", "two"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/d/dead{name}/dead{name}_1.0_amd64.deb"
        ));
        let resp = client.get(&url).send().expect("request failed");
        assert_eq!(resp.status(), 200);
        assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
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
        "a close_notify must not be reported as unexpected data:\n{}",
        logs.join("\n")
    );
    assert!(
        !logs
            .iter()
            .any(|l| l.contains("pooled connection") && l.contains("failed")),
        "no request may be spent on the dead session:\n{}",
        logs.join("\n")
    );
}

/// A pooled TLS session that breaks after the request went out (a corrupted
/// record, a fatal alert) is the socket's fault, not the upstream's answer:
/// the request is retried once over a fresh connection instead of failing
/// with a 502.
#[test]
fn splice_tls_pooled_session_failing_in_transit_is_retried_fresh() {
    let body = resume_test_body(4096);
    let spec = ResponseSpec::deb(&body);
    let garbled = std::sync::atomic::AtomicBool::new(false);
    let upstream = MockUpstream::tls(TlsOpts::default(), move |req, _| {
        if req.path().contains("second")
            && !garbled.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            // Plaintext junk beneath the TLS session: the proxy's rustls
            // session fails to decode the record.
            Reply::Garble(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())
        } else {
            Reply::Linger(spec.clone())
        }
    });
    let server = tls_trusting_server(upstream.ca_pem());
    let client = splice_tls_proxy_client(&server);

    for name in ["first", "second"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/p/pool{name}/pool{name}_1.0_amd64.deb"
        ));
        let resp = client.get(&url).send().expect("request failed");
        assert_eq!(
            resp.status(),
            200,
            "{name}: the broken session must be retried fresh"
        );
        assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/pool{name}_1.0_amd64.deb")),
            body.len(),
        );
    }

    assert_eq!(
        upstream.connection_count(),
        2,
        "the pooled session and the fresh one after it broke"
    );
    assert_eq!(
        upstream.recorded_paths().len(),
        3,
        "the second file is asked twice: on the broken session and on the fresh one"
    );
}

/// Bytes beyond Content-Length can already be decrypted inside TLS while
/// the socket is empty. Discard that session before issuing another GET.
#[test]
fn splice_tls_buffered_junk_does_not_break_next_download() {
    let body = resume_test_body(64 * 1024 + 1);
    let mut trailing = body.clone();
    trailing.extend_from_slice(b"garbage\r\n\r\n");
    let first = ResponseSpec::deb(&trailing).announced_len(body.len());
    let clean = ResponseSpec::deb(&body);
    let upstream = MockUpstream::tls(TlsOpts::default(), move |req, _| {
        Reply::Linger(if req.path().contains("first") {
            first.clone()
        } else {
            clean.clone()
        })
    });
    let server = tls_trusting_server(upstream.ca_pem());
    let client = splice_tls_proxy_client(&server);
    for name in ["first", "second"] {
        let url = upstream.url(&format!(
            "/debian/pool/main/r/review/review{name}_1.0_amd64.deb"
        ));
        let resp = client.get(&url).send().expect("request");
        assert_eq!(
            resp.status(),
            200,
            "{name}: {}",
            server.log_snapshot().join("\n")
        );
        assert_eq!(&resp.bytes().expect("body")[..], &body[..]);
        server.wait_for_cached(
            &upstream.cache_rel(&format!("debian/review{name}_1.0_amd64.deb")),
            body.len(),
        );
    }
    assert_eq!(upstream.connection_count(), 2);
    assert_eq!(
        upstream.recorded_paths().len(),
        2,
        "do not send a GET on the poisoned session"
    );
}

/// A `.deb` streamed over TLS in pieces with stalls spans several cache
/// batches of the userspace-TLS loop, some landed early by the batch-age
/// flush, and its streamed digest -- updated in each batch's write job --
/// must still match the `Packages` entry: a batch-bookkeeping slip would
/// surface here as a checksum mismatch and a rejected download.
#[test]
fn splice_tls_multi_batch_deb_verifies_against_packages() {
    let body = resume_test_body(3 * 1024 * 1024 + 12_345);
    let deb_path = "/debian/pool/main/t/tlsverify/tlsverify_1.0_amd64.deb";
    let packages_path = "/debian/dists/sid/main/binary-amd64/Packages";
    let packages = format!(
        "Package: tlsverify\nFilename: pool/main/t/tlsverify/tlsverify_1.0_amd64.deb\nSHA256: {}\n",
        sha256_hex(&body)
    );
    let deb_spec = ResponseSpec::deb(&body);
    let packages_spec = ResponseSpec::new(200, packages.as_bytes());
    let upstream = MockUpstream::tls(TlsOpts::default(), move |req, _| {
        if req.path().ends_with("/Packages") {
            Reply::Respond(packages_spec.clone())
        } else {
            // Pauses past the 200 ms batch age: each lands the aging batch
            // mid-buffer, and the next piece continues behind it, so batches
            // also land from a non-zero cursor.
            Reply::Paced {
                spec: deb_spec.clone(),
                chunk: 256 * 1024,
                delay: Duration::from_millis(250),
                lead: false,
            }
        }
    });
    let server = tls_trusting_server_with_config(upstream.ca_pem(), "http_timeout = 60");
    let client = splice_tls_proxy_client(&server);

    let resp = client
        .get(upstream.url(packages_path))
        .send()
        .expect("packages request");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.bytes().expect("packages body").as_ref(),
        packages.as_bytes()
    );
    server.expect_log("Index ingestion completed", Duration::from_secs(15));

    let resp = client
        .get(upstream.url(deb_path))
        .send()
        .expect("deb request");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.bytes().expect("deb body").as_ref(), body.as_slice());
    server.assert_cached(&upstream.cache_rel("debian/tlsverify_1.0_amd64.deb"), &body);
    assert!(
        !server.log_has("Checksum mismatch"),
        "the streamed digest must match:\n{}",
        server.log_snapshot().join("\n")
    );
    // The commit re-hashes the file when the streamed digest covered the
    // wrong byte count, which would hide a batch-accounting bug behind a
    // passing verification: the streamed digest itself must be the one used.
    assert!(
        !server.log_has("re-reading the file instead of trusting the digest"),
        "the streamed digest must cover exactly the file:\n{}",
        server.log_snapshot().join("\n")
    );
    assert_eq!(
        metric_cell(&dashboard(&server), "Verified"),
        "1",
        "the deb was verified against the Packages digest"
    );
}

/// Both resumes receive the same valid suffix over TLS. Only the bytes
/// already on disk differ, so commit must check the whole file.
#[test]
fn splice_tls_resume_verifies_the_stored_prefix_and_the_suffix() {
    const OFFSET: usize = 10_000;
    let body = resume_test_body(128 * 1024);
    let hex = sha256_hex(&body);
    let path = format!("/debian/dists/sid/main/binary-amd64/by-hash/SHA256/{hex}");
    let suffix = ResponseSpec::ranged(&body, Some(OFFSET)).header("ETag: \"resume\"");

    for corrupt in [false, true] {
        let upstream = MockUpstream::tls_fixed(TlsOpts::default(), suffix.clone());
        let server = tls_trusting_server(upstream.ca_pem());
        let mut prefix = body[..OFFSET].to_vec();
        if corrupt {
            prefix[0] ^= 1;
        }
        let partial = seed_partial(&server, &upstream, &hex, &prefix, Some("\"resume\""));
        let cached = upstream.cache_rel(&format!("debian/dists/by-hash/{hex}"));

        let response = server.get(upstream.url(&path));
        assert_eq!(response.status(), 200);
        let delivered = response.bytes().expect("drain resumed response");
        let requests = upstream.recorded_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(parse_range_start(&requests[0]), Some(OFFSET));
        assert_eq!(requests[0].header("if-range"), Some("\"resume\""));

        if corrupt {
            server.expect_log("Checksum mismatch", Duration::from_secs(5));
            // The mismatch is published before the partial is unlinked.
            server.expect_log("Throttling downloads of", Duration::from_secs(5));
            assert!(!server.cache_dir().join(&cached).exists());
        } else {
            assert_eq!(delivered.as_ref(), body.as_slice());
            server.expect_log("via splice (TLS", Duration::from_secs(5));
            server.assert_cached(&cached, &body);
            assert_eq!(metric_cell(&dashboard(&server), "Verified"), "1");
        }
        assert!(!partial.exists());
        assert!(!server.log_has("re-reading the file instead of trusting the digest"));
    }
}

/// While a TLS upstream stalls, a cache batch older than the batch age bound
/// is landed during the park, so a client joining the download reads a
/// partial that is current to within that bound instead of one that grows
/// only once the download ends. The partial is observed holding more than
/// one stalled piece while the download is still running; without the
/// in-park flush it would stay at the first piece until the final one.
#[test]
fn splice_tls_stalled_upstream_lands_the_aging_batch() {
    const PIECE: usize = 64 * 1024;
    const PIECES: usize = 4;
    let body = resume_test_body(PIECES * PIECE);
    let spec = ResponseSpec::deb(&body);
    let upstream = MockUpstream::tls(TlsOpts::default(), move |_, _| Reply::Paced {
        spec: spec.clone(),
        chunk: PIECE,
        delay: Duration::from_millis(1500),
        lead: false,
    });
    let server = tls_trusting_server_with_config(upstream.ca_pem(), "http_timeout = 60");
    let client = splice_tls_proxy_client(&server);
    let url = upstream.url("/debian/pool/main/t/tlsstall/tlsstall_1.0_amd64.deb");

    let fetch = std::thread::spawn(move || {
        let resp = client.get(url).send().expect("deb request");
        assert_eq!(resp.status(), 200);
        resp.bytes().expect("deb body").to_vec()
    });

    // Largest partial seen at or above two pieces; the pieces arrive 1.5 s
    // apart, so without the in-park flush the partial holds one piece until
    // the download ends and is renamed away.
    let cache_dir = server.cache_dir();
    let mut seen = 0;
    let grew = wait_until(Duration::from_secs(20) * timing_scale(), || {
        seen = find_partial_files(&cache_dir)
            .iter()
            .filter_map(|path| std::fs::metadata(path).ok())
            .map(|meta| meta.len())
            .max()
            .unwrap_or(0);
        seen >= 2 * PIECE as u64
    });
    assert!(
        grew,
        "the partial never held two stalled pieces mid-download (last seen {seen} bytes)"
    );
    assert!(
        seen < body.len() as u64,
        "the partial grew while the upstream stalled, not only at the end ({seen} bytes)"
    );

    assert_eq!(fetch.join().expect("fetch thread"), body);
    server.assert_cached(&upstream.cache_rel("debian/tlsstall_1.0_amd64.deb"), &body);
}
