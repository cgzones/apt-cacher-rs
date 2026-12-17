//! The splice backend's passthrough (simple proxy), chunked / close-delimited bodies, slow readers and slow-client demotion.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::mock_upstream::*;
use crate::testbed::*;

/// Read the response head off `stream`, assert a 200, and return the body
/// bytes that arrived in the same read.
fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).expect("read response head");
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 200"),
        "expected 200, got: {:?}",
        String::from_utf8_lossy(&buf[..n.min(80)])
    );
    let head_end = buf[..n]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head terminator")
        + 4;
    buf[head_end..n].to_vec()
}

/// Drain `expected` body bytes at ~2 KiB/s, continuing from the prefix that
/// came with the head. Each read is capped at the bytes still wanted so a
/// keep-alive connection's next response cannot be pulled into this body.
fn read_slowly(stream: &mut TcpStream, mut received: Vec<u8>, expected: usize) -> Vec<u8> {
    while received.len() < expected {
        let mut buf = [0u8; 1024];
        let want = (expected - received.len()).min(buf.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                panic!("slow client timed out after {} bytes", received.len());
            }
            Err(err) => panic!("slow client read error: {err}"),
        }
        // Break *before* the pace sleep: a caller timing this call would
        // otherwise be charged 500 ms for the read that completed the body.
        if received.len() >= expected {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    received
}

/// Read one `Content-Length`-framed response off `stream` and return its raw
/// bytes, leaving the connection open for a follow-up request.
fn read_framed_response(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let mut total = 0;
    loop {
        let n = stream.read(&mut buf[total..]).expect("read response");
        if n == 0 {
            break;
        }
        total += n;
        let Some(head_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = std::str::from_utf8(&buf[..head_end]).unwrap_or("");
        if let Some(line) = head
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        {
            let len: usize = line
                .split(':')
                .nth(1)
                .expect("Content-Length value")
                .trim()
                .parse()
                .expect("numeric Content-Length");
            if total >= head_end + 4 + len {
                break;
            }
        }
    }
    buf.truncate(total);
    buf
}

/// Read one chunked response off `stream`, up to and including its
/// terminating zero-length chunk.
fn read_chunked_response(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let mut total = 0;
    loop {
        let n = stream.read(&mut buf[total..]).expect("read response");
        assert!(n > 0, "unexpected EOF before the chunked body completed");
        total += n;
        if buf[..total].windows(5).any(|w| w == b"0\r\n\r\n") {
            break;
        }
        assert!(total < buf.len(), "response too large");
    }
    buf.truncate(total);
    buf
}

/// A slow reader on a splice download receives the complete, correct file.
///
/// A slow-reader *correctness* test, not a demotion test: the transfer
/// finishes before the rate window fills, so no demote fires. The demote
/// branch proper is `splice_slow_client_is_demoted_to_file_serve`.
#[test]
fn splice_slow_client_receives_full_file() {
    let body = resume_test_body(50_000);
    // Fast upstream: 1000-byte chunks, 10ms delay → ~100 KB/s
    let upstream = MockUpstream::metered(&body, 1000, Duration::from_millis(10));
    let upstream_port = upstream.port();

    let extra = "min_download_rate = '1000000'\nrate_check_timeframe = 3";
    let server = TestServer::for_mock(extra);

    let url = upstream.url("/debian/pool/main/d/demote/demote_1.0_amd64.deb");

    let mut stream = throttled_stream(server.port, Duration::from_secs(30));
    let request = format!("GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();

    let prefix = read_head(&mut stream);
    let received_body = read_slowly(&mut stream, prefix, body.len());

    assert_eq!(
        received_body.len(),
        body.len(),
        "slow client should receive complete body"
    );
    assert_eq!(received_body, body, "slow client body content should match");

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request expected"
    );

    // File must be cached
    server.assert_cached(&upstream.cache_rel("debian/demote_1.0_amd64.deb"), &body);
}

/// A slow reader on a shared splice download does not hold back the
/// concurrent fast clients or the upstream fetch.
///
/// A slow-reader *correctness* test, not a demotion test: the transfer
/// finishes before the rate window fills, so no demote fires. The demote
/// branch proper is `splice_slow_client_is_demoted_to_file_serve`.
#[test]
fn splice_slow_client_concurrent_not_blocked() {
    let body = resume_test_body(10_000);
    // 500-byte chunks, 50ms delay -> ~1s transfer
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(50));

    let extra = "min_download_rate = '1000000'\nrate_check_timeframe = 3";
    let server = TestServer::for_mock(extra);

    let url = upstream.url("/debian/pool/main/d/demote2/demote2_1.0_amd64.deb");

    let barrier = Arc::new(Barrier::new(3));

    // Fast client 1
    let fast1_client = proxy_client(&server);
    let fast1_url = url.clone();
    let b1 = Arc::clone(&barrier);
    let fast1 = std::thread::spawn(move || {
        b1.wait();
        let start = Instant::now();
        let resp = fast1_client.get(&fast1_url).send().unwrap();
        let status = resp.status();
        let body = resp.bytes().unwrap().to_vec();
        (status, body, start.elapsed())
    });

    // Fast client 2
    let fast2_client = proxy_client(&server);
    let fast2_url = url.clone();
    let b2 = Arc::clone(&barrier);
    let fast2 = std::thread::spawn(move || {
        b2.wait();
        let start = Instant::now();
        let resp = fast2_client.get(&fast2_url).send().unwrap();
        let status = resp.status();
        let body = resp.bytes().unwrap().to_vec();
        (status, body, start.elapsed())
    });

    // Slow client with tiny recv buffer
    let slow_url = url;
    let b3 = Arc::clone(&barrier);
    let server_port = server.port;
    let slow_body_len = body.len();
    let slow = std::thread::spawn(move || {
        let mut stream = throttled_stream(server_port, Duration::from_secs(30));

        b3.wait();

        let request = format!("GET {slow_url} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();

        let prefix = read_head(&mut stream);
        let start = Instant::now();
        let received = read_slowly(&mut stream, prefix, slow_body_len);
        (received, start.elapsed())
    });

    let (s1, b1, fast1_time) = fast1.join().unwrap();
    let (s2, b2, fast2_time) = fast2.join().unwrap();
    let (slow_body, slow_time) = slow.join().unwrap();

    assert_eq!(s1, 200, "fast client 1 status");
    assert_eq!(b1, body, "fast client 1 body");

    assert_eq!(s2, 200, "fast client 2 status");
    assert_eq!(b2, body, "fast client 2 body");

    assert_eq!(
        slow_body.len(),
        body.len(),
        "slow client should receive complete body"
    );
    assert_eq!(slow_body, body, "slow client body content");

    // Fast clients should finish well before the slow client
    assert!(
        fast1_time < slow_time,
        "fast client 1 ({fast1_time:?}) should finish before slow client ({slow_time:?})"
    );
    assert!(
        fast2_time < slow_time,
        "fast client 2 ({fast2_time:?}) should finish before slow client ({slow_time:?})"
    );

    assert_eq!(
        upstream.connection_count(),
        1,
        "only one upstream request expected"
    );

    server.assert_cached(&upstream.cache_rel("debian/demote2_1.0_amd64.deb"), &body);
}

/// Cache integrity behind a slow first reader: the second request for the
/// same file is served from the cache with no refetch.
///
/// A slow-reader *correctness* test, not a demotion test: the transfer
/// finishes before the rate window fills, so no demote fires. The demote
/// branch proper is `splice_slow_client_is_demoted_to_file_serve`.
#[test]
fn splice_slow_client_still_caches_correctly() {
    let body = resume_test_body(20_000);
    // 500-byte chunks, 50ms delay
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(50));
    let upstream_port = upstream.port();

    // The paced transfer takes ~2 s; a 10 s window keeps it clear of the
    // upstream rate abort even when a loaded box stretches it several-fold.
    let extra = "min_download_rate = '500000'\nrate_check_timeframe = 10";
    let server = TestServer::for_mock(extra);

    let url = upstream.url("/debian/pool/main/d/demote3/demote3_1.0_amd64.deb");

    // First request: slow client
    {
        let mut stream = throttled_stream(server.port, Duration::from_secs(30));
        let request = format!("GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();

        let prefix = read_head(&mut stream);
        let received = read_slowly(&mut stream, prefix, body.len());
        assert_eq!(received.len(), body.len(), "first client body length");
        assert_eq!(received, body, "first client body content");
    }

    assert_eq!(upstream.connection_count(), 1, "only one upstream fetch");

    // Second request: should be served from cache (no upstream request)
    assert_served(&server, &url, &body);

    assert_eq!(
        upstream.connection_count(),
        1,
        "still only one upstream fetch - second request served from cache"
    );

    server.assert_cached(&upstream.cache_rel("debian/demote3_1.0_amd64.deb"), &body);
}

/// Log needle of the branch this test exists for: `maybe_demote` found the
/// upstream healthy and handed the client to a file-serve task instead of
/// surfacing an upstream-rate abort. Shared with `splice_tls.rs`, whose
/// userspace-TLS body loop reaches the same branch.
pub(crate) const DEMOTE_NEEDLE: &str = "splice proxy: demoting slow client to file-serve";

/// A failed demoted writer must send FIN through its duplicated socket while
/// the connection task is still filling the cache through the original fd.
#[test]
fn aborted_demoted_client_receives_eof_before_cache_fill_finishes() {
    const SKIP: usize = 6 * 1024 * 1024;
    let body = resume_test_body(32 * 1024 * 1024);
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(25));
    let server = TestServerBuilder::new()
        .config(&mock_config(
            "min_download_rate = '700000'\nrate_check_timeframe = 2\nhttp_timeout = 60",
        ))
        .start();
    let url = upstream.url("/debian/pool/main/d/demote/demote_1.0_amd64.deb");
    let mut stream = throttled_stream(server.port, Duration::from_secs(5) * timing_scale());
    write!(
        stream,
        "GET {url} HTTP/1.1\r\nHost: localhost\r\nRange: bytes={SKIP}-\r\n\r\n"
    )
    .expect("request tail range");
    server.expect_log(DEMOTE_NEEDLE, Duration::from_secs(20) * timing_scale());
    // the stopped reader must abort its demoted delivery
    server.expect_log(
        "demoted client delivery of",
        Duration::from_secs(15) * timing_scale(),
    );

    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .expect("aborted writer must send EOF");
    assert!(response.starts_with(b"HTTP/1.1 206"));
    assert!(
        response.len() < body.len() - SKIP,
        "response must be incomplete"
    );
    assert!(
        upstream.sent_bytes() < body.len(),
        "EOF must arrive while the original connection task still fills the cache"
    );

    server.assert_cached(&upstream.cache_rel("debian/demote_1.0_amd64.deb"), &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "delivery failure must not restart the download"
    );
    let stats = dashboard(&server);
    assert_eq!(
        metric_cell(&stats, "Rate-Limit Cancellations (client)"),
        "<span class=\"warn\">1</span>"
    );
}

/// Stop reading after requesting a tail range, wait for the cache commit,
/// then drain both pipelined responses. Committing must not wait for the
/// demoted client, and reusing its socket must not race its remaining writes.
#[test]
fn splice_commits_before_demoted_client_finishes_and_preserves_pipeline() {
    const SKIP: usize = 15 * 1024 * 1024;
    const FOLLOWUP: &[u8] = b"the next response";
    let body = resume_test_body(19 * 1024 * 1024);
    // The skip outlasts the five-second client rate window while upstream
    // stays healthy, forcing demotion on the first range bytes. The 4 MiB
    // tail exceeds the socket buffers and finishes upstream before the
    // demoted writer's own rate timeout.
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(25));
    let server = TestServer::for_mock(
        "min_download_rate = '700000'\nrate_check_timeframe = 5\nhttp_timeout = 60",
    );
    server.seed_cache(
        &upstream.cache_rel("debian/followup_1.0_amd64.deb"),
        FOLLOWUP,
    );
    let url = upstream.url("/debian/pool/main/d/demote/demote_1.0_amd64.deb");
    let followup = upstream.url("/debian/pool/main/f/followup/followup_1.0_amd64.deb");
    let mut stream = throttled_stream(server.port, Duration::from_secs(30));
    write!(
        stream,
        "GET {url} HTTP/1.1\r\nHost: localhost\r\nRange: bytes={SKIP}-\r\n\r\n\
         GET {followup} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .expect("write pipelined requests");
    server.expect_log(DEMOTE_NEEDLE, Duration::from_secs(20));
    server.assert_cached(&upstream.cache_rel("debian/demote_1.0_amd64.deb"), &body);

    // Waiting until the blocked writer times out would also allow a commit,
    // but would leave a short first response and no valid second response.
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("drain pipeline");
    let (responses, trailing) = parse_http_responses(&raw);
    assert_eq!(responses.len(), 2, "both responses must be complete");
    assert!(
        trailing.is_empty(),
        "no interleaved or extra response bytes"
    );
    assert_eq!(responses[0].status, 206);
    assert_eq!(responses[0].body, body[SKIP..]);
    assert_eq!(responses[1].status, 200);
    assert_eq!(responses[1].body, FOLLOWUP);
    assert_eq!(
        upstream.connection_count(),
        1,
        "no refetch for the pipeline"
    );
}

/// The demote branch proper: `maybe_demote` spawns the file-serve task.
///
/// The sibling tests above pace the *upstream* below `min_download_rate`, so
/// both rate checkers trip together and the adjudication surfaces the
/// upstream failure -- the spawn path never runs. Starving the client
/// checker on its own needs the two to disagree, which a tail `Range` does:
/// everything before `skip` is spliced straight to the cache, so the
/// upstream checker fills with the (healthy) fetch rate while the client
/// checker records nothing at all.
///
/// When the range finally reaches the client, `RateChecker::add` back-fills
/// that silence with zeros, so the window is full and near-empty on the
/// first splice into the client socket. That trips
/// `ClientStatus::DemoteRequested` while the upstream is still comfortably
/// above the threshold -- exactly the state `maybe_demote` exists to
/// adjudicate.
///
/// The pacing sets both margins: the upstream runs ~3.7x above
/// `min_download_rate` (and cannot run *faster* than the mock's sleeps, so
/// the skip phase always outlasts the window), while the client's first
/// window holds two chunks at most, ~10x below it.
#[test]
fn splice_slow_client_is_demoted_to_file_serve() {
    const SKIP: usize = 6 * 1024 * 1024;
    let body = resume_test_body(8 * 1024 * 1024);
    // ~2.6 MB/s: the 6 MiB skip takes ~2.5 s, comfortably more than the two
    // seconds the client's rate window needs to fill with back-filled zeros.
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(25));

    let extra = "min_download_rate = '700000'\nrate_check_timeframe = 2\nhttp_timeout = 60";
    let server = TestServer::for_mock(extra);

    let url = upstream.url("/debian/pool/main/d/demote/demote_1.0_amd64.deb");
    let resp = proxy_client_with_timeout(&server, Duration::from_secs(60))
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
    server.expect_log(DEMOTE_NEEDLE, Duration::from_secs(5));

    assert_eq!(
        upstream.connection_count(),
        1,
        "demotion must not cause a refetch"
    );

    // The demote hands the client over mid-body; the shared download carries
    // on and must still commit the whole object.
    server.assert_cached(&upstream.cache_rel("debian/demote_1.0_amd64.deb"), &body);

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

/// The demotion floor: a client reading comfortably *above*
/// `min_download_rate` but far below what its mirror has delivered is
/// demoted all the same, so the download it paced finishes at the mirror's
/// speed and gives its `max_upstream_downloads` slot back while the client
/// is still reading.
///
/// Without the floor this client paces the whole download (a slow client
/// drags the upstream rate down with it, so the `min_download_rate`
/// demotion never fires), and with a single slot every other cache miss is
/// refused with 503 until it finishes.
///
/// Margins: the reference download runs at the mock's ~13 MB/s, so the
/// floor is ~1.6 MB/s; the client reads ~320 kB/s (~490 kB/s over a window
/// that still holds the initial burst), far above the 1 kB/s
/// `min_download_rate`. The window is wide
/// because loopback autotunes the proxy's send buffer to megabytes: the
/// first splice into the client socket bursts that much, and the proxy then
/// parks until the client has drained a third of it. The window has to
/// outlast that park (a window of zero bytes is a `min_download_rate`
/// abort) and dilute the burst below the floor.
#[test]
fn splice_client_below_the_demotion_floor_frees_its_upstream_slot() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const PACE_CHUNK: usize = 16 * 1024;
    const PACE_DELAY: Duration = Duration::from_millis(50);

    let body = resume_test_body(16 * 1024 * 1024);
    let upstream = MockUpstream::metered(&body, 64 * 1024, Duration::from_millis(5));
    let server = TestServer::for_mock(
        "max_upstream_downloads = 1\nmin_download_rate = '1000'\nrate_check_timeframe = 10\nhttp_timeout = 60",
    );
    let fetch = |letter: &str, name: &str| {
        let resp = proxy_client_with_timeout(&server, Duration::from_secs(60))
            .get(upstream.url(&format!(
                "/debian/pool/main/{letter}/{name}/{name}_1.0_amd64.deb"
            )))
            .send()
            .expect("proxy request failed");
        (resp.status(), resp.bytes().expect("read body").to_vec())
    };

    // The reference: a fast client's download records the mirror's
    // throughput when it commits, right before its completion line.
    let (status, received) = fetch("r", "reference");
    assert_eq!(status, 200);
    assert_eq!(received, body);
    server.expect_log(
        "Served and cached file reference_1.0_amd64.deb",
        Duration::from_secs(10) * timing_scale(),
    );

    let mut stream = throttled_stream(server.port, Duration::from_secs(30) * timing_scale());
    let slow_url = upstream.url("/debian/pool/main/s/slow/slow_1.0_amd64.deb");
    write!(
        stream,
        "GET {slow_url} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .expect("write slow request");
    let prefix = read_head(&mut stream);
    let progress = Arc::new(AtomicUsize::new(prefix.len()));
    let hurry = Arc::new(AtomicBool::new(false));
    let slow = {
        let progress = Arc::clone(&progress);
        let hurry = Arc::clone(&hurry);
        let expected = body.len();
        std::thread::spawn(move || {
            let mut received = prefix;
            while received.len() < expected {
                let paced = !hurry.load(Ordering::Acquire);
                let left = expected - received.len();
                let start = received.len();
                received.resize(start + if paced { PACE_CHUNK.min(left) } else { left }, 0);
                stream
                    .read_exact(&mut received[start..])
                    .expect("slow client read");
                progress.store(received.len(), Ordering::Release);
                if paced {
                    std::thread::sleep(PACE_DELAY);
                }
            }
            received
        })
    };

    // the slow client must be demoted by the floor
    server.expect_log(
        "below the demotion floor of",
        Duration::from_secs(30) * timing_scale(),
    );
    server.expect_log(DEMOTE_NEEDLE, Duration::from_secs(5));
    // The download no longer waits for the client: it lands in the cache
    // and releases the only upstream slot.
    server.assert_cached(&upstream.cache_rel("debian/slow_1.0_amd64.deb"), &body);

    let (status, received) = fetch("o", "other");
    assert_eq!(status, 200, "the freed slot takes the next cache miss");
    assert_eq!(received, body);
    assert!(
        progress.load(Ordering::Acquire) < body.len(),
        "the slow client must still be reading while the next download runs"
    );

    // The demoted file-serve task delivers the rest of the body intact.
    hurry.store(true, Ordering::Release);
    assert_eq!(slow.join().expect("slow client thread"), body);
    assert_eq!(upstream.connection_count(), 3, "one fetch per file");

    let page = dashboard(&server);
    assert_eq!(
        metric_cell(&page, "Clients Demoted (splice \u{2192} file-serve)"),
        "1"
    );
    assert_eq!(
        metric_cell(&page, "Rate-Limit Cancellations (client)"),
        "0",
        "the floor demotes, it never cancels"
    );
}

/// Unrecognized resource paths (e.g., /debian/README) are proxied via splice
/// without caching.
#[test]
fn splice_simple_proxy_forwards_unrecognized_path() {
    let body = b"This is the upstream README file content.";
    let upstream = MockUpstream::status(200, body);

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README");
    assert_served(&server, &url, body);

    assert_eq!(upstream.connection_count(), 1);

    // The file should NOT be cached (unrecognized paths are not cached).
    let cache_dir = server.cache_dir();
    let has_readme = walkdir(&cache_dir)
        .iter()
        .any(|p| p.to_string_lossy().contains("README"));
    assert!(
        !has_readme,
        "unrecognized path should not be cached in {cache_dir:?}"
    );
}

/// After a splice simple proxy response, the connection remains usable
/// for subsequent sendfile requests.
#[test]
fn splice_simple_proxy_preserves_keepalive() {
    let body = b"simple proxy content";
    let upstream = MockUpstream::status(200, body);
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");

    // Pre-seed a .deb in cache for the second request.
    let deb_cache = upstream.cache_rel("debian/ka_1.0_amd64.deb");
    let deb_content = b"keepalive deb content";
    server.seed_cache(&deb_cache, deb_content);

    // Use raw TCP to send two sequential requests on the same connection:
    // 1. Unrecognized path (splice simple proxy)
    // 2. Cached .deb (sendfile)
    let mut stream =
        TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("failed to connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // First request: unrecognized path
    let req1 = format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    );
    stream.write_all(req1.as_bytes()).unwrap();

    let first = read_framed_response(&mut stream);
    assert!(
        first.starts_with(b"HTTP/1.1 200"),
        "first response should be 200: {}",
        String::from_utf8_lossy(&first)
    );
    let resp1 = String::from_utf8_lossy(&first);
    assert!(
        resp1.contains("simple proxy content"),
        "first response body should be the upstream content: {resp1}"
    );

    // Second request: cached .deb via sendfile
    let req2 = format!(
        "GET http://127.0.0.1:{upstream_port}/debian/pool/main/k/ka/ka_1.0_amd64.deb HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    );
    stream.write_all(req2.as_bytes()).unwrap();

    let second = read_framed_response(&mut stream);
    assert!(
        second.starts_with(b"HTTP/1.1 200"),
        "second response should be 200: {}",
        String::from_utf8_lossy(&second)
    );
    assert!(
        second.ends_with(deb_content),
        "second response body should be the cached .deb content: {}",
        String::from_utf8_lossy(&second)
    );
}

/// Non-.deb pool files (e.g., .dsc) go through the simple proxy path.
#[test]
fn splice_simple_proxy_non_deb_pool_file() {
    let body = b"Format: 3.0 (quilt)\nSource: testpkg\nVersion: 1.0-1\n";
    let upstream = MockUpstream::status(200, body);

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/t/testpkg/testpkg_1.0-1.dsc");
    assert_served(&server, &url, body);

    assert_eq!(upstream.connection_count(), 1);
}

/// Upstream 404 is forwarded to the client through the splice simple proxy.
#[test]
fn splice_simple_proxy_upstream_404() {
    let body = b"Not Found";
    let upstream = MockUpstream::status(404, body);

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/nonexistent");
    assert_served_status(&server, &url, 404, body);

    assert_eq!(upstream.connection_count(), 1);
}

/// The splice simple proxy rewrites the response HTTP version and Connection
/// header to match the client's request.
#[test]
fn splice_simple_proxy_rewrites_version_and_connection() {
    let body = b"version rewrite test";
    let upstream = MockUpstream::status(200, body);
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");

    // Send a raw request on a fresh connection and return the whole response.
    let raw_request = |request: &str| -> String {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        String::from_utf8_lossy(&read_framed_response(&mut stream)).into_owned()
    };

    // 1) HTTP/1.0 request → response must be HTTP/1.0 with Connection: close
    let resp = raw_request(&format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.0\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    ));
    assert!(
        resp.starts_with("HTTP/1.0 "),
        "HTTP/1.0 client should get HTTP/1.0 response: {resp}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("connection: close"),
        "HTTP/1.0 default should get Connection: close: {resp}"
    );
    assert!(
        resp.contains("version rewrite test"),
        "response body should be the upstream content: {resp}"
    );

    // 2) HTTP/1.1 with Connection: close → response must be HTTP/1.1 with close
    let resp = raw_request(&format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Connection: close\r\n\
         \r\n"
    ));
    assert!(
        resp.starts_with("HTTP/1.1 "),
        "HTTP/1.1 client should get HTTP/1.1 response: {resp}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("connection: close"),
        "explicit Connection: close should be honoured: {resp}"
    );
    assert!(
        resp.contains("version rewrite test"),
        "response body should be the upstream content: {resp}"
    );

    // 3) HTTP/1.1 default (keep-alive) → response must be HTTP/1.1 with keep-alive
    let resp = raw_request(&format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    ));
    assert!(
        resp.starts_with("HTTP/1.1 "),
        "HTTP/1.1 client should get HTTP/1.1 response: {resp}"
    );
    assert!(
        resp.to_ascii_lowercase().contains("connection: keep-alive"),
        "HTTP/1.1 default should get Connection: keep-alive: {resp}"
    );
    assert!(
        resp.contains("version rewrite test"),
        "response body should be the upstream content: {resp}"
    );
}

/// `splice_simple_proxy` correctly forwards a chunked upstream response.
#[test]
fn splice_simple_proxy_chunked_response() {
    let body = b"Hello from chunked upstream!";
    let upstream = MockUpstream::linger(
        ResponseSpec::chunked(200, &[body])
            .header("Content-Type: text/plain")
            .header("Connection: keep-alive"),
    );
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");

    // Use raw TCP so we can verify the chunked framing arrives intact.
    let mut stream =
        TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("failed to connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    let req = format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();

    let raw = read_chunked_response(&mut stream);
    let resp = raw.as_slice();

    // Verify response status line
    assert!(
        resp.starts_with(b"HTTP/1.1 200"),
        "expected HTTP/1.1 200, got: {}",
        String::from_utf8_lossy(&resp[..resp.len().min(40)])
    );

    // Verify Transfer-Encoding: chunked header is present
    let header_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers");
    let headers_lower = String::from_utf8_lossy(&resp[..header_end]).to_ascii_lowercase();
    assert!(
        headers_lower.contains("transfer-encoding: chunked"),
        "expected chunked transfer-encoding in headers: {headers_lower}"
    );

    // Verify the body content (decode the chunked encoding)
    let body_part = &resp[header_end + 4..];
    // Expected: "{hex_len}\r\n{body}\r\n0\r\n\r\n"
    let chunk_header = format!("{:x}\r\n", body.len());
    assert!(
        body_part.starts_with(chunk_header.as_bytes()),
        "chunked body should start with size line"
    );
    let data_start = chunk_header.len();
    let data_end = data_start + body.len();
    assert_eq!(
        &body_part[data_start..data_end],
        &body[..],
        "chunk data mismatch"
    );

    assert_eq!(upstream.connection_count(), 1);
}

/// `splice_simple_proxy` correctly forwards a multi-chunk upstream response.
#[test]
fn splice_simple_proxy_chunked_multi_chunk() {
    let body = b"Multi-chunk body content here!";
    let mid = body.len() / 2;
    let upstream = MockUpstream::linger(
        ResponseSpec::chunked(200, &[&body[..mid], &body[mid..]])
            .header("Content-Type: text/plain")
            .header("Connection: keep-alive"),
    );

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README");
    assert_served(&server, &url, body);

    assert_eq!(upstream.connection_count(), 1);
}

/// After a chunked `splice_simple_proxy` response, the connection remains usable
/// for a subsequent request (verifies chunked termination detection works for
/// connection reuse).
#[test]
fn splice_simple_proxy_chunked_preserves_keepalive() {
    let body = b"chunked keepalive test";
    let upstream = MockUpstream::linger(
        ResponseSpec::chunked(200, &[body])
            .header("Content-Type: text/plain")
            .header("Connection: keep-alive"),
    );
    let upstream_port = upstream.port();

    let server = TestServer::for_mock("");

    // Pre-seed a .deb for the second request (same pattern as splice_simple_proxy_preserves_keepalive)
    let deb_cache = upstream.cache_rel("debian/ka_1.0_amd64.deb");
    let deb_content = b"keepalive deb after chunked";
    server.seed_cache(&deb_cache, deb_content);

    let mut stream =
        TcpStream::connect(format!("127.0.0.1:{}", server.port)).expect("failed to connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // First request: chunked response via simple proxy
    let req1 = format!(
        "GET http://127.0.0.1:{upstream_port}/debian/README HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    );
    stream.write_all(req1.as_bytes()).unwrap();

    let first = read_chunked_response(&mut stream);
    assert!(
        first.starts_with(b"HTTP/1.1 200"),
        "first response should be 200"
    );
    let resp1 = String::from_utf8_lossy(&first);
    assert!(
        resp1.contains("chunked keepalive test"),
        "first response body should be the chunked upstream content: {resp1}"
    );

    // Second request: cached .deb on the SAME connection (pool path like the working test)
    let req2 = format!(
        "GET http://127.0.0.1:{upstream_port}/debian/pool/main/k/ka/ka_1.0_amd64.deb HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         \r\n"
    );
    stream.write_all(req2.as_bytes()).unwrap();

    let second = read_framed_response(&mut stream);
    assert!(
        second.starts_with(b"HTTP/1.1 200"),
        "second response should be 200: {}",
        String::from_utf8_lossy(&second)
    );
    assert!(
        second.ends_with(deb_content),
        "second response body should be the cached .deb content: {}",
        String::from_utf8_lossy(&second)
    );
}

/// Volatile file (Release) downloaded and cached when upstream omits Content-Length
/// (close-delimited body).
#[test]
fn splice_volatile_no_content_length_close_delimited() {
    let body = b"Origin: Debian\nCodename: bookworm\nSuite: stable\n";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, body)
            .header("Connection: close")
            .without_content_length(),
    );

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/dists/bookworm/Release");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);

    assert_eq!(
        header_of(&resp, "content-length"),
        body.len().to_string(),
        "the buffered response must carry a Content-Length"
    );

    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..], "body content mismatch");

    assert_eq!(upstream.connection_count(), 1);

    server.assert_cached(&upstream.cache_rel("debian/dists/bookworm_Release"), body);
}

/// Volatile file (`InRelease`) downloaded via chunked encoding without Content-Length.
#[test]
fn splice_volatile_no_content_length_chunked() {
    let body = b"-----BEGIN PGP SIGNED MESSAGE-----\nOrigin: Debian\n";
    let mid = body.len() / 2;
    let upstream = MockUpstream::linger(
        ResponseSpec::chunked(200, &[&body[..mid], &body[mid..]]).header("Connection: keep-alive"),
    );

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/dists/bookworm/InRelease");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);

    assert_eq!(
        header_of(&resp, "content-length"),
        body.len().to_string(),
        "the buffered response must carry a Content-Length"
    );

    let resp_body = resp.bytes().expect("body");
    assert_eq!(&resp_body[..], &body[..], "body content mismatch");

    assert_eq!(upstream.connection_count(), 1);

    server.assert_cached(&upstream.cache_rel("debian/dists/bookworm_InRelease"), body);
}

/// Second request for volatile file without CL should be served from cache.
#[test]
fn splice_volatile_no_cl_second_request_from_cache() {
    let body = b"Origin: Debian\nCodename: trixie\n";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, body)
            .header("Connection: close")
            .without_content_length(),
    );

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/dists/trixie/Release");

    // First request — fetches from upstream.
    assert_served(&server, &url, body);
    assert_eq!(upstream.connection_count(), 1);

    // Wait for the cache write, then touch the file so it's fresh.
    let cached = server.wait_for_cached(
        &upstream.cache_rel("debian/dists/trixie_Release"),
        body.len(),
    );
    backdate(&cached, Duration::ZERO);

    // Second request — should be served from cache (no additional upstream request).
    assert_served(&server, &url, body);
    // The upstream should still have been hit only once.
    assert_eq!(upstream.connection_count(), 1);
}

/// Volatile Packages.gz file without Content-Length is downloaded and cached.
#[test]
fn splice_volatile_no_cl_packages_gz() {
    let body = resume_test_body(4096);
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, &body)
            .header("Connection: close")
            .without_content_length(),
    );

    let server = TestServer::for_mock("");
    let client = proxy_client(&server);

    let url = upstream.url("/debian/dists/bookworm/main/binary-amd64/Packages.gz");
    let resp = client.get(&url).send().expect("request failed");
    assert_eq!(resp.status(), 200);

    assert_eq!(header_of(&resp, "content-length"), body.len().to_string());

    let resp_body = resp.bytes().expect("body");
    assert_eq!(resp_body.len(), body.len());
    assert_eq!(&resp_body[..], &body[..]);

    server.assert_cached(
        &upstream.cache_rel("debian/dists/bookworm_main_binary-amd64_Packages.gz"),
        &body,
    );
    assert_eq!(upstream.connection_count(), 1);
}

/// Parallel clients requesting a volatile file without Content-Length.
/// All should receive correct content.
#[test]
fn splice_volatile_no_cl_parallel_clients() {
    let body = b"Origin: Debian\nCodename: bookworm\nParallel test\n";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, body)
            .header("Connection: close")
            .without_content_length(),
    );

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/dists/sid/Release");

    for (status, resp_body) in concurrent_get(&server, &url, 10) {
        assert_eq!(status, 200);
        assert_eq!(&resp_body[..], &body[..]);
    }
}

/// Permanent files (.deb) without Content-Length should still get 502 —
/// the buffered path only applies to volatile files.
#[test]
fn splice_permanent_no_content_length_returns_502() {
    let body = b"fake deb content without CL";
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, body)
            .header("Connection: close")
            .without_content_length(),
    );

    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/t/test/test_1.0_amd64.deb");
    // Unknown body framing for a permanent file is a planner reject
    // (`upstream_head::RejectReason::NoContentLength`) with a dedicated 502
    // body, distinct from the generic upstream-fetch "Upstream Error".
    assert_served_status(&server, &url, 502, "no Content-Length");
}

/// The volatile buffered path (`splice/volatile.rs`) reads a body of unknown
/// length to its end and, having read no bytes at all, answers a 502 with
/// the body `zero-length body`. That 502 is a proxy-generated response on a
/// live connection: a pipelined cache hit behind it is still served.
fn assert_volatile_empty_body_is_502_and_keeps_the_connection(upstream: &MockUpstream) {
    let server = TestServer::for_mock("");
    let deb_content = b"cache hit after the volatile 502";
    server.seed_cache(&upstream.cache_rel("debian/ka_1.0_amd64.deb"), deb_content);

    let release_url = upstream.url("/debian/dists/bookworm/Release");
    let deb_url = upstream.url("/debian/pool/main/k/ka/ka_1.0_amd64.deb");
    let raw = raw_exchange(
        server.port,
        &request_payload(&[
            &format!("GET {release_url} HTTP/1.1"),
            &format!("GET {deb_url} HTTP/1.1"),
        ]),
        ReadMode::Drain,
    );
    let (responses, leftover) = parse_http_responses(&raw);
    assert!(
        leftover.is_empty(),
        "trailing bytes after the responses: {:?}",
        String::from_utf8_lossy(&leftover)
    );
    assert_eq!(
        responses.len(),
        2,
        "the 502 must leave the connection open for the pipelined cache hit: {responses:?}"
    );
    assert_eq!(responses[0].status, 502, "the empty volatile body is a 502");
    assert_eq!(
        responses[0].body, b"zero-length body",
        "the 502 carries the volatile path's own body"
    );
    assert_eq!(
        responses[1].status, 200,
        "the pipelined cache hit is served"
    );
    assert_eq!(
        responses[1].body, deb_content,
        "the cache hit body follows the 502 intact"
    );

    assert_eq!(
        upstream.connection_count(),
        1,
        "the seeded deb is a cache hit"
    );
    assert!(
        !server
            .cache_dir()
            .join(upstream.cache_rel("debian/dists/bookworm_Release"))
            .exists(),
        "an empty volatile body must not be cached"
    );
}

/// A close-delimited volatile response whose body is empty (head, then EOF).
#[test]
fn splice_volatile_empty_close_delimited_body_returns_502() {
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(200, b"")
            .header("Connection: close")
            .without_content_length(),
    );
    assert_volatile_empty_body_is_502_and_keeps_the_connection(&upstream);
}

/// A chunked volatile response carrying only the terminating zero chunk.
#[test]
fn splice_volatile_empty_chunked_body_returns_502() {
    let upstream =
        MockUpstream::linger(ResponseSpec::chunked(200, &[]).header("Connection: keep-alive"));
    assert_volatile_empty_body_is_502_and_keeps_the_connection(&upstream);
}

/// A client that stops reading entirely on the zero-copy path hits the
/// `http_timeout` write stall.  That abandons the client and keeps the
/// download alive for the cache and every late joiner -- it must not abort
/// the shared transfer.
#[test]
fn splice_stalled_client_timeout_does_not_abort_shared_download() {
    // Larger than any kernel socket send buffer (the stall must produce
    // EAGAIN, not be absorbed), paced to ~3 s -- well past the 1 s
    // http_timeout below, so the stall detector fires mid-transfer.
    let body = resume_test_body(12_000_000);
    let upstream = MockUpstream::metered(&body, 20_000, Duration::from_millis(5));
    let upstream_port = upstream.port();

    // No rate checker: the only client-side stall detector left is the
    // per-op `http_timeout` inside the EAGAIN wait.
    let extra = "http_timeout = 1\nmin_download_rate = '0'";
    let server = TestServer::for_mock(extra);

    let url = upstream.url("/debian/pool/main/s/stall/stall_1.0_amd64.deb");

    // Stalled client: tiny receive buffer, reads the head, then never reads
    // again while keeping the socket open.
    let mut stalled = throttled_stream(server.port, Duration::from_secs(30));
    let request = format!("GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n");
    stalled.write_all(request.as_bytes()).unwrap();
    drop(read_head(&mut stalled));

    // Late joiner attaches while the stalled client is still the originator.
    std::thread::sleep(Duration::from_millis(200));
    let joiner = proxy_client_with_timeout(&server, Duration::from_secs(60));
    let resp = joiner.get(&url).send().expect("joiner request failed");
    assert_eq!(resp.status(), 200);
    let joiner_body = resp.bytes().expect("joiner body").to_vec();
    assert_eq!(
        joiner_body.len(),
        body.len(),
        "late joiner must receive the complete body despite the stalled originator"
    );
    assert_eq!(joiner_body, body);

    assert_eq!(
        upstream.connection_count(),
        1,
        "the stalled client must not cause a refetch"
    );

    server.assert_cached(&upstream.cache_rel("debian/stall_1.0_amd64.deb"), &body);

    drop(stalled);
}

/// A passthrough relay must not keep the partial claimed: a request arriving
/// while the relay is under way is a new originator, and one finding the
/// path claimed would download to a scratch file.
#[test]
fn splice_passthrough_relay_releases_the_partial_claim() {
    const FORWARDED: &str = "with path `/debian/pool/main/c/claim/claim_1.0_amd64.deb` failed with status 404 Not Found";

    let body = resume_test_body(20_000);
    // The first relay cannot end before the gate opens.
    let gate = Gate::default();
    let reply_gate = gate.clone();
    let spec = ResponseSpec::new(404, body.clone());
    let first = std::sync::atomic::AtomicBool::new(true);
    let upstream = MockUpstream::serve(move |_, _| {
        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
            Reply::Held {
                spec: spec.clone(),
                send_bytes: 1000,
                gate: reply_gate.clone(),
            }
        } else {
            Reply::Respond(spec.clone())
        }
    });
    let server = TestServer::for_mock("");
    let url = upstream.url("/debian/pool/main/c/claim/claim_1.0_amd64.deb");

    let client = proxy_client(&server);
    let held_url = url.clone();
    let held = std::thread::spawn(move || {
        client
            .get(&held_url)
            .send()
            .and_then(reqwest::blocking::Response::bytes)
    });
    server.expect_log_count(FORWARDED, 1, Duration::from_secs(5));

    assert_served_status(&server, &url, 404, &body);
    // The claim is taken before the second request goes upstream, so its
    // forwarding line is past any contention line.
    server.expect_log_count(FORWARDED, 2, Duration::from_secs(5));
    assert!(!server.log_has("is still held by an earlier download"));

    gate.open();
    let held_body = held.join().expect("held client").expect("held response");
    assert_eq!(&held_body[..], &body[..]);
}

// ---------------------------------------------------------------------------
// Relay framing: bytes beyond Content-Length and interim heads fail closed
// ---------------------------------------------------------------------------

/// A forged second response smuggled behind a short `Content-Length` in the
/// same segment as the head.  The relay must not forward it.
fn smuggled_response(status: u16) -> ResponseSpec {
    let mut body = b"X".to_vec();
    body.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPWNED!");
    ResponseSpec::new(status, body).announced_len(1)
}

/// Passthrough relay: the body prefix exceeds the declared `Content-Length`
/// -> one 502 and nothing of the smuggled response reaches the client.
#[test]
fn splice_passthrough_prefix_beyond_content_length_returns_502() {
    let upstream = MockUpstream::fixed(smuggled_response(404));
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README.txt");
    let payload = request_payload(&[&format!("GET {url} HTTP/1.1")]);
    let raw = raw_exchange(server.port, &payload, ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"Inconsistent body framing");
}

/// Cache-path relay of a non-200 (here a 404 for a `.deb`): same rule.
#[test]
fn splice_cache_path_relay_prefix_beyond_content_length_returns_502() {
    let upstream = MockUpstream::fixed(smuggled_response(404));
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/pool/main/s/smuggle/smuggle_1.0_amd64.deb");
    let payload = request_payload(&[&format!("GET {url} HTTP/1.1")]);
    let raw = raw_exchange(server.port, &payload, ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"Inconsistent body framing");
}

/// An interim (1xx) head is never relayed: the final response would stay on
/// the upstream socket, so the proxy fails closed.
#[test]
fn splice_interim_response_returns_502() {
    let upstream = MockUpstream::fixed(
        ResponseSpec::new(103, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPWNED!")
            .announced_len(0),
    );
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README.txt");
    let payload = request_payload(&[&format!("GET {url} HTTP/1.1")]);
    let raw = raw_exchange(server.port, &payload, ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"Unexpected interim response");
}

/// httparse accepts bare-LF line endings, and so must the head scanner that
/// decides where the body starts -- otherwise an LF-only upstream head has
/// its body swallowed as "header bytes".
#[test]
fn splice_passthrough_accepts_bare_lf_upstream_head() {
    let upstream =
        MockUpstream::raw(b"HTTP/1.1 200 OK\nContent-Length: 5\nContent-Type: text/plain\n\nhello");
    let server = TestServer::for_mock("");

    let url = upstream.url("/debian/README.txt");
    let payload = request_payload(&[&format!("GET {url} HTTP/1.1")]);
    let raw = raw_exchange(server.port, &payload, ReadMode::Drain);
    let response = parse_http_response(&raw);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"hello");
}

/// The 16 KiB upstream head cap is exact: a head of 16384 bytes is relayed
/// and one of 16385 refused with a 502, though the mock writes it in one
/// piece, so its terminator arrives in the read that crosses the cap (which
/// used to let it through).
#[test]
fn splice_upstream_head_cap_is_exact() {
    const CAP: usize = 16 * 1024;
    for (len, status) in [(CAP, 200), (CAP + 1, 502)] {
        let preamble = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Pad: \r\n\r\n".len();
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Pad: {}\r\n\r\nhello",
            "a".repeat(len - preamble)
        );
        let upstream = MockUpstream::raw(reply.as_bytes());
        let server = TestServer::for_mock("");
        let payload = request_payload(&[&format!(
            "GET {} HTTP/1.1",
            upstream.url("/debian/README.txt")
        )]);
        let response = parse_http_response(&raw_exchange(server.port, &payload, ReadMode::Drain));
        assert_eq!(response.status, status, "a {len} byte upstream head");
        if status == 200 {
            assert_eq!(response.body, b"hello");
        }
    }
}

/// Both passthrough callers must preserve upstream attribution after headers.
#[test]
fn splice_passthrough_body_failures_are_upstream() {
    for (path, phase) in [
        ("/debian/README", "simple-proxy body"),
        (
            "/debian/pool/main/t/test/test_1.0_amd64.deb",
            "passthrough body",
        ),
    ] {
        let chunked = |body: &[u8]| {
            ResponseSpec::new(404, body)
                .header("Transfer-Encoding: chunked")
                .without_content_length()
        };
        for (spec, linger, reason) in [
            (
                ResponseSpec::new(404, b"short").announced_len(100),
                false,
                "upstream closed before sending complete body",
            ),
            (
                chunked(b"5\r\nhi"),
                false,
                "upstream closed during chunked body transfer",
            ),
            (chunked(b"invalid\r\n"), false, "invalid chunk-size hex"),
            (chunked(b"100001\r\n"), false, "exceeded 1048576 byte cap"),
            (
                ResponseSpec::new(404, b"short").announced_len(100),
                true,
                "upstream read timed out",
            ),
        ] {
            let upstream = if linger {
                MockUpstream::linger(spec)
            } else {
                MockUpstream::fixed(spec)
            };
            let server = TestServer::for_mock("http_timeout = 1\nmin_download_rate = '0'");
            let port = upstream.port();
            let mut stream = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(stream, "GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            assert!(
                response.starts_with(b"HTTP/1.1 404"),
                "response headers must already be delivered"
            );
            let needle = format!("response delivery stopped in {phase}");
            let line = server.wait_for_log_line(&needle, Duration::from_secs(5));
            let logs = server.log_snapshot();
            // The attribution now rides on the typed failure the outer arm
            // renders, not on the message: `upstream body failed` is
            // `DeliveryFailure::Upstream`, never the client arm.
            assert!(
                line.contains("WARN") && line.contains("upstream body failed"),
                "{line}"
            );
            assert!(line.contains(reason), "{line}");
            let stats = dashboard(&server);
            let limit = reason == "exceeded 1048576 byte cap";
            let count = |label| {
                metric_cell(&stats, label)
                    .trim_start_matches("<span class=\"warn\">")
                    .trim_end_matches("</span>")
            };
            assert_eq!(count("Body Size Limits"), if limit { "1" } else { "0" });
            assert_eq!(
                count("Protocol Violations"),
                if limit || linger { "0" } else { "1" }
            );
            assert!(
                !logs
                    .iter()
                    .any(|line| line.contains("client response delivery")),
                "{}",
                logs.join("\n")
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Relay framing: the client is told the framing the relay actually applies
// ---------------------------------------------------------------------------

/// The two relay callers: the simple proxy (an unrecognized path) and the
/// cache path's pass-through of a non-200 (a 404 for a `.deb`).
const RELAY_PATHS: [(&str, u16); 2] = [
    ("/debian/README.txt", 200),
    ("/debian/pool/main/s/smuggle/smuggle_1.0_amd64.deb", 404),
];

/// Relay the raw upstream response `head` + `body` for `path` to one
/// `Connection: close` client and return what that client read.
fn relay_raw_response(path: &str, head: &str, body: &[u8]) -> Vec<u8> {
    let mut reply = head.as_bytes().to_vec();
    reply.extend_from_slice(body);
    let upstream = MockUpstream::raw(&reply);
    let server = TestServer::for_mock("");
    let payload = request_payload(&[&format!("GET {} HTTP/1.1", upstream.url(path))]);
    raw_exchange(server.port, &payload, ReadMode::Drain)
}

/// The `Content-Length` / `Transfer-Encoding` lines of `response`.
fn framing_headers(response: &RawResponse) -> Vec<(&str, &str)> {
    response
        .headers
        .iter()
        .filter(|(name, _)| name == "content-length" || name == "transfer-encoding")
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

/// An upstream head whose framing headers disagree with each other (or
/// cannot be parsed) is refused with a 502 before any of it is relayed: the
/// relay and the client would otherwise frame the body differently, and the
/// tail of the body -- here a forged `HTTP/1.1 200` -- would become the
/// next response on the client's keep-alive connection.
#[test]
fn splice_relay_rejects_ambiguous_upstream_framing() {
    let forged: &[u8] = b"0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPWNED!";
    for (path, status) in RELAY_PATHS {
        for head in [
            // The relay framed by the first `Transfer-Encoding` (not
            // chunked, so by `Content-Length`); a client honouring the last
            // one decodes chunked and stops at `0\r\n\r\n`.
            format!(
                "HTTP/1.1 {status} X\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n",
                forged.len()
            ),
            // A coding the relay cannot frame.
            format!("HTTP/1.1 {status} X\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
            // Chunked twice is no framing at all.
            format!("HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"),
            // Conflicting duplicates: the relay framed by the first value.
            format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nContent-Length: 5\r\n\r\n",
                forged.len()
            ),
            format!("HTTP/1.1 {status} X\r\nContent-Length: 5, 6\r\n\r\n"),
            // Unparsable: the relay fell back to close-delimited framing but
            // kept the client's connection alive.
            format!("HTTP/1.1 {status} X\r\nContent-Length: abc\r\n\r\n"),
            format!("HTTP/1.1 {status} X\r\nContent-Length: +5\r\n\r\n"),
        ] {
            let raw = relay_raw_response(path, &head, forged);
            let (responses, leftover) = parse_http_responses(&raw);
            assert_eq!(
                responses.len(),
                1,
                "exactly one response expected for {head:?} via {path}, got {responses:?} + {:?}",
                String::from_utf8_lossy(&leftover)
            );
            assert!(
                leftover.is_empty(),
                "no trailing bytes expected for {head:?} via {path}, got {:?}",
                String::from_utf8_lossy(&leftover)
            );
            assert_eq!(
                responses[0].status, 502,
                "upstream head {head:?} via {path} must be refused: {responses:?}"
            );
            assert_eq!(responses[0].body, b"Upstream Error");
        }
    }
}

/// An acceptable upstream head is relayed with exactly one framing header,
/// written by the proxy from the framing it applies: never the upstream's
/// own lines, which may be duplicated, folded or nominated away by
/// `Connection:`.
#[test]
fn splice_relay_emits_its_own_framing_header() {
    for (path, status) in RELAY_PATHS {
        for (head, body, framing) in [
            // Identical duplicates collapse to one value (RFC 9110 §8.6).
            (
                format!("HTTP/1.1 {status} X\r\nContent-Length: 5, 5\r\n\r\n"),
                b"hello".as_slice(),
                ("content-length", "5"),
            ),
            (
                format!("HTTP/1.1 {status} X\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"),
                b"hello".as_slice(),
                ("content-length", "5"),
            ),
            // Nominating a framing header in `Connection:` must not strip
            // the framing the relay applies.
            (
                format!(
                    "HTTP/1.1 {status} X\r\nConnection: Content-Length\r\nContent-Length: 5\r\n\r\n"
                ),
                b"hello".as_slice(),
                ("content-length", "5"),
            ),
            (
                format!(
                    "HTTP/1.1 {status} X\r\nConnection: Transfer-Encoding\r\nTransfer-Encoding: chunked\r\n\r\n"
                ),
                b"5\r\nhello\r\n0\r\n\r\n".as_slice(),
                ("transfer-encoding", "chunked"),
            ),
            // Chunked wins over an accompanying `Content-Length`, which is
            // dropped (RFC 9112 §6.1).
            (
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 99\r\nTransfer-Encoding: Chunked\r\n\r\n"
                ),
                b"5\r\nhello\r\n0\r\n\r\n".as_slice(),
                ("transfer-encoding", "chunked"),
            ),
        ] {
            let raw = relay_raw_response(path, &head, body);
            let response = parse_http_response(&raw);
            assert_eq!(response.status, status, "{head:?} via {path}");
            assert_eq!(response.body, b"hello", "{head:?} via {path}");
            assert_eq!(
                framing_headers(&response),
                [framing],
                "{head:?} via {path}: {response:?}"
            );
        }
    }
}

/// A close-delimited upstream body can only be relayed as a close-delimited
/// body: the proxy announces `Connection: close` and closes after it, even
/// though the client asked for keep-alive.
#[test]
fn splice_relay_close_delimited_body_closes_the_client_connection() {
    for (path, status) in RELAY_PATHS {
        let upstream = MockUpstream::raw(
            format!("HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\n\r\nhello").as_bytes(),
        );
        let server = TestServer::for_mock("");
        let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n",
            upstream.url(path)
        )
        .unwrap();
        let mut raw = Vec::new();
        let read = stream.read_to_end(&mut raw);
        assert!(
            read.is_ok(),
            "the proxy must close the connection after a close-delimited body via {path} \
             ({read:?}); read so far: {:?}",
            String::from_utf8_lossy(&raw)
        );
        let response = parse_http_response(&raw);
        assert_eq!(response.status, status, "via {path}");
        assert_eq!(response.body, b"hello", "via {path}");
        assert_eq!(
            response.header("connection"),
            Some("close"),
            "via {path}: {response:?}"
        );
        assert!(
            framing_headers(&response).is_empty(),
            "via {path}: {response:?}"
        );
    }
}

/// An HTTP/1.0 client knows no chunked transfer coding (RFC 9112 §6.1), so
/// a chunked upstream body reaches it de-chunked: the decoded payload with
/// no framing header and `Connection: close`, and the proxy closes after it
/// -- even though the client asked for keep-alive, which a body without a
/// length cannot keep. Relaying `Transfer-Encoding: chunked` instead left
/// the client reading the raw encoding until a close that never came.
#[test]
fn splice_relay_dechunks_a_chunked_body_for_an_http10_client() {
    for (path, status) in RELAY_PATHS {
        let upstream =
            MockUpstream::fixed(ResponseSpec::chunked(status, &[b"hello", b", ", b"world"]));
        let server = TestServer::for_mock("");
        let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET {} HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
            upstream.url(path)
        )
        .unwrap();
        let mut raw = Vec::new();
        let read = stream.read_to_end(&mut raw);
        assert!(
            read.is_ok(),
            "the proxy must close the connection after a de-chunked body via {path} \
             ({read:?}); read so far: {:?}",
            String::from_utf8_lossy(&raw)
        );
        assert!(
            raw.starts_with(format!("HTTP/1.0 {status} ").as_bytes()),
            "via {path}: {:?}",
            String::from_utf8_lossy(&raw)
        );
        let response = parse_http_response(&raw);
        assert_eq!(response.status, status, "via {path}");
        assert_eq!(response.body, b"hello, world", "via {path}: {response:?}");
        assert_eq!(
            response.header("connection"),
            Some("close"),
            "via {path}: {response:?}"
        );
        assert!(
            framing_headers(&response).is_empty(),
            "via {path}: {response:?}"
        );
    }
}
