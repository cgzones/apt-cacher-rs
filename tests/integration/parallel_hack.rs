//! The experimental parallel-download hack: a large cache miss is answered
//! with a `Retry-After` nudge while the download keeps running, and the
//! client's retry late-joins it.
//!
//! Ungated on purpose. The gate, the response head and the log wording live
//! in `src/parallel_hack.rs` and are shared by both backends, so the same
//! four assertions must hold whether the download is finished by hyper's
//! `download_file` (hyper builds) or by `splice/detached.rs` (splice builds).

use std::time::Duration;

use crate::mock_upstream::*;
use crate::testbed::*;

/// ~20 KiB, comfortably above the `1Ki` minsize the nudging configs use and
/// small enough that the metered upstream finishes it inside a test.
fn nudge_body() -> Vec<u8> {
    resume_test_body(20 * 1024)
}

/// Config for a server that nudges: hack on, `Retry-After: 1`, a 1 KiB
/// minsize so [`nudge_body`] qualifies, and a parallel cap far above the one
/// download these tests start (so the probability stays at 1 and the nudge is
/// deterministic).
fn nudging_config(minsize: &str) -> String {
    mock_config(&format!(
        "experimental_parallel_hack_enabled = true\n\
         experimental_parallel_hack_retryafter = 1\n\
         experimental_parallel_hack_minsize = '{minsize}'\n\
         experimental_parallel_hack_maxparallel = 4\n"
    ))
}

const NUDGE_URL_PATH: &str = "/debian/pool/main/n/nudge/nudge_1.0_amd64.deb";
const NUDGE_CACHE_REL: &str = "debian/nudge_1.0_amd64.deb";

/// The whole point of the hack on one connection: the first request is
/// answered with the configured 429 (keep-alive, `Retry-After`, a non-empty
/// body -- apt fails an empty error body permanently), and the pipelined
/// retry late-joins the still-running download and receives the full body
/// without a second upstream fetch.
#[test]
fn nudge_then_retry_late_joins_on_same_connection() {
    let body = nudge_body();
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(20));
    let server = TestServer::start_with_config(&nudging_config("1Ki"));

    let request = format!("GET {} HTTP/1.1", upstream.url(NUDGE_URL_PATH));
    let (responses, leftover) = parse_http_responses(&raw_exchange(
        server.port,
        &request_payload(&[&request, &request]),
        ReadMode::Drain,
    ));

    assert_eq!(
        responses.len(),
        2,
        "expected the nudge and the retry; got {responses:?} (leftover {} bytes)",
        leftover.len()
    );
    assert_eq!(responses[0].status, 429, "the first request is nudged");
    assert_eq!(responses[0].header("retry-after"), Some("1"));
    assert_eq!(
        responses[0].header("connection"),
        Some("keep-alive"),
        "the nudge must leave the connection open for the retry"
    );
    assert_eq!(
        responses[0].body, b"Download in progress",
        "apt needs a non-empty body to treat the nudge as retryable"
    );
    assert!(
        responses[0].header("server").is_none(),
        "a nudge answers on the origin's behalf and carries no Server"
    );

    assert_eq!(responses[1].status, 200, "the retry gets the file");
    assert_eq!(responses[1].body, body, "the retry gets the whole body");

    assert_eq!(
        upstream.connection_count(),
        1,
        "the retry must late-join the nudged download, not refetch"
    );

    server.wait_for_cached(&upstream.cache_rel(NUDGE_CACHE_REL), body.len());
    let completion = server.wait_for_log_line("Finished download of file", Duration::from_secs(10));
    // the shared gate must log the nudge
    server.expect_log("Trying parallel download hack", Duration::from_secs(10));

    // Which backend finished it: splice builds must run the detached task
    // (`via splice`), not silently degrade to some other path.
    if cfg!(feature = "splice") {
        assert!(
            completion.contains("via splice"),
            "the splice backend must finish the nudged download itself: {completion}"
        );
    }
}

/// The nudged download runs to completion with nobody listening: the client
/// reads the 429 and its connection closes, yet the file lands in the cache
/// and a later request is served from it without a second upstream fetch.
#[test]
fn nudged_download_completes_without_client() {
    let body = nudge_body();
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(20));
    let server = TestServer::start_with_config(&nudging_config("1Ki"));
    let url = upstream.url(NUDGE_URL_PATH);

    // `request_payload` appends `Connection: close`, so the daemon closes the
    // socket right after the nudge -- no client remains for the download.
    let nudge = parse_http_response(&raw_exchange(
        server.port,
        &request_payload(&[&format!("GET {url} HTTP/1.1")]),
        ReadMode::Drain,
    ));
    assert_eq!(nudge.status, 429, "the request is nudged");
    assert_eq!(nudge.body, b"Download in progress");

    // The commit proves the client-less download finished on its own.
    server.wait_for_cached(&upstream.cache_rel(NUDGE_CACHE_REL), body.len());
    // the client-less download must report its completion
    server.expect_log("Finished download of file", Duration::from_secs(10));

    assert_served(&server, &url, &body);
    assert_eq!(
        upstream.connection_count(),
        1,
        "the cached copy must answer the fresh request"
    );
}

/// A file at or below `experimental_parallel_hack_minsize` is served
/// normally: nudging a small file would cost a round trip and buy apt nothing.
#[test]
fn nudge_skipped_below_minsize() {
    let body = nudge_body();
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(20));
    // 1 MiB minsize against the ~20 KiB body.
    let server = TestServer::start_with_config(&nudging_config("1Mi"));

    assert_served(&server, upstream.url(NUDGE_URL_PATH), &body);
    // Load-bearing sync point: wait for the request to actually finish
    // before trusting the log's silence on nudging. Hyper always names an
    // unnudged download "Finished download of ..." (with a "volatile "
    // infix for a volatile resource, so the needle stops short of "file");
    // splice's fused serve-and-cache completion carries no such literal but
    // always tags itself "via splice" (see `log_splice_completion`), so
    // either needle proves the request ran to completion.
    // the request must complete before trusting the no-nudge log assertion
    server.expect_log_any(
        &["Finished download of", "via splice"],
        Duration::from_secs(10),
    );
    assert!(
        !server.log_has("Trying parallel download hack"),
        "a file below minsize must not be nudged:\n{}",
        server.log_snapshot().join("\n")
    );
}

/// Volatile resources are never nudged, however large: apt cannot decide what
/// to fetch next without the index in hand, so a retry buys nothing.
#[test]
fn nudge_skipped_for_volatile() {
    let body = nudge_body();
    let upstream = MockUpstream::metered(&body, 500, Duration::from_millis(20));
    let server = TestServer::start_with_config(&nudging_config("1Ki"));

    assert_served(
        &server,
        upstream.url("/debian/dists/stable/InRelease"),
        &body,
    );
    // See `nudge_skipped_below_minsize` for why both needles are needed.
    // the request must complete before trusting the no-nudge log assertion
    server.expect_log_any(
        &["Finished download of", "via splice"],
        Duration::from_secs(10),
    );
    assert!(
        !server.log_has("Trying parallel download hack"),
        "a volatile resource must not be nudged:\n{}",
        server.log_snapshot().join("\n")
    );
}
