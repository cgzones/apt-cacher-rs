#![expect(
    clippy::tests_outside_test_module,
    reason = "this entire integration target contains tests"
)]
#![expect(
    clippy::disallowed_types,
    reason = "socket deadlines and timing assertions need std::time::Instant"
)]
#![allow(
    clippy::too_many_lines,
    reason = "keep the setup, exchange and assertions for a protocol scenario together"
)]
#![allow(
    clippy::panic,
    clippy::print_stderr,
    reason = "test failures report the daemon log and the offending wire data"
)]

mod mock_upstream;
mod testbed;

mod acl;
mod aliases;
mod cache_hits;
mod cleanup_signals;
mod cli_startup;
mod concurrency;
mod conditional;
mod connect;
mod headers;
mod index_age;
mod integrity;
mod ipv6;
mod log_credentials;
mod parallel_hack;
mod per_ip_limit;
mod range;
mod request_surface;
mod resume;
#[cfg(feature = "splice")]
mod splice_passthrough;
#[cfg(feature = "splice")]
mod splice_proxy;
#[cfg(feature = "splice")]
mod splice_range;
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
mod splice_tls;
mod upstream;
mod volatile_metrics;
mod web_interface;

use std::time::Duration;

use testbed::{TestServer, install_loud_panic_hook, on_test_thread};

// ---------------------------------------------------------------------------
// Testbed self-checks
// ---------------------------------------------------------------------------

/// The panic hook promotes a background helper's panic into a test failure but
/// must ignore panics on test threads. Promoting those would let an unrelated
/// test's `TestServer::drop` consume the global flag and fail in its place, and
/// that substitute failure would re-arm the flag and cascade onwards.
#[test]
fn panic_hook_marks_only_test_threads() {
    install_loud_panic_hook();
    assert!(
        on_test_thread(),
        "a server constructor must mark its libtest thread"
    );
    let helper_marked = std::thread::spawn(on_test_thread)
        .join()
        .expect("helper thread");
    assert!(
        !helper_marked,
        "a detached helper thread must stay unmarked so its panics still count"
    );
}

/// The daemon's 512 MiB `min_disk_free` floor would make every cache miss
/// depend on the free space of the runner's temp filesystem, so the testbed
/// disables it -- unless the test's config sets the key itself, which must
/// then win (TOML rejects a duplicate key, so the daemon would not start).
/// Read back from the debug-level `Configuration: Config { .. }` dump.
#[test]
fn testbed_disables_min_disk_free_unless_the_config_sets_it() {
    // Mentioning a key in a comment must not suppress its default.
    let server = TestServer::start_with_config("# min_disk_free = '1Mi'");
    // the default testbed config must disable min_disk_free
    server.expect_log("min_disk_free: None", Duration::from_secs(5));
    drop(server);

    let server = TestServer::start_with_config("min_disk_free = '1Mi'");
    // a config carrying min_disk_free keeps its own value
    server.expect_log("min_disk_free: Some(1048576)", Duration::from_secs(5));
}
