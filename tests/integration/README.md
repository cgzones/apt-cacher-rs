# Integration tests

These tests launch the built `apt-cacher-rs` binary with a temporary cache,
SQLite database and config. HTTP and TLS upstreams run on loopback. Use
[Nextest](https://nexte.st/) so each test gets its own process. Mock listeners
live until process exit, and some unit tests compare process-wide counters.

## Running the suite

Run as an unprivileged user on Linux with a temporary filesystem that
supports user extended attributes. Tests that depend on permission failures
skip when run as root. CI sets `APT_CACHER_RS_REQUIRE_IPV6=1` so missing IPv6
loopback support fails the run. Without it, IPv6 tests can skip.

From the repository root, run the integration target or select a module
by name.

```sh
cargo nextest run --locked --test integration
cargo nextest run --locked --test integration --features splice --no-capture splice_range::
```

For changes to shared fixtures, exercise both TLS backends and the different
HTTP paths. The first command uses the default Hyper, rustls and sendfile
features. The last runs splice without Hyper.

```sh
cargo nextest run --locked --all-targets
cargo nextest run --locked --all-targets --no-default-features --features hyper,tls_hyper
cargo nextest run --locked --all-targets --features splice
cargo nextest run --locked --all-targets --no-default-features --features splice,tls_hyper
```

## Adding a test

Add the test to the relevant module in [main.rs](main.rs). Gate a whole
module there when all its tests need the same feature. The TLS tests that
load a mock certificate through `SSL_CERT_FILE` require a build without
`webpki-roots`.

- Use `TestServer::start()` for a pre-seeded cache hit or request rejection.
  The default mirror is `deb.debian.invalid`. For a miss, use
  `TestServer::for_mock("")` and a [mock upstream](mock_upstream.rs).
  This disables HTTPS probing so the mock sees only the intended HTTP
  requests. Pass extra TOML settings in the string.
- Use `TestServerBuilder` to prepare files before startup, bind to another
  address, trust a test certificate or restart with the same database.
  The [testbed](testbed.rs) allows ephemeral mirror ports, enables CONNECT
  and sets the free space floor to zero unless the test overrides them.
- Use `assert_served` for a 200 response with a known body and
  `assert_served_status` for other statuses. The proxy client leaves
  redirects to the daemon. For raw HTTP, `ReadMode::Single` can return
  just the headers. Use `request_payload` and `ReadMode::Drain` to check a
  complete response or pipeline.
- Count requests with `recorded_requests()` or `recorded_paths()`.
  `connection_count()` also counts failed TLS handshakes, and a single
  connection can carry several requests. A responder's request number
  starts at one and spans all connections.

## Waiting for asynchronous work

A response can reach the client before the cache rename, log write or
database flush. Wait for a positive completion event before asserting that
a file, log entry or extra request is absent.

- Use `wait_for_cached` or `assert_cached` after a download. Use
  `Reply::Held` and a `Gate` to keep a transfer in flight for a second client.
- Use `expect_log` or `wait_for_log_line` before inspecting a log snapshot.
  The harness captures stderr and reports it on failure.
- Before `run_cleanup`, wait for the mirror to be registered. If cleanup
  needs origin rows, fetch a real architecture index from the mock, set
  `db_batch_flush_interval_secs = 1` and call `run_cleanup_after_flush`.
  A cache hit alone cannot register a new origin. Each cleanup checks the
  expected mirror count so an empty run cannot pass by accident.
- For tests that edit cache files externally, follow the
  [threat model](../../docs/threat-model.md). Prefer `prepare_cache` when
  the startup scan should count the files. If the test adds files after
  startup, `expect_unaccounted_cache_files` permits only the resulting
  accounting underflows on partial or cleanup removal.

## Testing cleanup

- Backdating the modification time works for stale partial downloads.
  Packages and by-hash files use birth time where available, and index
  metadata uses the later of birth time and modification time. Linux
  `set_times` leaves birth time unchanged. To test expiry reliably, pass a
  future `now` in a [sweep unit test](../../src/cleanup/sweep.rs).
- Cleanup can skip hashing a file when its verification marker still
  matches the inode, size, modification time and expected digest. For a
  same-size rewrite in place, explicitly advance the modification time
  beyond the recorded value. See `cleanup_rehashes_a_verified_deb_rewritten_in_place`
  in [cleanup_signals.rs](cleanup_signals.rs).
