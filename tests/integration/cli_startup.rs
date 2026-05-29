//! Command-line flags, config validation, single-instance lock and the startup cache scan.

use std::time::Duration;

use tempfile::TempDir;

use crate::testbed::*;

// ---------------------------------------------------------------------------
// CLI flags and config validation (binary should exit cleanly)
// ---------------------------------------------------------------------------

#[test]
fn cli_version_prints_version_and_exits() {
    for flag in ["--version", "-V"] {
        let (status, stdout, _stderr) = run_binary(&[flag]);
        assert!(status.success(), "{flag}");
        assert!(
            stdout.contains("apt-cacher-rs"),
            "{flag} stdout should mention the binary name; got: {stdout}"
        );
        assert!(
            stdout.contains(env!("CARGO_PKG_VERSION")),
            "{flag} stdout should contain the crate version; got: {stdout}"
        );
    }
}

#[test]
fn cli_help_prints_usage_and_exits() {
    let (status, stdout, _stderr) = run_binary(&["--help"]);
    assert!(status.success());
    assert!(
        stdout.contains("Usage") || stdout.contains("usage"),
        "--help stdout should describe usage"
    );
    assert!(
        stdout.contains("--config-file"),
        "--help stdout should list known flags; got: {stdout}"
    );
}

#[test]
fn cli_missing_config_file_errors() {
    let tmp = TempDir::new().expect("tmpdir");
    let bogus = tmp.path().join("does-not-exist.conf");
    let (status, _stdout, stderr) = run_binary(&["-c", &bogus.to_string_lossy()]);
    assert!(!status.success(), "non-default missing config must error");
    assert!(
        stderr.contains("Failed to read") || stderr.contains("does-not-exist"),
        "stderr should explain the missing file: {stderr}"
    );
}

#[test]
fn second_instance_refuses_shared_cache_dir() {
    let server = TestServer::start();

    let tmp = TempDir::new().expect("tmpdir");
    let config = format!(
        "bind_addr = '127.0.0.1'\n\
         bind_port = {}\n\
         database_path = '{}'\n\
         cache_directory = '{}'\n\
         allowed_mirrors = ['deb.debian.invalid']\n\
         allowed_proxy_clients = ['127.0.0.1']\n",
        free_port(),
        tmp.path().join("second.db").to_string_lossy(),
        server.cache_dir().to_string_lossy(),
    );
    let conf = tmp.path().join("second.conf");
    std::fs::write(&conf, &config).expect("config write");

    let (status, _stdout, stderr) = run_binary(&["-c", &conf.to_string_lossy()]);
    assert!(
        !status.success(),
        "second instance on a locked cache dir must refuse to start"
    );
    assert!(
        stderr.contains("already in use by another apt-cacher-rs instance"),
        "stderr should name the instance conflict: {stderr}"
    );
}

/// Config validation rejects out-of-range and unknown keys, naming the
/// offending field on stderr, and the daemon exits non-zero without starting.
#[test]
fn invalid_config_values_are_rejected() {
    let tmp = TempDir::new().expect("tmpdir");
    for (key, line, accepted) in [
        (
            "database_slow_timeout",
            "database_slow_timeout = 0.5",
            &["database_slow_timeout", "Invalid"][..],
        ),
        ("http_timeout", "http_timeout = 1000", &["http_timeout"]),
        // 100 is below the 1024-byte minimum.
        ("buffer_size", "buffer_size = 100", &["buffer_size"]),
        (
            "logstore_capacity",
            "logstore_capacity = 9223372036854775807",
            &["logstore_capacity"],
        ),
        (
            "byhash_retention_days",
            "byhash_retention_days = 0",
            &["byhash_retention_days"],
        ),
        (
            "totally_made_up_key",
            "totally_made_up_key = 42",
            &["totally_made_up_key", "unknown"],
        ),
    ] {
        let conf = tmp.path().join(format!("{key}.conf"));
        std::fs::write(
            &conf,
            format!(
                "{line}\nallowed_mirrors = ['deb.debian.invalid']\n\
                 bind_addr = '127.0.0.1'\ncache_directory = '{}'\ndatabase_path = '{}'\n",
                tmp.path().join("cache").to_string_lossy(),
                tmp.path().join("test.db").to_string_lossy(),
            ),
        )
        .expect("write");
        let (status, _stdout, stderr) = run_binary(&["-c", &conf.to_string_lossy()]);
        assert!(!status.success(), "{key}: expected a non-zero exit");
        assert!(
            accepted.iter().any(|needle| stderr.contains(needle)),
            "{key}: stderr should explain the validation failure: {stderr}"
        );
    }
}

#[test]
fn startup_warns_when_neither_client_acl_matches_the_listener_family() {
    let server = TestServer::start_with_config("allowed_proxy_clients = ['::1']");
    server.expect_log(
        "Neither allowed_proxy_clients nor the effective allowed_webif_clients admits any client on listener 127.0.0.1",
        Duration::from_secs(2),
    );
}

#[test]
fn config_warning_http_only_mirror_not_allowed() {
    // http_only_mirrors entry not present in allowed_mirrors emits a warning
    // but the server still starts.
    let extra = "http_only_mirrors = ['notallowed.example.org']";
    let server = TestServer::start_with_config(extra);
    // warning should be emitted for unrelated http_only_mirrors entry
    server.expect_log("not permitted by allowed_mirrors", Duration::from_secs(2));
}

#[test]
fn config_warning_missing_http_port_matches_request_refusal() {
    let server = TestServerBuilder::new()
        .allowed_mirrors(&["mirror.example"])
        .config("allowed_mirror_ports = [443]\nhttps_upgrade_mode = 'Always'")
        .start();
    server.expect_log(
        "allowed_mirror_ports does not list 80",
        Duration::from_secs(2),
    );
    assert_served_status(
        &server,
        "http://mirror.example/debian/dists/stable/InRelease",
        403,
        "Unauthorized port",
    );
}

#[test]
fn config_warning_explicit_default_without_effect() {
    // "Set but has no effect" is decided by the key's presence in the file,
    // not by its value: spelling out the default `[443]` next to a disabled
    // tunnel still warns, and the server still starts.
    let extra = "https_tunnel_enabled = false\nhttps_tunnel_allowed_ports = [443]";
    let server = TestServer::start_with_config(extra);
    let needle =
        "https_tunnel_allowed_ports is set but has no effect while https_tunnel_enabled is false";
    // warning should be emitted for an explicitly defaulted https_tunnel_allowed_ports
    server.expect_log(needle, Duration::from_secs(2));
}

#[test]
fn config_warning_tunnel_enabled_without_allowed_mirrors() {
    // The tunnel ACL is fail-closed: enabled tunneling with an empty
    // https_tunnel_allowed_mirrors refuses every CONNECT, which deserves a
    // startup warning so the operator sees why.
    let server = TestServer::start_with_config("https_tunnel_enabled = true");
    let needle = "https_tunnel_allowed_mirrors is empty; every CONNECT request will be refused";
    // warning should be emitted for tunneling enabled without allowed tunnel mirrors
    server.expect_log(needle, Duration::from_secs(2));
}

// ---------------------------------------------------------------------------
// Startup cache-scan and task_setup paths
// ---------------------------------------------------------------------------

#[test]
fn startup_clears_cache_tmp_directory() {
    // task_setup empties cache/.apt-cacher-rs.tmp/ on startup.
    let stale_marker = "stale_partial_should_be_removed";
    let server = TestServerBuilder::new()
        .prepare_cache(move |cache| {
            let tmp = cache.join(".apt-cacher-rs.tmp");
            std::fs::create_dir_all(&tmp).expect("tmp");
            std::fs::write(tmp.join(stale_marker), b"old data").expect("seed");
        })
        .start();

    let stale_path = server
        .cache_dir()
        .join(".apt-cacher-rs.tmp")
        .join(stale_marker);
    assert!(
        !stale_path.exists(),
        "task_setup should have emptied cache/.apt-cacher-rs.tmp; {stale_path:?} still present"
    );

    // Sanity: the server still serves the dashboard.
    assert_eq!(webif_get(&server, "/").status(), 200);
}

#[test]
fn startup_rejects_log_override_in_scratch_before_opening_or_purging_it() {
    let tmp = TempDir::new().expect("tmpdir");
    let cache = tmp.path().join("cache");
    let scratch = cache.join(".apt-cacher-rs.tmp");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let log_file = scratch.join("daemon.log");
    std::fs::write(&log_file, b"old logs").expect("seed existing log");

    // If the path guard regresses, a bound port still makes the command exit.
    let occupant = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a port");
    let port = occupant.local_addr().expect("local addr").port();
    let config = write_startup_config(&tmp, port, &cache, &tmp.path().join("test.db"));
    let (status, _stdout, stderr) = run_binary(&[
        "-c",
        &config.to_string_lossy(),
        "--log-file",
        &log_file.to_string_lossy(),
    ]);

    assert!(!status.success());
    assert!(
        stderr.contains("is inside cache scratch directory"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read(&log_file).expect("preserved log"),
        b"old logs"
    );
}

#[test]
fn startup_preserves_tmp_hosts_aliases_and_ambiguous_legacy_leftovers() {
    for host in ["tmp", "mirror.example"] {
        let server = TestServerBuilder::new()
            .allowed_mirrors(&["tmp", "mirror.example"])
            .config("https_upgrade_mode = 'Never'\ndb_batch_flush_interval_secs = 1\naliases = [['tmp', ['mirror.example']]]")
            .prepare_cache(|cache| {
                std::fs::create_dir_all(cache.join("tmp/debian")).expect("host");
                std::fs::write(cache.join("tmp/debian/foo_1_amd64.deb"), b"package").expect("package");
                std::fs::write(cache.join("tmp/ambiguous-old-file"), b"preserve").expect("legacy leftover");
            }).start();
        for port in ["", ":80"] {
            assert_served(
                &server,
                format!("http://{host}{port}/debian/pool/main/f/foo/foo_1_amd64.deb"),
                b"package",
            );
        }
        server.run_cleanup_after_flush(1);
        assert!(server.cache_dir().join("tmp/ambiguous-old-file").exists());
        assert!(
            server
                .cache_dir()
                .join("tmp/debian/foo_1_amd64.deb")
                .exists()
        );
        assert!(!server.log_has("Purged 1 leftover entries"));
        let server = TestServerBuilder::new()
            .allowed_mirrors(&["tmp", "mirror.example"])
            .config("https_upgrade_mode = 'Never'\naliases = [['tmp', ['mirror.example']]]")
            .restart(server);
        for port in ["", ":80"] {
            assert_served(
                &server,
                format!("http://{host}{port}/debian/pool/main/f/foo/foo_1_amd64.deb"),
                b"package",
            );
        }
        assert!(server.cache_dir().join("tmp/ambiguous-old-file").exists());
        assert!(
            server.log_has("Startup cache size: 4.10kB in 1 files"),
            "registered tmp host must count toward quota"
        );
    }
}

#[test]
fn startup_logs_unrecognized_cache_entry() {
    // task_cache_scan warns on entries that don't match a known mirror dir.
    let server = TestServerBuilder::new()
        .prepare_cache(|cache| {
            std::fs::write(cache.join("stray-file"), b"oops").expect("seed file");
            std::fs::create_dir_all(cache.join("not-a-mirror.example")).expect("seed dir");
        })
        .start();

    // cache scan should warn about stray entries
    server.expect_log(
        " in the cache directory; not counting it",
        Duration::from_secs(3),
    );

    assert_eq!(webif_get(&server, "/").status(), 200);
}

#[test]
fn startup_scans_existing_mirror_dir() {
    // A mirror directory with a .deb file plus a dists/ subtree should be
    // walked successfully and its size reflected in startup logs.
    let server = TestServerBuilder::new()
        .prepare_cache(|cache| {
            let mirror = cache.join("deb.debian.invalid/debian");
            let dists = mirror.join("dists");
            let by_hash = dists.join("by-hash");
            std::fs::create_dir_all(&by_hash).expect("by-hash");
            std::fs::write(mirror.join("foo_1.0_amd64.deb"), b"content").expect("deb");
            std::fs::write(dists.join("Release"), b"Origin: Debian\n").expect("release");
            std::fs::write(by_hash.join("abcd1234"), b"hash content").expect("byhash");
        })
        .start();

    // The scan only descends into mirror directories the database knows
    // (`task_cache_scan` matches top-level entries against the registered
    // mirrors). With a fresh DB the seeded `deb.debian.invalid` tree is reported
    // as unrecognized and excluded, so the summary counts nothing -- not the
    // 34 bytes in three files sitting there.
    // cache scan should report its total
    server.expect_log(
        "Startup cache size: 0B in 0 files (quota=unlimited, ",
        Duration::from_secs(3),
    );
    assert!(
        server.log_has(
            "/cache/deb.debian.invalid` in the cache directory; no registered mirror matches it, so not counting it or its contents towards the cache size"
        ),
        "the unregistered mirror directory must be reported as excluded:\n{}",
        server.log_snapshot().join("\n")
    );

    // After scan, a request to a seeded .deb should hit cache.
    assert_served(
        &server,
        "http://deb.debian.invalid/debian/pool/main/f/foo/foo_1.0_amd64.deb",
        b"content",
    );
}

#[test]
fn startup_scan_warns_on_anomalous_cache_entries() {
    // task_cache_scan must warn (and keep running) on non-directory entries
    // at the cache root: stray regular files, symlinks, and FIFOs each take
    // a dedicated anomaly branch.
    let server = TestServerBuilder::new()
        .prepare_cache(|cache| {
            std::fs::write(cache.join("stray-file.bin"), b"junk").expect("seed stray file");
            std::os::unix::fs::symlink("/nonexistent", cache.join("dangling-link"))
                .expect("seed symlink");
            nix::unistd::mkfifo(
                &cache.join("stray-fifo"),
                nix::sys::stat::Mode::from_bits_truncate(0o666),
            )
            .expect("seed FIFO");
        })
        .start();

    // stray regular file should be warned about
    server.expect_log("Unrecognized regular file entry `", Duration::from_secs(5));
    // symlink should be warned about
    server.expect_log("Unrecognized symlink entry `", Duration::from_secs(5));
    // FIFO should be warned about
    server.expect_log("Unrecognized non-regular entry `", Duration::from_secs(5));

    // The three needles above stop at the `{path}` placeholder, and the symlink
    // one is also emitted for mirror directories and their sub-directories. Pin
    // the cache-root arm by requiring the kind and the cache-root consequence
    // clause on the SAME line (the path sits between them).
    assert!(
        server.log_snapshot().iter().any(|line| {
            line.contains("Unrecognized symlink entry `")
                && line.contains(" in the cache directory; not counting it")
        }),
        "the symlink warn must come from the cache-root scan arm"
    );

    // The server must still serve requests despite the anomalies.
    assert_eq!(webif_get(&server, "/").status(), 200);
}

// ---------------------------------------------------------------------------
// Startup failures past config validation
// ---------------------------------------------------------------------------

/// Write a minimal config into `tmp` binding `port` and run the binary to
/// completion, returning its exit status and stderr. `cache` and `db` are
/// the paths the config points at.
fn run_with_paths(
    tmp: &TempDir,
    port: u16,
    cache: &std::path::Path,
    db: &std::path::Path,
) -> (std::process::ExitStatus, String) {
    let conf = write_startup_config(tmp, port, cache, db);
    let (status, _stdout, stderr) = run_binary(&["-c", &conf.to_string_lossy()]);
    (status, stderr)
}

/// The config file [`run_with_paths`] runs the binary with.
fn write_startup_config(
    tmp: &TempDir,
    port: u16,
    cache: &std::path::Path,
    db: &std::path::Path,
) -> std::path::PathBuf {
    let config = format!(
        "bind_addr = '127.0.0.1'\n\
         bind_port = {port}\n\
         database_path = '{}'\n\
         cache_directory = '{}'\n\
         allowed_mirrors = ['deb.debian.invalid']\n",
        db.to_string_lossy(),
        cache.to_string_lossy(),
    );
    let conf = tmp.path().join("startup.conf");
    std::fs::write(&conf, &config).expect("config write");
    conf
}

#[test]
fn startup_warns_when_scratch_cleanup_removes_the_sqlite_tmpdir_override() {
    let tmp = TempDir::new().expect("tmpdir");
    let cache = tmp.path().join("cache");
    let override_dir = cache.join(".apt-cacher-rs.tmp/sqlite");
    std::fs::create_dir_all(&override_dir).expect("create SQLite temp directory");

    let occupant = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a port");
    let port = occupant.local_addr().expect("local addr").port();
    let config = write_startup_config(&tmp, port, &cache, &tmp.path().join("test.db"));
    let (status, _stdout, stderr) = run_binary_with_env(
        &["-c", &config.to_string_lossy()],
        &[("SQLITE_TMPDIR", &override_dir)],
    );

    assert!(!status.success(), "held port ends the run: {stderr}");
    assert!(stderr.contains("Failed to bind the listener"), "{stderr}");
    assert!(
        stderr.contains("is unavailable for temporary files after cache setup"),
        "{stderr}"
    );
    assert!(!override_dir.exists());
}

#[cfg(feature = "tls_hyper")]
#[test]
fn startup_warns_about_unusable_native_ca_overrides() {
    let tmp = TempDir::new().expect("tmpdir");
    let bad_bundle = tmp.path().join("invalid.pem");
    std::fs::write(&bad_bundle, b"not a PEM").expect("write fixture");
    let missing_dir = tmp.path().join("missing");

    let server = TestServerBuilder::new()
        .env("SSL_CERT_FILE", &bad_bundle)
        .env("SSL_CERT_DIR", &missing_dir)
        .start();

    for (variable, path) in [
        ("SSL_CERT_FILE", bad_bundle),
        ("SSL_CERT_DIR entry", missing_dir),
    ] {
        server.expect_log(
            &format!(
                "{variable} `{}` is unusable by native TLS",
                path.to_string_lossy()
            ),
            Duration::from_secs(2),
        );
    }
}

/// An OpenSSL that cannot set up a TLS context (only its null provider
/// active) fails the start with an error in every native-TLS build: no
/// panic (exit 101 in a test build, an abort in a release one), and no
/// start that would fail each TLS connect instead.
#[cfg(feature = "tls_hyper")]
#[test]
fn startup_fails_cleanly_when_native_tls_cannot_initialise() {
    // The failure is injected through OpenSSL 3's provider mechanism, which
    // OpenSSL 1.x and LibreSSL (reporting itself as 2.0.0) lack.
    if openssl::version::number() < 0x3000_0000 {
        eprintln!(
            "skipping startup_fails_cleanly_when_native_tls_cannot_initialise: needs OpenSSL 3, linked {}",
            openssl::version::version()
        );
        return;
    }
    let tmp = TempDir::new().expect("tmpdir");
    let openssl_conf = tmp.path().join("null-provider.cnf");
    std::fs::write(
        &openssl_conf,
        "openssl_conf = openssl_init\n\
         [openssl_init]\n\
         providers = providers\n\
         [providers]\n\
         null = null_provider\n\
         [null_provider]\n\
         activate = 1\n",
    )
    .expect("OpenSSL config write");
    // Held port: a TLS stack that does initialise ends the run at the bind
    // instead of leaving a daemon running.
    let occupant = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a port");
    let port = occupant.local_addr().expect("local addr").port();
    let conf = write_startup_config(
        &tmp,
        port,
        &tmp.path().join("cache"),
        &tmp.path().join("test.db"),
    );
    let (status, _stdout, stderr) = run_binary_with_env(
        &["-c", &conf.to_string_lossy()],
        &[("OPENSSL_CONF", &openssl_conf)],
    );
    drop(occupant);
    assert_eq!(status.code(), Some(1), "a clean failure exit: {stderr}");
    assert!(
        stderr.contains("failed to initialise the native TLS client"),
        "stderr should name the TLS setup failure: {stderr}"
    );
}

/// Console records go through the log worker's queue: with stderr already
/// full when the daemon starts, it still binds and answers, where an inline
/// writer would block on its first line before the listener exists. Once the
/// pipe drains, the queued lines and the shutdown summary arrive in order.
#[test]
fn console_logging_keeps_serving_while_stderr_is_stalled() {
    with_port_retry(serve_with_stalled_stderr);
}

fn serve_with_stalled_stderr(port: u16) -> Option<()> {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;

    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use nix::sys::signal::Signal;

    let tmp = TempDir::new().expect("tmpdir");
    let conf = write_startup_config(
        &tmp,
        port,
        &tmp.path().join("cache"),
        &tmp.path().join("test.db"),
    );

    let (mut stderr_rx, mut stderr_tx) = std::io::pipe().expect("stderr pipe");
    fcntl(&stderr_tx, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).expect("non-blocking pipe");
    while stderr_tx.write(&[b'\n'; 4096]).is_ok() {}
    // Blocking again, or the daemon's writes would fail with EAGAIN instead
    // of waiting.
    fcntl(&stderr_tx, FcntlArg::F_SETFL(OFlag::empty())).expect("blocking pipe");

    let mut child = Daemon::spawn(
        daemon_command()
            .args(["-c", &conf.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(stderr_tx),
    );

    let bound = wait_until(Duration::from_secs(10), || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    let status = if bound {
        send_raw_request(port, "GET / HTTP/1.1")
    } else {
        0
    };

    let signal = child.signal(Signal::SIGTERM);
    let (log_tx, log_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut log = String::new();
        let read = stderr_rx.read_to_string(&mut log).map(|_bytes| log);
        drop(log_tx.send(read));
    });
    let log = log_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("stderr closes once the daemon exits")
        .expect("stderr reads as UTF-8");
    let exit = child
        .wait_for_exit(Duration::from_secs(5))
        .expect("daemon shutdown");

    // The full pipe prevents using the ready line as a startup barrier.
    // Once drained, confirm we reached this daemon and retry a port clash.
    if log.contains("Failed to bind the listener") {
        return None;
    }
    signal.expect("SIGTERM");
    assert!(
        bound && log.contains("Ready and listening"),
        "the daemon must bind while its stderr is full: {log}"
    );
    assert_eq!(
        status, 200,
        "the dashboard must answer while stderr is full"
    );
    assert!(exit.success(), "clean SIGTERM exit: {exit:?}\n{log}");
    let summary = log.find("SIGTERM shutdown summary");
    let stopped = log.rfind("Stopped");
    assert!(
        matches!((summary, stopped), (Some(summary), Some(stopped)) if summary < stopped),
        "the shutdown summary, then the final line: {log}"
    );
    Some(())
}

/// A listener already bound to the configured address makes the daemon
/// abort with the bind error; the explicit `127.0.0.1` bind address takes
/// no IPv4-fallback detour.
#[test]
fn startup_fails_when_the_port_is_already_bound() {
    let tmp = TempDir::new().expect("tmpdir");
    let occupant = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a port");
    let port = occupant.local_addr().expect("local addr").port();
    let (status, stderr) = run_with_paths(
        &tmp,
        port,
        &tmp.path().join("cache"),
        &tmp.path().join("test.db"),
    );
    drop(occupant);
    assert!(!status.success(), "a bind failure must abort startup");
    assert!(
        stderr.contains(&format!(
            "Failed to bind the listener to 127.0.0.1:{port}; aborting startup:"
        )),
        "stderr should name the bind failure: {stderr}"
    );
}

/// `cache_directory` naming a regular file: `task_setup` cannot create or
/// use it and the daemon aborts before listening.
#[test]
fn startup_fails_when_cache_directory_is_a_regular_file() {
    let tmp = TempDir::new().expect("tmpdir");
    let cache = tmp.path().join("cache-file");
    std::fs::write(&cache, b"not a directory").expect("seed file");
    let (status, stderr) = run_with_paths(&tmp, free_port(), &cache, &tmp.path().join("test.db"));
    assert!(
        !status.success(),
        "a file as cache_directory must abort startup"
    );
    assert!(
        stderr.contains("Failed to prepare the cache directory; aborting startup:"),
        "stderr should name the setup failure: {stderr}"
    );
    assert!(
        stderr.contains(&format!("`{}`", cache.to_string_lossy())),
        "stderr should name the offending path: {stderr}"
    );
}

/// `cache_directory` below a read-only parent cannot be created.
#[test]
fn startup_fails_when_cache_directory_parent_is_unwritable() {
    if nix::unistd::geteuid().is_root() {
        eprintln!(
            "skipping startup_fails_when_cache_directory_parent_is_unwritable: CAP_DAC_OVERRIDE defeats a read-only parent"
        );
        return;
    }
    let tmp = TempDir::new().expect("tmpdir");
    let parent = tmp.path().join("readonly");
    std::fs::create_dir(&parent).expect("mkdir parent");
    let orig = std::fs::metadata(&parent)
        .expect("stat parent")
        .permissions();
    let mut readonly = orig.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&parent, readonly).expect("chmod parent");

    let cache = parent.join("cache");
    let (status, stderr) = run_with_paths(&tmp, free_port(), &cache, &tmp.path().join("test.db"));

    // Restore before asserting so a failure does not leave a read-only
    // tempdir behind for TempDir::drop.
    std::fs::set_permissions(&parent, orig).expect("restore parent mode");
    assert!(
        !status.success(),
        "an uncreatable cache_directory must abort startup"
    );
    assert!(
        stderr.contains("Failed to prepare the cache directory; aborting startup:"),
        "stderr should name the setup failure: {stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "Failed to create directory `{}`",
            cache.to_string_lossy()
        )),
        "stderr should name the failed action and path: {stderr}"
    );
}

/// `database_path` inside a directory that does not exist: SQLite cannot
/// create the file and the daemon aborts with the database error.
#[test]
fn startup_fails_when_database_directory_is_missing() {
    let tmp = TempDir::new().expect("tmpdir");
    let db = tmp.path().join("no-such-dir").join("test.db");
    let (status, stderr) = run_with_paths(&tmp, free_port(), &tmp.path().join("cache"), &db);
    assert!(
        !status.success(),
        "an unopenable database must abort startup"
    );
    assert!(
        stderr.contains(&format!(
            "Failed to open database `{}`; aborting startup:",
            db.to_string_lossy()
        )),
        "stderr should name the database failure: {stderr}"
    );
}
