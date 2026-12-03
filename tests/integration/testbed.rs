//! Shared testbed for the integration tests: the `TestServer` harness that
//! spawns the built `apt-cacher-rs` binary, raw-socket request helpers,
//! reqwest client constructors, and misc config/assertion utilities.

use std::cell::Cell;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Once, mpsc};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use parking_lot::{Condvar, Mutex};
use tempfile::TempDir;

use crate::mock_upstream::{MOCK_LAST_MODIFIED, MockUpstream};
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
use crate::mock_upstream::{ResponseSpec, TlsOpts};

/// Process-wide flag set by our panic hook when a *helper* thread panics.
/// Tests spawn many detached helpers (mock upstreams, barrier waiters, log
/// drainers) whose panics would otherwise be silent. `TestServer::drop`
/// consults this flag and, if the test thread itself isn't already unwinding,
/// promotes a background panic into a visible test failure.
///
/// Panics on a test thread are deliberately excluded (see [`ON_TEST_THREAD`]).
static ANY_THREAD_PANICKED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Marks a libtest thread that has constructed a server. Its panics are
    /// already reported by libtest as that test's own failure, so the hook must
    /// not also arm [`ANY_THREAD_PANICKED`]: the flag is global and consumed by
    /// whichever `TestServer::drop` runs next, so an unrelated test would fail
    /// in the real one's place -- and because that substitute failure is itself
    /// a panic, it would re-arm the flag and cascade through every remaining
    /// test (one genuine failure once produced 98).
    ///
    /// Helper threads stay unmarked whether or not they carry a name, so the
    /// named log drainers below keep their safety net.
    static ON_TEST_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// Whether the calling thread is a libtest thread that owns a server.
pub(crate) fn on_test_thread() -> bool {
    // `try_with` tolerates TLS already torn down during thread exit.
    ON_TEST_THREAD.try_with(Cell::get).unwrap_or(false)
}

#[expect(clippy::print_stderr, reason = "output failure diagnosis")]
pub(crate) fn install_loud_panic_hook() {
    static PANIC_HOOK: Once = Once::new();

    // Every server constructor calls this from the test thread, so this is the
    // one choke point where test threads can be marked.
    ON_TEST_THREAD.with(|flag| flag.set(true));

    PANIC_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current();
            let name = thread.name().unwrap_or("<unnamed>");
            eprintln!("=== PANIC in thread '{name}': {info} ===");
            if !on_test_thread() {
                ANY_THREAD_PANICKED.store(true, Ordering::SeqCst);
            }
            prev(info);
        }));
    });
}

/// Find a free TCP port by binding to port 0 and reading back the assigned port.
pub(crate) fn free_port() -> u16 {
    free_port_on("127.0.0.1")
}

/// Standalone daemon tests also race other processes between choosing an
/// ephemeral port and binding it. Retry once on a logged bind failure.
pub(crate) fn with_port_retry<T>(mut attempt: impl FnMut(u16) -> Option<T>) -> T {
    attempt(free_port())
        .or_else(|| attempt(free_port()))
        .expect("daemon failed to bind on both attempts")
}

/// [`free_port`] on the address `ip` (`127.0.0.1`, `::1` or `::`), so the
/// port is free in the family a daemon is about to bind.
fn free_port_on(ip: &str) -> u16 {
    let ip: std::net::IpAddr = ip.parse().expect("test address");
    let listener = TcpListener::bind((ip, 0)).expect("failed to bind ephemeral port");
    listener
        .local_addr()
        .expect("failed to get local addr")
        .port()
}

/// Set to `1` to make a missing IPv6 loopback fail the IPv6 tests instead of
/// skipping them; CI sets it, so the tests cannot pass there by not running.
const REQUIRE_IPV6_ENV: &str = "APT_CACHER_RS_REQUIRE_IPV6";

/// A listener on `[::1]:0` for an IPv6 mock upstream, or `None` (after a
/// note on stderr) where this host has no IPv6 loopback, e.g. a container
/// with IPv6 disabled: the caller then skips its test. With
/// [`REQUIRE_IPV6_ENV`] set to `1` a missing loopback fails the test.
///
/// The same port on `127.0.0.1` is held for the rest of the process (bound,
/// never listened on, like [`RefusedPort`]): `localhost` resolves to `::1`
/// first, so a test dialling `localhost:<port>` of an IPv4 mock would reach
/// an IPv6 mock that happened to get the same port number. Holding both
/// families keeps the IPv6 mocks' ports disjoint from every IPv4 one. The
/// guard is kept until the process exits, as the mock's listener thread is.
#[expect(clippy::print_stderr, reason = "tell the runner why a test skipped")]
pub(crate) fn ipv6_loopback() -> Option<TcpListener> {
    const ATTEMPTS: usize = 64;
    for _ in 0..ATTEMPTS {
        let listener = match TcpListener::bind("[::1]:0") {
            Ok(listener) => listener,
            Err(err) => {
                assert!(
                    std::env::var(REQUIRE_IPV6_ENV).as_deref() != Ok("1"),
                    "{REQUIRE_IPV6_ENV}=1 but binding [::1]:0 failed: {err}"
                );
                eprintln!(
                    "SKIPPED: no IPv6 loopback ({err}); set {REQUIRE_IPV6_ENV}=1 to fail instead"
                );
                return None;
            }
        };
        let port = listener.local_addr().expect("local addr").port();
        if let Some(guard) = hold_ipv4_loopback_port(port) {
            HELD_IPV4_PORTS.lock().push(guard);
            return Some(listener);
        }
        // An IPv4 socket owns the port: try another one.
    }
    panic!("no [::1] port within {ATTEMPTS} attempts was free on 127.0.0.1 too");
}

/// The `127.0.0.1` twins of the IPv6 mocks' ports (see [`ipv6_loopback`]).
static HELD_IPV4_PORTS: Mutex<Vec<socket2::Socket>> = Mutex::new(Vec::new());

/// A socket bound to `127.0.0.1:port` without listening, or `None` when
/// something already holds the port.
fn hold_ipv4_loopback_port(port: u16) -> Option<socket2::Socket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("create socket");
    let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    match socket.bind(&addr.into()) {
        Ok(()) => Some(socket),
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(err) => panic!("binding 127.0.0.1:{port} failed: {err}"),
    }
}

/// A loopback port that refuses every connection for as long as the guard
/// lives: a socket bound to it but never `listen`ed on, so a `SYN` gets an
/// `RST` (`ECONNREFUSED`, not a timeout) while the bind keeps any other
/// test's mock or daemon from taking the port meanwhile. A bound-then-dropped
/// ephemeral port lacks the second half -- under a parallel run something
/// else picked it up between the drop and the daemon's connect (the
/// `down_mirror_fan_out_is_once_gated` flake).
pub(crate) struct RefusedPort {
    socket: socket2::Socket,
    pub(crate) port: u16,
}

impl RefusedPort {
    pub(crate) fn reserve() -> Self {
        let socket = hold_ipv4_loopback_port(0).expect("reserve an ephemeral port");
        let port = socket
            .local_addr()
            .expect("local addr")
            .as_socket()
            .expect("inet addr")
            .port();
        Self { socket, port }
    }

    /// Start listening on the reserved port without opening a reuse window.
    pub(crate) fn into_listener(self) -> TcpListener {
        self.socket.listen(128).expect("listen on reserved port");
        self.socket.into()
    }
}

/// Reap a long-running daemon even when a test panics during startup,
/// shutdown or an assertion. Dropping a bare Child leaves it running.
pub(crate) struct Daemon(Child);

impl Daemon {
    pub(crate) fn spawn(cmd: &mut Command) -> Self {
        Self(cmd.spawn().expect("start apt-cacher-rs"))
    }

    pub(crate) fn signal(&self, sig: Signal) -> nix::Result<()> {
        kill(Pid::from_raw(self.0.id().cast_signed()), sig)
    }

    pub(crate) fn wait_for_exit(&mut self, timeout: Duration) -> std::io::Result<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A running daemon must exit successfully in response to SIGTERM.
    fn shutdown(&mut self) -> std::io::Result<()> {
        if let Some(status) = self.0.try_wait()? {
            return Err(std::io::Error::other(format!("unexpected exit: {status}")));
        }
        self.signal(Signal::SIGTERM)?;
        // The daemon allows 15 seconds for the database to drain.
        let status = self.wait_for_exit(Duration::from_secs(20))?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "exit after SIGTERM: {status}"
            )));
        }
        Ok(())
    }

    fn kill_and_wait(&mut self) {
        // Either call may race an exit or follow a successful wait.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

#[derive(Default)]
struct DaemonLog {
    lines: Mutex<Vec<String>>,
    changed: Condvar,
}

/// A running apt-cacher-rs server with its own cache and database.
pub(crate) struct TestServer {
    child: Daemon,
    pub(crate) port: u16,
    /// The host a client dials to reach the daemon, as a URI names it:
    /// `127.0.0.1`, or `[::1]` for a daemon listening there only.
    connect_host: &'static str,
    /// Taken on a clean restart to preserve the database and cache.
    tmpdir: Option<TempDir>,
    log: Arc<DaemonLog>,
    drainer: Option<std::thread::JoinHandle<()>>,
    /// Set by [`Self::expect_unaccounted_cache_files`].
    unaccounted_cache_files: AtomicBool,
}

/// Builds an isolated daemon. Explicit TOML keys override the defaults in
/// [`Self::start_in`], including when supplied through [`TestServer::start_with_config`].
pub(crate) struct TestServerBuilder {
    extra_config: String,
    env: Vec<(&'static str, PathBuf)>,
    ca_pem: Option<String>,
    prepare_cache: Option<PrepareCache>,
    /// The daemon's `bind_addr`, `127.0.0.1` unless [`Self::bind_addr`].
    bind_addr: &'static str,
}

/// See [`TestServerBuilder::prepare_cache`].
type PrepareCache = Box<dyn FnOnce(&Path)>;

impl TestServerBuilder {
    pub(crate) fn new() -> Self {
        Self {
            extra_config: String::new(),
            env: Vec::new(),
            ca_pem: None,
            prepare_cache: None,
            bind_addr: "127.0.0.1",
        }
    }

    /// Listen on `addr` instead of `127.0.0.1`: `::1`, or `::` (the daemon's
    /// dual-stack default, reached through `127.0.0.1`). The port is picked
    /// free in that address' family.
    pub(crate) fn bind_addr(mut self, addr: &'static str) -> Self {
        assert!(
            ["127.0.0.1", "::1", "::"].contains(&addr),
            "unsupported test bind_addr `{addr}`"
        );
        self.bind_addr = addr;
        self
    }

    /// Append raw TOML lines to the generated config.
    pub(crate) fn config(mut self, extra: &str) -> Self {
        self.extra_config.push_str(extra);
        self.extra_config.push('\n');
        self
    }

    /// Override a path from the environment for native TLS startup tests.
    #[cfg(feature = "tls_hyper")]
    pub(crate) fn env(mut self, key: &'static str, value: &Path) -> Self {
        self.env.push((key, value.to_owned()));
        self
    }

    /// Keep the mock's certificate bundle alongside the daemon config.
    #[cfg(not(feature = "webpki-roots"))]
    pub(crate) fn trust_ca(mut self, pem: &str) -> Self {
        self.ca_pem = Some(pem.to_owned());
        self
    }

    /// Populate the cache directory before the daemon starts, for tests of
    /// the startup scan and `task_setup`. Receives the absolute cache dir.
    pub(crate) fn prepare_cache(mut self, prepare: impl FnOnce(&Path) + 'static) -> Self {
        self.prepare_cache = Some(Box::new(prepare));
        self
    }

    pub(crate) fn allowed_mirrors(self, mirrors: &[&str]) -> Self {
        let hosts = mirrors
            .iter()
            .map(|host| format!("'{host}'"))
            .collect::<Vec<_>>();
        self.config(&format!("allowed_mirrors = [{}]", hosts.join(", ")))
    }

    /// Spawn the daemon and block until it is ready.
    ///
    /// Retry a listener bind failure once with a fresh port. Keep a
    /// prepared cache across attempts.
    pub(crate) fn start(self) -> TestServer {
        self.start_in(TempDir::new().expect("failed to create temp dir"), false)
    }

    /// Restart against the same cache and database, after a clean shutdown.
    /// A port-clash retry keeps the database too: its rows are the point.
    pub(crate) fn restart(self, mut server: TestServer) -> TestServer {
        server.child.shutdown().expect("shutdown before restart");
        let tmpdir = server.tmpdir.take().expect("running server");
        drop(server);
        self.start_in(tmpdir, true)
    }

    fn start_in(self, tmpdir: TempDir, keep_database: bool) -> TestServer {
        install_loud_panic_hook();
        let cache_dir = tmpdir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).expect("failed to create cache dir");
        if let Some(prepare) = self.prepare_cache {
            prepare(&cache_dir);
        }

        let mut env = self.env;
        if let Some(pem) = self.ca_pem {
            let path = tmpdir.path().join("ca.pem");
            std::fs::write(&path, pem).expect("write mock CA certificate");
            env.push(("SSL_CERT_FILE", path));
        }

        // Test the actual keys. A comment or https_tunnel_allowed_mirrors
        // must not suppress the allowed_mirrors default.
        let overrides: toml::Table = self.extra_config.parse().expect("test config");
        let mut config_tail = String::new();
        for (key, value) in [
            ("allowed_mirrors", "['deb.debian.invalid']"),
            ("allowed_proxy_clients", "['127.0.0.1']"),
            ("https_tunnel_enabled", "true"),
            // Avoid depending on the temp filesystem's free space.
            ("min_disk_free", "'0'"),
            // Mock upstreams listen on ephemeral ports.
            ("allowed_mirror_ports", "[]"),
        ] {
            if !overrides.contains_key(key) {
                writeln!(config_tail, "{key} = {value}").expect("String write");
            }
        }
        config_tail.push_str(&self.extra_config);

        let tmpdir = match spawn_and_wait_ready(tmpdir, self.bind_addr, &config_tail, &env) {
            Ok(server) => return server,
            Err(tmpdir) => tmpdir,
        };
        // The failed attempt's database may linger; a fresh port needs a
        // fresh database, not a recovery of the aborted one.
        if !keep_database {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                drop(std::fs::remove_file(
                    tmpdir.path().join(format!("test.db{suffix}")),
                ));
            }
        }
        spawn_and_wait_ready(tmpdir, self.bind_addr, &config_tail, &env)
            .expect("server failed to start after retry")
    }
}

/// One spawn attempt on a fresh ephemeral port. Returns the temp dir on a
/// bind failure so the caller can retry with a different port.
fn spawn_and_wait_ready(
    tmpdir: TempDir,
    bind_addr: &'static str,
    config_tail: &str,
    env: &[(&str, PathBuf)],
) -> Result<TestServer, TempDir> {
    let port = free_port_on(bind_addr);
    let connect_host = if bind_addr == "::1" {
        "[::1]"
    } else {
        "127.0.0.1"
    };
    let config_content = format!(
        "bind_addr = '{bind_addr}'\n\
         bind_port = {port}\n\
         database_path = '{db}'\n\
         cache_directory = '{cache}'\n\
         {config_tail}",
        db = tmpdir.path().join("test.db").to_string_lossy(),
        cache = tmpdir.path().join("cache").to_string_lossy(),
    );
    let config_path = tmpdir.path().join("test.conf");
    std::fs::write(&config_path, config_content).expect("failed to write config");

    let mut cmd = daemon_command();
    cmd.arg("-c")
        .arg(&config_path)
        .arg("-l")
        .arg("trace")
        .stderr(Stdio::piped());

    for (key, value) in env {
        cmd.env(key, value);
    }

    let mut child = Daemon::spawn(&mut cmd);
    // The daemon logs to stderr. Leave stdout to the test runner.
    let stderr = child.0.stderr.take().expect("piped stderr");
    let log = Arc::<DaemonLog>::default();
    let captured = Arc::clone(&log);
    let (tx, rx) = mpsc::channel();
    let drainer = std::thread::spawn(move || {
        let mut ready = Some(tx);
        for line in BufReader::new(stderr).lines() {
            let line = line.expect("read daemon stderr");
            let listening = ready.is_some() && line.contains("Ready and listening");
            captured.lines.lock().push(line);
            captured.changed.notify_all();
            if listening && let Some(tx) = ready.take() {
                _ = tx.send(());
            }
        }
    });

    if let Err(err) = rx.recv_timeout(Duration::from_secs(30)) {
        child.kill_and_wait();
        drainer.join().expect("stderr drainer");
        let output = log.lines.lock().join("\n");
        assert!(
            output.contains("Failed to bind the listener"),
            "daemon failed before readiness ({err}):\n{output}"
        );
        eprintln!("daemon bind failed on port {port}:\n{output}");
        return Err(tmpdir);
    }

    Ok(TestServer {
        child,
        port,
        connect_host,
        tmpdir: Some(tmpdir),
        log,
        drainer: Some(drainer),
        unaccounted_cache_files: AtomicBool::new(false),
    })
}

impl TestServer {
    pub(crate) fn start() -> Self {
        Self::start_with_config("")
    }

    pub(crate) fn start_with_config(extra: &str) -> Self {
        TestServerBuilder::new().config(extra).start()
    }

    /// Allow a plain HTTP loopback mock without an HTTPS upgrade probe.
    pub(crate) fn for_mock(extra: &str) -> Self {
        Self::start_with_config(&mock_config(extra))
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.authority())
    }

    /// `host:port` a client dials to reach the daemon.
    pub(crate) fn authority(&self) -> String {
        format!("{}:{}", self.connect_host, self.port)
    }

    pub(crate) fn cache_dir(&self) -> PathBuf {
        self.tmpdir
            .as_ref()
            .expect("running server")
            .path()
            .join("cache")
    }

    /// Run `sql` on the daemon's database from outside it and return the
    /// number of rows it changed: for a row no request can produce, which
    /// only a corrupt or hand-edited database holds.
    pub(crate) fn edit_database(&self, sql: &'static str) -> u64 {
        use sqlx::ConnectOptions as _;

        let database = self
            .tmpdir
            .as_ref()
            .expect("running server")
            .path()
            .join("test.db");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let mut connection = sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&database)
                    .connect()
                    .await
                    .expect("open the daemon's database");
                sqlx::query(sql)
                    .execute(&mut connection)
                    .await
                    .expect("edit the daemon's database")
                    .rows_affected()
            })
    }

    /// See [`wait_for_cached_in`]: same, relative to this server's cache.
    pub(crate) fn wait_for_cached(&self, rel_path: &str, len: usize) -> PathBuf {
        wait_for_cached_in(&self.cache_dir(), rel_path, len)
    }

    /// [`Self::wait_for_cached`] for `body`, then assert the cache file holds
    /// exactly it. Returns the absolute path.
    pub(crate) fn assert_cached(&self, rel_path: &str, body: impl AsRef<[u8]>) -> PathBuf {
        let body = body.as_ref();
        let path = self.wait_for_cached(rel_path, body.len());
        assert_eq!(
            std::fs::read(&path).expect("failed to read cache file"),
            body,
            "cache file `{rel_path}` content mismatch"
        );
        path
    }

    /// Write a file into the cache directory at the given relative path and
    /// return its absolute path.
    pub(crate) fn seed_cache(&self, rel_path: &str, content: &[u8]) -> PathBuf {
        let path = self.cache_dir().join(rel_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("failed to create cache subdirs");
        }
        std::fs::write(&path, content).expect("failed to seed cache file");
        path
    }

    /// Seed a volatile file (Release, Packages, ...) that must count as
    /// *fresh*: freshness is judged by mtime, so the file is explicitly
    /// touched to now after the write. A seeded-but-stale volatile would go
    /// upstream instead of being served from cache.
    pub(crate) fn seed_fresh_volatile(&self, rel_path: &str, content: &[u8]) {
        backdate(&self.seed_cache(rel_path, content), Duration::ZERO);
    }

    /// Seed a volatile file and backdate it past the freshness window, so the
    /// next request revalidates it against the upstream instead of serving it
    /// from cache. The counterpart of [`Self::seed_fresh_volatile`]. The copy
    /// carries the `Last-Modified` xattr a download from the harness mocks
    /// leaves ([`MOCK_LAST_MODIFIED`]): the proxy revalidates with the stored
    /// upstream date, so without one it would send no `If-Modified-Since`.
    pub(crate) fn seed_stale_volatile(&self, rel_path: &str, content: &[u8]) {
        let path = self.seed_cache(rel_path, content);
        xattr::set(
            &path,
            "user.apt_cacher_rs.last_modified",
            MOCK_LAST_MODIFIED.as_bytes(),
        )
        .expect("failed to set Last-Modified xattr");
        backdate(&path, Duration::from_mins(2));
    }

    /// GET `url` through the proxy with the default 30 s [`proxy_client`].
    /// The response is unread; when only status and body matter use
    /// [`assert_served`] / [`assert_served_status`].
    pub(crate) fn get(&self, url: impl reqwest::IntoUrl) -> reqwest::blocking::Response {
        proxy_client(self).get(url).send().expect("request failed")
    }

    /// Write a file into the cache directory and set an `ETag` xattr on it.
    pub(crate) fn seed_cache_with_etag(
        &self,
        rel_path: &str,
        content: &[u8],
        etag: &str,
    ) -> PathBuf {
        let path = self.seed_cache(rel_path, content);
        xattr::set(&path, "user.apt_cacher_rs.etag", etag.as_bytes())
            .expect("failed to set ETag xattr");
        path
    }

    /// Send a signal to the running apt-cacher-rs process.
    pub(crate) fn signal(&self, sig: Signal) {
        self.child.signal(sig).expect("send daemon signal");
    }

    /// Wait for a substring to appear in the captured daemon log.
    pub(crate) fn wait_for_log(&self, needle: &str, timeout: Duration) -> bool {
        self.wait_for_log_count(needle, 1, timeout)
    }

    /// Like [`Self::wait_for_log`], but waits until at least `count` lines
    /// match. Scanning resumes from the last examined line, so repeated wakeups
    /// stay O(new lines) rather than rescanning the whole buffer.
    pub(crate) fn wait_for_log_count(&self, needle: &str, count: usize, timeout: Duration) -> bool {
        self.wait_for_log_matching(count, timeout, |line| line.contains(needle))
    }

    /// Like [`Self::wait_for_log_count`], but satisfied by lines containing
    /// *any* of `needles`. For synchronisation points where the daemon
    /// legitimately takes one of several paths (a splice transfer versus its
    /// hyper fallback) and each path announces completion differently.
    pub(crate) fn wait_for_log_any_count(
        &self,
        needles: &[&str],
        count: usize,
        timeout: Duration,
    ) -> bool {
        self.wait_for_log_matching(count, timeout, |line| {
            needles.iter().any(|needle| line.contains(needle))
        })
    }

    /// [`Self::wait_for_log`] that fails the test on timeout. The failure
    /// names the needle; `Drop` dumps the captured log on the way out, so
    /// callers need no snapshot in a message of their own.
    #[track_caller]
    pub(crate) fn expect_log(&self, needle: &str, timeout: Duration) {
        self.expect_log_count(needle, 1, timeout);
    }

    /// [`Self::wait_for_log_count`] that fails the test on timeout.
    #[track_caller]
    pub(crate) fn expect_log_count(&self, needle: &str, count: usize, timeout: Duration) {
        assert!(
            self.wait_for_log_count(needle, count, timeout),
            "expected {count} log line(s) containing `{needle}` within {timeout:?}"
        );
    }

    /// [`Self::wait_for_log_any_count`] for one line, failing the test on
    /// timeout.
    #[track_caller]
    pub(crate) fn expect_log_any(&self, needles: &[&str], timeout: Duration) {
        self.expect_log_any_count(needles, 1, timeout);
    }

    /// [`Self::wait_for_log_any_count`] that fails the test on timeout.
    #[track_caller]
    pub(crate) fn expect_log_any_count(&self, needles: &[&str], count: usize, timeout: Duration) {
        assert!(
            self.wait_for_log_any_count(needles, count, timeout),
            "expected {count} log line(s) containing any of {needles:?} within {timeout:?}"
        );
    }

    /// Snapshot of every daemon log line captured so far, for assertions
    /// that inspect several lines at once. Only meaningful right after a
    /// `wait_for_*` synchronised on the event under inspection: a snapshot
    /// taken straight after a response races the drainer thread.
    pub(crate) fn log_snapshot(&self) -> Vec<String> {
        self.log.lines.lock().clone()
    }

    fn wait_for_log_matching(
        &self,
        count: usize,
        timeout: Duration,
        mut matches: impl FnMut(&str) -> bool,
    ) -> bool {
        let mut scanned = 0;
        let mut seen = 0;
        let result = self.log.changed.wait_while_for(
            &mut self.log.lines.lock(),
            |lines| {
                for line in &lines[scanned..] {
                    if matches(line) {
                        seen += 1;
                        if seen >= count {
                            return false;
                        }
                    }
                }
                scanned = lines.len();
                true
            },
            timeout,
        );
        !result.timed_out()
    }

    /// Like [`Self::expect_log`], returning the first matching line.
    #[track_caller]
    pub(crate) fn wait_for_log_line(&self, needle: &str, timeout: Duration) -> String {
        let mut found = None;
        self.wait_for_log_matching(1, timeout, |line| {
            if line.contains(needle) {
                found = Some(line.to_owned());
            }
            found.is_some()
        });
        found.unwrap_or_else(|| panic!("no log line containing `{needle}` within {timeout:?}"))
    }

    /// Block until the daemon has committed `mirror`'s `mirrors_v2` row.
    ///
    /// The row is written by the DB task *after* the response the client
    /// already read: `resolve_mirror_id` calls `upsert_mirror_id` while
    /// staging a queued command, and nothing in the request path awaits it.
    /// A test that signals SIGUSR2 straight after its first request can
    /// therefore have `task_cleanup` read an empty `mirrors_v2`, emit no
    /// per-mirror unit at all, and *still* log "Finished cleanup task" -- a
    /// green sync point on a complete no-op. Call this before signalling.
    ///
    /// Waits on the `"Encountered new mirror"` line, which is logged only on
    /// the insert branch and only once the upsert has returned; that is
    /// exactly the commit the cleanup SELECT needs to see. Valid on a fresh
    /// test database, where every mirror is new -- against a pre-populated
    /// database the line never comes.
    ///
    /// Panics on timeout, like [`wait_for_cached_in`]: an unregistered mirror
    /// needs no per-site wording.
    pub(crate) fn wait_for_mirror_registered(&self, mirror: &str) {
        let needle = format!("Encountered new mirror: {mirror}");
        let timeout = Duration::from_secs(10) * timing_scale();
        assert!(
            self.wait_for_log(&needle, timeout),
            "mirror `{mirror}` was not registered within {timeout:?}; \
             a cleanup triggered now would find an empty mirrors_v2"
        );
    }

    /// Wait for the first delivery completion, then two DB flush cycles.
    /// Only for a fresh daemon: old completion lines cannot distinguish
    /// subsequent deliveries. Configure a one-second DB flush interval.
    pub(crate) fn wait_for_first_delivery_rows(&self) {
        self.expect_log_any(
            &[
                "Served and cached file",
                "Served cached file",
                "Served in-flight file",
            ],
            Duration::from_secs(10),
        );
        self.expect_next_db_flush(Duration::from_secs(10));
    }
    /// Block until the database task has completed two further periodic flush
    /// cycles. Tests that need mirror rows (`flush_last_seen`) and origin rows
    /// (`flush_batches`) persisted -- e.g. before triggering cleanup with
    /// SIGUSR2 -- call this instead of sleeping out
    /// `db_batch_flush_interval_secs`.
    ///
    /// Two cycles, not one: the task's `select!` is `biased` with the interval
    /// arm ahead of `recv`, so the first tick after the response can fire
    /// before the queued command has been staged into the buffer. The second
    /// tick is guaranteed to have drained it.
    ///
    /// Snapshotting inside the helper is deliberate -- waiting for "at least
    /// one cycle" would be satisfied by a cycle that ran before the row was
    /// ever queued.
    ///
    /// Fails the test on timeout.
    #[track_caller]
    pub(crate) fn expect_next_db_flush(&self, timeout: Duration) {
        const NEEDLE: &str = "Periodic database batch flush cycle complete";
        let before = self
            .log
            .lines
            .lock()
            .iter()
            .filter(|l| l.contains(NEEDLE))
            .count();
        assert!(
            self.wait_for_log_count(NEEDLE, before + 2, timeout),
            "no two database flush cycles within {timeout:?} \
             (is `db_batch_flush_interval_secs = 1` set?)"
        );
    }

    /// Single non-blocking check that a log line is present. For negative
    /// assertions made after a synchronising `wait_for_log` (e.g. confirming an
    /// error did NOT appear once cleanup has finished).
    pub(crate) fn log_has(&self, needle: &str) -> bool {
        self.log
            .lines
            .lock()
            .iter()
            .any(|line| line.contains(needle))
    }

    /// Trigger one cleanup cycle with SIGUSR2 and block until it has finished.
    ///
    /// Asserts every stage of the ritual: the signal acknowledgement, the
    /// `Found {mirrors} mirrors for cleanup` line, and the completion line.
    /// The mirror count is asserted on purpose -- a cycle that finds no
    /// mirrors emits no per-mirror unit at all and still logs "Finished
    /// cleanup task", so a wrong count turns into a self-diagnosing failure
    /// here instead of a confusing outcome assert at the call site. Lines a
    /// cleanup unit logs on the way are in the captured log once this
    /// returns; check them with [`Self::log_has`].
    ///
    /// The mirror rows must already be committed: call
    /// [`Self::wait_for_mirror_registered`] first, or use
    /// [`Self::run_cleanup_after_flush`] when origin rows must land as well.
    pub(crate) fn run_cleanup(&self, mirrors: usize) {
        let found = format!("Found {mirrors} mirrors for cleanup");
        // A second invocation must observe a new cycle, not the first
        // cycle's acknowledgement and completion already in the log.
        let previous = self.log_snapshot();
        let [signals, discoveries, completions] =
            ["SIGUSR2 received", found.as_str(), "Finished cleanup task"]
                .map(|needle| previous.iter().filter(|line| line.contains(needle)).count());
        self.signal(Signal::SIGUSR2);
        self.expect_log_count("SIGUSR2 received", signals + 1, Duration::from_secs(2));
        self.expect_log_count(&found, discoveries + 1, Duration::from_secs(5));
        self.expect_log_count(
            "Finished cleanup task",
            completions + 1,
            Duration::from_secs(20),
        );
    }

    /// [`Self::run_cleanup`] after [`Self::expect_next_db_flush`], for
    /// tests whose cleanup reads origin rows (or several mirror rows) that
    /// only land at the end of a full flush tick. Needs
    /// `db_batch_flush_interval_secs = 1` in the server config.
    pub(crate) fn run_cleanup_after_flush(&self, mirrors: usize) {
        self.expect_next_db_flush(Duration::from_secs(20) * timing_scale());
        self.run_cleanup(mirrors);
    }
}

/// The daemon log lines that come with a `CACHE_SIZE_CORRUPTION` bump: each
/// bump logs exactly one of them, unthrottled, so finding none is that counter
/// reading zero.
const CACHE_SIZE_CORRUPTION_LINES: [&str; 2] =
    ["Cache-size accounting ", "Cache-quota reconcile overflowed"];

/// The [`CACHE_SIZE_CORRUPTION_LINES`] a file written behind the daemon's
/// back causes when the daemon removes it (see
/// [`TestServer::expect_unaccounted_cache_files`]).
const UNACCOUNTED_REMOVAL_LINES: [&str; 2] = [
    "underflowed on partial removal",
    "underflowed on cleanup removal",
];

impl TestServer {
    /// Declare that the test writes files into the cache after the daemon's
    /// startup scan (e.g. [`seed_partial`]). The scan never counted them, so
    /// the daemon removing one underflows its cache-size accounting, and the
    /// teardown check ([`Self::cache_size_corruption_lines`]) has to tolerate
    /// those removal underflows. Any other accounting error still fails.
    pub(crate) fn expect_unaccounted_cache_files(&self) {
        self.unaccounted_cache_files.store(true, Ordering::Relaxed);
    }

    /// The captured log lines that bumped `CACHE_SIZE_CORRUPTION`, minus the
    /// removal underflows [`Self::expect_unaccounted_cache_files`] declared.
    fn cache_size_corruption_lines(&self) -> Vec<String> {
        let tolerate_removals = self.unaccounted_cache_files.load(Ordering::Relaxed);
        self.log
            .lines
            .lock()
            .iter()
            .filter(|line| {
                CACHE_SIZE_CORRUPTION_LINES
                    .iter()
                    .any(|needle| line.contains(needle))
            })
            .filter(|line| {
                !(tolerate_removals
                    && UNACCOUNTED_REMOVAL_LINES
                        .iter()
                        .any(|needle| line.contains(needle)))
            })
            .cloned()
            .collect()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let panicking = std::thread::panicking();
        // A restart has already shut down the old daemon. On failure, reap
        // the child before joining the thread that reads its stderr.
        let shutdown_error = if self.tmpdir.is_some()
            && let Err(err) = self.child.shutdown()
        {
            self.child.kill_and_wait();
            Some(err)
        } else {
            None
        };

        // Include the last buffered messages in both diagnostics and the
        // cache accounting check, even when restarting the daemon.
        let drainer_failed = self
            .drainer
            .take()
            .is_some_and(|thread| thread.join().is_err());
        let bg_panic = ANY_THREAD_PANICKED.swap(false, Ordering::SeqCst) || drainer_failed;
        // A Tokio task can unwind while the daemon keeps serving. The
        // daemon's panic hook logs the panic even in that case.
        let daemon_panic = self.log_has("Panic: panicked at ");
        if panicking || bg_panic || daemon_panic || shutdown_error.is_some() {
            eprintln!(
                "--- apt-cacher-rs stderr ---\n{}",
                self.log.lines.lock().join("\n")
            );
        }
        if panicking {
            return;
        }
        assert!(!daemon_panic, "a task in apt-cacher-rs panicked");
        if let Some(err) = shutdown_error {
            panic!("apt-cacher-rs shutdown failed: {err}");
        }
        assert!(
            !bg_panic,
            "a background helper thread panicked during the test"
        );
        let corruption = self.cache_size_corruption_lines();
        assert!(
            corruption.is_empty(),
            "the daemon's cache-size accounting went wrong (CACHE_SIZE_CORRUPTION > 0):\n{}",
            corruption.join("\n")
        );
    }
}

pub(crate) fn client() -> reqwest::blocking::Client {
    // 30s matches proxy_client(): far above any healthy response time, but
    // tolerant of CPU-starved runners (tests that want a short timeout build
    // their own client).
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .expect("failed to build reqwest client")
}

/// Multiplier applied to timing-sensitive assertions so tests stay green when
/// the binary is built with LLVM source-coverage instrumentation (e.g.
/// `cargo tarpaulin --engine llvm`). Per-block counters add a few ms to every
/// served byte and overwhelm the otherwise tight envelopes.
pub(crate) fn timing_scale() -> u32 {
    // tarpaulin sets LLVM_PROFILE_FILE on the test binary; if we see it
    // present, we're under coverage instrumentation.
    if std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        5
    } else {
        1
    }
}

/// How [`raw_exchange`] reads the reply.
#[derive(Clone, Copy)]
pub(crate) enum ReadMode {
    /// One `read(2)` of up to 4 KiB (5 s timeout). Always holds the status
    /// line and headers, but the body only *sometimes*: the hyper streaming
    /// path writes headers and body separately, so under `tls_hyper` a
    /// single read can stop at the blank line. For status-only assertions,
    /// and for requests that must not carry `Connection: close`.
    Single,
    /// Loop until the peer closes or the socket idles for 10 s. Send
    /// `Connection: close` (see [`request_payload`]) so a healthy server ends
    /// the loop by closing; the idle timeout only bounds the unhealthy path
    /// and is sized for a mid-pipeline cache miss waiting on an upstream.
    Drain,
    /// Read until the peer closes, failing on a 10 s idle timeout. Use when
    /// the server's EOF is part of the behavior under test.
    Eof,
}

/// A client socket with a tiny receive buffer, so the proxy runs into TCP
/// backpressure as soon as the test stops reading. Without it the kernel
/// auto-tunes the receive window to megabytes on loopback and swallows the
/// whole body before any stall can be observed.
pub(crate) fn throttled_stream(port: u16, read_timeout: Duration) -> TcpStream {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("create socket");
    // The minimum the kernel accepts (it doubles the value internally).
    socket
        .set_recv_buffer_size(4096)
        .expect("set recv buffer size");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("parse addr");
    socket.connect(&addr.into()).expect("connect to proxy");
    let stream: TcpStream = socket.into();
    stream
        .set_read_timeout(Some(read_timeout))
        .expect("set_read_timeout");
    stream
}

/// Connect to the proxy, write `payload` verbatim and read the reply per
/// `mode`. The one raw-socket exchange every hand-written request goes
/// through; parse the bytes with [`status_of`], [`parse_http_response`] or
/// [`parse_http_responses`].
pub(crate) fn raw_exchange(port: u16, payload: &[u8], mode: ReadMode) -> Vec<u8> {
    let mut stream =
        TcpStream::connect(format!("127.0.0.1:{port}")).expect("failed to connect to server");
    let read_timeout = match mode {
        ReadMode::Single => Duration::from_secs(5),
        ReadMode::Drain | ReadMode::Eof => Duration::from_secs(10),
    };
    stream
        .set_read_timeout(Some(read_timeout))
        .expect("failed to set read timeout");
    stream.write_all(payload).expect("failed to send request");
    let mut full = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => full.extend_from_slice(&buf[..n]),
            Err(err)
                if matches!(mode, ReadMode::Drain)
                    && (err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut) =>
            {
                break;
            }
            Err(err) => panic!("read failed: {err}"),
        }
        if matches!(mode, ReadMode::Single) {
            break;
        }
    }
    full
}

/// Serialise request lines for one connection: every line gets a
/// `Host: localhost` header, the last one also `Connection: close` so a
/// healthy server terminates a [`ReadMode::Drain`] read by closing. Several
/// lines form an HTTP/1.1 pipeline in a single `write(2)`, as APT does with
/// `Acquire::http::Pipeline-Depth`.
pub(crate) fn request_payload(request_lines: &[&str]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (i, line) in request_lines.iter().enumerate() {
        payload.extend_from_slice(line.as_bytes());
        payload.extend_from_slice(b"\r\nHost: localhost\r\n");
        if i == request_lines.len() - 1 {
            payload.extend_from_slice(b"Connection: close\r\n");
        }
        payload.extend_from_slice(b"\r\n");
    }
    payload
}

/// Status code of a raw reply (`HTTP/1.1 NNN ...`); needs only the first
/// line, so it works on a [`ReadMode::Single`] read.
pub(crate) fn status_of(raw: &[u8]) -> u16 {
    let head = String::from_utf8_lossy(raw);
    head.split_whitespace()
        .nth(1)
        .expect("no status code in response")
        .parse()
        .expect("failed to parse status code")
}

/// Send a raw HTTP request line (plus `Host: localhost`) and return the
/// status code. Thin wrapper over [`raw_exchange`] for the many status-only
/// rejection tests.
pub(crate) fn send_raw_request(port: u16, request_line: &str) -> u16 {
    let payload = format!("{request_line}\r\nHost: localhost\r\n\r\n");
    status_of(&raw_exchange(port, payload.as_bytes(), ReadMode::Single))
}

pub(crate) fn proxy_client(server: &TestServer) -> reqwest::blocking::Client {
    proxy_client_with_timeout(server, Duration::from_secs(30))
}

/// Like [`proxy_client`], but with a caller-chosen overall request timeout.
/// For tests moving large bodies that can exceed the default 30s on a
/// CPU-starved runner.
pub(crate) fn proxy_client_with_timeout(
    server: &TestServer,
    timeout: Duration,
) -> reqwest::blocking::Client {
    let proxy = reqwest::Proxy::http(format!("http://{}", server.authority()))
        .expect("failed to create proxy");
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        // A relayed redirect must stay visible to the test. Only the daemon
        // may follow it, or a broken redirect path can still yield a 200.
        .redirect(reqwest::redirect::Policy::none())
        .proxy(proxy)
        .build()
        .expect("failed to build proxy client")
}

/// GET `url` through the proxy and assert a 200 with exactly `expected_body`.
pub(crate) fn assert_served(
    server: &TestServer,
    url: impl reqwest::IntoUrl,
    expected_body: impl AsRef<[u8]>,
) {
    assert_served_status(server, url, 200, expected_body);
}

/// GET `url` through the proxy and assert `status` with exactly
/// `expected_body` (empty for a 304).
pub(crate) fn assert_served_status(
    server: &TestServer,
    url: impl reqwest::IntoUrl,
    status: u16,
    expected_body: impl AsRef<[u8]>,
) {
    let resp = server.get(url);
    let url = resp.url().clone();
    assert_eq!(resp.status(), status, "unexpected status for {url}");
    let body = resp.bytes().expect("failed to read body");
    assert_eq!(&body[..], expected_body.as_ref(), "body mismatch for {url}");
}

/// GET `url` through the proxy with one extra request header.
pub(crate) fn get_with_header(
    server: &TestServer,
    url: &str,
    name: &str,
    value: &str,
) -> reqwest::blocking::Response {
    proxy_client(server)
        .get(url)
        .header(name, value)
        .send()
        .expect("request failed")
}

/// GET a web-interface path (`/`, `/logs`, `/healthcheck`, ...) directly,
/// bypassing the proxy -- these are origin-server requests to the daemon
/// itself, not proxied ones.
pub(crate) fn webif_get(server: &TestServer, path: &str) -> reqwest::blocking::Response {
    client()
        .get(server.url(path))
        .send()
        .expect("web interface request failed")
}

/// [`webif_get`] asserting a 200 and returning the body.
pub(crate) fn webif_body(server: &TestServer, path: &str) -> String {
    let resp = webif_get(server, path);
    assert_eq!(resp.status(), 200, "unexpected status for {path}");
    resp.text().expect("failed to read body")
}

/// The rendered dashboard (`/`); inspect counters in it with [`metric_cell`].
pub(crate) fn dashboard(server: &TestServer) -> String {
    webif_body(server, "/")
}

/// The value of response header `name` (lowercase), asserted present and
/// ASCII. Borrows `resp`, so read the body only after the last use.
pub(crate) fn header_of<'a>(resp: &'a reqwest::blocking::Response, name: &str) -> &'a str {
    resp.headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing `{name}` header"))
        .to_str()
        .unwrap_or_else(|_| panic!("non-ASCII `{name}` header"))
}

/// Run `work(i)` for `i in 0..n` on `n` threads released together by a
/// barrier, and return the results in thread order. A panicking worker
/// fails the caller (`join` is asserted), so `work` may assert freely.
pub(crate) fn run_concurrently<T: Send>(n: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let barrier = Barrier::new(n);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let barrier = &barrier;
                let work = &work;
                scope.spawn(move || {
                    barrier.wait();
                    work(i)
                })
            })
            .collect();
        handles
            .into_iter()
            .enumerate()
            .map(|(i, handle)| {
                let result = handle.join();
                assert!(result.is_ok(), "client thread {i} panicked");
                result.expect("asserted above")
            })
            .collect()
    })
}

/// `n` concurrent GETs of `url` through the proxy, released together, each
/// on its own [`proxy_client`]; returns `(status, body)` per client in
/// thread order. Assert the results at the call site -- which client got
/// what is the point of most concurrency tests.
pub(crate) fn concurrent_get(server: &TestServer, url: &str, n: usize) -> Vec<(u16, Vec<u8>)> {
    concurrent_get_with_timeout(server, url, n, Duration::from_secs(30))
}

/// [`concurrent_get`] with a caller-chosen per-request timeout, for bodies
/// large enough to exceed the default 30 s on a CPU-starved runner.
pub(crate) fn concurrent_get_with_timeout(
    server: &TestServer,
    url: &str,
    n: usize,
    timeout: Duration,
) -> Vec<(u16, Vec<u8>)> {
    // Build the clients up front so the barrier releases the requests, not
    // the client construction.
    let clients: Vec<_> = std::iter::repeat_with(|| proxy_client_with_timeout(server, timeout))
        .take(n)
        .collect();
    run_concurrently(n, |i| {
        let resp = clients[i].get(url).send().expect("proxy request failed");
        let status = resp.status().as_u16();
        let body = resp.bytes().expect("failed to read body");
        (status, body.to_vec())
    })
}

/// Move `path`'s mtime `age` into the past (volatile staleness, cleanup age
/// cutoffs). Birth time is not settable on Linux, so only mtime-driven
/// behaviour can be aged this way.
pub(crate) fn backdate(path: &Path, age: Duration) {
    std::fs::set_times(
        path,
        std::fs::FileTimes::new().set_modified(std::time::SystemTime::now() - age),
    )
    .expect("failed to set mtime");
}

/// Plain HTTP loopback settings for tests with additional builder options.
pub(crate) fn mock_config(extra: &str) -> String {
    format!(
        "allowed_mirrors = ['127.0.0.1']\n\
         http_only_mirrors = ['127.0.0.1']\n\
         https_upgrade_mode = 'Never'\n\
         {extra}"
    )
}

// NOTE: Client-side rate limit detection via the hyper Body (poll_frame) path
// cannot be tested end-to-end because hyper does not call poll_frame() during
// TCP backpressure.  The sendfile/splice paths use periodic writable/readable
// timeouts to work around this.  The hyper path would need an IO-level write
// timeout to achieve the same effect.

pub(crate) fn deb_url(upstream: &MockUpstream) -> String {
    upstream.url("/debian/pool/main/r/resume/resume_1.0_amd64.deb")
}

/// Compute the partial file path for a test mirror.
/// Mirrors the logic of `partial_path_for_barrier` in `src/partial_file.rs` using the
/// mirror cache directory structure.
pub(crate) fn test_partial_path(
    cache_dir: impl AsRef<Path>,
    upstream: &MockUpstream,
    cache_name: &str,
) -> PathBuf {
    // Mirror is "127.0.0.1:{port}" with path "debian"
    // Cache dir structure: {cache_dir}/127.0.0.1:{port}/debian/tmp/{cache_name}.partial
    cache_dir
        .as_ref()
        .join(upstream.cache_rel("debian/tmp"))
        .join(format!("{cache_name}.partial"))
}

/// Seed a synced `.partial` at the deterministic resume path and return it.
///
/// `etag` is the stored upstream `ETag` the resume gate keys on (see
/// `prepare_partial_resume` in `src/partial_file.rs`): without it the proxy
/// discards the partial locally and never sends the Range request, silently
/// degrading a resume test into a fresh-download test.
pub(crate) fn seed_partial(
    server: &TestServer,
    upstream: &MockUpstream,
    cache_name: &str,
    data: &[u8],
    etag: Option<&str>,
) -> PathBuf {
    server.expect_unaccounted_cache_files();
    let path = test_partial_path(server.cache_dir(), upstream, cache_name);
    std::fs::create_dir_all(path.parent().expect("partial path has a parent"))
        .expect("create partial dir");
    std::fs::write(&path, data).expect("write partial");
    if let Some(etag) = etag {
        xattr::set(
            &path,
            "user.apt_cacher_rs.synced_size",
            data.len().to_string().as_bytes(),
        )
        .expect("set synced length on partial");
        xattr::set(&path, "user.apt_cacher_rs.etag", etag.as_bytes())
            .expect("failed to set ETag xattr on partial");
    }
    path
}

/// Poll `cond` every 5ms until it returns `true`; `false` on timeout.
///
/// For synchronising on a state the daemon reaches asynchronously (a file
/// renamed in, a partial removed). Only ever use this for a condition that
/// becomes true -- polling a "still absent" condition would pass vacuously
/// before the daemon has even started the work.
#[must_use]
pub(crate) fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Poll until the daemon has committed a complete cache file of `len` bytes
/// at `rel_path` (relative to `cache_dir`), and return its absolute path.
///
/// The rename into the cache runs independently of client delivery, so a
/// completed response proves nothing about the cache file yet -- a
/// single-shot `exists()` straight after the request is a race the
/// test merely usually wins. Every assertion about a file the daemon
/// downloaded goes through this; `seed_cache`d files need it no more than a
/// `wait_for_log`-synchronised cleanup result does.
///
/// Panics on timeout rather than returning a flag: the call sites want the
/// path, and "the download never landed" needs no per-site wording beyond the
/// file name. Deliberately not `#[must_use]`: sites that only need the
/// synchronisation call it as a statement.
///
/// The 10s budget is sized for the worst case in the suite -- a client that
/// disconnected mid-body, leaving the daemon to finish a 2s slow upstream on
/// its own. Where the client did read the whole body the wait is a rename
/// that is already queued, so the deadline only ever costs wall-clock on a
/// genuine regression.
pub(crate) fn wait_for_cached_in(cache_dir: &Path, rel_path: &str, len: usize) -> PathBuf {
    let path = cache_dir.join(rel_path);
    let len = len as u64;
    let timeout = Duration::from_secs(10) * timing_scale();
    assert!(
        wait_for_file_len(&path, len, timeout),
        "cache file `{}` did not reach {len} bytes within {timeout:?}, found {}",
        path.to_string_lossy(),
        match std::fs::metadata(&path) {
            Ok(mdata) => format!("{} bytes", mdata.len()),
            Err(err) => format!("no file ({err})"),
        }
    );
    path
}

/// Poll until `path` is a regular file of exactly `len` bytes.
#[must_use]
pub(crate) fn wait_for_file_len(path: &Path, len: u64, timeout: Duration) -> bool {
    wait_until(timeout, || {
        std::fs::metadata(path).is_ok_and(|m| m.len() == len)
    })
}

/// Recursively find all `.partial` files under a directory.
pub(crate) fn find_partial_files(dir: impl AsRef<Path>) -> Vec<PathBuf> {
    // `walkdir` fails the test on an unreadable directory rather than
    // returning "no partials", which would let a negative assertion pass
    // vacuously.
    walkdir(dir.as_ref())
        .into_iter()
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".partial"))
        })
        .collect()
}

/// Walk a directory tree and collect all file paths.
pub(crate) fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in checked_read_dir(dir, std::fs::read_dir(dir)) {
        let path = checked_read_dir(dir, entry).path();
        if path.is_dir() {
            files.extend(walkdir(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// Unwrap a directory-walk step, failing the test with the directory named.
fn checked_read_dir<T>(dir: &Path, step: std::io::Result<T>) -> T {
    assert!(
        step.is_ok(),
        "read_dir `{}` failed: {:?}",
        dir.to_string_lossy(),
        step.as_ref().err()
    );
    step.expect("asserted above")
}

/// The value a named metric renders on the dashboard.
///
/// Metric cells are `<dt[ title="..."]>Label</dt><dd>value</dd>`. Anchoring
/// on `>Label</dt><dd>` skips whatever tooltip the label carries while still
/// matching the label exactly, so an assertion cannot pass vacuously against
/// some other counter that happens to hold the same number.
pub(crate) fn metric_cell<'a>(page: &'a str, label: &str) -> &'a str {
    let rest = metric_rest(page, label);
    let end = rest.split_once("</dd>");
    assert!(end.is_some(), "`{label}` metric cell should be terminated");
    let (value, _) = end.expect("asserted above");
    value
}

/// The "last: ..." note a bad-sign metric renders after its value once it
/// has moved, `None` while it never has. The note is its own `<dd>` right
/// after the value cell, so [`metric_cell`] keeps returning the bare figure.
pub(crate) fn metric_last<'a>(page: &'a str, label: &str) -> Option<&'a str> {
    metric_extra(page, label, "last")
}

/// The context line (`<dd class="note">`) a metric renders under its value
/// -- a limiter's time at cap and refusal share -- or `None` without one.
pub(crate) fn metric_note<'a>(page: &'a str, label: &str) -> Option<&'a str> {
    metric_extra(page, label, "note")
}

/// The `<dd class="{class}">` following a metric's value cell, before the
/// row ends.
fn metric_extra<'a>(page: &'a str, label: &str, class: &str) -> Option<&'a str> {
    let (row, _) = metric_rest(page, label).split_once("</div>")?;
    let (_, extra) = row.split_once(&format!("<dd class=\"{class}\">"))?;
    extra.split_once("</dd>").map(|(extra, _)| extra)
}

/// Everything after a metric's `>{label}</dt><dd>` anchor; fails the test
/// when the dashboard has no such metric.
fn metric_rest<'a>(page: &'a str, label: &str) -> &'a str {
    let split = page.split_once(&format!(">{label}</dt><dd>"));
    assert!(
        split.is_some(),
        "dashboard should contain a `{label}` metric cell"
    );
    let (_, rest) = split.expect("asserted above");
    rest
}

/// The Mirrors-table row (`<tr ...>...</tr>`) whose name cell ends in
/// `mirror` (`host[:port]/path`), or `None` without one.
pub(crate) fn mirror_row<'a>(page: &'a str, mirror: &str) -> Option<&'a str> {
    let (before, after) = page.split_once(&format!(">{mirror}</span></td>"))?;
    let (_, row_start) = before.rsplit_once("<tr")?;
    let (row_end, _) = after.split_once("</tr>")?;
    // Both halves borrow `page`, so the row is everything between them.
    let start = row_start.as_ptr() as usize - page.as_ptr() as usize;
    let end = row_end.as_ptr() as usize - page.as_ptr() as usize + row_end.len();
    page.get(start..end)
}

/// The cells (inner HTML of each `<td>`) of the Mirrors-table row for
/// `mirror`, in column order, or `None` without one. The last columns are
/// the since-start figures: ..., Time to First Byte, Throughput, Newest
/// Index.
pub(crate) fn mirror_row_cells<'a>(page: &'a str, mirror: &str) -> Option<Vec<&'a str>> {
    row_cells(mirror_row(page, mirror)?)
}

/// The cells (inner HTML of each `<td>`) of the Clients-table row for
/// `ip`, or `None` without one. Column order: IP, Last Seen, Upstream
/// Fetched, Served to Client, Requests, then the four since-start trouble
/// counts (Slow / Timed Out, Disconnects, Cap Refusals, Refused (client
/// ACL), Refused (mirror)).
pub(crate) fn client_row_cells<'a>(page: &'a str, ip: &'a str) -> Option<Vec<&'a str>> {
    let (_, rest) = page.split_once(&format!("<td>{ip}</td>"))?;
    let (row, _) = rest.split_once("</tr>")?;
    let mut cells = vec![ip];
    cells.extend(row_cells(row)?);
    Some(cells)
}

/// The inner HTML of each `<td>` in `row`, or `None` if one is unterminated.
fn row_cells(row: &str) -> Option<Vec<&str>> {
    row.split("<td")
        .skip(1)
        .map(|cell| {
            let (_, inner) = cell.split_once('>')?;
            inner.strip_suffix("</td>")
        })
        .collect()
}

/// The daemon executable and per-process coverage output shared by all
/// invocation lifecycles. Callers may override its environment afterward.
pub(crate) fn daemon_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_apt-cacher-rs"));
    // Container test runners may use UID 0. Keep the opt-in local to
    // this command and use a temporary cache and database in each fixture.
    if nix::unistd::geteuid().is_root() {
        cmd.arg("--permit-running-daemon-as-root");
    }
    // When running under tarpaulin (or any LLVM-source-coverage harness),
    // the binary is built with -Cinstrument-coverage and the test process
    // has LLVM_PROFILE_FILE set to a per-instance template. Propagate the
    // *directory* of that template to the child but switch to a unique
    // basename so each spawn writes its own profraws (LLVM expands `%p`
    // to the pid and `%m` to a per-binary signature).
    if let Ok(template) = std::env::var("LLVM_PROFILE_FILE") {
        let path = PathBuf::from(template);
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        cmd.env("LLVM_PROFILE_FILE", dir.join("apt-cacher-rs-%p-%m.profraw"));
    }
    cmd
}

/// Run the binary to completion with the given args and return (status,
/// stdout, stderr). Used for short-lived invocations like `--version` or for
/// configurations that fail validation.
pub(crate) fn run_binary(args: &[&str]) -> (ExitStatus, String, String) {
    run_binary_with_env(args, &[])
}

/// [`run_binary`] with extra environment variables for the daemon.
pub(crate) fn run_binary_with_env(
    args: &[&str],
    env: &[(&str, &Path)],
) -> (ExitStatus, String, String) {
    // A validation regression could leave a daemon serving indefinitely.
    // Capture to files so a full pipe cannot stall it while we wait.
    let output = TempDir::new().expect("CLI output directory");
    let stdout = output.path().join("stdout");
    let stderr = output.path().join("stderr");
    let mut child = Daemon::spawn(
        daemon_command()
            .args(args)
            .envs(env.iter().copied())
            .stdout(std::fs::File::create(&stdout).expect("stdout"))
            .stderr(std::fs::File::create(&stderr).expect("stderr")),
    );
    let exit = child.wait_for_exit(Duration::from_secs(30));
    let stderr = std::fs::read_to_string(stderr).expect("read stderr");
    let status = exit.unwrap_or_else(|err| panic!("CLI failed to exit: {err}\n{stderr}"));
    (
        status,
        std::fs::read_to_string(stdout).expect("read stdout"),
        stderr,
    )
}

#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn splice_tls_proxy_client(server: &TestServer) -> reqwest::blocking::Client {
    proxy_client_with_timeout(server, Duration::from_mins(1))
}

/// Upgrade every loopback request to HTTPS and trust the mock certificate.
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn tls_trusting_server(ca_pem: &str) -> TestServer {
    tls_trusting_server_with_config(ca_pem, "")
}

/// [`tls_trusting_server`] plus `extra` TOML config lines.
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn tls_trusting_server_with_config(ca_pem: &str, extra: &str) -> TestServer {
    TestServerBuilder::new()
        .allowed_mirrors(&["127.0.0.1"])
        .config(&format!("https_upgrade_mode = 'Always'\n{extra}"))
        .trust_ca(ca_pem)
        .start()
}

/// A TLS mock upstream serving `body` plus a [`tls_trusting_server`] for it.
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn splice_tls_setup(body: &[u8], content_type: &str) -> (TestServer, MockUpstream) {
    let upstream = MockUpstream::tls_fixed(
        TlsOpts::default(),
        ResponseSpec::new(200, body)
            .header(format!("Content-Type: {content_type}"))
            .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}")),
    );
    let server = tls_trusting_server(upstream.ca_pem());
    (server, upstream)
}

/// Block until the daemon has logged `count` completed proxy transfers --
/// whichever path served them (a splice, or the hyper fallback) -- and
/// return the log snapshot for further inspection.
///
/// The completion line is written after the client has already read the
/// whole body, so a snapshot taken straight after the response races both
/// the daemon and the drainer thread. Panics on timeout.
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn wait_for_transfers(server: &TestServer, count: usize) -> Vec<String> {
    let timeout = Duration::from_secs(10) * timing_scale();
    assert!(
        server.wait_for_log_any_count(&["via splice", "Finished download"], count, timeout),
        "expected {count} completed transfers in the daemon log within {timeout:?}:\n{}",
        server.log_snapshot().join("\n")
    );
    server.log_snapshot()
}

/// Lowercase hex SHA256 of `data`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest as _;
    const_hex::encode(sha2::Sha256::digest(data))
}

/// One parsed HTTP response from a raw exchange.
#[derive(Debug)]
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    /// Header `(name, value)` pairs; names lowercased, values trimmed.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl RawResponse {
    /// Case-insensitive header lookup (`name` must be lowercase).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Split a byte stream into consecutive HTTP/1.1 responses: CRLF header
/// block, then a body framed by `Content-Length`, `Transfer-Encoding:
/// chunked`, or nothing (204/304/1xx). A response with none of those is
/// close-delimited and swallows the rest of the stream. Stops at the first
/// incomplete response, returning the parsed prefix and the remainder.
pub(crate) fn parse_http_responses(raw: &[u8]) -> (Vec<RawResponse>, Vec<u8>) {
    fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        haystack
            .get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| p + from)
    }

    let mut out = Vec::new();
    let mut offset = 0usize;
    'responses: while offset < raw.len() {
        let Some(hdr_end) = find(raw, b"\r\n\r\n", offset) else {
            break;
        };
        let head = std::str::from_utf8(&raw[offset..hdr_end]).expect("response head not UTF-8");
        let mut lines = head.split("\r\n");
        let status_line = lines.next().expect("split yields at least one element");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap_or_else(|| panic!("no status code in response line {status_line:?}"))
            .parse()
            .expect("failed to parse status code");
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();

        let body_start = hdr_end + 4;
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };

        let (body, consumed_to) = if status == 204 || status == 304 || (100..200).contains(&status)
        {
            (Vec::new(), body_start)
        } else if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            // Chunked: size-line, chunk bytes + CRLF, ..., 0-chunk, trailers.
            let mut body = Vec::new();
            let mut pos = body_start;
            loop {
                let Some(line_end) = find(raw, b"\r\n", pos) else {
                    break 'responses;
                };
                let size_str = std::str::from_utf8(&raw[pos..line_end])
                    .expect("chunk size line not UTF-8")
                    .split(';')
                    .next()
                    .expect("split yields at least one element")
                    .trim()
                    .to_owned();
                let size = usize::from_str_radix(&size_str, 16)
                    .unwrap_or_else(|_| panic!("invalid chunk size {size_str:?}"));
                pos = line_end + 2;
                if size == 0 {
                    // No-trailer fast path, else skip to the blank line.
                    if raw.get(pos..pos + 2) == Some(b"\r\n".as_slice()) {
                        pos += 2;
                    } else if let Some(trailer_end) = find(raw, b"\r\n\r\n", pos) {
                        pos = trailer_end + 4;
                    } else {
                        break 'responses;
                    }
                    break;
                }
                if pos + size + 2 > raw.len() {
                    break 'responses;
                }
                body.extend_from_slice(&raw[pos..pos + size]);
                pos += size + 2;
            }
            (body, pos)
        } else if let Some(cl) = header("content-length") {
            let cl: usize = cl.parse().expect("invalid Content-Length");
            if body_start + cl > raw.len() {
                break;
            }
            (raw[body_start..body_start + cl].to_vec(), body_start + cl)
        } else {
            // Close-delimited: everything that is left.
            (raw[body_start..].to_vec(), raw.len())
        };

        out.push(RawResponse {
            status,
            headers,
            body,
        });
        offset = consumed_to;
    }
    (out, raw[offset..].to_vec())
}

/// [`parse_http_responses`] for an exchange that must yield exactly one
/// complete response and nothing after it.
pub(crate) fn parse_http_response(raw: &[u8]) -> RawResponse {
    let (mut responses, leftover) = parse_http_responses(raw);
    assert_eq!(
        responses.len(),
        1,
        "expected exactly one complete response, got {responses:?} with {} leftover bytes",
        leftover.len()
    );
    assert!(
        leftover.is_empty(),
        "trailing bytes after the response: {:?}",
        String::from_utf8_lossy(&leftover)
    );
    responses.pop().expect("asserted above")
}
