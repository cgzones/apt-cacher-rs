#![allow(
    clippy::too_many_lines,
    reason = "prefer documented and clear structure"
)]

#[cfg(not(any(feature = "hyper", feature = "splice")))]
compile_error!("At least one HTTP backend must be enabled: feature \"hyper\" or \"splice\".");

#[cfg(not(any(feature = "tls_hyper", feature = "tls_rustls")))]
compile_error!("Either feature \"tls_hyper\" or \"tls_rustls\" must be enabled for this crate.");

#[cfg(all(feature = "tls_hyper", feature = "tls_rustls"))]
compile_error!("Feature \"tls_hyper\" and \"tls_rustls\" are mutually exclusive.");

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "hyper")]
mod accounted_body;
mod active_downloads;
mod blocking_decoder;
mod build_info;
mod cache_conditional;
mod cache_layout;
mod cache_metadata;
mod cache_paths;
mod cache_quota;
mod cache_tree;
mod cache_walk;
#[cfg(feature = "hyper")]
mod channel_body;
mod cleanup;
mod client_counter;
mod client_info;
mod client_trouble;
mod config;
mod connect_tunnel;
mod content_type;
mod database;
mod database_task;
mod deb_mirror;
mod decimal;
mod delivery;
mod error;
mod fd_usage;
mod flat_blocklist;
mod fs_open;
mod guards;
mod healthcheck;
mod http_etag;
#[cfg(feature = "sendfile")]
mod http_helpers;
mod http_last_modified;
mod http_range;
mod humanfmt;
#[cfg(feature = "hyper")]
mod hyper_conn;
#[cfg(feature = "hyper")]
mod hyper_transport;
mod index_parser;
mod ingest_ledger;
mod integrity;
mod limits;
mod lingering_close;
mod log_once;
mod log_value;
mod logstore;
mod macros;
mod main_loop;
mod mem_usage;
mod metrics;
mod mirror_health;
mod mirror_indexes;
mod mirror_perf;
mod mirror_registry;
mod parallel_hack;
mod partial_claim;
mod partial_file;
mod per_ip_counter;
mod permitted_host_cache;
mod precise_instant;
#[cfg(feature = "hyper")]
mod proxy_body;
#[cfg(feature = "hyper")]
mod rate_checked_body;
mod rate_checker;
mod rate_log;
mod relay_limiter;
mod request_dispatch;
mod response_head;
mod ringbuffer;
mod scheme_cache;
#[cfg(feature = "sendfile")]
mod sendfile_conn;
#[cfg(feature = "splice")]
mod splice;
mod sqlite_error;
mod statx;
mod string_write;
mod task_cache_scan;
mod task_setup;
#[cfg(feature = "splice")]
mod tcp_cork_guard;
#[cfg(test)]
mod test_support;
mod transfer_error;
mod uncacheables;
mod upstream_dial;
mod upstream_head;
mod upstream_redirect;
mod upstream_retry;
mod uri_authority;
mod verified_marker;
mod verify_throttle;
mod volatile_metrics;
mod web;
mod write_stall;
mod xattr_helpers;

use crate::log_value::LogPathExt as _;
use std::{
    convert::Infallible as Never,
    fmt::Debug,
    io::IsTerminal as _,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use build_info::{APP_VERSION, FEATURES_ONE_LINE, VERSION_AND_FEATURES};
use cache_paths::CachePaths;
use clap::Parser;
use time::format_description::well_known::Rfc2822;
use tokio::runtime::Builder;
use tracing::{debug, error, info, trace, warn};
use tracing_subscriber::fmt::time::UtcTime;
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _};

mod sticky {
    /// A boolean value that is sticky, i.e. once set to `true` it remains `true`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Bool(bool);

    impl Bool {
        #[inline]
        pub(crate) const fn new() -> Self {
            Self(false)
        }

        #[inline]
        pub(crate) const fn get(self) -> bool {
            self.0
        }

        #[inline]
        pub(crate) const fn set(&mut self) {
            self.0 = true;
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "on truncation the final comparison fails"
)]
const _: () = assert!(
    ((usize::MAX as u64) as usize) == usize::MAX,
    "ensure casts from usize to u64 via 'as' do not truncate"
);

/// Maximum time to wait for the database task to drain on shutdown before giving up.
const DB_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) use scheme_cache::Scheme;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) database: database::Database,
    #[cfg(feature = "hyper")]
    pub(crate) https_client: hyper_conn::HttpClient,
    pub(crate) active_downloads: active_downloads::ActiveDownloads,
}

#[derive(Parser)]
#[command(author, version, long_version(VERSION_AND_FEATURES), about)]
struct Cli {
    /// Log file path (log to file instead of console, the default)
    #[arg(long, value_name = "PATH")]
    log_file: Option<config::LogDestination>,
    /// Logging level
    #[arg(short, long, value_name = "SEVERITY")]
    log_level: Option<tracing::level_filters::LevelFilter>,
    /// Configuration file path
    #[arg(
        short = 'c',
        long,
        default_value = config::DEFAULT_CONFIGURATION_PATH,
        alias = "config_path",
        value_name = "PATH"
    )]
    config_file: PathBuf,
    /// Cache directory path; overrides `cache_directory` from the
    /// configuration file (or the built-in default when no file is loaded)
    #[arg(long, value_name = "PATH")]
    cache_path: Option<PathBuf>,
    /// Database file path; overrides `database_path` from the configuration
    /// file (or the built-in default when no file is loaded)
    #[arg(long, value_name = "PATH")]
    database_path: Option<PathBuf>,
    /// Listening address and/or port (`ADDR`, `ADDR:PORT` or `:PORT`, an IPv6
    /// address with a port bracketed: `[::1]:3143`); overrides
    /// `bind_addr`/`bind_port` from the configuration file (or the built-in
    /// defaults when no file is loaded)
    #[arg(long, value_name = "ADDR[:PORT]")]
    bind: Option<config::BindOverride>,
    /// Skip timestamp in log messages (e.g. under systemd/journald, which
    /// prepends its own)
    #[arg(long)]
    skip_log_timestamp: bool,
    /// Permit daemon running as root user (potentially dangerous)
    #[arg(long)]
    permit_running_daemon_as_root: bool,
}

#[derive(Debug)]
struct RuntimeDetails {
    start_time: time::OffsetDateTime,
    config: config::Config,
    cache_quota: cache_quota::CacheQuota,
    checksum_registry: integrity::ChecksumRegistry,
    verify_throttle: verify_throttle::VerifyThrottle,
    webif_hosts: web::host_gate::WebifHosts,
}

#[derive(Debug)]
struct LogReopen {
    path: PathBuf,
    requested: AtomicBool,
}

impl LogReopen {
    fn request_reopen(&self) {
        self.requested.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct ReopenableLogFile {
    file: std::fs::File,
    control: Arc<LogReopen>,
}

impl ReopenableLogFile {
    fn open(path: &Path) -> std::io::Result<std::fs::File> {
        fs_open::nofollow_options()
            .append(true)
            .create(true)
            .open(path)
    }

    fn new(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            file: Self::open(path)?,
            control: Arc::new(LogReopen {
                path: path.to_path_buf(),
                requested: AtomicBool::new(false),
            }),
        })
    }

    fn reopen(&mut self) -> std::io::Result<()> {
        self.file = Self::open(&self.control.path)?;
        Ok(())
    }
}

impl std::io::Write for ReopenableLogFile {
    #[expect(
        clippy::print_stderr,
        reason = "logger-internal failure, can't log via itself"
    )]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        /* Deferred here so the swap happens on the single non-blocking worker thread. */
        if self.control.requested.load(Ordering::Relaxed)
            && self.control.requested.swap(false, Ordering::Relaxed)
            && let Err(err) = self.reopen()
        {
            eprintln!(
                "Failed to reopen log file {}; continuing to write to the previously opened file:  {}",
                self.control.path.log_path(),
                error::ErrorReport(&err)
            );
        }
        std::io::Write::write(&mut self.file, buf)
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        // File writes have no userspace buffer to flush. This is not fsync.
        Ok(())
    }
}

/// Lines the log worker queues before a logging thread has to wait for the
/// sink. Each line is its own heap allocation: behind a stalled sink,
/// tracing-appender's default of 128,000 could hold about 1 GiB at TRACE
/// level (a request dump runs up to ~8 KiB). 8,192 lines stay within ~64 MiB
/// at TRACE and ~2 MB at INFO.
const LOG_QUEUE_LINES: usize = 8 * 1024;

/// How long the log worker lets lines gather before it writes them out. Until
/// then it does not sleep on the queue, so these lines cost their threads no
/// wakeup.
const LOG_BATCH_WINDOW: Duration = Duration::from_millis(1);

/// Gathered lines are written out early beyond this size.
const LOG_BATCH_BYTES: usize = 64 * 1024;

/// How long the panic hook lets the log worker write before the process aborts
/// and takes the gathered lines with it.
const PANIC_LOG_GRACE: Duration = Duration::from_millis(50);

/// Writes the lines the log worker drains between two flushes together, not
/// with a `write(2)` each.
#[derive(Debug)]
struct BatchedLogSink<W> {
    sink: W,
    batch: Vec<u8>,
}

impl<W> BatchedLogSink<W> {
    fn new(sink: W) -> Self {
        Self {
            sink,
            batch: Vec::with_capacity(LOG_BATCH_BYTES),
        }
    }
}

impl<W: std::io::Write> std::io::Write for BatchedLogSink<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.batch.is_empty() {
            std::thread::sleep(LOG_BATCH_WINDOW);
        } else if self.batch.len() + buf.len() > LOG_BATCH_BYTES {
            // Returning the error would lose this line too, and the log worker
            // ignores it.
            let _dropped = self.flush();
        }
        self.batch.extend_from_slice(buf);
        Ok(buf.len())
    }

    /// Drops the batch on failure: a sink that stays broken must not grow it.
    fn flush(&mut self) -> std::io::Result<()> {
        let written = self.sink.write_all(&self.batch);
        self.batch.clear();
        written
    }
}

static RUNTIMEDETAILS: OnceLock<RuntimeDetails> = OnceLock::new();
static LOGSTORE: OnceLock<logstore::LogStore> = OnceLock::new();
static OUTPUT_LOG_REOPEN: OnceLock<Arc<LogReopen>> = OnceLock::new();

#[must_use]
#[inline]
pub(crate) fn runtime_details() -> &'static RuntimeDetails {
    RUNTIMEDETAILS
        .get()
        .expect("Global was initialized in main()")
}

#[must_use]
#[inline]
pub(crate) fn global_config() -> &'static config::Config {
    &runtime_details().config
}

#[must_use]
#[inline]
pub(crate) fn global_cache_quota() -> &'static cache_quota::CacheQuota {
    &runtime_details().cache_quota
}

#[must_use]
#[inline]
pub(crate) fn global_checksum_registry() -> &'static integrity::ChecksumRegistry {
    &runtime_details().checksum_registry
}

#[must_use]
#[inline]
pub(crate) fn global_webif_hosts() -> &'static web::host_gate::WebifHosts {
    &runtime_details().webif_hosts
}

#[must_use]
#[inline]
pub(crate) fn global_verify_throttle() -> &'static verify_throttle::VerifyThrottle {
    &runtime_details().verify_throttle
}

#[cfg(all(feature = "tls_rustls", not(feature = "webpki-roots")))]
#[derive(Debug, thiserror::Error)]
enum RootStoreError {
    /// No native root CA source yielded a certificate; `errors` counts the
    /// sources that failed to load (each already warned about).
    #[error("no native root CA certificates found ({errors} errors)")]
    NoCertificates { errors: usize },
    /// Certificates were found but none parsed.
    #[error("no valid native root CA certificates found ({invalid} invalid)")]
    NoValidCertificates { invalid: usize },
}

/// The bundled webpki roots cannot fail to load.
#[cfg(all(feature = "tls_rustls", feature = "webpki-roots"))]
type RootStoreError = std::convert::Infallible;

#[cfg(feature = "tls_rustls")]
#[cfg_attr(
    feature = "webpki-roots",
    expect(clippy::unnecessary_wraps, reason = "webpki setup is infallible")
)]
fn build_rustls_client_config() -> Result<rustls::ClientConfig, RootStoreError> {
    #[cfg(feature = "webpki-roots")]
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };

    #[cfg(not(feature = "webpki-roots"))]
    let root_store = {
        let result = rustls_native_certs::load_native_certs();
        for err in &result.errors {
            warn!(
                "Failed to load a native root CA source; continuing with the roots that did load:  {}",
                error::ErrorReport(err)
            );
        }
        if result.certs.is_empty() {
            return Err(RootStoreError::NoCertificates {
                errors: result.errors.len(),
            });
        }

        let mut root_store = rustls::RootCertStore::empty();
        let (valid, invalid) = root_store.add_parsable_certificates(result.certs);
        debug!("Loaded {valid} native root CA certificates ({invalid} invalid)");
        if root_store.is_empty() {
            return Err(RootStoreError::NoValidCertificates { invalid });
        }

        root_store
    };

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Ok(rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("the default AWS-LC provider supports the default TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth())
}

#[cfg(all(feature = "tls_rustls", feature = "splice"))]
fn init_splice_tls_client_config(tls_config: rustls::ClientConfig) {
    splice::TLS_CLIENT_CONFIG
        .set(Arc::new(tls_config))
        .expect("function should only be called once");
}

#[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
#[derive(Debug, thiserror::Error)]
#[error("failed to initialise the native TLS client")]
struct NativeTlsInitError(#[source] tokio_native_tls::native_tls::Error);

#[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
fn warn_about_native_ca_overrides() {
    use nix::unistd::AccessFlags;
    use openssl::ssl::{SslContextBuilder, SslMethod};

    if let Some(file) = std::env::var_os("SSL_CERT_FILE").filter(|value| !value.is_empty()) {
        let path = Path::new(&file);
        let check = || -> std::io::Result<()> {
            if !path.metadata()?.is_file() {
                return Err(std::io::Error::other("expected a regular CA bundle file"));
            }
            if path.to_str().is_none() {
                return Err(std::io::Error::other(
                    "the TLS library requires a UTF-8 CA file path",
                ));
            }
            // Load the explicit PEM file the way the connector does. This
            // also diagnoses malformed or empty files before the first dial.
            SslContextBuilder::new(SslMethod::tls())
                .and_then(|mut context| context.set_ca_file(path))
                .map_err(std::io::Error::other)
        };
        if let Err(err) = check() {
            warn!(
                "SSL_CERT_FILE {} is unusable by native TLS. Certificate verification may fail for mirrors that rely on this CA bundle:  {}",
                path.log_path(),
                error::ErrorReport(&err)
            );
        }
    }

    if let Some(directories) = std::env::var_os("SSL_CERT_DIR") {
        for path in std::env::split_paths(&directories).filter(|path| !path.as_os_str().is_empty())
        {
            if let Err(err) = task_setup::check_directory_access(&path, AccessFlags::X_OK) {
                warn!(
                    "SSL_CERT_DIR entry {} is unusable by native TLS. Certificate verification may fail for mirrors that rely on this CA directory:  {}",
                    path.log_path(),
                    error::ErrorReport(&err)
                );
            }
        }
    }
}

/// One connector for every backend: building it loads and parses the whole
/// system CA bundle. Built at startup, so a TLS stack that refuses to
/// initialise fails the start instead of panicking in hyper-tls or failing
/// every splice connect. Success does not prove that any CA certificate
/// loaded: native-tls skips an unreadable CA file or directory.
#[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
fn build_native_tls_connector() -> Result<tokio_native_tls::TlsConnector, NativeTlsInitError> {
    warn_about_native_ca_overrides();
    tokio_native_tls::native_tls::TlsConnector::new()
        .map(tokio_native_tls::TlsConnector::from)
        .map_err(NativeTlsInitError)
}

#[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls"), feature = "splice"))]
fn init_splice_native_tls_connector(connector: tokio_native_tls::TlsConnector) {
    splice::NATIVE_TLS_CONNECTOR
        .set(connector)
        .expect("function should only be called once");
}

#[expect(clippy::print_stderr, reason = "logging may not be set up yet")]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            // Not `error!`: a failure before logging is initialised (config
            // load) would otherwise be swallowed entirely.  `ErrorReport`
            // walks `source()`, which the default `Debug` print would not.
            eprintln!(
                "Failed to run apt-cacher-rs:  {}",
                error::ErrorReport(&*err)
            );
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<std::process::ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    struct Stopped;
    impl Drop for Stopped {
        fn drop(&mut self) {
            info!("Stopped");
        }
    }

    let mut args = Cli::parse();

    let is_run_as_root = nix::unistd::geteuid().is_root();

    #[expect(clippy::print_stderr, reason = "print to stderr before log setup")]
    if is_run_as_root && !args.permit_running_daemon_as_root {
        eprintln!("Running as root is not recommended and not permitted by default");
        return Ok(std::process::ExitCode::FAILURE);
    }

    let config::LoadedConfig {
        config,
        defaults_used,
        warnings: config_warnings,
    } = config::Config::load(
        &args.config_file,
        args.cache_path.take(),
        args.database_path.take(),
        args.bind.take(),
    )?;

    let output_log_file = args.log_file.as_ref().unwrap_or(&config.log_file);
    let log_path = match output_log_file {
        config::LogDestination::Console => None,
        config::LogDestination::File(path) => Some(("log_file", path.as_path())),
    };
    task_setup::check_scratch_paths(
        &config.cache_directory,
        [
            ("--config-file", args.config_file.as_path()),
            ("database_path", config.database_path.as_ref()),
        ]
        .into_iter()
        .chain(log_path),
    )?;

    // SQLite spills statement journals and sort b-trees to a temp file in
    // the first writable of `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`,
    // `/usr/tmp`, `/tmp` and `.`, located once at `sqlite3_initialize`. A
    // container without `/tmp` or a hardened unit with read-only fallbacks
    // leaves none, and every spilling flush then fails with
    // `SQLITE_IOERR_GETTEMPPATH`. The cache scratch directory is the one the
    // daemon is guaranteed to own, so export it unless the operator chose
    // (an empty value counts as unset: SQLite would `stat("")` and fall
    // through anyway). Unix SQLite unlinks a temp file right after opening
    // it, so the scratch walker and the partial-file sweep never see one.
    let inherited_sqlite_tmpdir = std::env::var_os("SQLITE_TMPDIR").filter(|v| !v.is_empty());
    let exported_sqlite_tmpdir = inherited_sqlite_tmpdir
        .is_none()
        .then(|| CachePaths::new(&config.cache_directory).scratch_dir());
    if let Some(path) = &exported_sqlite_tmpdir {
        // SAFETY: edition 2024 makes `set_var` unsafe because a concurrent
        // `getenv` on another thread races it. The process is still
        // single-threaded here: config load and clap spawn nothing, and
        // the log appender's worker starts below.
        unsafe { std::env::set_var("SQLITE_TMPDIR", path.as_os_str()) };
    }

    // Also before the first thread: `mallopt(3)` is MT-unsafe. Reported once
    // logging is up.
    #[cfg(target_env = "gnu")]
    let allocator_tuning = {
        #[cfg(feature = "hyper")]
        let largest_buffer = hyper_conn::client_max_buf_size(config.buffer_size);
        #[cfg(not(feature = "hyper"))]
        let largest_buffer = config.buffer_size;
        mem_usage::tune_allocator(largest_buffer)
    };
    #[cfg(target_env = "musl")]
    mem_usage::tune_mimalloc();

    let output_log_level = args.log_level.unwrap_or(config.log_level);

    LOGSTORE
        .set(logstore::LogStore::try_new(config.logstore_capacity)?)
        .expect("Initial set in main() should succeed");

    let logstore = LOGSTORE.get().expect("initialized in main()");
    let internal_layer = tracing_subscriber::fmt::layer()
        .with_writer(move || logstore)
        .with_ansi(false)
        .with_target(true)
        .with_thread_names(true)
        .with_level(true)
        .with_timer(UtcTime::new(Rfc2822))
        .with_filter(tracing::level_filters::LevelFilter::WARN);

    let skip_timestamp = args.skip_log_timestamp;
    let output_thread_names = output_log_level >= tracing::level_filters::LevelFilter::DEBUG;
    let stderr_is_tty = std::io::stderr().is_terminal();

    // Both destinations write through tracing-appender's non-lossy worker: an
    // inline write(2) would block a Tokio worker while the sink is slow.
    //
    // The `WorkerGuard` drains the queue on drop, so it must outlive every log
    // call: keep it bound here, never in a shorter scope. The drop waits up to
    // 100 ms to queue the shutdown, then up to 1 s for the worker; lines not
    // written by then can be lost when the process exits. If the queue stays
    // full for the 100 ms, the appender instead reports that with a
    // `println!` that can block.
    let log_writer = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(false)
        .buffered_lines_limit(LOG_QUEUE_LINES);
    let ((writer, _log_guard), ansi) = match output_log_file {
        config::LogDestination::Console => (
            log_writer.finish(BatchedLogSink::new(std::io::stderr())),
            stderr_is_tty,
        ),

        config::LogDestination::File(path) => {
            #[expect(
                clippy::print_stderr,
                reason = "print to stderr for log file open error"
            )]
            let log_file_handle = match ReopenableLogFile::new(path) {
                Ok(file) => file,
                Err(err) if err.raw_os_error() == Some(nix::libc::ELOOP) => {
                    eprintln!(
                        "Failed to open log file {} (symlinks are not supported); exiting:  {}",
                        path.log_path(),
                        error::ErrorReport(&err)
                    );
                    return Ok(std::process::ExitCode::FAILURE);
                }
                Err(err) => {
                    eprintln!(
                        "Failed to open log file {}; exiting:  {}",
                        path.log_path(),
                        error::ErrorReport(&err)
                    );
                    return Ok(std::process::ExitCode::FAILURE);
                }
            };
            OUTPUT_LOG_REOPEN
                .set(Arc::clone(&log_file_handle.control))
                .expect("Initial set in main() should succeed");

            (
                log_writer.finish(BatchedLogSink::new(log_file_handle)),
                false,
            )
        }
    };

    let base = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(ansi)
        .with_target(false)
        .with_thread_names(output_thread_names)
        .with_level(true);
    let layer = if skip_timestamp {
        base.without_time().with_filter(output_log_level).boxed()
    } else {
        base.with_timer(UtcTime::new(Rfc2822))
            .with_filter(output_log_level)
            .boxed()
    };
    // `.init()` also installs the `log` bridge for the crates logging through
    // `log` (rustls, hyper-rustls), capped at the most verbose level any layer
    // admits. tracing-subscriber's `tracing-log` feature makes every layer
    // drop the bridge's `log.*` fields from such a record, and the dashboard
    // layer, the only one printing targets, show the original target.
    tracing_subscriber::registry()
        .with(internal_layer)
        .with(layer)
        .init();

    #[cfg(target_env = "gnu")]
    allocator_tuning.log();

    #[cfg(feature = "hyper")]
    let config_http_timeout = config.http_timeout;

    let checksum_registry = integrity::ChecksumRegistry::new(
        config.verify_checksums_max_entries,
        permitted_host_cache::configured_mirror_hosts(&config),
    );

    // Zeroed base when verification is off: the throttle can never arm, so
    // no call site needs to consult `verify_checksums`.
    let verify_throttle = verify_throttle::VerifyThrottle::new(
        if config.verify_checksums {
            config.verify_checksums_throttle_base
        } else {
            Duration::ZERO
        },
        config.verify_checksums_throttle_cap,
    );

    let webif_hosts = web::host_gate::WebifHosts::from_system(&config.webif_hostnames);

    RUNTIMEDETAILS
        .set(RuntimeDetails {
            start_time: time::OffsetDateTime::now_utc(),
            cache_quota: cache_quota::CacheQuota::with_disk_headroom(
                0,
                config.disk_quota,
                config.min_disk_free.map(|min_free| {
                    cache_quota::DiskHeadroom::new(config.cache_directory.clone(), min_free)
                }),
            ),
            config,
            checksum_registry,
            verify_throttle,
            webif_hosts,
        })
        .expect("Initial set in main() should succeed");

    debug!("Logger initialized");
    trace!("Tracing enabled");

    info!(
        "apt-cacher-rs {APP_VERSION} ({}) starting...",
        FEATURES_ONE_LINE
    );

    #[expect(clippy::print_stderr, reason = "print to stderr for panic hook")]
    std::panic::set_hook(Box::new(move |info| {
        error!("Panic: {info}");
        // Before `eprintln!`: with a broken stderr that panics, which aborts.
        if cfg!(panic = "abort") {
            std::thread::sleep(PANIC_LOG_GRACE);
        }
        eprintln!("{info}");
    }));

    if defaults_used {
        info!(
            "Default configuration file {} not found, using defaults",
            args.config_file.log_path()
        );
    }

    for warning in config_warnings {
        warn!("Configuration {}: {warning}", args.config_file.log_path());
    }

    debug!("Configuration: {:?}", global_config());
    debug!(
        "Web interface answers to IP literals, localhost and: {}",
        global_webif_hosts().names().collect::<Vec<_>>().join(", ")
    );

    if is_run_as_root {
        warn!("!! Running as root is not recommended !!");
    }

    if global_config().allowed_mirrors.is_empty() {
        warn!(
            "Option `allowed_mirrors` is empty; every HTTP proxy GET is rejected with 403 Unauthorized host until it lists the mirrors this cache should serve"
        );
    }

    info!(
        "Using cache directory {}",
        global_config().cache_directory.log_path()
    );

    let _cache_lock = task_setup::task_setup().inspect_err(|err| {
        error!(
            "Failed to prepare the cache directory; aborting startup:  {}",
            error::ErrorReport(err)
        );
    })?;

    if let Some(path) = &exported_sqlite_tmpdir {
        debug!("Using {path} for SQLite temporary files");
    } else if let Some(inherited) = &inherited_sqlite_tmpdir {
        use nix::unistd::AccessFlags;

        let path = Path::new(inherited);
        match task_setup::check_directory_access(path, AccessFlags::W_OK | AccessFlags::X_OK) {
            Ok(()) => debug!(
                "Keeping the inherited SQLITE_TMPDIR {} for SQLite temporary files",
                path.log_path()
            ),
            Err(err) => warn!(
                "SQLITE_TMPDIR {} is unavailable for temporary files after cache setup. SQLite will try its fallback directories:  {}",
                path.log_path(),
                error::ErrorReport(&err)
            ),
        }
    }

    #[cfg(all(feature = "splice", feature = "tls_rustls", not(feature = "hyper")))]
    {
        let tls_config = build_rustls_client_config()?;
        init_splice_tls_client_config(tls_config);
    }

    #[cfg(all(feature = "splice", feature = "tls_hyper", not(feature = "hyper")))]
    init_splice_native_tls_connector(build_native_tls_connector()?);

    #[cfg(feature = "hyper")]
    let https_client = {
        // Disable Nagle on upstream connections.  Mirror requests are mostly
        // small headers followed by a long body read, where TCP_NODELAY shaves
        // up to a 40 ms ACK delay off every request.
        let mut tcp_connector = hyper_util::client::legacy::connect::HttpConnector::new();
        tcp_connector.enforce_http(false);
        tcp_connector.set_nodelay(global_config().upstream_tcp_nodelay);
        // The connector's own timeout, besides `TimeoutConnector`'s below
        // (which also covers the TLS handshake): only this one is split
        // across a host's addresses, so a dead first address cannot use up
        // the whole budget before the next one is tried.
        tcp_connector.set_connect_timeout(Some(config_http_timeout));
        // Race IPv6 and IPv4 like `upstream_dial` does for the splice backend
        // and the CONNECT relays.
        tcp_connector.set_happy_eyeballs_timeout(Some(upstream_dial::FALLBACK_DELAY));

        // Not `HttpsConnector::new_with_connector`, which panics when the
        // TLS stack fails to initialise.
        #[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
        let https_connector = {
            let tls_connector = build_native_tls_connector()?;

            #[cfg(feature = "splice")]
            init_splice_native_tls_connector(tls_connector.clone());

            hyper_tls::HttpsConnector::from((tcp_connector, tls_connector))
        };

        #[cfg(feature = "tls_rustls")]
        let https_connector = {
            let tls_config = build_rustls_client_config()?;

            #[cfg(feature = "splice")]
            init_splice_tls_client_config(tls_config.clone());

            hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .wrap_connector(tcp_connector)
        };

        let mut timeout_connector = hyper_timeout::TimeoutConnector::new(https_connector);
        // Config validation guarantees 1s <= http_timeout <= 360s, so there
        // is no zero-means-disabled case here.
        debug!("Using http timeout of {config_http_timeout:?}");
        timeout_connector.set_connect_timeout(Some(config_http_timeout));
        timeout_connector.set_read_timeout(Some(config_http_timeout));
        timeout_connector.set_write_timeout(Some(config_http_timeout));

        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .http1_max_headers(limits::MAX_UPSTREAM_HEADERS)
            .pool_max_idle_per_host(limits::UPSTREAM_POOL_MAX_IDLE_PER_HOST)
            .http1_max_buf_size(limits::MAX_UPSTREAM_READ_BUFFER)
            .build(hyper_transport::TransportConnector::new(timeout_connector))
    };

    let runtime = Builder::new_multi_thread()
        .enable_all()
        .thread_name("apt-cacher-rs-w")
        .build()?;

    drop(args);

    let _guard = Stopped;

    let result = runtime.block_on(main_loop::main_loop(
        #[cfg(feature = "hyper")]
        https_client,
    ));

    result
        .map(|()| std::process::ExitCode::SUCCESS)
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn log_reopen_is_deferred_and_repeated_requests_coalesce() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("current.log");
        let old = dir.path().join("old.log");
        let rotated = dir.path().join("rotated.log");
        let mut writer = ReopenableLogFile::new(&path).expect("open log");
        let control = Arc::clone(&writer.control);
        writer.write_all(b"before\n").expect("initial write");
        std::fs::rename(&path, &old).expect("rotate log");
        control.request_reopen();
        control.request_reopen();
        assert!(!path.exists(), "reopen waits for the next write");
        writer.write_all(b"after\n").expect("write after rotation");
        assert_eq!(std::fs::read(&old).unwrap(), b"before\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"after\n");

        std::fs::rename(&path, &rotated).expect("rotate again");
        writer.write_all(b"later\n").expect("continued write");
        assert!(!path.exists(), "the repeated request was already consumed");
        assert_eq!(std::fs::read(&rotated).unwrap(), b"after\nlater\n");
    }

    #[test]
    fn failed_log_reopen_retains_the_previous_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("current.log");
        let old = dir.path().join("old.log");
        let target = dir.path().join("symlink-target");
        let mut writer = ReopenableLogFile::new(&path).expect("open log");
        let control = Arc::clone(&writer.control);
        writer.write_all(b"before\n").expect("initial write");
        std::fs::rename(&path, &old).expect("rotate log");
        std::fs::write(&target, b"untouched").expect("target");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");
        control.request_reopen();
        writer
            .write_all(b"after\n")
            .expect("old file remains usable");
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert_eq!(std::fs::read(&old).unwrap(), b"before\nafter\n");

        std::fs::remove_file(&path).expect("remove symlink");
        writer.write_all(b"later\n").expect("continued write");
        assert!(!path.exists(), "failed requests are consumed too");
        control.request_reopen();
        writer.write_all(b"new\n").expect("reopen corrected path");
        assert_eq!(std::fs::read(&old).unwrap(), b"before\nafter\nlater\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"new\n");
    }

    /// Records each `write` call; fails them while `broken`.
    #[derive(Default)]
    struct Recorder {
        writes: Vec<Vec<u8>>,
        broken: bool,
    }

    impl std::io::Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.broken {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.writes.push(buf.to_vec());
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn log_lines_between_two_flushes_share_one_write() {
        let mut sink = BatchedLogSink::new(Recorder::default());
        sink.write_all(b"one\n").expect("batched");
        sink.write_all(b"two\n").expect("batched");
        assert!(sink.sink.writes.is_empty(), "written on flush only");
        sink.flush().expect("flush");
        sink.write_all(b"three\n").expect("batched");
        sink.flush().expect("flush");
        assert_eq!(sink.sink.writes, [&b"one\ntwo\n"[..], b"three\n"]);
    }

    #[test]
    fn a_full_log_batch_is_written_early_and_a_failed_one_dropped() {
        let line = vec![b'x'; LOG_BATCH_BYTES / 2 + 1];
        let mut sink = BatchedLogSink::new(Recorder::default());
        sink.write_all(&line).expect("batched");
        sink.write_all(&line).expect("first line written early");
        assert_eq!(sink.sink.writes, std::slice::from_ref(&line));

        sink.sink.broken = true;
        sink.flush().expect_err("sink is broken");
        sink.write_all(&line).expect("batched");
        let in_hand = vec![b'y'; line.len()];
        sink.write_all(&in_hand)
            .expect("only the full batch is lost");
        sink.sink.broken = false;
        sink.flush().expect("flush");
        assert_eq!(sink.sink.writes[1..], [in_hand]);
    }
}
