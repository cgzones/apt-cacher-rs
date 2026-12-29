//! Shared fixtures for unit tests across modules. Test-only (`cfg(test)`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::{
    active_downloads::ActiveDownloads,
    cache_layout::{CacheEntryKeyRef, CacheLayout, ConnectionDetails, ResourceKind},
    cache_paths::CachePath,
    cache_quota::{CacheQuota, ReservedPartial},
    client_info::ClientInfo,
    config::WireHost,
    deb_mirror::{Mirror, MirrorKind},
    fs_open::SharedCacheFile,
    guards::{DownloadBarrier, LeasedFile},
    partial_claim::PartialClaim,
    partial_file::{DownloadPath, DownloadTarget},
    precise_instant::PreciseInstant,
};

pub(crate) fn structured_mirror(host: &str, path: &str) -> Mirror {
    Mirror::new(
        WireHost::new(host).expect("valid host"),
        None,
        path.into(),
        MirrorKind::Structured,
    )
}

pub(crate) fn structured_pool_key<'a>(
    mirror: &'a Mirror,
    cache_name: &'a str,
) -> CacheEntryKeyRef<'a> {
    CacheEntryKeyRef::new(mirror, cache_name, CacheLayout::StructuredPool)
}

pub(crate) fn local_client() -> ClientInfo {
    ClientInfo::new(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
}

pub(crate) fn connection_details(cache_name: &str) -> ConnectionDetails {
    let mirror = structured_mirror("fixture.test", "debian");
    ConnectionDetails {
        client: local_client(),
        request_received_at: PreciseInstant::now(),
        upstream_host: mirror.host().clone(),
        remapped_from: None,
        mirror,
        cache_name: cache_name.to_owned(),
        resource_kind: ResourceKind::Pool,
        origin_fields: None,
    }
}

#[cfg(feature = "hyper")]
pub(crate) fn relay_subject() -> crate::accounted_body::Subject {
    crate::accounted_body::Subject::Relay {
        host: "passthrough.test".into(),
        path: "/body".into(),
        client: local_client(),
        request_received_at: PreciseInstant::now(),
        request_sent: PreciseInstant::now(),
        relay_slot: crate::relay_limiter::admit(None, "/body", &local_client()).expect("uncapped"),
    }
}

/// Collect the levels of every event emitted while `f` runs.
pub(crate) fn levels_during(f: impl FnOnce()) -> Vec<tracing::Level> {
    events_during(f)
        .into_iter()
        .map(|(level, _)| level)
        .collect()
}

/// Collect the level and message of every event emitted while `f` runs.
pub(crate) fn events_during(f: impl FnOnce()) -> Vec<(tracing::Level, String)> {
    probed_events_during(|| (), f)
        .into_iter()
        .map(|(level, message, ())| (level, message))
        .collect()
}

struct Message(String);
impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

/// Records every event with a sample of `probe`.
struct Events<P, T> {
    probe: P,
    seen: parking_lot::Mutex<Vec<(tracing::Level, String, T)>>,
}

impl<P, T> Events<P, T> {
    fn new(probe: P) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            probe,
            seen: parking_lot::Mutex::new(Vec::new()),
        })
    }
}

impl<P: Fn() -> T + Send + Sync + 'static, T: Send + 'static> tracing::Subscriber for Events<P, T> {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        let sample = (self.probe)();
        self.seen
            .lock()
            .push((*event.metadata().level(), message.0, sample));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// While one dispatcher exists, tracing registers a callsite against the
/// subscriber of whichever thread reaches it first: a test running in
/// parallel without one would disable it for the collecting thread too. With
/// a second one registered, every dispatcher is consulted.
fn second_dispatcher() -> tracing::Dispatch {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
}

/// [`events_during`], with `probe` sampled as each event is emitted: the
/// state in the middle of the operation that logs it.
pub(crate) fn probed_events_during<T: Clone + Send + 'static>(
    probe: impl Fn() -> T + Send + Sync + 'static,
    f: impl FnOnce(),
) -> Vec<(tracing::Level, String, T)> {
    let events = Events::new(probe);
    let _second = second_dispatcher();
    let guard = tracing::subscriber::set_default(std::sync::Arc::clone(&events));
    f();
    drop(guard);
    events.seen.lock().clone()
}

/// Collects the events of threads [`events_during`] cannot reach, such as a
/// runtime's blocking workers: [`Self::install`] it once on each
/// (`Builder::on_thread_start`).
#[derive(Clone)]
pub(crate) struct ThreadEvents {
    events: std::sync::Arc<Events<fn(), ()>>,
    _second: tracing::Dispatch,
}

impl ThreadEvents {
    pub(crate) fn new() -> Self {
        Self {
            events: Events::new(|| ()),
            _second: second_dispatcher(),
        }
    }

    /// Collect the calling thread's events until it exits.
    pub(crate) fn install(&self) {
        thread_local! {
            static INSTALLED: std::cell::RefCell<Option<tracing::subscriber::DefaultGuard>> =
                const { std::cell::RefCell::new(None) };
        }
        let guard = tracing::subscriber::set_default(std::sync::Arc::clone(&self.events));
        INSTALLED.with(|slot| *slot.borrow_mut() = Some(guard));
    }

    pub(crate) fn seen(&self) -> Vec<(tracing::Level, String)> {
        let seen = self.events.seen.lock();
        seen.iter()
            .map(|(level, message, ())| (*level, message.clone()))
            .collect()
    }
}

/// Claim `path` as a kept partial of `adopted` bytes: its guard, and what a
/// reservation takes to account it.
pub(crate) fn kept_partial(
    path: &CachePath,
    quota: &CacheQuota,
    adopted: u64,
) -> (DownloadPath, ReservedPartial) {
    let claim = PartialClaim::acquire(path.clone()).expect("unclaimed test path");
    (
        DownloadPath::keeping(claim.clone(), quota.clone()),
        ReservedPartial::new(claim, adopted),
    )
}

/// A download's read handle over an anonymous file holding `content`.
pub(crate) fn shared_cache_file(content: &[u8]) -> std::sync::Arc<SharedCacheFile> {
    use std::os::unix::fs::FileExt as _;

    let file = tempfile::tempfile().expect("anonymous temp file");
    // Positional: the handle's file position must stay untouched.
    file.write_all_at(content, 0).expect("fill temp file");
    SharedCacheFile::new(file.into())
}

/// An empty download file over an anonymous file, under `guard`.
pub(crate) fn download_target(guard: DownloadPath) -> DownloadTarget {
    let file = tempfile::tempfile().expect("anonymous temp file");
    DownloadTarget {
        reader: SharedCacheFile::new(file.try_clone().unwrap().into()),
        writer: file.into(),
        guard,
    }
}

/// Register a cache writer with a 1 MiB reservation for cancellation tests.
pub(crate) async fn download_barrier(
    details: &ConnectionDetails,
    target: DownloadTarget,
    quota: &CacheQuota,
    partial: Option<ReservedPartial>,
) -> (ActiveDownloads, DownloadBarrier, LeasedFile) {
    use crate::{
        guards::{InitBarrier, ReservedDownload},
        upstream_head::ContentLength,
    };
    let active = ActiveDownloads::new();
    let length = ContentLength::Exact(crate::nonzero!(1024 * 1024));
    let reservation = quota
        .acquire(&details.client, length, 0, partial, &details.cache_name)
        .await
        .unwrap();
    let origination = active.originate(details);
    let init = InitBarrier::new(origination, "/debian/download");
    let (barrier, file) = ReservedDownload::for_test(init, reservation, length, target);
    (active, barrier, file)
}

fn runtime_details(config: crate::config::Config) -> crate::RuntimeDetails {
    use crate::{
        integrity::ChecksumRegistry, nonzero, verify_throttle::VerifyThrottle,
        web::host_gate::WebifHosts,
    };

    crate::RuntimeDetails {
        start_time: time::OffsetDateTime::UNIX_EPOCH,
        config,
        cache_quota: CacheQuota::new(0, None),
        checksum_registry: ChecksumRegistry::new(nonzero!(1), Vec::new()),
        verify_throttle: VerifyThrottle::new(std::time::Duration::ZERO, std::time::Duration::ZERO),
        webif_hosts: WebifHosts::NONE,
    }
}

pub(crate) fn install_runtime_details() {
    crate::RUNTIMEDETAILS.get_or_init(|| runtime_details(crate::config::Config::default()));
}

/// Install `config` as the process-wide configuration. Works once per
/// process; nextest gives each test its own.
pub(crate) fn install_config(config: crate::config::Config) {
    crate::RUNTIMEDETAILS.set(runtime_details(config)).unwrap();
}

/// Run a real commit against an isolated cache. Keep the directory until
/// the commit job and any checks on its result have finished.
pub(crate) fn install_test_cache() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("create test cache");
    let mut config = crate::config::Config::default();
    config.cache_directory = dir.path().to_owned();
    install_config(config);
    dir
}

/// Occupy the sole blocking worker until the returned sender is sent or dropped.
/// Configure `max_blocking_threads(1)` and finish prerequisite blocking I/O
/// before calling; release the sender before tearing down the runtime.
pub(crate) fn pause_blocking_pool(
    runtime: &tokio::runtime::Runtime,
) -> std::sync::mpsc::Sender<()> {
    let (resume, paused) = std::sync::mpsc::channel();
    let (started, ready) = std::sync::mpsc::channel();
    drop(runtime.spawn_blocking(move || {
        started.send(()).unwrap();
        let _released = paused.recv();
    }));
    ready.recv().unwrap();
    resume
}

/// The handle of a runtime that has shut down: it cancels every blocking job
/// spawned while the handle is entered.
pub(crate) fn shut_down_runtime() -> tokio::runtime::Handle {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("test runtime");
    let handle = runtime.handle().clone();
    runtime.shutdown_background();
    handle
}

pub(crate) fn gzip(raw: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(raw).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

#[cfg(feature = "tls_rustls")]
pub(crate) fn probe_tls_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth()
}

/// Leave the port bound but refusing connections until the HTTP dial has
/// failed. Nextest isolates the retry counter in this test's process.
pub(crate) async fn assert_https_retry(
    socket: tokio::net::TcpSocket,
    key: crate::scheme_cache::SchemeKeyRef<'_>,
    retries: u64,
    request: impl Future,
) {
    use tokio::io::AsyncReadExt as _;

    let observe_retry = async {
        while crate::metrics::UPSTREAM_RETRIES.get() < retries {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(crate::scheme_cache::record_success(
            key,
            crate::Scheme::Https
        ));
        let listener = socket.listen(1).unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        peer.read_u8().await.unwrap()
    };
    let first_byte = tokio::select! {
        _ = request => None,
        byte = observe_retry => Some(byte),
    }
    .expect("request ended before observing the retry");
    assert_eq!(first_byte, 0x16, "expected TLS handshake");
}

/// Returns (connecting socket, accepted socket).
#[cfg(any(feature = "sendfile", feature = "splice"))]
pub(crate) async fn connected_tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let connected =
        tokio::net::TcpStream::connect(listener.local_addr().expect("listener address"))
            .await
            .expect("loopback connection");
    let (accepted, _) = listener.accept().await.expect("accept loopback connection");
    (connected, accepted)
}

/// Run a FIFO read with no writer, failing without stranding a blocking open
/// during runtime shutdown. A regression to a blocking read can outlive the
/// timed-out future, including `Release`'s whole-read blocking job.
pub(crate) fn fifo_read_timeout<T>(path: &std::path::Path, read: impl Future<Output = T>) -> T {
    use std::time::Duration;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("FIFO test runtime");
    let result =
        runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), read).await });
    if result.is_err() {
        // O_RDWR|O_NONBLOCK needs no peer and releases an original
        // O_RDONLY open. Keep it alive while the blocking job resumes;
        // bound shutdown too if that older job then waits in a read.
        let peer = crate::fs_open::nofollow_nonblock_options()
            .read(true)
            .write(true)
            .open(path)
            .expect("open FIFO recovery peer");
        runtime.shutdown_timeout(Duration::from_secs(1));
        // An older whole-read job now sees EOF and can finish too.
        drop(peer);
    }
    result.expect("FIFO read waited for a writer")
}

/// Permit an IPv6 integration test to skip only when the host lacks IPv6
/// and this run has not required it (CI sets the environment flag).
pub(crate) fn assert_ipv6_unavailable(err: &std::io::Error) {
    assert!(
        crate::main_loop::is_missing_ipv6(err),
        "unexpected IPv6 bind failure: {err}"
    );
    assert_ne!(
        std::env::var_os("APT_CACHER_RS_REQUIRE_IPV6").as_deref(),
        Some(std::ffi::OsStr::new("1")),
        "IPv6 is required for this test run: {err}"
    );
}
