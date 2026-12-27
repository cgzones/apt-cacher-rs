//! Hyper client backend: the full request pipeline (pre-flight, dispatch,
//! cache lookup, upstream fetch, relay) for every request it parses
//! itself, and the resumption point for requests the sendfile backend has
//! already classified.
//!
//! A `HandoffPlan` from `sendfile_conn` enters through one of two doors:
//! `serve_handoff_request` serves that one request and gives the connection
//! back to the sendfile backend (a bodiless HTTP/1.1 keep-alive request);
//! `handle_hyper_connection` keeps the connection, the plan applying to its
//! first request only and later keep-alive requests running the full
//! pipeline here (see [`HandoffPlan`] for the pairing invariant and the
//! pipeline stage each variant enters).

use crate::log_value::{Quoted, WithoutUserinfo};
use std::{
    borrow::Cow,
    convert::Infallible,
    fmt,
    num::NonZero,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use futures_util::StreamExt as _;
use http::{
    HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
    header::{
        ACCEPT, ACCEPT_ENCODING, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, ETAG, HOST,
        IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, LAST_MODIFIED, LOCATION, RANGE, ToStrError,
        USER_AGENT, VIA,
    },
    uri::Authority,
};
use http_body::{Body, Frame};
use http_body_util::{BodyExt as _, Empty};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, upgrade::OnUpgrade};
use hyper_util::{client::legacy::connect::HttpConnector, rt::tokio::TokioIo};
use tokio::io::AsyncReadExt as _;
use tokio::task::JoinError;
use tracing::{debug, error, info, trace, warn};

use crate::limits::MAX_REQUEST_HEAD_SIZE;
use crate::lingering_close::{Linger, LingeringClose};
use crate::write_stall::WriteStallTimeout;

use crate::{
    AppState, Scheme,
    accounted_body::{AccountedBody, Subject},
    active_downloads::{
        Admission, Declined, JoinFailure, Origination, Serveable, StatusReader,
        at_capacity_refusal, await_serveable,
    },
    build_info::{APP_USER_AGENT, APP_VIA},
    cache_conditional::{CacheInfo, RangeRequestHeaders, ServePlan, check_volatile_hit},
    cache_layout::{CachedFlavor, ConnectionDetails, FetchRole, LookupOutcome, MissReason},
    cache_metadata::{self, UpstreamMetadata, ValidatorGates, check_upstream_validators},
    cache_paths::CachePath,
    cache_quota::QuotaExceeded,
    channel_body::{ChannelBody, ChannelEvent},
    client_info::ClientInfo,
    client_trouble::{self, Trouble},
    config::Config,
    connect_tunnel::{
        ConnectReject, TunnelPermit, TunnelTarget, authorize, connect_upstream,
        copy_bidirectional_idle, report_tunnel_outcome,
    },
    content_type::{content_type_for_cached_file, warn_on_content_type_mismatch},
    database_task::{DatabaseCommand, DbCmdTransfer, TransferKind, send_db_command},
    deb_mirror::{Origin, OriginSighting},
    delivery::{Mechanism, Role},
    error::{
        ErrorReport, UpstreamFetchError, chain as error_chain, is_io_timed_out_in_chain,
        is_peer_disconnect, is_tls_certificate_rejection,
    },
    fs_open::{
        CacheAccessFailure, CacheFile, PositionalReader, RegularCacheFile, count_cache_failure,
        hint_sequential_read,
    },
    global_cache_quota, global_config, global_webif_hosts,
    guards::{Consequence, DownloadBarrier, InitBarrier, Settled, WriterLease},
    humanfmt::HumanFmt,
    hyper_transport::{TransportConnector, is_transport_error},
    integrity::{FinishedCacheFile, note_cached_index_touch, note_release_revalidated},
    log_once, metrics,
    mirror_perf::{self, HeadTiming},
    parallel_hack::{NUDGE_BODY, log_nudge, nudge_head, should_nudge},
    partial_file::{ResumeLog, TargetMetadata, log_resume},
    permitted_host_cache::{HostReject, authorize_cache_access, permitted_host, permitted_port},
    precise_instant::PreciseInstant,
    proxy_body::{ProxyCacheBody, full_body, quick_response, quick_response_closing},
    rate_checked_body::{MaybeRated, RateCheckedBodyErr},
    rate_checker::RateChecker,
    rate_log, relay_limiter,
    request_dispatch::{
        ClientAcls, DispatchOutcome, PassthroughRequest, RequestKind, RequestRejection,
        RequestTarget, dispatch_request, drop_userinfo, preflight_method, preflight_target,
        preflight_via,
    },
    response_head::ResponseHead,
    scheme_cache::{self, SchemeDecision, canonical_upstream_authority},
    static_assert,
    transfer_error::{
        CacheError, DeliveryFailure, DownloadFailure, InternalError, ReportedDownloadFailure,
        ReportedUpstream, UpstreamError,
    },
    upstream_head::{
        BodyFraming, ContentLength, DownloadPlan, FetchMode, RejectGates, RelayedHeaders,
        ResumeGates, UpstreamHead, is_followed_redirect, plan_download, plan_fresh_download,
        resolve_body_framing,
    },
    upstream_retry::{self, RetryStop},
    uri_authority, verify_throttle,
    volatile_metrics::Revalidation,
    warn_once_or_debug, warn_once_or_info, warn_once_or_info_logged,
    web::serve_web_interface,
};
#[cfg(feature = "tls_rustls")]
use hyper_rustls::HttpsConnector;
#[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
use hyper_tls::HttpsConnector;

pub(crate) type HttpClient = hyper_util::client::legacy::Client<
    TransportConnector<hyper_timeout::TimeoutConnector<HttpsConnector<HttpConnector>>>,
    Empty<bytes::Bytes>,
>;

fn empty_body() -> ProxyCacheBody {
    let body = Empty::new().map_err(|never| match never {});
    ProxyCacheBody::new(body)
}

/// The `500` for a cache-file access failure. The failure itself is logged
/// and counted at the site that detected it.
#[must_use]
fn cache_access_failure() -> Response<ProxyCacheBody> {
    quick_response(StatusCode::INTERNAL_SERVER_ERROR, "Cache Access Failure")
}

#[derive(Debug, thiserror::Error)]
enum RequestError {
    #[error(transparent)]
    Transport(#[from] hyper_util::client::legacy::Error),
    #[error("failed to rebuild the request URI for a scheme change")]
    InvalidUri(#[source] http::uri::InvalidUriParts),
    /// A response head hyper's client accepted but whose body framing
    /// [`resolve_body_framing`] refuses: the reason is the whole failure.
    #[error("{0}")]
    Framing(String),
    /// A response head hyper's parser refused (malformed, or larger than its
    /// read buffer): the upstream's protocol violation, as splice reports the
    /// same head, not a transport failure.
    #[error(transparent)]
    MalformedHead(hyper_util::client::legacy::Error),
    /// Runtime shutdown cancelled the spawned HTTPS-upgrade probe.
    #[error("upstream request task cancelled")]
    Cancelled,
}

/// The fields of a [`RequestFailure`], separated only so the payload can be
/// boxed behind it.
#[derive(Debug)]
struct FailedRequest {
    error: RequestError,
    /// The URI of the *last* attempt, not the one the caller handed in: the
    /// scheme cache rewrites the scheme inside the retry loop (the https
    /// upgrade probe, and the revert back to the original scheme), so a
    /// caller-side copy would name a URL the proxy never dialled.
    uri: Uri,
    /// Only a terminal connect failure has a retry count and stop reason.
    connect: Option<(u32, RetryStop)>,
}

/// A terminal [`request_with_retry`] failure.
///
/// The payload is boxed because it is well past `clippy::result_large_err`'s
/// threshold.
#[derive(Debug)]
pub(crate) struct RequestFailure(Box<FailedRequest>);

impl fmt::Display for RequestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("upstream request")?;
        if let Some((attempts, limit)) = self.0.connect {
            write!(f, " after {attempts} connection attempts ({limit})")?;
        }
        Ok(())
    }
}

impl std::error::Error for RequestFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0.error)
    }
}

impl RequestFailure {
    fn new(failed: FailedRequest) -> Self {
        Self(Box::new(failed))
    }

    /// A scheme rewrite produced parts `Uri::from_parts` refuses.  The
    /// pre-flight admits only targets with an absolute path, so this is not
    /// expected to be reachable: it fails the request instead of panicking
    /// the task, which the release profile's `panic = 'abort'` turns into a
    /// daemon exit.
    fn invalid_uri(error: http::uri::InvalidUriParts, uri: Uri) -> Self {
        Self::new(FailedRequest {
            error: RequestError::InvalidUri(error),
            uri,
            connect: None,
        })
    }

    fn uri(&self) -> &Uri {
        &self.0.uri
    }

    /// A transport failure after connecting belongs to the head phase.
    /// A URI this proxy failed to rebuild never reached the mirror.
    fn into_failure(self) -> DownloadFailure {
        const OPERATION: &str = "request upstream response";
        let FailedRequest {
            error,
            uri,
            connect,
        } = *self.0;
        let upstream = match (error, connect) {
            (RequestError::InvalidUri(error), _) => {
                return InternalError::transport("rebuild the upstream request URI", error).into();
            }
            (RequestError::Cancelled, _) => return DownloadFailure::Cancelled,
            (RequestError::Framing(reason), _) => UpstreamError::head_protocol(reason),
            (RequestError::MalformedHead(error), _) => {
                UpstreamError::head_protocol(ErrorReport(&error).to_string())
            }
            (error @ RequestError::Transport(_), Some((attempts, limit))) => {
                UpstreamError::connect(OPERATION, std::io::Error::other(error), attempts, limit)
            }
            (error @ RequestError::Transport(_), None) => {
                UpstreamError::head_transport(OPERATION, error)
            }
        };
        upstream.with_target(uri.to_string()).into()
    }
}

/// Whether hyper's HTTP parser refused the response head (malformed, or past
/// its read buffer), as opposed to a transport that failed under it.
fn is_head_parse_error(err: &hyper_util::client::legacy::Error) -> bool {
    error_chain(err)
        .find_map(|e| e.downcast_ref::<hyper::Error>())
        .is_some_and(hyper::Error::is_parse)
}

/// Whose exchange [`request_with_retry`] runs. Only a proxied request moves
/// the upstream metrics: the startup scheme-cache warm-up's `HEAD /` probes
/// are no client request, and a hyper-less build sends none, so counting
/// them would light the upstream 5xx row at every restart for a mirror that
/// answers `HEAD /` with a 503. The scheme cache still learns from them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Traffic {
    /// A request made on a client's behalf, cleanup's index fetches included.
    Proxied,
    /// The scheme-cache warm-up at startup (`main_loop`).
    WarmUp,
}

impl Traffic {
    fn count(self, bump: impl FnOnce()) {
        match self {
            Self::Proxied => bump(),
            Self::WarmUp => {}
        }
    }
}

/// A validated response and the context of the attempt that answered.
#[derive(Debug)]
pub(crate) struct UpstreamExchange {
    pub(crate) response: Response<Incoming>,
    /// Start of the exchange, including retries. `timing` covers only the last attempt.
    sent: PreciseInstant,
    timing: HeadTiming,
    framing: BodyFraming,
}

fn with_scheme(uri: Uri, scheme: Scheme) -> Result<Uri, http::uri::InvalidUriParts> {
    let scheme = http::uri::Scheme::from(scheme);
    if uri.scheme() == Some(&scheme) {
        return Ok(uri);
    }
    let mut parts = uri.into_parts();
    parts.scheme = Some(scheme);
    Uri::from_parts(parts)
}

pub(crate) async fn request_with_retry(
    client: &HttpClient,
    request: Request<Empty<bytes::Bytes>>,
    traffic: Traffic,
) -> Result<UpstreamExchange, RequestFailure> {
    let sent = PreciseInstant::now();
    let (mut parts, _body) = request.into_parts();

    // Use the same key as dispatch and splice, including for redirects.
    // In particular, an explicit HTTP :80 must not survive a TLS upgrade.
    if let Some(canonical) = canonical_upstream_authority(&parts.uri) {
        let mut uri_parts = parts.uri.into_parts();
        uri_parts.authority = Some(canonical);
        parts.uri = Uri::from_parts(uri_parts).expect("valid parts");
    }

    // An explicit HTTPS target bypasses the scheme cache entirely. In
    // particular, a redirect cannot teach or evict a scheme for its host.
    let original = parts.uri.clone();
    let decision = if let Some(auth) = original.authority()
        && original
            .scheme()
            .is_none_or(|scheme| *scheme == http::uri::Scheme::HTTP)
    {
        let decision = scheme_cache::resolve(auth.into(), global_config());
        let scheme = decision.fixed_scheme().unwrap_or(Scheme::Https);
        debug!("Using {scheme} for endpoint {auth} ({decision:?})");
        parts.uri = with_scheme(parts.uri, scheme)
            .map_err(|err| RequestFailure::invalid_uri(err, original.clone()))?;
        Some(decision)
    } else {
        None
    };

    if !decision.is_some_and(SchemeDecision::is_upgrade_attempt) {
        return send_with_retry(client, parts, original, decision, traffic, sent).await;
    }

    // Let the probe initialize the scheme cache even if the client leaves.
    traffic.count(|| metrics::HTTPS_UPGRADE_ATTEMPTED.increment());
    let client = client.clone();
    let uri = parts.uri.clone();
    tokio::task::spawn(async move {
        let result = send_with_retry(&client, parts, original, decision, traffic, sent).await;
        if let Err(err) = &result {
            debug!(
                "Failed to initialize scheme cache for endpoint {} in background task:  {}",
                err.uri()
                    .authority()
                    .expect("an upgrade probe has an authority"),
                ErrorReport(err)
            );
        }
        result
    })
    .await
    .unwrap_or_else(|err| match err.try_into_panic() {
        Ok(payload) => std::panic::resume_unwind(payload),
        Err(_cancelled @ JoinError { .. }) => Err(RequestFailure::new(FailedRequest {
            error: RequestError::Cancelled,
            uri,
            connect: None,
        })),
    })
}

/// Auto can revert immediately on a rejected certificate. For any failure,
/// another probe may have verified HTTPS while this one was connecting.
fn should_revert(auth: &Authority, certificate_rejected: bool, attempt: u32) -> bool {
    // Auto retries transient connect errors twice before reverting. The
    // wall-clock budget may still run out before the third attempt.
    const HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS: u32 = 2;
    static_assert!(upstream_retry::MAX_ATTEMPTS > HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS);

    (certificate_rejected || attempt > HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS)
        && !scheme_cache::https_verified_before(auth.into())
}

async fn send_with_retry(
    client: &HttpClient,
    mut parts: http::request::Parts,
    original: Uri,
    decision: Option<SchemeDecision>,
    traffic: Traffic,
    sent: PreciseInstant,
) -> Result<UpstreamExchange, RequestFailure> {
    // A reverted probe still teaches the cache its successful fallback,
    // but its upgrade outcome was already counted at the revert.
    let learns_scheme = decision.is_some_and(SchemeDecision::is_upgrade_attempt);
    let mut probing = learns_scheme;
    let mut http_fallback = decision == Some(SchemeDecision::CachedHttp);
    let orig_scheme = original.scheme();
    let budget = global_config().upstream_retry_budget;
    let now = coarsetime::Instant::now();
    let mut backoff = match traffic {
        Traffic::Proxied => upstream_retry::Backoff::new(budget, now),
        Traffic::WarmUp => upstream_retry::Backoff::uncounted(budget, now),
    };

    let (mut response, timing) = loop {
        let attempt = backoff.attempt();
        let request = Request::from_parts(parts.clone(), Empty::new());
        let attempt_started = PreciseInstant::now();
        let err = match client.request(request).await {
            Ok(response) => {
                break (
                    response,
                    HeadTiming {
                        attempt_started,
                        head_at: PreciseInstant::now(),
                    },
                );
            }
            Err(err) => err,
        };

        if !err.is_connect() {
            if is_io_timed_out_in_chain(&err) {
                traffic.count(|| metrics::HTTP_TIMEOUT_UPSTREAM_READ.increment());
            }
            if probing {
                traffic.count(|| metrics::HTTPS_UPGRADE_FAILED.increment());
            }
            let error = if is_head_parse_error(&err) {
                traffic.count(|| metrics::UPSTREAM_PROTOCOL_VIOLATION.increment());
                RequestError::MalformedHead(err)
            } else {
                err.into()
            };
            return Err(RequestFailure::new(FailedRequest {
                error,
                uri: parts.uri,
                connect: None,
            }));
        }

        if is_io_timed_out_in_chain(&err) {
            traffic.count(|| metrics::HTTP_TIMEOUT_UPSTREAM_CONNECT.increment());
        }
        let certificate_rejected = is_tls_certificate_rejection(&err);
        if probing
            && decision == Some(SchemeDecision::AutoUpgrade)
            && let Some(auth) = parts.uri.authority()
            && should_revert(auth, certificate_rejected, attempt)
        {
            if certificate_rejected {
                warn_once_or_info!(
                    "HTTPS certificate of endpoint {auth} failed verification; falling back to plain HTTP (list its host in `http_only_mirrors` to silence this, or fix the mirror's certificate):  {}",
                    ErrorReport(&err)
                );
            } else {
                debug!(
                    "Https upgrade failed for endpoint {auth} after {attempt} connection attempts, re-trying with original scheme {orig_scheme:?}..."
                );
            }
            parts.uri = original.clone();
            http_fallback = true;
            probing = false;
            backoff.reset_delay();
            // The fallback is an extra attempt outside the backoff budget.
            traffic.count(|| {
                metrics::HTTPS_UPGRADE_REVERTED.increment();
                metrics::UPSTREAM_RETRIES.increment();
            });
            continue;
        }

        let limit = if certificate_rejected {
            RetryStop::Permanent
        } else {
            match backoff.next_retry(coarsetime::Instant::now()) {
                Ok(delay) => {
                    debug!(
                        "Failed to connect to {} after {attempt} connection attempts, will retry in {} ms:  {}",
                        parts.uri,
                        delay.as_millis(),
                        ErrorReport(&err)
                    );
                    tokio::time::sleep(delay).await;
                    // A concurrent success supersedes both cached and fresh
                    // HTTP fallbacks. Keep the remaining budget and the
                    // original probe's outcome.
                    if http_fallback
                        && let Some(auth) = parts.uri.authority()
                        && scheme_cache::https_verified_before(auth.into())
                    {
                        parts.uri = with_scheme(parts.uri, Scheme::Https)
                            .map_err(|err| RequestFailure::invalid_uri(err, original.clone()))?;
                        http_fallback = false;
                    }
                    continue;
                }
                Err(limit) => limit,
            }
        };

        if probing {
            traffic.count(|| metrics::HTTPS_UPGRADE_FAILED.increment());
        }
        if let Some(decision) = decision
            && let Some(auth) = parts.uri.authority()
        {
            if certificate_rejected {
                // Keep a remembered HTTPS scheme so the next request also
                // refuses to fall back.
                warn_once_or_info!(
                    "HTTPS certificate of endpoint {auth} failed verification; not falling back to plain HTTP since {} (list its host in `http_only_mirrors` to fetch it over plain HTTP, or fix the mirror's certificate)",
                    scheme_cache::no_fallback_reason(global_config().https_upgrade_mode)
                );
            } else if decision == SchemeDecision::CachedHttp
                && scheme_cache::forget_http(auth.into())
            {
                warn_once_or_info!(
                    "Evicted cached HTTP fallback for endpoint {auth} after {attempt} connection attempts. The next request will probe HTTPS"
                );
            }
        }

        debug!("Upstream retries ended after {attempt} connection attempts ({limit})");
        return Err(RequestFailure::new(FailedRequest {
            error: err.into(),
            uri: parts.uri,
            connect: Some((attempt, limit)),
        }));
    };

    if probing {
        traffic.count(|| metrics::HTTPS_UPGRADE_SUCCEEDED.increment());
    }
    if learns_scheme
        && let Some(auth) = parts.uri.authority()
        && let Some(scheme) = parts.uri.scheme().and_then(Scheme::from_uri_scheme)
        && scheme_cache::record_success(auth.into(), scheme)
    {
        debug!(
            "Added cached {scheme} scheme for endpoint {auth}, original scheme was {orig_scheme:?}"
        );
    }

    withhold_userinfo(response.headers_mut());

    // Hyper accepts some Transfer-Encoding lists splice refuses. Apply
    // the shared framing rules before any consumer can read the body.
    let fields = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()));
    let framing = resolve_body_framing(fields).map_err(|reason| {
        traffic.count(|| metrics::UPSTREAM_PROTOCOL_VIOLATION.increment());
        RequestFailure::new(FailedRequest {
            error: RequestError::Framing(reason),
            uri: parts.uri,
            connect: None,
        })
    })?;
    traffic.count(|| metrics::record_upstream_status(response.status()));
    Ok(UpstreamExchange {
        response,
        sent,
        timing,
        framing,
    })
}

/// Conclude an unregistered relay failure. Registered downloads
/// report through their guard.
#[must_use]
fn upstream_error_response(err: RequestFailure) -> Response<ProxyCacheBody> {
    let uri = err.uri().clone();
    let err = match err.into_failure() {
        DownloadFailure::Upstream(err) => err,
        failure @ (DownloadFailure::Cache(_)
        | DownloadFailure::Internal(_)
        | DownloadFailure::Cancelled) => {
            let (status, body) = failure.response_parts();
            // A cancellation (runtime shutdown) is no failure of ours.
            if matches!(failure, DownloadFailure::Cancelled) {
                info!(
                    "Failed to request `{uri}` upstream; returning {}:  {}",
                    status.as_u16(),
                    ErrorReport(&failure)
                );
            } else {
                error!(
                    "Failed to request `{uri}` upstream; returning {}:  {}",
                    status.as_u16(),
                    ErrorReport(&failure)
                );
            }
            return quick_response(status, body);
        }
    };
    let _reported = err.conclude(None, |err| {
        warn_once_or_info_logged!(
            "Upstream request failed; returning 502:  {}",
            ErrorReport(err)
        )
    });
    quick_response(StatusCode::BAD_GATEWAY, "Upstream Error")
}

/// Put the accounting owner outside both source and downstream-rate adapters.
fn rated_client_body<B>(body: B, subject: Subject) -> ProxyCacheBody
where
    B: Body<Data = bytes::Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Into<DeliveryFailure>,
{
    let rated = MaybeRated::new(body, RateChecker::from_config(global_config())).into_client_body();
    ProxyCacheBody::new(AccountedBody::new(rated, subject))
}

/// A cached file as a body of exactly the promised length; a file that ends
/// early is an error, not a clean end of stream.
struct CachedFileBody {
    reader: tokio_util::io::ReaderStream<tokio::io::Take<PositionalReader>>,
    path: CachePath,
    remaining: u64,
    terminal: bool,
}

/// A cached body up to this size is read as one frame instead of in
/// `buffer_size` chunks.
const SINGLE_FRAME_MAX: usize = 256 * 1024;

/// How much of a growing cache file one blocking-pool round trip reads: about
/// [`SINGLE_FRAME_MAX`], or the whole body if smaller. The client gets it in
/// `buffer_size` frames, as its rate check counts whole ones, so a full batch
/// ends in a short frame only where the body does.
fn growing_file_batch(content_length: ContentLength, buffer_size: usize) -> usize {
    let frames = (SINGLE_FRAME_MAX / buffer_size).max(1) * buffer_size;
    usize::try_from(content_length.upper().get())
        .map_or(frames, |length| length.clamp(buffer_size, frames))
}

impl CachedFileBody {
    fn new(
        file: PositionalReader,
        length: u64,
        capacity: usize,
        path: CachePath,
        client: ClientInfo,
    ) -> Self {
        // Every read of a `PositionalReader` is a blocking-pool round trip:
        // seven for a 200 KiB `InRelease` at the default 32 KiB. A body that
        // fits one frame has no later read for the write of the first to
        // overlap (what `client_max_buf_size` keeps for bigger ones), so read
        // it whole.
        let capacity = match usize::try_from(length) {
            Ok(length) if length <= SINGLE_FRAME_MAX => capacity.max(length),
            // Cleanup buffers the entire index into a memfd before parsing.
            // There is no socket write to overlap, so use larger frames to
            // save blocking-pool round trips even for a multi-frame body.
            _ if client.is_cleanup_synthetic() => capacity.max(SINGLE_FRAME_MAX),
            Ok(_) | Err(_) => capacity,
        };
        Self {
            reader: tokio_util::io::ReaderStream::with_capacity(file.take(length), capacity),
            path,
            remaining: length,
            terminal: false,
        }
    }
}

impl Body for CachedFileBody {
    type Data = bytes::Bytes;
    type Error = CacheError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        use std::task::Poll;
        if self.is_end_stream() {
            return Poll::Ready(None);
        }
        match self.reader.poll_next_unpin(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                self.remaining -= bytes.len() as u64;
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Some(Err(error))) => {
                self.terminal = true;
                Poll::Ready(Some(Err(CacheError::counted_io(
                    "read cached file",
                    &self.path,
                    error,
                ))))
            }
            Poll::Ready(None) => {
                self.terminal = true;
                // A short file is a consistency anomaly with no failed
                // syscall behind it, so no `CACHE_IO_FAILURE`: the same
                // treatment `channel_body.rs` and sendfile's unexpected-EOF
                // arm give it.
                Poll::Ready(Some(Err(CacheError::invalid(
                    "read cached file",
                    format!(
                        "file shorter than promised ({} bytes missing)",
                        self.remaining
                    ),
                ))))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.remaining)
    }

    fn is_end_stream(&self) -> bool {
        self.terminal || self.remaining == 0
    }
}

/// Restore the upstream provenance of an error hyper has erased.
fn upstream_body_error(error: hyper::Error) -> UpstreamError {
    // Hyper's body decoder reports short reads and malformed chunk framing
    // as I/O errors; is_parse()/is_incomplete_message() cover the head.
    // TLS may also report InvalidData, so only an untagged error with a
    // decoder kind is a protocol violation. An upstream EOF before the
    // promised body is complete is a short body.
    if std::error::Error::source(&error)
        .and_then(|source| source.downcast_ref::<std::io::Error>())
        .is_some_and(|source| {
            use std::io::ErrorKind;
            source.kind() == ErrorKind::UnexpectedEof
                || (matches!(
                    source.kind(),
                    ErrorKind::InvalidInput | ErrorKind::InvalidData
                ) && !is_transport_error(source))
        })
    {
        return UpstreamError::protocol(ErrorReport(&error).to_string());
    }
    if is_io_timed_out_in_chain(&error) {
        metrics::HTTP_TIMEOUT_UPSTREAM_READ.increment();
    }
    metrics::UPSTREAM_HYPER_BODY_ERR.increment();
    UpstreamError::transport("read upstream response body", error)
}

fn rated_body_error(error: RateCheckedBodyErr<hyper::Error>) -> UpstreamError {
    match error {
        RateCheckedBodyErr::RateTimeout(rate) => UpstreamError::rate(rate),
        RateCheckedBodyErr::Inner(error) => upstream_body_error(error),
    }
}

fn retain_relay_headers(headers: &mut http::HeaderMap) {
    // Keep the Connection values alive while retain mutates the map.
    let connections: Vec<_> = headers.get_all(CONNECTION).iter().cloned().collect();
    let relayed =
        RelayedHeaders::from_connection_values(connections.iter().map(HeaderValue::as_bytes));
    headers.retain(|name, _| relayed.keeps(name.as_str()));
}

/// Finish a relay: drop the upstream lines it must not
/// forward ([`RelayedHeaders`]), account the upstream body, apply the client
/// rate check and append our `Via`.
///
/// The upstream's framing lines go too: hyper's server frames the body
/// itself from its size hint (`Content-Length` for a known length, chunked
/// or close-delimited otherwise, per the client's version), and it refuses
/// to write a head whose own framing lines contradict each other -- the
/// client would get a closed connection instead of a response.
#[must_use]
fn relay_response(response: Response<Incoming>, subject: Subject) -> Response<ProxyCacheBody> {
    let (mut parts, body) = response.into_parts();

    retain_relay_headers(&mut parts.headers);

    // `BYTES_DOWNLOADED_UPSTREAM` per data frame read, like splice's relays
    // and the download worker, rather than in the client-side accounting: a
    // relay the client abandons still pulled what it read. `inspect_frame`,
    // not `map_frame`: the relay strips the upstream's framing lines and
    // hyper re-frames the response from this body's size hint, which
    // `MapFrame` does not forward -- the client would lose its
    // `Content-Length`.
    let body = body
        .inspect_frame(|frame| {
            if let Some(data) = frame.data_ref() {
                metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(data.len() as u64);
            }
        })
        .map_err(|error| DeliveryFailure::Upstream(upstream_body_error(error)));
    let body = rated_client_body(body, subject);

    let mut response = Response::from_parts(parts, body);
    response
        .headers_mut()
        .append(VIA, HeaderValue::from_static(APP_VIA));

    trace!("Outgoing response: {response:?}");

    response
}

#[must_use]
fn serve_unfinished_file(
    conn_details: ConnectionDetails,
    file: RegularCacheFile,
    file_path: CachePath,
    mut status: StatusReader,
    content_length: ContentLength,
    upstream_metadata: &UpstreamMetadata,
    role: Role,
) -> Response<ProxyCacheBody> {
    let config = global_config();

    let cache_info = CacheInfo::with_meta(&file, upstream_metadata);

    let content_type = content_type_for_cached_file(&conn_details.cache_name);
    let (tx, rx) = tokio::sync::mpsc::channel(64);

    // The feeder owns no delivery counters or summaries: queued bytes have
    // not yet been consumed by Hyper. The outer body owns that progress.
    tokio::task::spawn(async move {
        hint_sequential_read(file.file(), u64::MAX, &file_path);
        let mut file = PositionalReader::new(file, 0);
        let batch = growing_file_batch(content_length, config.buffer_size);
        let result = async {
            let mut ended = None;
            let mut total: u64 = 0;
            loop {
                loop {
                    let mut buffer = bytes::BytesMut::with_capacity(batch);
                    let count = file.read_buf(&mut buffer).await.map_err(|error| {
                        CacheError::counted_io("read growing cache file", &file_path, error)
                    })?;
                    if count == 0 {
                        break;
                    }
                    total += count as u64;
                    // A queued frame keeps its whole batch allocated, however
                    // little of that a short read filled.
                    let mut data = if count <= batch / 2 {
                        bytes::Bytes::copy_from_slice(&buffer)
                    } else {
                        buffer.freeze()
                    };
                    while !data.is_empty() {
                        let frame = data.split_to(data.len().min(config.buffer_size));
                        tx.send(ChannelEvent::Data(frame))
                            .await
                            .map_err(|_closed| DeliveryFailure::Cancelled)?;
                    }
                    // Not at the limit of an unknown length: that download
                    // may still fail.
                    if matches!(content_length, ContentLength::Exact(size) if total == size.get()) {
                        return Ok(());
                    }
                    // The read ended at the end of the file, and whatever is
                    // appended from here on is announced: do not spend a
                    // blocking-pool round trip on reading nothing.
                    if count < batch.min(PositionalReader::MAX_READ) && ended.is_none() {
                        break;
                    }
                }
                if let Some(end) = ended {
                    return end;
                }
                ended = tokio::select! {
                    ended = status.progress() => ended,
                    // Do not hold the file and the read buffer for a client
                    // that is gone.
                    () = tx.closed() => return Err(DeliveryFailure::Cancelled),
                };
            }
        }
        .await;
        let _sent = tx.send(ChannelEvent::Finished(result)).await;
    });

    let exact_size = match content_length {
        ContentLength::Exact(size) => Some(size.get()),
        ContentLength::Unknown(_) => None,
    };
    let head = ResponseHead::cached(
        crate::response_head::Representation::Full(exact_size),
        content_type,
        &cache_info,
    );

    let body = rated_client_body(
        ChannelBody::new(rx, content_length),
        Subject::Cached {
            conn_details,
            mechanism: Mechanism::Channel,
            size: exact_size,
            role,
            ranged: false,
        },
    );

    let response = head.into_hyper(body);

    trace!("Outgoing response: {response:?}");

    response
}

#[must_use]
fn serve_cached_file(
    conn_details: ConnectionDetails,
    req: &Request<Empty<()>>,
    cached: RegularCacheFile,
    file_path: CachePath,
    prefetched_upstream_metadata: Option<&UpstreamMetadata>,
) -> Response<ProxyCacheBody> {
    let aliased = conn_details.alias_suffix();

    let file_size = cached.metadata().len();

    let cache_key = conn_details.key();

    let cache_info = CacheInfo::resolve(
        &cached,
        &file_path,
        &cache_key,
        prefetched_upstream_metadata,
    );
    let headers = RangeRequestHeaders::from_http(req.headers(), &conn_details.client);

    let params = match cache_info.plan(file_size, &headers, &conn_details.client) {
        ServePlan::Serve(params) => params,
        ServePlan::NotModified => {
            info!(
                "Serving 304 Not Modified for cached file {} from mirror {}{} for client {} via hyper",
                conn_details.cache_name, conn_details.mirror, aliased, conn_details.client
            );

            let head = ResponseHead::not_modified(
                &cache_info.last_modified,
                cache_info.file_etag.as_ref(),
                cache_info.age,
            );
            let response = head.into_hyper(empty_body());

            trace!("Outgoing response: {response:?}");

            return response;
        }
        ServePlan::NotSatisfiable => {
            return ResponseHead::range_not_satisfiable(file_size).into_hyper(empty_body());
        }
    };

    // The file is streamed straight through; let the kernel grow its
    // readahead window accordingly.
    hint_sequential_read(cached.file(), params.content_length(), &file_path);

    debug!(
        "Serving cached file {} from mirror {}{} for client {} via stream...",
        conn_details.cache_name, conn_details.mirror, aliased, conn_details.client
    );

    let start = params.content_start();
    let content_length = params.content_length();

    let config = global_config();

    // Read at explicit offsets: a joined download's descriptor is shared
    // with every other joiner, so its file position belongs to nobody.
    let file = PositionalReader::new(cached, start);

    let content_type = content_type_for_cached_file(&conn_details.cache_name);

    // Bound the reader to the (possibly range-trimmed) content length: an
    // unbounded stream over-reads past a closed range's end, and
    // AccountedBody would then see transferred != size and account a fully
    // served request as aborted.
    let body = rated_client_body(
        CachedFileBody::new(
            file,
            content_length,
            config.buffer_size,
            file_path,
            conn_details.client,
        ),
        Subject::Cached {
            conn_details,
            mechanism: Mechanism::Stream,
            size: Some(content_length),
            role: Role::Cached,
            ranged: params.is_ranged(),
        },
    );

    let head = ResponseHead::cached((&params).into(), content_type, &cache_info);

    let response = head.into_hyper(body);

    trace!("Outgoing response of cached file: {response:?}");

    response
}

/// Spawn the task `download` makes, and return what its originator serves. The
/// file is taken first: a tiny download can be over, and its file rejected,
/// before the originator runs again.
///
/// Not `async`: joiners know of the download already, and an originator whose
/// client left would drop it at an `.await`.
fn spawn_download<F>(
    status: &mut StatusReader,
    conn_details: &ConnectionDetails,
    download: impl FnOnce() -> F,
) -> Result<Serveable, JoinFailure>
where
    F: Future<Output = ()> + Send + 'static,
{
    use futures_util::FutureExt as _;

    // Unconstrained, or it would yield where the task's budget is used up.
    let serveable = tokio::task::unconstrained(await_serveable(status, conn_details))
        .now_or_never()
        .expect("the download has started");
    tokio::task::spawn(download());
    serveable
}

/// Answer a joiner from what [`await_serveable`] made of the download: its
/// file under the validators of the same status, never ones looked up by key.
#[must_use]
fn serve_joined(
    joined: Result<Serveable, JoinFailure>,
    conn_details: ConnectionDetails,
    req: &Request<Empty<()>>,
    status: StatusReader,
    role: Role,
) -> Response<ProxyCacheBody> {
    match joined {
        Ok(Serveable::InProgress {
            file,
            path,
            content_length,
            meta,
        }) => serve_unfinished_file(
            conn_details,
            file,
            path,
            status,
            content_length,
            &meta,
            role,
        ),
        Ok(Serveable::Complete { file, path, meta }) => {
            drop(status);
            serve_cached_file(conn_details, req, file, path, Some(&meta))
        }
        Err(failure) => {
            drop(status);
            let (status_code, msg) = failure.response_parts();
            let head = ResponseHead::error_with_retry(status_code, failure.retry_after());
            head.into_hyper(full_body(msg))
        }
    }
}

#[must_use]
async fn serve_volatile_file(
    conn_details: ConnectionDetails,
    req: Request<Empty<()>>,
    file: CacheFile,
    file_path: CachePath,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    debug_assert_eq!(
        conn_details.cached_flavor(),
        CachedFlavor::Volatile,
        "serve_volatile_file() assumes volatile flavor"
    );

    let cached = match file.into_regular(&file_path) {
        Ok(cached) => cached,
        Err(CacheAccessFailure(_)) => {
            return cache_access_failure();
        }
    };

    let miss = match check_volatile_hit(&file_path, cached.metadata()) {
        Ok(()) => {
            // Lookup-site accounting (see `process_cache_request`).
            conn_details.count_lookup(LookupOutcome::Hit);

            note_cached_index_touch(&conn_details, req.uri().path(), &file_path);
            return serve_cached_file(conn_details, &req, cached, file_path, None);
        }
        Err(reason) => reason,
    };

    // Lookup-site parent refetch bump; dominates the revalidation outcome
    // `serve_new_file` records.
    drop(cached);
    conn_details.count_lookup(LookupOutcome::Miss(miss));

    serve_cache_miss(conn_details, req, file_path, miss, appstate).await
}

/// Fetch (or join the in-flight fetch of) a resource whose cache lookup
/// produced `miss`.
///
/// Hit/miss/refetch accounting is the lookup site's job and has already
/// happened, so nothing is bumped here.
///
/// A joiner the originator's decline does not bind
/// ([`JoinFailure::exempts`]: cleanup behind a verify-throttled client)
/// registers again: the declined entry is retired by then, so it originates
/// the fetch the pre-upstream gate lets it make.
async fn serve_cache_miss(
    conn_details: ConnectionDetails,
    req: Request<Empty<()>>,
    cache_path: CachePath,
    miss: MissReason,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    loop {
        return match appstate.active_downloads.register(conn_details.key()) {
            Admission::Originator(origination) => {
                conn_details.count_fetch_role(FetchRole::Originator);
                if miss == MissReason::Absent {
                    trace!("File {cache_path} not found, serving new version...");
                }
                serve_new_file(conn_details, origination, req, miss, cache_path, appstate).await
            }
            Admission::Joiner { mut status } => {
                conn_details.count_fetch_role(FetchRole::Joiner);
                if miss == MissReason::Absent {
                    trace!(
                        "File {} not found, serving in-download version...",
                        cache_path
                    );
                    debug!(
                        "Serving file {} already in download from mirror {} for client {}...",
                        conn_details.cache_name, conn_details.mirror, conn_details.client
                    );
                } else {
                    debug!(
                        "Serving file {} already in cache / download from mirror {} for client {}...",
                        conn_details.cache_name, conn_details.mirror, conn_details.client
                    );
                }
                let joined = await_serveable(&mut status, &conn_details).await;
                if let Err(failure) = &joined
                    && failure.exempts(&conn_details.client)
                {
                    continue;
                }
                serve_joined(joined, conn_details, &req, status, Role::Joiner)
            }
            Admission::AtCapacity { max } => {
                conn_details.count_fetch_role(FetchRole::Refused);
                let (status, msg) = at_capacity_refusal(max, &conn_details);
                quick_response(status, msg)
            }
        };
    }
}

/// Each blocking write owns the descriptor and its lease together. If the
/// worker is cancelled, rollback can only measure the partial after that write.
/// The write's own error then goes unreported: the download has failed
/// already.
struct DownloadWriter<'a> {
    target: Option<(std::fs::File, WriterLease)>,
    buffer: Vec<u8>,
    path: &'a Path,
}

impl<'a> DownloadWriter<'a> {
    fn new(file: CacheFile, lease: WriterLease, path: &'a Path, capacity: usize) -> Self {
        Self {
            target: Some((file.into_std(), lease)),
            buffer: Vec::with_capacity(capacity),
            path,
        }
    }

    fn take_target(&mut self) -> Result<(std::fs::File, WriterLease), CacheError> {
        self.target.take().ok_or_else(|| {
            CacheError::invalid("write download cache file", "previous write did not finish")
        })
    }

    async fn write_batch<B: AsRef<[u8]> + Send + 'static>(
        &mut self,
        data: B,
    ) -> Result<B, CacheError> {
        use std::io::Write as _;

        let (mut file, lease) = self.take_target()?;
        let (target, data) = tokio::task::spawn_blocking(move || {
            file.write_all(data.as_ref())?;
            Ok::<_, std::io::Error>(((file, lease), data))
        })
        .await
        .map_err(|err| CacheError::io("run download cache write", std::io::Error::other(err)))?
        .map_err(|err| CacheError::counted_io("write download cache file", self.path, err))?;
        self.target = Some(target);
        Ok(data)
    }

    async fn write(&mut self, chunk: bytes::Bytes) -> Result<(), CacheError> {
        if chunk.len() > self.buffer.capacity() - self.buffer.len() {
            self.flush().await?;
        }
        if chunk.len() >= self.buffer.capacity() {
            self.write_batch(chunk).await?;
        } else {
            self.buffer.extend_from_slice(&chunk);
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), CacheError> {
        if !self.buffer.is_empty() {
            let buffer = std::mem::take(&mut self.buffer);
            self.buffer = self.write_batch(buffer).await?;
            self.buffer.clear();
        }
        Ok(())
    }

    async fn drain(&mut self) -> Result<(std::fs::File, WriterLease), DownloadFailure> {
        self.flush().await?;
        Ok(self.take_target()?)
    }
}

async fn download_file_worker(
    body: &mut MaybeRated<Incoming>,
    writer: &mut DownloadWriter<'_>,
    content_length: ContentLength,
    bytes: &mut u64,
    barrier: &mut DownloadBarrier,
) -> Result<(PreciseInstant, FinishedCacheFile, WriterLease), DownloadFailure> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(rated_body_error)?;
        if let Ok(chunk) = frame.into_data() {
            let count = chunk.len() as u64;
            *bytes += count;
            metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(count);
            if *bytes > content_length.upper().get() {
                let reason = format!(
                    "body exceeded the size limit (received {bytes}, limit {})",
                    content_length.upper()
                );
                return Err(match content_length {
                    ContentLength::Exact(_) => UpstreamError::protocol(reason),
                    ContentLength::Unknown(_) => UpstreamError::body_limit(reason),
                }
                .into());
            }
            writer.write(chunk).await?;
            if barrier.ping_due(count) {
                // Publish progress once the partial contains the buffered bytes.
                writer.flush().await?;
                barrier.ping();
            }
        }
    }
    match content_length {
        ContentLength::Exact(size) if *bytes != size.get() => {
            return Err(UpstreamError::protocol(format!(
                "body length mismatch (received {bytes}, expected {size})"
            ))
            .into());
        }
        // The unknown-length twin of the planner's `Content-Length: 0`
        // reject (`ResponseRejection::ZeroContentLength` carries the rationale),
        // only detectable here at the end of the body: fail the download
        // rather than commit a 0-byte file. The 200 head is already out, so
        // the client sees an aborted transfer, not splice's 502.
        ContentLength::Unknown(_) if *bytes == 0 => {
            return Err(UpstreamError::protocol("empty body without Content-Length").into());
        }
        ContentLength::Exact(_) | ContentLength::Unknown(_) => {}
    }
    let upstream_done = PreciseInstant::now();
    let (file, lease) = writer.drain().await?;
    Ok((upstream_done, FinishedCacheFile::from_flushed(file), lease))
}

async fn download_file(
    conn_details: &ConnectionDetails,
    warn_on_override: bool,
    (body, content_length): (Incoming, ContentLength),
    (outfile, outpath): (CacheFile, CachePath),
    (dbarrier, lease): (DownloadBarrier, WriterLease),
    resume_offset: u64,
    // When the answering request went out (the rate log's window), and when
    // its head was parsed (the throughput window's start).
    (request_sent, head_at): (PreciseInstant, PreciseInstant),
) {
    let config = global_config();

    let start = PreciseInstant::now();

    debug!(
        "Starting download of file {} from mirror {} for client {}...",
        conn_details.cache_name, conn_details.mirror, conn_details.client
    );

    let mut bytes = 0;
    let mut writer = DownloadWriter::new(outfile, lease, &outpath, config.buffer_size);
    let mut body = MaybeRated::new(body, RateChecker::from_config(config));
    let result = dbarrier
        // Detached from the connection that started it: the client either
        // already has its response or joins the registry entry.
        .run(Consequence::Abandon, async |barrier| {
            download_file_worker(&mut body, &mut writer, content_length, &mut bytes, barrier).await
        })
        .await;
    let (dbarrier, (t_upstream_done, outfile, lease)) = match result {
        Ok(done) => done,
        Err(failed) => {
            drop(body);
            let _reported = failed.salvage(writer.drain()).await;
            return;
        }
    };
    drop(writer);

    // Not created here: `integrity::commit::rename_into_cache` creates it at commit
    // time, and only on `ENOENT`. The `warn_on_override` `try_exists` below
    // reads a missing directory as "no file to overwrite", which is right.
    let dest_file_path = conn_details.cache_file_path();

    debug!("Saving downloaded file to {dest_file_path}");

    let total_bytes = resume_offset + bytes;

    {
        // Leave `Download` first: the file at that status' path is about to
        // be moved.
        let rbarrier = dbarrier.begin_rename(lease);

        /* Should only happen for concurrent downloads from aliased mirrors */
        // A `stat` of a hot directory entry, done inline: through
        // `tokio::fs` it is a blocking-pool round trip on every fresh
        // permanent download.
        if warn_on_override {
            match dest_file_path.try_exists() {
                Ok(true) => {
                    warn!(
                        "Target file {dest_file_path} already exists; overwriting{}",
                        conn_details.alias_suffix()
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(
                        "Failed to check if {dest_file_path} exists; continuing with the rename:  {}",
                        ErrorReport(&err)
                    );
                }
            }
        }

        // No streamed digest: the commit re-reads and hashes the finished
        // file.
        if rbarrier.commit(outfile, dest_file_path).await.is_err() {
            // The commit's job logged the failure and published the abort.
            // A mismatching or unflushed file is removed; any other failure
            // keeps a permanent partial for a later resume. The client was already
            // served from the live stream.
            return;
        }
    }
    // The body bytes of this transfer, a resumed prefix excluded; splice's
    // commit tail records the same.
    mirror_perf::record_throughput(conn_details, bytes, t_upstream_done.duration_since(head_at));

    let elapsed = start.elapsed();
    let in_time = conn_details.request_received_at.elapsed();
    let volatile = conn_details.volatile_prefix();
    info!(
        "Finished download of {volatile}file {} from mirror {}{} for client {} in {} ({}){}",
        conn_details.cache_name,
        conn_details.mirror,
        conn_details.alias_suffix(),
        conn_details.client,
        HumanFmt::Time(in_time),
        rate_log::upstream_segment(bytes, t_upstream_done.duration_since(request_sent)),
        if resume_offset > 0 {
            format!(", resumed from {}", HumanFmt::Size(resume_offset))
        } else {
            String::new()
        },
    );

    let cmd = DatabaseCommand::Transfer(DbCmdTransfer::new(
        conn_details,
        total_bytes,
        elapsed,
        TransferKind::Download,
    ));
    send_db_command(cmd).await;
}

/// The `Location` of a redirect this proxy follows
/// ([`is_followed_redirect`]), parsed into a URI; `None` for any other
/// response.
///
/// The other reasons a redirect is not followed (relative target, unsupported
/// scheme, host not permitted) are named by [`redirect_permitted`]; a
/// `Location` that does not parse -- or is missing entirely -- would otherwise
/// leave nothing but a bare "failed with code 302" further down.
#[must_use]
fn followed_redirect_location<B>(
    response: &Response<B>,
    source: &(impl fmt::Display + ?Sized),
    what: &str,
) -> Option<Uri> {
    let status = response.status();
    if !is_followed_redirect(status) {
        return None;
    }
    let Some(location) = response.headers().get(LOCATION) else {
        warn_once_or_debug!(
            "Upstream {source} answered {status} for {what} without a Location header; forwarding the response to the client"
        );
        return None;
    };
    let parsed = location
        .to_str()
        .ok()
        .and_then(|lc_str| lc_str.parse::<Uri>().ok())
        .and_then(uri_authority::without_userinfo);
    if parsed.is_none() {
        warn_once_or_debug!(
            "Upstream {source} sent an unusable Location header `{}` on {status} for {what}; forwarding the response to the client",
            WithoutUserinfo(location.as_bytes().escape_ascii())
        );
    }
    if let Some(authority) = parsed.as_ref().and_then(Uri::authority)
        && let Err(err) = uri_authority::port(authority)
    {
        warn_once_or_info!(
            "Upstream {source} sent an invalid redirect port ({err}) on {status} for {what}; not following the redirect"
        );
        return None;
    }
    parsed
}

/// Logs why a redirect is not followed. `followed_redirect_location` has
/// already checked explicit port validity.
fn redirect_permitted(moved_uri: &Uri, source: &(impl fmt::Display + ?Sized), what: &str) -> bool {
    let Some(scheme) = moved_uri.scheme() else {
        debug!("Moved URI `{moved_uri}` is relative; not following the redirect");
        return false;
    };
    if *scheme != http::uri::Scheme::HTTP && *scheme != http::uri::Scheme::HTTPS {
        debug!("Scheme `{scheme}` of moved URI not supported");
        return false;
    }
    let Some(authority) = moved_uri.authority() else {
        debug_assert!(false, "a URI with a scheme has an authority");
        warn_once_or_info!(
            "Upstream {source} sent a redirect without a host for {what}; not following the redirect"
        );
        return false;
    };
    let moved_host = authority.host();
    match permitted_host(moved_host) {
        Err(HostReject::Unsupported(err)) => {
            warn_once_or_info!(
                "Upstream sent a redirect to the invalid host `{}` ({err}); not following the redirect",
                moved_host.escape_debug()
            );
            return false;
        }
        Err(HostReject::Forbidden) => {
            debug!("Host `{moved_host}` of moved URI not permitted");
            return false;
        }
        Ok(_) => {}
    }
    if !uri_authority::port(authority)
        .is_ok_and(|port| permitted_port(port, *scheme == http::uri::Scheme::HTTPS))
    {
        debug!("Port of moved URI `{moved_uri}` not permitted by `allowed_mirror_ports`");
        return false;
    }
    true
}

/// Open a stale copy again once the caller owns the resource's
/// active-downloads entry, behind which no other download can replace it; a
/// copy gone meanwhile is a plain miss.
fn reopen_stale(miss: MissReason, path: &Path) -> Result<Option<RegularCacheFile>, CacheError> {
    if !miss.is_stale() {
        return Ok(None);
    }
    match CacheFile::open_read_inline(path) {
        Ok(file) => file
            .into_regular_typed(path, "inspect cache file")
            .map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CacheError::counted_io("reopen cache file", path, err)),
    }
}

/// Decline `ibarrier`'s download as `why` and build the response its joiners
/// answer too ([`Declined::response_parts`], with its `Retry-After`).
fn decline_with_response(
    ibarrier: InitBarrier,
    why: Declined,
) -> (Settled, Response<ProxyCacheBody>) {
    let settled = ibarrier.decline(why);
    let (status, msg) = why.response_parts();
    let head = ResponseHead::error_with_retry(status, why.retry_after());
    (settled, head.into_hyper(full_body(msg)))
}

/// A client request header's value for a log line, withheld for the headers
/// that carry credentials: apt sends `Authorization` from `auth.conf` for an
/// `http://` repository and `Proxy-Authorization` for a proxy URL with
/// userinfo, repository clients send their own (`X-Api-Key`,
/// `Private-Token`, `X-JFrog-Art-Api`), and a WARN line reaches the `/logs`
/// page every web-interface client can read. Matched by name fragment, so
/// an unknown credential header is withheld too; a harmless header that
/// happens to match loses only its value.
struct LoggedHeaderValue<'a> {
    name: &'a HeaderName,
    value: &'a HeaderValue,
}

impl fmt::Display for LoggedHeaderValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Header names are lowercase.
        const CREDENTIAL_FRAGMENTS: [&str; 8] = [
            "auth", "token", "key", "cookie", "secret", "passw", "session", "-api",
        ];
        let &Self { name, value } = self;
        if CREDENTIAL_FRAGMENTS
            .iter()
            .any(|fragment| name.as_str().contains(fragment))
        {
            Quoted("<redacted>").fmt(f)
        } else {
            match value.to_str() {
                Ok(text) => Quoted(WithoutUserinfo(text.escape_debug())).fmt(f),
                // Not visible ASCII: `Debug` escapes the bytes and supplies
                // its own double quotes.
                Err(_err @ ToStrError { .. }) => WithoutUserinfo(format_args!("{value:?}")).fmt(f),
            }
        }
    }
}

/// Mark header values that may hold a URL with userinfo (`Location`,
/// `Referer`), so `Debug` prints them as `Sensitive`.
fn withhold_userinfo(headers: &mut http::HeaderMap) {
    for value in headers.values_mut() {
        if value.as_bytes().contains(&b'@') {
            value.set_sensitive(true);
        }
    }
}

/// Originate the download and answer its client. A setup failure was reported
/// and published to the joiners by the barrier that ended with it.
#[must_use]
async fn serve_new_file(
    conn_details: ConnectionDetails,
    origination: Origination,
    req: Request<Empty<()>>,
    miss: MissReason,
    cache_path: CachePath,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    let barrier = InitBarrier::new(origination, &conn_details, req.uri().path());
    match serve_new_file_worker(&conn_details, barrier, &req, miss, cache_path, &appstate).await {
        Ok((_settled, response)) => response,
        Err(reported) => {
            // The status/body pair is the failure's own, and only an upstream
            // cause carries a transport reason cleanup can recover.
            let (status, body) = reported.failure().response_parts();
            let mut response = quick_response(status, body);
            if conn_details.client.is_cleanup_synthetic()
                && matches!(reported.failure(), DownloadFailure::Upstream(_))
            {
                response.extensions_mut().insert(UpstreamFetchError {
                    reason: ErrorReport(reported.failure()).to_string(),
                });
            }
            response
        }
    }
}

/// Build a new GET for each target. Only proxy-owned fields reach the shared
/// upstream pool, never client credentials, body framing or a client-chosen
/// virtual host. Via catches loops and identity avoids caching a coded body
/// without its Content-Encoding.
#[must_use]
fn build_fwd_request(
    uri: &Uri,
    mode: FetchMode<'_, &UpstreamMetadata>,
) -> Request<Empty<bytes::Bytes>> {
    let mut builder = Request::get(uri)
        .header(USER_AGENT, HeaderValue::from_static(APP_USER_AGENT))
        .header(HOST, host_header_from_uri(uri))
        .header(VIA, HeaderValue::from_static(APP_VIA))
        .header(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    match mode {
        FetchMode::Fresh(_) => {}
        FetchMode::Revalidate(UpstreamMetadata {
            etag,
            last_modified,
        }) => {
            // Only the upstream date can validate the representation. The
            // local mtime dates our last fetch or revalidation.
            if let Some(date) = last_modified {
                builder = builder.header(IF_MODIFIED_SINCE, date.time().format());
            }
            builder = builder.header(CACHE_CONTROL, HeaderValue::from_static("max-age=300"));
            if let Some(etag) = etag.as_deref() {
                builder = builder.header(IF_NONE_MATCH, etag);
            }
        }
        FetchMode::Resume(resume) => {
            builder = builder
                .header(RANGE, format!("bytes={}-", resume.offset()))
                .header(IF_RANGE, resume.if_range().as_ref());
        }
    }

    builder
        .body(Empty::new())
        .expect("validated upstream request")
}

async fn forward_get(
    client: &HttpClient,
    uri: &Uri,
    mode: FetchMode<'_, &UpstreamMetadata>,
) -> Result<UpstreamExchange, RequestFailure> {
    let request = build_fwd_request(uri, mode);
    trace!("Forwarded request: {request:?}");
    let exchange = request_with_retry(client, request, Traffic::Proxied).await?;
    trace!("Forwarded response: {:?}", exchange.response);
    Ok(exchange)
}

/// Follow at most one permitted redirect, carrying any validators or resume
/// range along. Keep the Location before scheme selection so a fresh refetch
/// can target the same resource and apply the usual scheme policy again.
async fn fetch_upstream(
    client: &HttpClient,
    uri: &Uri,
    mode: FetchMode<'_, &UpstreamMetadata>,
    source: &(impl fmt::Display + Sync + ?Sized),
    what: &str,
) -> Result<(UpstreamExchange, Option<Uri>), RequestFailure> {
    let exchange = forward_get(client, uri, mode).await?;
    let Some(target) = followed_redirect_location(&exchange.response, source, what)
        .filter(|target| redirect_permitted(target, source, what))
    else {
        return Ok((exchange, None));
    };
    debug!("Requested URI: {uri}, Moved URI: {target}");
    drop(exchange);
    let redirected = forward_get(client, &target, mode).await?;
    Ok((redirected, Some(target)))
}

/// What the upstream made of the request for a new file, and what the fetch
/// prepared for its download.
struct NewFileFetch<'a> {
    exchange: UpstreamExchange,
    plan: DownloadPlan<RegularCacheFile>,
    /// What was dialled last: the client's URI under the upstream's
    /// authority, or a redirect's target.
    req_uri: Cow<'a, Uri>,
    /// No cached copy is there for the download to replace.
    warn_on_override: bool,
    /// The size of that copy, which the commit frees.
    prev_file_size: u64,
}

/// The fallible part of [`serve_new_file_worker`] up to the plan for the
/// upstream's answer: a retried exchange is final on return.
async fn fetch_new_file<'a>(
    conn_details: &ConnectionDetails,
    ibarrier: &mut InitBarrier,
    req: &'a Request<Empty<()>>,
    miss: MissReason,
    cache_path: &CachePath,
    appstate: &AppState,
) -> Result<NewFileFetch<'a>, DownloadFailure> {
    let config = global_config();

    // The stale copy was opened before this request owned the entry: a
    // download that committed in between replaced it. Everything below reads
    // the copy at the path now -- its size for the quota, and its validators,
    // which are looked up by key.
    let cached = reopen_stale(miss, cache_path)?;
    let warn_on_override = cached.is_none();
    let prev_file_size = cached.as_ref().map_or(0, |file| file.metadata().len());

    let metadata = cached
        .as_ref()
        .map(|file| cache_metadata::store().resolve(&conn_details.key(), file.file(), cache_path));
    let revalidate = metadata.as_deref();
    let flavor = conn_details.cached_flavor();
    debug_assert!(
        !miss.is_stale() || flavor == CachedFlavor::Volatile,
        "only volatile files can require revalidation"
    );
    let partial = ibarrier
        .prepare_partial(flavor, ResumeLog::Unprefixed)
        .await?;

    let mut revalidation = Revalidation::new(conn_details, revalidate);
    let upstream = upstream_uri(req.uri(), &conn_details.upstream_authority());
    let (mut exchange, redirect) = fetch_upstream(
        &appstate.https_client,
        &upstream,
        partial.fetch_mode(flavor, revalidate),
        &conn_details.mirror,
        &conn_details.cache_name,
    )
    .await
    .map_err(|error| {
        revalidation.failed();
        error.into_failure()
    })?;
    let req_uri = redirect.map_or(upstream, Cow::Owned);

    let head = UpstreamHead::from_response(&exchange.response, exchange.framing);

    if cached.is_some() && head.status != StatusCode::NOT_MODIFIED {
        debug!(
            "File {cache_path} did not revalidate (status={})",
            head.status
        );
    }

    let plan = match plan_download(
        &head,
        partial.fetch_mode(flavor, cached),
        config.max_object_size,
    ) {
        Ok(plan) => plan,
        Err(anomaly) => {
            static GATES: ResumeGates = ResumeGates::new();
            GATES.log(
                anomaly,
                format_args!(
                    "Failed to resume {} from mirror {}: {}",
                    conn_details.cache_name,
                    conn_details.mirror,
                    anomaly.detail(partial.offset())
                ),
            );
            partial.discard_resume().await?;

            if anomaly.needs_refetch() {
                // A failed resume is never a revalidation. Retry the final
                // target unconditionally, without following another redirect.
                exchange = forward_get(&appstate.https_client, &req_uri, FetchMode::Fresh(flavor))
                    .await
                    .map_err(RequestFailure::into_failure)?;
            }

            plan_fresh_download(
                &UpstreamHead::from_response(&exchange.response, exchange.framing),
                flavor,
                None,
                config.max_object_size,
            )
        }
    };
    revalidation.responded(exchange.response.status());
    Ok(NewFileFetch {
        exchange,
        plan,
        req_uri,
        warn_on_override,
        prev_file_size,
    })
}

/// Runs inline in the connection future, which puts it within roughly 2 KiB
/// of clippy's 16 KiB `large_futures` threshold. Hence the by-reference
/// parameters below: growing this body, or taking a large value by move, will
/// trip the lint at `process_cache_request`. Box the offending inner future.
async fn serve_new_file_worker(
    conn_details: &ConnectionDetails,
    ibarrier: InitBarrier,
    req: &Request<Empty<()>>,
    miss: MissReason,
    cache_path: CachePath,
    appstate: &AppState,
) -> Result<(Settled, Response<ProxyCacheBody>), ReportedDownloadFailure> {
    // TODO: upstream constant
    const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

    let config = global_config();

    for (name, value) in req.headers() {
        match name {
            // `Host` is deliberately NOT taken from the client: the ACL and
            // the cache key come from the request-target authority, and a
            // client-chosen `Host` would select another vhost on the same
            // server while the response is cached under the permitted one.
            &USER_AGENT | &RANGE | &IF_RANGE | &ACCEPT | &IF_MODIFIED_SINCE | &IF_NONE_MATCH
            | &CACHE_CONTROL | &CONNECTION | &HOST => (),
            n if n == PROXY_CONNECTION => (),

            _ => {
                metrics::UNHANDLED_REQUEST_HEADERS.increment();
                warn_once_or_info!(
                    "Unhandled HTTP header `{name}` with value {} in request from client {}; not forwarding it upstream",
                    LoggedHeaderValue { name, value },
                    conn_details.client
                );
            }
        }
    }
    if let Some(why) = verify_throttle::refusal(conn_details, "Rejecting") {
        return Ok(decline_with_response(ibarrier, why));
    }

    let (ibarrier, fetch) = ibarrier
        .run(async |barrier| {
            fetch_new_file(conn_details, barrier, req, miss, &cache_path, appstate).await
        })
        .await?;
    let NewFileFetch {
        exchange:
            UpstreamExchange {
                response: fwd_response,
                timing: head_timing,
                sent: upstream_request_sent,
                framing: _,
            },
        plan,
        req_uri,
        warn_on_override,
        prev_file_size,
    } = fetch;
    // The final exchange answered with a body or a 304: this is the point
    // the request's Origin row is earned, and its time to first byte is the
    // mirror's (splice records both at the same point).
    if plan.is_answered() {
        conn_details.record_origin();
        mirror_perf::record_ttfb(conn_details, head_timing);
    }

    // Validate before dispatch so a 304 update follows the same rules as a
    // fresh body. The warn's wording mirrors
    // `splice/http.rs::UpstreamResponse::discard_invalid_validators` modulo
    // the subsystem prefix. The raw values are read the way splice's
    // `find_header` reads them, as UTF-8 rather than through `to_str`
    // (visible ASCII only): an obs-text value then reaches the check and its
    // warn instead of vanishing silently, so both backends log it alike.
    let (upstream_etag, upstream_last_modified) = check_upstream_validators(
        fwd_response
            .headers()
            .get(ETAG)
            .and_then(|hv| std::str::from_utf8(hv.as_bytes()).ok()),
        fwd_response
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|hv| std::str::from_utf8(hv.as_bytes()).ok()),
        |invalid| {
            static GATES: ValidatorGates = ValidatorGates::new();
            log_once::warn_once_or_info_gated(
                GATES.for_validator(&invalid),
                format_args!(
                    "Upstream mirror {} {} for {}; discarding it",
                    conn_details.mirror,
                    invalid.detail(),
                    conn_details.cache_name
                ),
            );
        },
    );

    let (total_content_length, body_content_length, resume_offset) = match plan {
        DownloadPlan::NotModified(cached) => {
            note_cached_index_touch(conn_details, req.uri().path(), &cache_path);
            note_release_revalidated(conn_details, req.uri().path());
            let (updated, renewal) = cache_metadata::revalidate(
                conn_details.key(),
                &cached,
                &cache_path,
                UpstreamMetadata::from_upstream(upstream_etag, upstream_last_modified),
            );
            renewal.record(conn_details);

            // Joiners serve this very file under these validators.
            let (cached, shared) = cached.into_shared();
            let settled = ibarrier.finished(shared, cache_path.clone(), Arc::clone(&updated));

            return Ok((
                settled,
                serve_cached_file(
                    conn_details.clone(),
                    req,
                    cached,
                    cache_path,
                    Some(&updated),
                ),
            ));
        }
        DownloadPlan::Relay => {
            let cleanup_probe = conn_details.client.is_cleanup_synthetic();
            // The relay streams after this function returns, and `decline`
            // gives back the upstream-download slot before that, so the body
            // needs a relay slot of its own. Admitted before `decline`, so
            // joiners learn the 503 a refusal answers rather than the
            // upstream status, and before the log line below, which promises
            // the relay. Cleanup probes relay nothing (answered status-only
            // below).
            let relay_slot = if cleanup_probe {
                None
            } else {
                let Some(slot) = relay_limiter::admit(
                    config.max_passthrough_relays,
                    &*req_uri,
                    &conn_details.client,
                ) else {
                    return Ok(decline_with_response(ibarrier, Declined::RelayRefused));
                };
                Some(slot)
            };
            let settled = ibarrier.decline(Declined::Relay(fwd_response.status()));

            // Routine 4xx for cleanup-synthetic clients go to DEBUG:
            // `cleanup::fetch` deliberately walks `.xz -> .gz -> raw`, and
            // on S3-hosted flat repos every miss surfaces as 403 (not 404).
            if fwd_response.status() == StatusCode::NOT_FOUND || cleanup_probe {
                debug!(
                    "Request for file {} from mirror {} with URI `{req_uri}` failed with status {}",
                    conn_details.cache_name,
                    conn_details.mirror,
                    fwd_response.status()
                );
            } else {
                warn_once_or_info!(
                    "Request for file {} from mirror {} with URI `{req_uri}` failed with status {}; forwarding the response to the client",
                    conn_details.cache_name,
                    conn_details.mirror,
                    fwd_response.status()
                );
            }

            // Cleanup probes read only the status; relaying the upstream error
            // body just makes the consumer drop it undrained (a spurious
            // "aborted relay" log), and these are not client relays.
            let Some(relay_slot) = relay_slot else {
                return Ok((settled, quick_response(fwd_response.status(), "")));
            };

            return Ok((
                settled,
                relay_response(
                    fwd_response,
                    Subject::Relay {
                        // What was dialled: an alias, or a redirect's target.
                        host: endpoint_of(&req_uri),
                        path: req_uri.path().to_owned(),
                        client: conn_details.client,
                        request_received_at: conn_details.request_received_at,
                        request_sent: upstream_request_sent,
                        relay_slot,
                    },
                ),
            ));
        }
        DownloadPlan::Reject(reason) => {
            /// One gate per reason: a mirror tripping `max_object_size` must
            /// not mute the first genuine protocol violation.
            static GATES: RejectGates = RejectGates::new();

            GATES.report(reason, conn_details, "Upstream response");
            return Ok(decline_with_response(ibarrier, Declined::Rejected(reason)));
        }
        DownloadPlan::Download { total, body } => {
            let resume_offset = ibarrier.partial().offset();
            if let (ContentLength::Exact(total), ContentLength::Exact(body)) = (total, body) {
                log_resume(
                    ResumeLog::Unprefixed,
                    conn_details,
                    resume_offset,
                    total,
                    body,
                );
            }
            (total, body, resume_offset)
        }
    };

    debug_assert!(
        match (total_content_length, body_content_length) {
            (ContentLength::Exact(total), ContentLength::Exact(body)) =>
                resume_offset + body.get() == total.get(),
            _ => true,
        },
        "resume_offset ({resume_offset}) + body ({body_content_length}) must equal total ({total_content_length})"
    );

    let reservation = match global_cache_quota()
        .acquire(
            &conn_details.client,
            total_content_length,
            prev_file_size,
            ibarrier.partial().reserved_partial(),
            &conn_details.cache_name,
        )
        .await
    {
        Ok(reservation) => reservation,
        Err(_err @ QuotaExceeded) => {
            return Ok(decline_with_response(ibarrier, Declined::QuotaExceeded));
        }
    };

    let upstream_content_type: Option<&str> = fwd_response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|hv| hv.to_str().ok());
    warn_on_content_type_mismatch(
        upstream_content_type,
        &conn_details.mirror,
        &conn_details.cache_name,
    );

    let filename = Path::new(&conn_details.cache_name);
    assert!(
        filename.is_relative(),
        "path construction must not contain absolute components"
    );

    // A resumed `206` keeps the partial's validators it does not repeat
    // (`inherit_resumed`); read them before `open` consumes the partial.
    let upstream_metadata = Arc::new(
        UpstreamMetadata::from_upstream(upstream_etag, upstream_last_modified)
            .inherit_resumed(ibarrier.partial().resumed_validators()),
    );
    let (_parts, body) = fwd_response.into_parts();
    // Persist the validators (and the expected total, so a resume can detect
    // an upstream change) early, so they survive an interrupted download.
    // Only a permanent `.partial` is ever resumed; a volatile scratch file
    // is removed on failure, so it skips the size.
    let flavor = conn_details.cached_flavor();
    let expected_size = match (flavor, total_content_length) {
        (CachedFlavor::Permanent, ContentLength::Exact(total)) => Some(total.get()),
        (CachedFlavor::Volatile, _) | (CachedFlavor::Permanent, ContentLength::Unknown(_)) => None,
    };
    let target_metadata = TargetMetadata {
        validators: Arc::clone(&upstream_metadata),
        expected_size,
    };
    let (tbarrier, body) = ibarrier
        .open(reservation, async |partial| {
            let target = partial.into_target(filename, Some(target_metadata)).await?;
            Ok((target, body))
        })
        .await?;

    if resume_offset > 0 {
        info!(
            "Resuming and serving file {} from mirror {} for client {} at {}...",
            conn_details.cache_name,
            conn_details.mirror,
            conn_details.client,
            HumanFmt::Size(resume_offset)
        );
    } else {
        info!(
            "Downloading and serving new file {} from mirror {} for client {}...",
            conn_details.cache_name, conn_details.mirror, conn_details.client
        );
    }

    let outpath = CachePath::clone(&tbarrier.target().guard);
    let (settled, dbarrier, (outfile, lease)) =
        tbarrier.download(total_content_length, upstream_metadata);
    let mut status = dbarrier.status();
    let serveable = spawn_download(&mut status, conn_details, || {
        let cd = conn_details.clone();
        async move {
            download_file(
                &cd,
                warn_on_override,
                (body, body_content_length),
                (outfile, outpath),
                (dbarrier, lease),
                resume_offset,
                (upstream_request_sent, head_timing.head_at),
            )
            .await;
        }
    });

    // The parallel-download hack: hand the client a `Retry-After` nudge and
    // let the spawned `download_file` above finish on its own; the retry
    // joins it. `splice/mod.rs` gates on the same `should_nudge`.
    if should_nudge(
        config,
        flavor,
        || appstate.active_downloads.upstream_slots(),
        total_content_length.upper(),
    ) {
        log_nudge(conn_details, config, "");
        let response = nudge_head(config).into_hyper(full_body(NUDGE_BODY));
        trace!("Outgoing parallel download hack response: {response:?}");
        return Ok((settled, response));
    }

    Ok((
        settled,
        serve_joined(
            serveable,
            conn_details.clone(),
            req,
            status,
            Role::Originator,
        ),
    ))
}

/// Cache lookup plus hit/miss accounting for a request hyper classified
/// itself (or cleanup's synthetic index fetches), then serve or fetch.
///
/// This is the lookup site: a permanent hit or any miss is counted here, a
/// volatile hit or refetch in [`serve_volatile_file`]. Requests the sendfile
/// backend already looked up enter [`serve_cache_miss`] directly, so no bump
/// can repeat.
#[must_use]
pub(crate) async fn process_cache_request(
    conn_details: ConnectionDetails,
    req: Request<Empty<()>>,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    let cache_path = conn_details.cache_file_path();

    match CacheFile::open_read_inline(&cache_path) {
        Ok(file) => {
            conn_details.refresh_origin();

            trace!(
                "File {} found, serving {} version...",
                cache_path,
                match conn_details.cached_flavor() {
                    CachedFlavor::Permanent => "permanent",
                    CachedFlavor::Volatile => "volatile",
                }
            );
            match conn_details.cached_flavor() {
                CachedFlavor::Volatile => {
                    serve_volatile_file(conn_details, req, file, cache_path, appstate).await
                }
                CachedFlavor::Permanent => {
                    // A volatile file's hit or refetch is decided by its
                    // freshness, in `serve_volatile_file`.
                    conn_details.count_lookup(LookupOutcome::Hit);
                    note_cached_index_touch(&conn_details, req.uri().path(), &cache_path);
                    match file.into_regular(&cache_path) {
                        Ok(cached) => {
                            serve_cached_file(conn_details, &req, cached, cache_path, None)
                        }
                        Err(CacheAccessFailure(_)) => cache_access_failure(),
                    }
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            conn_details.count_lookup(LookupOutcome::Miss(MissReason::Absent));

            serve_cache_miss(conn_details, req, cache_path, MissReason::Absent, appstate).await
        }
        Err(err) => {
            // A symlink or directory at the path is a non-regular entry.
            count_cache_failure(&err);
            error!(
                "Failed to open file {cache_path}; returning 500:  {}",
                ErrorReport(&err)
            );
            cache_access_failure()
        }
    }
}

/// The mirror's current version of a cached file, for cleanup's own use: the
/// cached copy if the mirror confirms it. `Ok(None)` if nothing is cached, the
/// answer is neither a 200 nor a confirming 304, or on a local failure; `Err`
/// if the exchange failed or the content is too large. Failures are logged.
/// Neither replaces the cached copy nor takes a download slot, which cleanup's
/// next fetch may need.
pub(crate) async fn fetch_current(
    client: &HttpClient,
    conn_details: &ConnectionDetails,
    path: &str,
    max_bytes: NonZero<u64>,
) -> Result<Option<Vec<u8>>, ReportedUpstream> {
    let mirror = &conn_details.mirror;
    let cache_path = conn_details.cache_file_path();
    let cached = match CacheFile::open_read(&cache_path).await {
        Ok(Some(file)) => match file.into_regular(&cache_path) {
            Ok(cached) => cached,
            Err(CacheAccessFailure(_)) => return Ok(None),
        },
        Ok(None) => return Ok(None),
        Err(err) => {
            error!(
                "Cleanup failed to open cached file {cache_path}; not checking it for a newer version:  {}",
                ErrorReport(&err)
            );
            return Ok(None);
        }
    };

    let result = fetch_current_of(client, conn_details, path, max_bytes, cached, &cache_path).await;
    let context = format_args!(
        "Cleanup failed to check {} from mirror {mirror} for a newer version; continuing without it",
        conn_details.cache_name
    );
    match result {
        Ok(current) => Ok(current),
        Err(DownloadFailure::Upstream(err)) => Err(err.conclude(Some(mirror), |err| {
            warn_once_or_info_logged!("{context}:  {}", ErrorReport(err))
        })),
        Err(failure) => {
            let _reported = failure.conclude(mirror, context);
            Ok(None)
        }
    }
}

/// [`fetch_current`] of the opened `cached`; `None` for an answer without
/// content, such as a 404.
async fn fetch_current_of(
    client: &HttpClient,
    conn_details: &ConnectionDetails,
    path: &str,
    max_bytes: NonZero<u64>,
    cached: RegularCacheFile,
    cache_path: &CachePath,
) -> Result<Option<Vec<u8>>, DownloadFailure> {
    let config = global_config();
    let max_bytes = config
        .max_object_size
        .map_or(max_bytes, |cap| cap.min(max_bytes))
        .get();
    let too_large = || UpstreamError::body_limit(format!("body exceeds {max_bytes} bytes"));

    let mirror = &conn_details.mirror;
    let uri = Uri::try_from(format!("http://{}{path}", mirror.format_authority()))
        .expect("the path of a routed request");
    // Not the store's: a client may have replaced the file since it was
    // opened, and a 304 must confirm the content read below.
    let (validators, _complete) = cache_metadata::read_stored(cached.file(), cache_path);
    let conditional = validators != UpstreamMetadata::default();
    let mode = FetchMode::Revalidate(&validators);
    let (exchange, _redirect) =
        fetch_upstream(client, &uri, mode, mirror, &conn_details.cache_name)
            .await
            .map_err(RequestFailure::into_failure)?;

    match exchange.response.status() {
        StatusCode::OK => {}
        // Without validators sent, a 304 confirms nothing.
        StatusCode::NOT_MODIFIED if conditional => {
            let size = cached.metadata().len();
            if size > max_bytes {
                return Err(too_large().into());
            }
            // Each growth of the buffer would cost a blocking-pool round trip.
            let mut content = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            PositionalReader::new(cached, 0)
                .take(max_bytes)
                .read_to_end(&mut content)
                .await
                .map_err(|err| CacheError::counted_io("read cache file", cache_path, err))?;
            return Ok(Some(content));
        }
        status => {
            debug!("Cleanup got no current version of {uri} ({status})");
            return Ok(None);
        }
    }

    let body = exchange.response.into_body();
    if body.size_hint().lower() > max_bytes {
        return Err(too_large().into());
    }
    let mut body = MaybeRated::new(body, RateChecker::from_config(config));
    let mut content = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame.map_err(rated_body_error)?.into_data() {
            metrics::BYTES_DOWNLOADED_UPSTREAM.increment_by(chunk.len() as u64);
            if (content.len() + chunk.len()) as u64 > max_bytes {
                return Err(too_large().into());
            }
            content.extend_from_slice(&chunk);
        }
    }
    if content.is_empty() {
        return Err(UpstreamError::protocol("empty body").into());
    }
    Ok(Some(content))
}

/// A tunnel [`connect_response`] accepted. [`serve_client_connection`]
/// relays it once hyper has sent the `200` and released the client stream.
/// It runs on the connection's own task, so it keeps the connection's
/// admission slot (`client_counter::ClientCounter`) under `max_connections`
/// and `max_connections_per_client_ip`.
struct AcceptedTunnel {
    target: TunnelTarget,
    upstream: tokio::net::TcpStream,
    permit: TunnelPermit,
    start: PreciseInstant,
}

impl AcceptedTunnel {
    /// `early` is what hyper read past the `CONNECT` head, such as a
    /// pipelined TLS `ClientHello`.
    async fn relay<T>(self, config: &Config, client: ClientInfo, stream: T, early: bytes::Bytes)
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    {
        let Self {
            target,
            mut upstream,
            permit: _permit,
            start,
        } = self;
        let (reader, writer) = tokio::io::split(stream);
        let stream = tokio::io::join(std::io::Cursor::new(early).chain(reader), writer);
        // The stream retains WriteStallTimeout; the idle watchdog also bounds
        // a tunnel with no traffic either way.
        let outcome = copy_bidirectional_idle(
            stream,
            &mut upstream,
            config.buffer_size,
            config.client_idle_timeout,
        )
        .await;
        report_tunnel_outcome(&outcome, &client, &target, start.elapsed());
    }
}

/// How the requests of one client connection used hyper's upgrades.
#[derive(Default)]
struct Upgrades {
    /// Whether hyper holds an upgrade: it keeps one for every `CONNECT` and
    /// every HTTP/1.1 request with an `Upgrade` header, granted or not,
    /// until the connection ends (keep-alive does not clear it).
    offered: AtomicBool,
    tunnel: parking_lot::Mutex<Option<AcceptedTunnel>>,
}

/// Answer a `CONNECT` whose client already passed the proxy-client ACL in
/// `preflight_method`.
#[must_use]
async fn connect_response(
    config: &Config,
    client: ClientInfo,
    uri: &Uri,
    upgrades: &Upgrades,
) -> Response<ProxyCacheBody> {
    // `authorize` is shared with the sendfile/splice backend so tunnel policy
    // stays identical across backends. Every refusal below closes the
    // connection, as sendfile's `handle_connect` does: a refused client gets
    // no keep-alive connection to probe further targets on.
    let (target, permit) = match authorize(config, &client, uri) {
        Ok(authorized) => authorized,
        Err(ConnectReject { status, msg }) => return quick_response_closing(status, msg),
    };

    let start = PreciseInstant::now();
    let upstream = match connect_upstream(config, &client, &target).await {
        Ok(upstream) => upstream,
        Err(ConnectReject { status, msg }) => return quick_response_closing(status, msg),
    };
    info!("Using uncached tunnel for client {client} to {target}");
    *upgrades.tunnel.lock() = Some(AcceptedTunnel {
        target,
        upstream,
        permit,
        start,
    });

    let response = ResponseHead::tunnel_established().into_hyper(empty_body());

    trace!("Outgoing response: {response:?}");

    response
}

/// Work the sendfile backend already did for the first request hyper parses
/// on a handed-off connection (`sendfile_conn::handle_sendfile_connection`).
///
/// Sendfile runs the shared pre-flight, `authorize_cache_access` and
/// `dispatch_request`, and - for a `Cache` outcome - the cache lookup or
/// join, before deciding it cannot answer the request itself.
/// The plan carries those results so [`dispatch_client_request`] enters
/// the pipeline where sendfile left it, and none of that work or its
/// accounting repeats.
///
/// Pairing invariant: the bytes prepended to hyper's stream are exactly the
/// request sendfile parsed (plus any pipelined successors it has not looked
/// at), and hyper invokes the service once per parsed request in stream
/// order, so the plan pairs with the *first* service invocation and only
/// that one - see [`handle_hyper_connection`].
///
/// With `splice` the sendfile backend fetches misses and forwards
/// passthroughs itself, so only `JoinDownload` exists there. Without
/// sendfile the enum is empty and every request starts at pre-flight.
#[derive(Debug)]
pub(crate) enum HandoffPlan {
    /// Dispatch routed through the cache pipeline and sendfile's lookup found
    /// nothing it could serve.  Hit/miss accounting is done; hyper only
    /// fetches (or joins the in-flight fetch).
    #[cfg(all(feature = "sendfile", not(feature = "splice")))]
    CacheMiss {
        conn_details: ConnectionDetails,
        cache_path: CachePath,
        miss: MissReason,
    },
    /// Dispatch routed through the cache pipeline and sendfile joined a
    /// download already in flight, but cannot frame the response itself
    /// (upstream sent no `Content-Length`).  Joiner and miss accounting
    /// are done; hyper streams the in-flight download.
    #[cfg(feature = "sendfile")]
    JoinDownload {
        conn_details: ConnectionDetails,
        status: StatusReader,
    },
    /// Dispatch declined to cache; `record_uncacheable` already ran inside
    /// the dispatcher.  Hyper forwards the request uncached.
    #[cfg(all(feature = "sendfile", not(feature = "splice")))]
    Passthrough(PassthroughRequest),
}

#[inline]
async fn serve_client_request(
    client: ClientInfo,
    req: Request<Incoming>,
    appstate: AppState,
    handoff: Option<HandoffPlan>,
    upgrades: Arc<Upgrades>,
) -> Result<Response<ProxyCacheBody>, Infallible> {
    if let Err(msg) = crate::request_dispatch::preflight_headers(
        req.version() == http::Version::HTTP_11,
        req.headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
    ) {
        metrics::record_client_status(StatusCode::BAD_REQUEST);
        return Ok(quick_response_closing(StatusCode::BAD_REQUEST, msg));
    }
    // Hyper gives Transfer-Encoding precedence and removes Content-Length
    // before invoking the service. Close every transfer-coded request so a
    // hidden TE+CL ambiguity can never reach another request on this socket
    // (RFC 9112 section 6.1). Request bodies are discarded, never forwarded.
    let close = req.headers().contains_key(http::header::TRANSFER_ENCODING);
    let mut response = dispatch_client_request(client, req, appstate, handoff, upgrades).await;
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    metrics::record_client_status(response.status());
    Ok(response)
}

/// The response to a shared pre-flight or dispatch rejection, ending the
/// connection as [`RequestRejection::closes_connection`] says, as in the
/// sendfile backend.
#[must_use]
fn reject_response(reason: RequestRejection) -> Response<ProxyCacheBody> {
    let (status, msg) = reason.response_parts();
    if reason.closes_connection() {
        quick_response_closing(status, msg)
    } else {
        quick_response(status, msg)
    }
}

/// Drop the request body (never forwarded) so the rest of the pipeline
/// handles a bodiless `Request<Empty<()>>`.
#[must_use]
fn strip_request_body(client: ClientInfo, req: Request<Incoming>) -> Request<Empty<()>> {
    if req.body().size_hint().exact() != Some(0) {
        // Also fires for unknown-length bodies, whose lower bound can be 0.
        warn_once_or_info!(
            "Request {} `{}` from client {client} has a body (at least {}); dropping the body",
            req.method(),
            req.uri(),
            HumanFmt::Size(req.body().size_hint().lower()),
        );
    }
    req.map(|_body| Empty::new())
}

/// Entry point for every request hyper serves.  With a [`HandoffPlan`] the
/// request was already pre-flighted and dispatched by the sendfile backend
/// (which also bumped `REQUESTS_TOTAL` for it); without one this is the
/// proxy entry and everything runs here.
#[must_use]
async fn dispatch_client_request(
    client: ClientInfo,
    mut req: Request<Incoming>,
    appstate: AppState,
    handoff: Option<HandoffPlan>,
    upgrades: Arc<Upgrades>,
) -> Response<ProxyCacheBody> {
    withhold_userinfo(req.headers_mut());
    // The target is logged once it is validated and has lost its userinfo.
    trace!(
        "Incoming request: {}, version: {:?}, headers: {:?}",
        req.method(),
        req.version(),
        req.headers()
    );
    if handoff.is_some() {
        match drop_userinfo(std::mem::take(req.uri_mut()), &client) {
            Ok(uri) => *req.uri_mut() = uri,
            // Unreachable: sendfile refuses these before a handoff.
            Err(reason) => return reject_response(reason),
        }
    }

    match handoff {
        #[cfg(all(feature = "sendfile", not(feature = "splice")))]
        Some(HandoffPlan::CacheMiss {
            conn_details,
            cache_path,
            miss,
        }) => {
            let req = strip_request_body(client, req);
            return serve_cache_miss(conn_details, req, cache_path, miss, appstate).await;
        }
        #[cfg(feature = "sendfile")]
        Some(HandoffPlan::JoinDownload {
            conn_details,
            mut status,
        }) => {
            let req = strip_request_body(client, req);
            debug!(
                "Serving file {} already in download from mirror {} for client {}...",
                conn_details.cache_name, conn_details.mirror, conn_details.client
            );
            let joined = await_serveable(&mut status, &conn_details).await;
            return serve_joined(joined, conn_details, &req, status, Role::Joiner);
        }
        #[cfg(all(feature = "sendfile", not(feature = "splice")))]
        Some(HandoffPlan::Passthrough(passthrough)) => {
            let req = strip_request_body(client, req);
            return serve_passthrough(client, req, passthrough, &appstate.https_client).await;
        }
        None => {}
    }

    metrics::REQUESTS_TOTAL.increment();

    let acls = ClientAcls::new(global_config(), global_webif_hosts());

    match preflight_method(req.method().as_str(), &client, &acls) {
        Ok(RequestKind::Connect) => {
            return connect_response(global_config(), client, req.uri(), &upgrades).await;
        }
        Ok(RequestKind::Get) => {}
        Err(reason) => return reject_response(reason),
    }

    let via_values = req
        .headers()
        .get_all(VIA)
        .iter()
        .filter_map(|v| v.to_str().ok());
    if let Err(reason) = preflight_via(via_values, &client) {
        return reject_response(reason);
    }

    match drop_userinfo(std::mem::take(req.uri_mut()), &client) {
        Ok(uri) => *req.uri_mut() = uri,
        Err(reason) => return reject_response(reason),
    }
    let (requested_host, requested_port, path_and_query) = match preflight_target(
        req.uri(),
        || req.headers().get(HOST).map(HeaderValue::as_bytes),
        &client,
        &acls,
    ) {
        Ok(RequestTarget::Proxy {
            host,
            port,
            path_and_query,
        }) => (host, port, path_and_query),
        Ok(RequestTarget::Webif) => {
            return serve_web_interface(req.uri(), &appstate)
                .await
                .into_hyper_response();
        }
        Err(reason) => return reject_response(reason),
    };

    // Closing, like the sendfile backend: a client refused a mirror or
    // port must not keep its connection to probe further ones.
    let requested_host = match authorize_cache_access(&client, requested_host, requested_port) {
        Ok(rh) => rh,
        Err((status, msg)) => return quick_response_closing(status, msg),
    };

    let outcome = dispatch_request(path_and_query, requested_host, requested_port, &client);
    let req = strip_request_body(client, req);
    match outcome {
        DispatchOutcome::Cache(conn_details) => {
            process_cache_request(conn_details, req, appstate).await
        }
        DispatchOutcome::Reject(reason) => reject_response(reason),
        DispatchOutcome::Passthrough(passthrough) => {
            serve_passthrough(client, req, passthrough, &appstate.https_client).await
        }
    }
}

async fn serve_passthrough(
    client: ClientInfo,
    req: Request<Empty<()>>,
    passthrough: PassthroughRequest,
    upstream_client: &HttpClient,
) -> Response<ProxyCacheBody> {
    let PassthroughRequest {
        reason: passthrough_reason,
        upstream_host,
        main_host,
        requested_port,
        request_received_at: passthrough_request_received_at,
    } = passthrough;

    let Some(relay_slot) =
        relay_limiter::admit(global_config().max_passthrough_relays, req.uri(), &client)
    else {
        return quick_response(StatusCode::SERVICE_UNAVAILABLE, relay_limiter::REFUSAL_BODY);
    };

    warn_once_or_info!(
        "Passing through request {} for client {client} ({})",
        req.uri(),
        passthrough_reason.label()
    );

    let upstream_authority = upstream_host.format_authority(requested_port);
    let uri = upstream_uri(req.uri(), &upstream_authority);
    let (exchange, redirect) = match fetch_upstream(
        upstream_client,
        &uri,
        FetchMode::Fresh(CachedFlavor::Permanent),
        &upstream_authority,
        uri.path(),
    )
    .await
    {
        Ok(result) => result,
        Err(err) => return upstream_error_response(err),
    };

    // Only a 2xx from the original mirror proves the index exists there.
    if redirect.is_none()
        && exchange.response.status().is_success()
        && let Some(origin) = Origin::from_path(uri.path(), main_host, requested_port, &client)
    {
        debug!("Extracted origin: {origin:?}");
        send_db_command(DatabaseCommand::Origin(origin, OriginSighting::Upstream)).await;
    }

    let fetched = redirect.as_ref().unwrap_or(&uri);
    relay_response(
        exchange.response,
        Subject::Relay {
            host: endpoint_of(fetched),
            path: fetched.path().to_owned(),
            client,
            request_received_at: passthrough_request_received_at,
            request_sent: exchange.sent,
            relay_slot,
        },
    )
}

/// The URI the upstream is asked for: `uri` as the client sent it, unless
/// the dispatcher chose another `upstream_authority` than the one it names.
/// That is the case for a host listed in `remaps`, whose requests go to the
/// main host of its group (and for a non-canonical spelling of the
/// authority, which this replaces by the canonical one).
fn upstream_uri<'a>(uri: &'a Uri, upstream_authority: &str) -> Cow<'a, Uri> {
    if uri.scheme().is_none()
        || uri
            .authority()
            .is_none_or(|auth| auth.as_str() == upstream_authority)
    {
        return Cow::Borrowed(uri);
    }

    let mut parts = uri.clone().into_parts();
    parts.authority = Some(
        Authority::try_from(upstream_authority)
            .expect("a validated host and port are an authority"),
    );
    Cow::Owned(Uri::from_parts(parts).expect("valid parts"))
}

/// The endpoint the absolute `uri` is fetched from, as `host[:port]` in its
/// canonical spelling (`scheme_cache::canonical_upstream_authority`), the one
/// `request_with_retry` dials and the splice backend sends.
///
/// IPv6 hosts are kept bracketed per RFC 3986 §3.2.2, and any explicit
/// port but an `http` URI's `:80` is appended.
fn endpoint_of(uri: &Uri) -> String {
    let auth = uri
        .authority()
        .expect("an upstream URI names its authority");
    let canonical = canonical_upstream_authority(uri);
    let auth = canonical.as_ref().unwrap_or(auth);
    let host = auth.host();
    match uri_authority::port(auth).expect("validated upstream authority") {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// The `Host` header value for a request to the absolute `uri`.
fn host_header_from_uri(uri: &Uri) -> HeaderValue {
    HeaderValue::try_from(endpoint_of(uri)).expect("host value is valid")
}

/// The body failure hyper erased into `err`'s source chain, if any. Hyper
/// boxes the body's error type as-is, so the chain holds a [`DeliveryFailure`]
/// by concrete type exactly when [`ProxyCacheBody`]'s error type *is*
/// `DeliveryFailure` -- a wrapper there (a `Box`, a newtype) would hide it from
/// this downcast. The owning `AccountedBody` already reported it; socket-only
/// failures carry none and stay connection-level.
fn accounted_body_failure<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a DeliveryFailure> {
    error_chain(err).find_map(|e| e.downcast_ref::<DeliveryFailure>())
}

/// The request-head allowance in [`client_max_buf_size`]: twice the largest
/// head either backend accepts ([`MAX_REQUEST_HEAD_SIZE`]) leaves room for a
/// pipelined request behind a maximal head in a sendfile handoff.
const CLIENT_HEAD_ALLOWANCE: usize = 2 * MAX_REQUEST_HEAD_SIZE;

/// `max_buf_size` of the client-facing server connection, i.e. hyper
/// serving an apt client. Not the upstream hyper client's read buffer,
/// which `main.rs` caps separately (`limits::MAX_UPSTREAM_READ_BUFFER`).
///
/// It bounds two buffers, because hyper has one setting for both:
/// - the read buffer. hyper's default is ~400 KiB, held per connection for
///   up to `client_idle_timeout`. The request head itself is capped tighter,
///   at [`MAX_REQUEST_HEAD_SIZE`] (`max_header_size`).
/// - the write queue (`WriteBuf::can_buffer`): once the queued bytes reach
///   the limit, hyper flushes before it polls the body for the next frame.
///   Below one body frame (`buffer_size`) that serialises every file read
///   behind the previous frame's socket write: at 16 KiB with 32 KiB frames
///   a loopback cache hit through the stream body measured about 24 % less
///   throughput and 14 % more CPU per MiB than with no limit.
///
/// Hence `buffer_size` plus [`CLIENT_HEAD_ALLOWANCE`]: one queued frame
/// (plus its response head) stays under the limit, so the next file read
/// overlaps the write, while the read buffer (48 KiB at the default 32 KiB
/// `buffer_size`) stays far below hyper's default.
#[must_use]
pub(crate) fn client_max_buf_size(buffer_size: usize) -> usize {
    buffer_size.saturating_add(CLIENT_HEAD_ALLOWANCE)
}

fn client_http1_builder(config: &Config) -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(config.client_idle_timeout)
        .max_header_size(MAX_REQUEST_HEAD_SIZE)
        .max_buf_size(client_max_buf_size(config.buffer_size));
    builder
}

/// Serve every request on `stream` through hyper.
///
/// Sendfile has already parsed and dispatched the first request on a
/// handed-off connection. Later requests run the full pipeline here.
pub(crate) async fn handle_hyper_connection<T>(
    stream: T,
    client: ClientInfo,
    appstate: AppState,
    #[cfg(feature = "sendfile")] handoff: HandoffPlan,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // The plan pairs with the first service invocation only (see
    // `HandoffPlan`): a request hyper cannot parse ends the connection with
    // hyper's own 400 rather than skipping to the next one, and `take()`
    // makes every later invocation run the full pipeline.
    #[cfg(feature = "sendfile")]
    let handoff = parking_lot::Mutex::new(Some(handoff));

    serve_client_connection(stream, client, global_config(), move |req, upgrades| {
        #[cfg(feature = "sendfile")]
        let plan = handoff.lock().take();
        #[cfg(not(feature = "sendfile"))]
        let plan = None;
        serve_client_request(client, req, appstate.clone(), plan, upgrades)
    })
    .await;
}

/// Serve `stream` with `respond` until the connection, or the tunnel it
/// became, has ended.
///
/// When hyper holds an upgrade ([`Upgrades::offered`]), the connection future
/// first resolves without flushing or shutting down. `with_upgrades()` would
/// take the stream out at that point, and response bytes hyper has yet to
/// write would be lost. Without it the stream stays in the connection, which
/// no longer holds the upgrade, so polling it again ends it like any other.
async fn serve_client_connection<T, R, F>(
    stream: T,
    client: ClientInfo,
    config: &Config,
    respond: R,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
    R: Fn(Request<Incoming>, Arc<Upgrades>) -> F + Send,
    F: Future<Output = Result<Response<ProxyCacheBody>, Infallible>> + Send,
{
    let linger = Linger::default();
    // Outermost, for a tunnel to take off.
    let stream = LingeringClose::new(
        WriteStallTimeout::new(stream, config.http_timeout),
        linger.clone(),
    );
    let upgrades = Arc::<Upgrades>::default();
    let service = {
        let upgrades = Arc::clone(&upgrades);
        service_fn(move |req: Request<Incoming>| {
            // hyper reads an unwanted body only if it has already arrived,
            // and otherwise closes after the response. The client of a
            // refused CONNECT may already have sent tunnel data.
            linger.set(req.method() == Method::CONNECT || !req.body().is_end_stream());
            if req.extensions().get::<OnUpgrade>().is_some() {
                upgrades.offered.store(true, Ordering::Relaxed);
            }
            respond(req, Arc::clone(&upgrades))
        })
    };
    let mut conn = client_http1_builder(config).serve_connection(TokioIo::new(stream), service);

    let mut served = (&mut conn).await;
    let tunnel = upgrades.tunnel.lock().take();
    if served.is_ok() && tunnel.is_none() && upgrades.offered.load(Ordering::Relaxed) {
        served = (&mut conn).await;
    }

    match (served, tunnel) {
        (Ok(()), None) => {}
        (Ok(()), Some(tunnel)) => {
            let http1::Parts { io, read_buf, .. } = conn.into_parts();
            let stream = io.into_inner().into_inner();
            tunnel.relay(config, client, stream, read_buf).await;
        }
        (Err(err), tunnel) => {
            log_client_connection_error(client, &err);
            if let Some(tunnel) = tunnel {
                metrics::TUNNEL_TRANSFER_FAILED.increment();
                error!(
                    "Failed to upgrade connection for client {client} to {}; abandoning the tunnel:  {}",
                    tunnel.target,
                    ErrorReport(&err)
                );
            }
        }
    }
}

/// Serve exactly the one request `plan` describes through hyper, then hand
/// the connection back to the sendfile backend.
///
/// `stream` must yield that request's head and nothing after it: its reads
/// past the head stay pending (`sendfile_conn::MaybePrependedStream::single_request`),
/// so hyper can never parse a second request, pipelined or not. The caller
/// only hands over a bodiless HTTP/1.1 keep-alive request.
///
/// Once the service has produced the response, keep-alive is disabled. That
/// is after hyper wrote the response head -- it writes the head in the same
/// poll that resolves the service future -- so the head carries no
/// `Connection: close`, and the connection ends as soon as hyper has
/// flushed the response instead of waiting for the next request. hyper then
/// returns the stream and whatever it read but did not parse.
///
/// Returns `None` when the connection must end instead: a hyper error
/// (logged here), or a response after which it must not be handed back (see
/// [`response_keeps_alive`]), whose write side is shut down here.
#[cfg(feature = "sendfile")]
pub(crate) async fn serve_handoff_request<T>(
    stream: T,
    client: ClientInfo,
    appstate: AppState,
    plan: HandoffPlan,
) -> Option<(T, bytes::Bytes)>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    type ServiceFuture = std::pin::Pin<
        Box<dyn Future<Output = Result<Response<ProxyCacheBody>, Infallible>> + Send>,
    >;

    // Set once, when the service has the response: whether it keeps the
    // connection alive.
    let keep_alive = Arc::new(std::sync::OnceLock::new());
    let plan = parking_lot::Mutex::new(Some(plan));
    // Never holds a tunnel: a handed-off request is never a CONNECT (the
    // sendfile backend runs every tunnel itself).
    let upgrades = Arc::<Upgrades>::default();
    let service = {
        let keep_alive = Arc::clone(&keep_alive);
        service_fn(move |req| -> ServiceFuture {
            let plan = plan.lock().take();
            let keep_alive = Arc::clone(&keep_alive);
            let appstate = appstate.clone();
            let upgrades = Arc::clone(&upgrades);
            Box::pin(async move {
                let Ok(response) =
                    serve_client_request(client, req, appstate, plan, upgrades).await;
                // The gated stream admits one request.
                let _recorded = keep_alive.set(response_keeps_alive(&response));
                Ok(response)
            })
        })
    };

    let mut conn = client_http1_builder(global_config()).serve_connection(
        TokioIo::new(WriteStallTimeout::new(stream, global_config().http_timeout)),
        service,
    );
    // Every response gets the shutdown, not only one handed back: hyper takes
    // keep-alive from the HTTP/1.1 request, so after a response the handoff
    // will not hand back (an HTTP/1.0 one with a length) it can go idle on
    // the gated read, which never wakes it, until `header_read_timeout`.
    let mut shutting_down = false;
    let result = std::future::poll_fn(|cx| {
        let polled = conn.poll_without_shutdown(cx);
        if polled.is_pending() && !shutting_down && keep_alive.get().is_some() {
            std::pin::Pin::new(&mut conn).graceful_shutdown();
            shutting_down = true;
            // Idle already (the response is flushed and hyper waits on the
            // gated read): the shutdown closes at once, on the next poll.
            cx.waker().wake_by_ref();
        }
        polled
    })
    .await;

    if let Err(err) = result {
        log_client_connection_error(client, &err);
        return None;
    }
    let parts = conn.into_parts();
    let read_buf = parts.read_buf;
    let mut stream = parts.io.into_inner().into_inner();
    if shutting_down && keep_alive.get() == Some(&true) {
        return Some((stream, read_buf));
    }
    // The response ends the connection (see `response_keeps_alive`), or
    // hyper ended it before there was one. Finish it the way hyper's own
    // shutdown would -- for a close-delimited body the FIN is the end of the
    // response.
    match tokio::io::AsyncWriteExt::shutdown(&mut stream).await {
        Ok(()) => {}
        Err(err) => debug!(
            "Failed to shut down the connection to client {client} after a closing response:  {}",
            ErrorReport(&err)
        ),
    }
    None
}

/// Whether a single-request handoff may hand the connection back after
/// `response`; otherwise the connection ends with it.
///
/// Not when any `Connection` header carries `close`, and not for a response
/// that is not HTTP/1.1: a relayed passthrough keeps the upstream's version
/// (`relay_response`). hyper frames an HTTP/1.0 response of unknown
/// length by closing the connection, and handing that connection back would
/// leave the client waiting for the EOF that ends its body until the idle
/// timeout. One with a known length hyper would keep open for the HTTP/1.1
/// request, but its client, seeing an HTTP/1.0 response without
/// `keep-alive`, is entitled to treat the connection as closing (RFC 9112
/// section 9.3), so ending it loses nothing.
#[cfg(feature = "sendfile")]
fn response_keeps_alive(response: &Response<ProxyCacheBody>) -> bool {
    response.version() == http::Version::HTTP_11
        && !response.headers().get_all(CONNECTION).iter().any(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            })
        })
}

fn log_client_connection_error(client: ClientInfo, err: &hyper::Error) {
    #[must_use]
    fn hyper_io_error(err: &hyper::Error) -> Option<&std::io::Error> {
        std::error::Error::source(err).and_then(|err| err.downcast_ref::<std::io::Error>())
    }

    if let Some(failure) = accounted_body_failure(err) {
        debug!(
            "Closing connection to client {client} after accounted body failure:  {}",
            ErrorReport(failure)
        );
    } else if err.is_incomplete_message() || hyper_io_error(err).is_some_and(is_peer_disconnect) {
        // Hyper does not expose per-frame write errors, so this cannot
        // tell whether the disconnect happened mid-body, between
        // pipelined requests, or before any response was started; all of
        // them are counted. See the docstring on
        // CLIENT_DISCONNECTED_MID_BODY for the scope caveat.
        metrics::CLIENT_DISCONNECTED_MID_BODY.increment();
        client_trouble::record(&client, Trouble::Disconnect);
        info!(
            "Connection to client {client} disconnected:  {}",
            ErrorReport(err)
        );
    } else if hyper_io_error(err).is_some_and(|ioerr| ioerr.kind() == std::io::ErrorKind::TimedOut)
    {
        // `WriteStallTimeout`: the client stopped reading. Counted like the
        // sendfile backend's stalled body write, though a stalled head
        // write lands here too: hyper does not say which it was writing.
        metrics::HTTP_TIMEOUT_CLIENT_BODY.increment();
        client_trouble::record(&client, Trouble::Slow);
        info!(
            "Connection to client {client} timed out; closing the connection:  {}",
            ErrorReport(err)
        );
    } else if err.is_parse_too_large() {
        // hyper answered 431 itself: a head past `max_header_size` (or the
        // read buffer). A client refusal, gated and counted like the
        // sendfile backend's, not a daemon error; the request never reached
        // the service, which counts every other one.
        metrics::REQUESTS_TOTAL.increment();
        metrics::record_client_status(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        warn_once_or_info!(
            "Failed to read a request from client {client}; returning 431 and closing the connection:  {}",
            ErrorReport(err)
        );
    } else if err.is_timeout() {
        // hyper's `header_read_timeout` (driven by `client_idle_timeout`)
        // fires on idle keep-alive and slowloris-shaped clients: benign,
        // not a server fault. HTTP_TIMEOUT_CLIENT_HEADER stays untouched
        // (the sendfile backend is the sole owner of that counter).
        debug!("Client {client} idle-timed out before sending request headers");
    } else {
        error!(
            "Failed to serve connection for client {client}; closing the connection:  {}",
            ErrorReport(err)
        );
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{LoggedHeaderValue, Uri, host_header_from_uri, upstream_uri};
    use crate::{
        cache_layout::CachedFlavor, test_support::shared_cache_file, upstream_head::FetchMode,
        xattr_helpers::XattrValue as _,
    };

    fn probe_client() -> super::HttpClient {
        use super::{HttpConnector, TransportConnector};

        crate::test_support::install_runtime_details();
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        #[cfg(feature = "tls_rustls")]
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(crate::test_support::probe_tls_config())
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        #[cfg(all(feature = "tls_hyper", not(feature = "tls_rustls")))]
        let https = super::HttpsConnector::from((
            tcp,
            tokio_native_tls::native_tls::TlsConnector::new()
                .unwrap()
                .into(),
        ));
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(
            TransportConnector::new(hyper_timeout::TimeoutConnector::new(https)),
        )
    }

    async fn check_http_retry(cached: bool) {
        use super::{Empty, Request, Scheme, Traffic, metrics, request_with_retry, scheme_cache};

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let client = probe_client();
        let uri: Uri = format!("http://{addr}/").parse().unwrap();
        let key = uri.authority().unwrap().into();
        let retries = if cached {
            assert!(scheme_cache::record_success(key, Scheme::Http));
            1
        } else {
            // Two HTTPS retries, the fallback, then a scheduled HTTP retry.
            4
        };
        let request = Request::get(&uri).body(Empty::new()).unwrap();
        crate::test_support::assert_https_retry(
            socket,
            key,
            retries,
            request_with_retry(&client, request, Traffic::Proxied),
        )
        .await;
        assert_eq!(metrics::HTTPS_UPGRADE_REVERTED.get(), u64::from(!cached));
    }

    #[tokio::test(start_paused = true)]
    async fn http_retry_uses_https_if_another_probe_verified_during_backoff() {
        check_http_retry(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn cached_http_retry_uses_https_after_concurrent_verification() {
        check_http_retry(true).await;
    }

    /// Runtime shutdown cancels the spawned HTTPS-upgrade probe: that fails
    /// the request instead of panicking (a release build aborts on a panic).
    #[test]
    fn an_upgrade_probe_cancelled_by_shutdown_fails_the_request() {
        use futures_util::FutureExt as _;

        use super::{DownloadFailure, Empty, Request, Traffic, request_with_retry};

        let client = probe_client();
        let handle = crate::test_support::shut_down_runtime();
        let _context = handle.enter();

        // No cached scheme and the default `Auto` mode: an upgrade probe.
        let request = Request::get("http://fixture.test/debian/dists/sid/InRelease")
            .body(Empty::new())
            .unwrap();
        let failure = request_with_retry(&client, request, Traffic::Proxied)
            .now_or_never()
            .expect("the cancelled probe resolves at once")
            .expect_err("a cancelled probe fails the request");
        assert!(matches!(failure.into_failure(), DownloadFailure::Cancelled));
    }

    #[test]
    fn cancelled_write_keeps_quota_and_registry_until_it_lands() {
        use super::{CacheFile, CachePath, DownloadWriter};
        use crate::{
            cache_quota::CacheQuota,
            test_support::{
                connection_details, download_barrier, kept_partial, pause_blocking_pool,
            },
        };
        use futures_util::FutureExt as _;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = CachePath::from(dir.path().join("download.partial"));
            let file = CacheFile::from(std::fs::File::create(&path).unwrap());
            let quota = CacheQuota::new(0, None);
            let (guard, reserved) = kept_partial(&path, &quota, 0);
            let (active, barrier, lease) = download_barrier(
                &connection_details("writer.deb"),
                guard,
                &quota,
                Some(reserved),
            )
            .await;
            let reserved = quota.current_size();
            let mut writer = DownloadWriter::new(file, lease, &path, 8192);
            writer
                .write(bytes::Bytes::from(vec![42; 4096]))
                .await
                .unwrap();
            let resume = pause_blocking_pool(&runtime);
            let mut flush = Box::pin(writer.flush());
            assert!(flush.as_mut().now_or_never().is_none());
            drop(flush);
            drop(writer);
            drop(barrier);
            assert_eq!(quota.current_size(), reserved);
            assert_eq!(active.len(), 1);
            resume.send(()).unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), vec![42; 4096]);
            assert_eq!(quota.current_size(), 4096);
            assert_eq!(active.len(), 0);
        });
    }

    #[test]
    fn relay_honors_all_connection_lines_and_keeps_repeated_end_to_end_values() {
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            ("connection", "X-First, keep-alive"),
            ("connection", "X-Second"),
            ("x-first", "a"),
            ("x-first", "b"),
            ("x-second", "c"),
            ("content-length", "42"),
            ("x-keep", "one"),
            ("x-keep", "two"),
        ] {
            headers.append(name, http::HeaderValue::from_static(value));
        }

        super::retain_relay_headers(&mut headers);

        assert_eq!(headers.len(), 2);
        let kept: Vec<_> = headers.get_all("x-keep").iter().collect();
        assert_eq!(kept, ["one", "two"]);
    }

    fn connect_server(
        config: crate::config::Config,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(4096);
        let driver = tokio::spawn(async move {
            let client = crate::test_support::local_client();
            let config = &config;
            super::serve_client_connection(server, client, config, |req, upgrades| async move {
                Ok(super::connect_response(config, client, req.uri(), &upgrades).await)
            })
            .await;
        });
        (client, driver)
    }

    async fn connect_head(client: &mut tokio::io::DuplexStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 4096, "bounded response head");
                head.push(client.read_u8().await.expect("response head byte"));
            }
            head
        })
        .await
        .expect("CONNECT response deadline")
    }

    fn tunnel_config() -> crate::config::Config {
        let mut config = crate::config::Config::default();
        config.https_tunnel_enabled = true;
        config.https_tunnel_allowed_mirrors =
            vec![crate::config::DomainName::new("127.0.0.1").unwrap()];
        config.https_tunnel_allowed_ports = Vec::new();
        config
    }

    #[tokio::test]
    async fn connect_dials_before_success_and_relays_pipelined_bytes() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (mut client, driver) = connect_server(tunnel_config());
        client
            .write_all(
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nping").as_bytes(),
            )
            .await
            .unwrap();
        let head = connect_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 200 "), "{head:?}");
        let (mut upstream, _) = listener.accept().await.unwrap();
        let mut payload = [0; 4];
        upstream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        upstream.write_all(b"pong").await.unwrap();
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"pong");
        // The upstream's half-close leaves the client's direction open. Fill
        // it until the relay blocks on the upstream: a draining shutdown
        // would swallow the input the relay does not read meanwhile.
        upstream.shutdown().await.unwrap();
        assert_eq!(client.read(&mut payload).await.unwrap(), 0);
        let mut sent = 0;
        while let Ok(written) = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            client.write(&[0; 4096]),
        )
        .await
        {
            sent += written.unwrap();
        }
        assert!(
            !driver.is_finished(),
            "a running tunnel holds the connection"
        );
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        upstream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), sent);
        drop(client);
        drop(upstream);
        tokio::time::timeout(std::time::Duration::from_secs(5), driver)
            .await
            .expect("a finished tunnel releases the connection")
            .unwrap();
    }

    /// Nothing hyper has buffered may be lost when it holds an upgrade at
    /// the end of the connection, nor may the stream skip its FIN and drain.
    #[tokio::test]
    async fn an_unclaimed_upgrade_does_not_truncate_the_response() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const BODY: usize = 64 * 1024;
        const UPGRADE: &str = "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: h2c\r\n";
        const PLAIN: &str = "GET / HTTP/1.1\r\nHost: a\r\n";
        for (requests, responses) in [
            (format!("{PLAIN}Content-Length: 16\r\n\r\n"), 1),
            (format!("{UPGRADE}Content-Length: 16\r\n\r\n"), 1),
            // The upgrade of an earlier request.
            (format!("{UPGRADE}\r\n{PLAIN}Content-Length: 16\r\n\r\n"), 2),
        ] {
            let (mut client, server) = tokio::io::duplex(1024);
            let driver = tokio::spawn(async move {
                let config = crate::config::Config::default();
                super::serve_client_connection(
                    server,
                    crate::test_support::local_client(),
                    &config,
                    |_req, _upgrades| async {
                        Ok(http::Response::new(super::full_body(vec![0; BODY])))
                    },
                )
                .await;
            });
            client.write_all(requests.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).await.unwrap();
            let received: usize = raw.iter().map(|byte| usize::from(*byte == 0)).sum();
            assert_eq!(received, responses * BODY, "{requests:?}");
            // The late body is drained until the client closes.
            assert!(!driver.is_finished(), "{requests:?}");
            client.write_all(&[1; 16]).await.unwrap();
            drop(client);
            driver.await.unwrap();
        }
    }

    #[tokio::test]
    async fn connect_refusal_returns_502_and_releases_the_tunnel() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let target = refused.local_addr().unwrap();
        let before = crate::connect_tunnel::active_tunnels();
        let failed = crate::metrics::TUNNEL_TRANSFER_FAILED.get();
        let accepted = crate::metrics::TUNNEL_CONNECTS_TOTAL.get();
        let (mut client, driver) = connect_server(tunnel_config());
        client
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let head = connect_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 502 "), "{head:?}");
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"Upstream Error");
        assert!(!driver.is_finished(), "a refusal drains early tunnel data");
        drop(client);
        driver.await.unwrap();
        assert_eq!(crate::connect_tunnel::active_tunnels(), before);
        assert_eq!(crate::metrics::TUNNEL_TRANSFER_FAILED.get(), failed + 1);
        assert_eq!(crate::metrics::TUNNEL_CONNECTS_TOTAL.get(), accepted + 1);
    }

    #[test]
    fn logged_header_values_withhold_credentials() {
        let logged = |name: &str, value: &[u8]| {
            LoggedHeaderValue {
                name: &http::HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                value: &http::HeaderValue::from_bytes(value).expect("header value"),
            }
            .to_string()
        };
        for name in [
            "Authorization",
            "proxy-authorization",
            "COOKIE",
            "X-Api-Key",
            "Private-Token",
            "X-JFrog-Art-Api",
            "X-Session-Id",
        ] {
            assert_eq!(
                logged(name, b"Basic dXNlcjpwYXNz"),
                "`<redacted>`",
                "{name}"
            );
        }
        assert_eq!(logged("Authorization", b"\xff"), "`<redacted>`");
        assert_eq!(logged("x-trace", b"\xff"), r#""\xff""#);
        for name in ["x-trace", "Keep-Alive", "Pragma", "TE"] {
            assert_eq!(logged(name, b"abc"), "`abc`", "{name}");
        }
        assert_eq!(logged("x-trace", b"a\t\"b"), r#"`a\t\"b`"#);
    }

    #[test]
    fn upstream_gets_share_base_headers_and_add_only_selected_validators() {
        use http::{
            Method,
            header::{
                ACCEPT_ENCODING, CACHE_CONTROL, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
                RANGE, USER_AGENT, VIA,
            },
        };

        let uri: Uri = "http://mirror.example/package.deb".parse().unwrap();
        let host = host_header_from_uri(&uri);
        let fresh = super::build_fwd_request(&uri, FetchMode::Fresh(CachedFlavor::Permanent));
        assert_eq!(fresh.method(), Method::GET);
        assert_eq!(fresh.uri(), &uri);
        assert_eq!(
            fresh.headers().len(),
            4,
            "only proxy-owned headers are sent"
        );
        // hyper writes the fields in map order.
        assert_eq!(
            fresh.headers().keys().collect::<Vec<_>>(),
            [USER_AGENT, HOST, VIA, ACCEPT_ENCODING]
        );
        assert_eq!(fresh.headers()[HOST], host);
        assert_eq!(
            fresh.headers()[USER_AGENT],
            crate::build_info::APP_USER_AGENT
        );
        assert_eq!(fresh.headers()[VIA], crate::build_info::APP_VIA);
        assert_eq!(fresh.headers()[ACCEPT_ENCODING], "identity");

        let date = "Thu, 01 Jan 1970 00:00:00 GMT";
        let metadata = crate::cache_metadata::UpstreamMetadata::from_upstream(
            Some("\"v1\""),
            Some("Thu, 01 Jan 1970 00:00:00 +0000"),
        );
        let conditional = super::build_fwd_request(&uri, FetchMode::Revalidate(&metadata));
        assert_eq!(conditional.headers()[IF_MODIFIED_SINCE], date);
        assert_eq!(conditional.headers()[IF_NONE_MATCH], "\"v1\"");
        assert_eq!(conditional.headers()[CACHE_CONTROL], "max-age=300");
        assert!(!conditional.headers().contains_key(RANGE));

        let tag = crate::http_etag::ETag::parse("\"v1\"")
            .unwrap()
            .into_strong()
            .unwrap();
        let resumed = super::build_fwd_request(
            &uri,
            FetchMode::Resume(crate::upstream_head::ResumeState::new(
                crate::nonzero!(40),
                None,
                &tag,
            )),
        );
        assert_eq!(resumed.headers()[RANGE], "bytes=40-");
        assert_eq!(resumed.headers()[IF_RANGE], "\"v1\"");
        assert!(!resumed.headers().contains_key(IF_NONE_MATCH));
    }

    #[test]
    fn redirects_with_invalid_ports_are_left_for_the_client() {
        for host in ["mirror.example", "192.0.2.1", "[::1]"] {
            for port in ["0", "65536", "nonsense", "+80"] {
                let target = format!("http://{host}:{port}/package.deb");
                let response = http::Response::builder()
                    .status(302)
                    .header(http::header::LOCATION, &target)
                    .body(())
                    .expect("redirect response");
                assert!(
                    super::followed_redirect_location(&response, "mirror.example", "package.deb")
                        .is_none(),
                    "{target}"
                );
                assert_eq!(response.headers()[http::header::LOCATION], target);
            }
        }
        let response = http::Response::builder()
            .status(302)
            .header(http::header::LOCATION, "http://[0:0::1]:00080/package.deb")
            .body(())
            .expect("redirect response");
        let target = super::followed_redirect_location(&response, "mirror.example", "package.deb")
            .expect("valid redirect port");
        assert_eq!(host_header_from_uri(&target), "[::1]");
    }

    /// Feed actual wire bytes through Hyper, with the same transport marker
    /// as the production connector. A transport failure follows the bytes.
    async fn read_body_error(response: Vec<u8>, kind: Option<std::io::ErrorKind>) -> hyper::Error {
        use bytes::Bytes;
        use futures_util::StreamExt as _;
        use http_body_util::{BodyExt as _, Empty};
        use hyper_util::rt::TokioIo;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_util::io::{ReaderStream, StreamReader};

        let (client, mut upstream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut request = [0; 4096];
            assert!(upstream.read(&mut request).await.expect("request") > 0);
            upstream.write_all(&response).await.expect("response");
        });
        let (reader, writer) = tokio::io::split(client);
        let chunks = ReaderStream::new(reader).chain(futures_util::stream::iter(
            kind.map(|kind| Err(std::io::Error::from(kind))),
        ));
        let io = crate::hyper_transport::TransportIo::new(TokioIo::new(tokio::io::join(
            StreamReader::new(chunks),
            writer,
        )));
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("client handshake");
        let driver = tokio::spawn(connection);
        let response = sender
            .send_request(http::Request::new(Empty::<Bytes>::new()))
            .await
            .expect("response head");
        let error = response
            .into_body()
            .collect()
            .await
            .expect_err("failed body");
        drop(driver.await.expect("connection task"));
        server.await.expect("upstream task");
        error
    }

    /// Exercise real hyper body errors: a decoder-detected short body and
    /// an EOF from the transport are protocol failures, while a reset,
    /// timeout or TLS-style `InvalidData` error keeps its transport accounting.
    #[tokio::test]
    async fn upstream_body_errors_distinguish_eof_from_transport_failures() {
        use std::io::ErrorKind;

        use super::{metrics, upstream_body_error};
        use crate::mirror_health::MirrorFault;

        for (kind, fault, transport, timeout) in [
            (None, Some(MirrorFault::Protocol), false, false),
            (
                Some(ErrorKind::UnexpectedEof),
                Some(MirrorFault::Protocol),
                false,
                false,
            ),
            (Some(ErrorKind::ConnectionReset), None, true, false),
            (
                Some(ErrorKind::TimedOut),
                Some(MirrorFault::Slow),
                true,
                true,
            ),
            (Some(ErrorKind::InvalidData), None, true, false),
            (Some(ErrorKind::InvalidInput), None, true, false),
        ] {
            let error = read_body_error(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec(),
                kind,
            )
            .await;

            let body_errors = metrics::UPSTREAM_HYPER_BODY_ERR.get();
            let timeouts = metrics::HTTP_TIMEOUT_UPSTREAM_READ.get();
            let failure = upstream_body_error(error);
            assert_eq!(failure.mirror_fault(), fault, "{kind:?}: {failure}");
            assert_eq!(
                metrics::UPSTREAM_HYPER_BODY_ERR.get() - body_errors,
                u64::from(transport),
                "{kind:?}"
            );
            assert_eq!(
                metrics::HTTP_TIMEOUT_UPSTREAM_READ.get() - timeouts,
                u64::from(timeout),
                "{kind:?}"
            );
        }
    }

    #[tokio::test]
    async fn malformed_chunk_framing_counts_one_protocol_fault_per_download() {
        use super::{metrics, upstream_body_error};
        use crate::{log_once::Logged, mirror_health, mirror_health::MirrorFault};

        let bodies: &[&[u8]] = &[
            b"g\r\n",                    // invalid size digit
            b"10000000000000000\r\n",    // size overflow (InvalidData)
            b"1\rX",                     // size delimiter
            b"1\r\naX",                  // body delimiter
            b"1;extension\n",            // invalid extension (InvalidData)
            b"0\r\nbad trailer\r\n\r\n", // malformed trailers
            b"5\r\nabc",                 // truncated chunk
        ];
        for (case, body) in bodies.iter().enumerate() {
            let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            response.extend_from_slice(body);
            let error = read_body_error(response, None).await;
            let transport_before = metrics::UPSTREAM_HYPER_BODY_ERR.get();
            let failure = upstream_body_error(error);
            assert_eq!(
                failure.mirror_fault(),
                Some(MirrorFault::Protocol),
                "case {case}"
            );
            assert_eq!(metrics::UPSTREAM_HYPER_BODY_ERR.get(), transport_before);
            let mirror = crate::test_support::structured_mirror(
                &format!("chunk-framing-{case}.example"),
                "repo",
            );
            let protocol_before = metrics::UPSTREAM_PROTOCOL_VIOLATION.get();
            let _reported = failure.conclude(Some(&mirror), |_| {
                Logged::at(
                    crate::transfer_error::Severity::Info,
                    format_args!("test malformed chunk framing"),
                )
            });
            assert_eq!(
                metrics::UPSTREAM_PROTOCOL_VIOLATION.get(),
                protocol_before + 1
            );
            assert_eq!(
                mirror_health::snapshot()
                    .get(mirror.to_string().as_str())
                    .map(|h| h.protocol),
                Some(1)
            );
        }
    }

    /// Hyper erases a body error through `Into<Box<dyn Error + Send + Sync>>`
    /// and exposes the box as its own `source()`. The connection handler must
    /// find the body's typed failure there, or every accounted body failure
    /// also reaches its generic `error!` arm.
    #[test]
    fn accounted_body_failure_survives_hyper_erasure() {
        use std::error::Error;

        use super::{Body, ProxyCacheBody, accounted_body_failure};
        use crate::transfer_error::{ClientError, DeliveryFailure};

        /// Stands in for `hyper::Error`: the erased body error is its source.
        #[derive(Debug, thiserror::Error)]
        #[error("error from user's Body stream")]
        struct Erased(#[source] Box<dyn Error + Send + Sync>);

        fn erase(error: <ProxyCacheBody as Body>::Error) -> Box<dyn Error + Send + Sync> {
            error.into()
        }

        let failure: DeliveryFailure =
            ClientError::io("write client", std::io::ErrorKind::BrokenPipe.into()).into();
        let erased = Erased(erase(failure));
        let found = accounted_body_failure(&erased).expect("typed body failure in the chain");
        assert!(found.is_peer_disconnect());

        let socket = Erased(Box::new(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        assert!(accounted_body_failure(&socket).is_none());
    }

    /// A URI this proxy failed to rebuild never reached the mirror: an
    /// internal failure, not a head-phase one that would count
    /// `UPSTREAM_HEAD_FAILED` and an unreachable fault against the mirror.
    #[test]
    fn an_unrebuildable_uri_is_an_internal_failure() {
        use super::RequestFailure;
        use crate::transfer_error::DownloadFailure;

        let mut parts = http::uri::Parts::default();
        parts.scheme = Some(http::uri::Scheme::HTTPS);
        let error = Uri::from_parts(parts).expect_err("a scheme without an authority");
        let uri = Uri::from_static("http://deb.example.org/debian/pool/p.deb");
        let failure = RequestFailure::invalid_uri(error, uri).into_failure();
        assert!(
            matches!(failure, DownloadFailure::Internal(_)),
            "{failure:?}"
        );
        assert_eq!(
            failure.response_parts(),
            (http::StatusCode::INTERNAL_SERVER_ERROR, "Download Aborted")
        );
    }

    /// One `buffer_size` frame must stay below the limit, or hyper flushes
    /// it before polling the body for the next (see `client_max_buf_size`).
    #[test]
    fn client_max_buf_size_leaves_room_for_one_frame_and_a_head() {
        use super::client_max_buf_size;
        assert_eq!(client_max_buf_size(32 * 1024), 48 * 1024);
        assert_eq!(client_max_buf_size(usize::MAX), usize::MAX);
    }

    fn positional(file: std::fs::File) -> super::PositionalReader {
        let file = super::CacheFile::from(file)
            .into_regular(std::path::Path::new("cached-file"))
            .map_err(|super::CacheAccessFailure(_)| ())
            .expect("a regular file");
        super::PositionalReader::new(file, 0)
    }

    /// A stale copy opened before the request owned the entry may have been
    /// replaced by a download that committed in between.
    #[test]
    fn a_stale_copy_is_reopened_once_the_entry_is_owned() {
        use super::reopen_stale;
        use crate::cache_layout::MissReason;
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("InRelease");
        let miss = MissReason::Expired;
        std::fs::write(&path, b"old").unwrap();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"newer").unwrap();
        std::fs::rename(replacement, &path).unwrap();
        let current = std::fs::metadata(&path).unwrap().ino();
        let reopened = reopen_stale(miss, &path).unwrap().unwrap();
        assert_eq!(reopened.metadata().ino(), current);
        assert_eq!(reopened.metadata().len(), 5);
        assert!(reopen_stale(MissReason::Absent, &path).unwrap().is_none());

        std::fs::remove_file(&path).unwrap();
        assert!(reopen_stale(miss, &path).unwrap().is_none());
    }

    #[tokio::test]
    async fn cached_file_truncation_is_a_cache_failure() {
        use super::{Body as _, CachedFileBody, metrics};
        use http_body_util::BodyExt as _;
        let before = metrics::CACHE_IO_FAILURE.get();
        let file = tempfile::tempfile().unwrap();
        let mut body = CachedFileBody::new(
            positional(file),
            4,
            4096,
            "truncated-cache-file".into(),
            crate::test_support::local_client(),
        );
        let error = body.frame().await.unwrap().unwrap_err();
        assert!(error.to_string().contains("file shorter than promised"));
        assert_eq!(
            metrics::CACHE_IO_FAILURE.get(),
            before,
            "a short file is a consistency anomaly, not a failed syscall"
        );
        assert!(body.is_end_stream());
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn cached_file_body_frame_sizes() {
        use super::{CachedFileBody, ClientInfo, SINGLE_FRAME_MAX};
        use crate::test_support::local_client;
        use http_body_util::BodyExt as _;

        async fn frame_lengths(len: usize, buffer_size: usize, client: ClientInfo) -> Vec<usize> {
            let file = tempfile::tempfile().unwrap();
            file.set_len(len as u64).unwrap();
            let mut body = CachedFileBody::new(
                positional(file),
                len as u64,
                buffer_size,
                "cached-file".into(),
                client,
            );
            let mut lengths = Vec::new();
            while let Some(frame) = body.frame().await {
                lengths.push(frame.unwrap().into_data().unwrap().len());
            }
            lengths
        }

        assert_eq!(frame_lengths(1000, 4096, local_client()).await, [1000]);
        assert_eq!(
            frame_lengths(SINGLE_FRAME_MAX, 4096, local_client()).await,
            [SINGLE_FRAME_MAX]
        );
        let big = frame_lengths(SINGLE_FRAME_MAX + 1, 4096, local_client()).await;
        assert_eq!(big.iter().sum::<usize>(), SINGLE_FRAME_MAX + 1);
        assert!(big.iter().all(|&len| len <= 4096), "{big:?}");

        let cleanup = ClientInfo::new_cleanup();
        assert_eq!(
            frame_lengths(SINGLE_FRAME_MAX + 1, 4096, cleanup).await,
            [SINGLE_FRAME_MAX, 1]
        );
        assert_eq!(
            frame_lengths(SINGLE_FRAME_MAX + 1, SINGLE_FRAME_MAX * 2, cleanup).await,
            [SINGLE_FRAME_MAX + 1]
        );
    }

    #[test]
    fn growing_file_batch_is_whole_frames_or_the_body() {
        use super::{ContentLength, SINGLE_FRAME_MAX, growing_file_batch};
        use crate::nonzero;

        let big = ContentLength::Unknown(nonzero!(u64::MAX));
        for (length, buffer_size, batch) in [
            (ContentLength::Exact(nonzero!(1000)), 4096, 4096),
            (ContentLength::Exact(nonzero!(10_000)), 4096, 10_000),
            (big, 4096, SINGLE_FRAME_MAX),
            (big, 127 * 1024, 254 * 1024),
            (big, SINGLE_FRAME_MAX * 2, SINGLE_FRAME_MAX * 2),
        ] {
            assert_eq!(growing_file_batch(length, buffer_size), batch);
        }
    }

    /// A joiner's body over a download into `file`, and the download's
    /// status.
    fn growing_body(
        file: std::sync::Arc<crate::fs_open::SharedCacheFile>,
        content_length: super::ContentLength,
    ) -> (super::ProxyCacheBody, crate::active_downloads::StatusWriter) {
        use super::{Arc, CachePath, RegularCacheFile, Role, UpstreamMetadata};
        use crate::{
            active_downloads::{ActiveDownloadStatus, StatusWriter},
            test_support,
        };

        test_support::install_runtime_details();
        let path = CachePath::from("growing.deb");
        let meta = Arc::new(UpstreamMetadata::default());
        let (writer, status) = StatusWriter::unregistered(ActiveDownloadStatus::Download {
            file: Arc::clone(&file),
            path: path.clone(),
            content_length,
            meta: Arc::clone(&meta),
        });
        let mut conn_details = test_support::connection_details("growing.deb");
        // Accounted nowhere, so the test needs no database queue.
        conn_details.client = super::ClientInfo::new_cleanup();
        let response = super::serve_unfinished_file(
            conn_details,
            RegularCacheFile::shared(file, &path).unwrap(),
            path,
            status,
            content_length,
            &meta,
            Role::Joiner,
        );
        (response.into_body(), writer)
    }

    /// The download is rejected as soon as it can run, and the originator's task
    /// has no budget left, so it would yield at the first `.await`.
    #[tokio::test]
    async fn an_originator_serves_a_download_rejected_before_it_runs_again() {
        use super::{Arc, CachePath, ContentLength, Serveable, UpstreamMetadata, spawn_download};
        use crate::{
            active_downloads::{AbortReason, ActiveDownloadStatus, StatusWriter},
            nonzero,
            test_support::connection_details,
        };
        use futures_util::FutureExt as _;
        use std::task::Poll;
        use tokio::task::coop::poll_proceed;

        let (writer, mut status) = StatusWriter::unregistered(ActiveDownloadStatus::Download {
            file: shared_cache_file(b"rejected"),
            path: CachePath::from("tiny.deb"),
            content_length: ContentLength::Exact(nonzero!(8)),
            meta: Arc::new(UpstreamMetadata::default()),
        });
        let details = connection_details("tiny.deb");
        let (ran, has_run) = tokio::sync::oneshot::channel();
        let download = || {
            assert!(writer.abort(AbortReason::Discarded {
                checksum_mismatch: false,
            }));
            async move { ran.send(()).unwrap() }
        };

        let serveable = std::future::poll_fn(|cx| {
            while let Poll::Ready(budget) = poll_proceed(cx) {
                budget.made_progress();
            }
            Poll::Ready(())
        })
        .map(|()| spawn_download(&mut status, &details, download))
        .await;

        assert!(matches!(serveable, Ok(Serveable::InProgress { .. })));
        has_run.await.expect("the download runs");
    }

    #[tokio::test]
    async fn growing_file_batches_reach_the_client_in_buffer_size_frames() {
        use super::{ContentLength, SINGLE_FRAME_MAX};
        use http_body_util::BodyExt as _;

        let buffer_size = crate::config::Config::default().buffer_size;
        // A running count: no two frames are alike.
        let content: Vec<u8> = (0u32..)
            .flat_map(u32::to_le_bytes)
            .take(SINGLE_FRAME_MAX + buffer_size + 5)
            .collect();
        let length = std::num::NonZero::new(content.len() as u64).unwrap();
        let (mut body, status) =
            growing_body(shared_cache_file(&content), ContentLength::Exact(length));
        assert!(status.begin_verify());
        let mut frames = Vec::new();
        while let Some(frame) = body.frame().await {
            frames.push(frame.unwrap().into_data().unwrap());
        }
        let expected: Vec<_> = content.chunks(buffer_size).collect();
        assert!(frames == expected, "the body differs from the file");
        // The frames of one read lie side by side in its buffer.
        let batch = &frames[..SINGLE_FRAME_MAX / buffer_size];
        assert!(batch.iter().all(|frame| !frame.is_unique()));
        assert!(
            batch
                .iter()
                .zip(&batch[1..])
                .all(|(frame, next)| frame.as_ptr_range().end == next.as_ptr())
        );
    }

    #[tokio::test]
    async fn a_short_growing_file_read_does_not_keep_its_batch_allocated() {
        use http_body_util::BodyExt as _;

        let length = super::ContentLength::Unknown(crate::nonzero!(u64::MAX));
        let (mut body, _status) = growing_body(shared_cache_file(b"begun"), length);
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let frame = frame.try_into_mut().expect("nothing shares the frame");
        assert_eq!(frame[..], b"begun"[..]);
        assert_eq!(frame.capacity(), frame.len());
    }

    #[tokio::test]
    async fn growing_file_reader_ends_with_its_client() {
        use http_body_util::BodyExt as _;

        let length = super::ContentLength::Exact(crate::nonzero!(1000));
        let (mut body, status) = growing_body(shared_cache_file(b"begun"), length);
        // The reader now waits for progress instead of sending.
        body.frame().await.unwrap().unwrap();
        drop(body);
        tokio::time::timeout(std::time::Duration::from_secs(5), status.abandoned())
            .await
            .expect("the reader ends while the download still runs");
    }

    #[tokio::test]
    async fn growing_file_reader_ends_with_the_promised_length() {
        use http_body_util::BodyExt as _;

        let length = super::ContentLength::Exact(crate::nonzero!(5));
        let (mut body, status) = growing_body(shared_cache_file(b"begun"), length);
        body.frame().await.unwrap().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), status.abandoned())
            .await
            .expect("the reader does not wait for the download to end");
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn growing_file_of_unknown_length_ends_with_its_download() {
        use futures_util::FutureExt as _;
        use http_body_util::BodyExt as _;

        let limit = super::ContentLength::Unknown(crate::nonzero!(5));
        let (mut body, status) = growing_body(shared_cache_file(b"begun"), limit);
        body.frame().await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(body.frame().now_or_never().is_none(), "ended at the limit");
        assert!(status.begin_verify());
        assert!(body.frame().await.is_none());
    }

    /// Salvage lands bytes behind the last ping. The paused clock advances
    /// only once the reader waits at the end of the file.
    #[tokio::test(start_paused = true)]
    async fn a_failed_download_delivers_its_unannounced_tail_first() {
        use crate::fs_open::SharedCacheFile;
        use http_body_util::BodyExt as _;
        use std::io::Write as _;

        let mut writer = tempfile::NamedTempFile::new().unwrap();
        writer.write_all(b"begun").unwrap();
        let file = SharedCacheFile::open_beside(writer.as_file(), writer.path()).unwrap();
        let length = super::ContentLength::Exact(crate::nonzero!(1000));
        let (mut body, status) = growing_body(file, length);
        let announced = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(announced[..], b"begun"[..]);
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;

        writer.write_all(b", tail").unwrap();
        drop(status);

        let tail = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(tail[..], b", tail"[..]);
        assert!(
            body.frame().await.unwrap().is_err(),
            "the body is cut short"
        );
    }

    #[test]
    fn upstream_uri_swaps_only_a_differing_authority() {
        for (uri, authority, upstream) in [
            (
                "http://debian.internal/debian/dists/sid/InRelease?x=1",
                "deb.debian.org",
                Some("http://deb.debian.org/debian/dists/sid/InRelease?x=1"),
            ),
            (
                "http://debian.internal:8080/debian/",
                "deb.debian.org:8080",
                Some("http://deb.debian.org:8080/debian/"),
            ),
            (
                "http://debian.internal/debian/",
                "[2001:db8::1]",
                Some("http://[2001:db8::1]/debian/"),
            ),
            (
                "http://DEB.debian.org:80/debian/",
                "deb.debian.org",
                Some("http://deb.debian.org/debian/"),
            ),
            ("http://deb.debian.org/debian/", "deb.debian.org", None),
            ("/debian/", "deb.debian.org", None),
        ] {
            let uri: Uri = uri.parse().unwrap();
            let swapped = match upstream_uri(&uri, authority) {
                Cow::Owned(swapped) => Some(swapped.to_string()),
                Cow::Borrowed(_) => None,
            };
            assert_eq!(swapped.as_deref(), upstream, "{uri}");
        }
    }

    #[test]
    fn host_header_from_uri_keeps_brackets_and_drops_the_http_default_port() {
        for (uri, host) in [
            ("http://deb.debian.org/foo", "deb.debian.org"),
            (
                "http://mirror.example.com:8080/foo",
                "mirror.example.com:8080",
            ),
            ("http://[2001:db8::1]/foo", "[2001:db8::1]"),
            ("http://[2001:db8::1]:8080/foo", "[2001:db8::1]:8080"),
            ("http://deb.debian.org:80/foo", "deb.debian.org"),
            ("http://[2001:db8::1]:80/foo", "[2001:db8::1]"),
            ("https://deb.debian.org:80/foo", "deb.debian.org:80"),
        ] {
            let uri: Uri = uri.parse().unwrap();
            assert_eq!(host_header_from_uri(&uri), host, "{uri}");
        }
    }
}
