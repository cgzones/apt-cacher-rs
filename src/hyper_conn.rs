//! Hyper client backend: the full request pipeline (pre-flight, dispatch,
//! cache lookup, upstream fetch, simple proxy) for every request it parses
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

use crate::log_value::Quoted;
use std::{
    borrow::Cow,
    convert::Infallible,
    fmt,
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
    uri::{Authority, PathAndQuery},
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
    AppState, Never, Scheme,
    accounted_body::{AccountedBody, Subject},
    active_downloads::{
        Admission, Declined, JoinFailure, Origination, Progress, Serveable, StatusCell,
        at_capacity_refusal, await_progress, await_serveable,
    },
    build_info::{APP_USER_AGENT, APP_VIA},
    cache_conditional::{CacheInfo, RangeRequestHeaders, ServePlan, check_volatile_hit},
    cache_layout::{
        CacheMiss, CachedFlavor, ConnectionDetails, FetchRole, LookupOutcome, MissReason,
    },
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
    guards::{Consequence, DownloadBarrier, DownloadWriteLease, InitBarrier, Settled},
    humanfmt::HumanFmt,
    hyper_transport::{TransportConnector, is_transport_error},
    integrity::{FinishedCacheFile, note_cached_index_touch, note_release_revalidated},
    log_once, metrics,
    mirror_perf::{self, HeadTiming},
    parallel_hack::{NUDGE_BODY, log_nudge, nudge_head, should_nudge},
    partial_file::{self, DownloadTarget, TargetMetadata},
    passthrough_limiter,
    permitted_host_cache::{HostReject, authorize_cache_access, permitted_host, permitted_port},
    precise_instant::PreciseInstant,
    proxy_body::{ProxyCacheBody, full_body, quick_response, quick_response_closing},
    rate_checked_body::{MaybeRated, RateCheckedBodyErr},
    rate_checker::RateChecker,
    rate_log,
    request_dispatch::{
        ClientAcls, DispatchOutcome, PassthroughRequest, RejectReason, RequestKind, RequestTarget,
        dispatch_request, preflight_method, preflight_target, preflight_via,
    },
    response_head::{ResponseHead, retry_after_secs},
    scheme_cache::{self, SchemeDecision, canonical_upstream_authority},
    static_assert,
    transfer_error::{CacheError, DeliveryFailure, DownloadFailure, InternalError, UpstreamError},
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
    attempts: u32,
    limit: Option<RetryStop>,
}

/// A terminal [`request_with_retry`] failure. `limit` is `Some` only when
/// the connect-retry loop ran out of budget, which is what separates a
/// connect-phase failure from a head-phase transport failure.
///
/// The payload is boxed because it is well past `clippy::result_large_err`'s
/// threshold.
#[derive(Debug)]
pub(crate) struct RequestFailure(Box<FailedRequest>);

impl fmt::Display for RequestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every report of this error already names the failed request, so
        // this layer only adds the retry context an exhausted connect loop
        // has and a head-phase transport failure has not.
        let FailedRequest {
            error: _,
            uri: _,
            attempts,
            limit,
        } = &*self.0;
        f.write_str("upstream request")?;
        if let Some(limit) = limit {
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
    fn invalid_uri(error: http::uri::InvalidUriParts, uri: Uri, attempts: u32) -> Self {
        Self::new(FailedRequest {
            error: RequestError::InvalidUri(error),
            uri,
            attempts,
            limit: None,
        })
    }

    fn uri(&self) -> &Uri {
        &self.0.uri
    }

    /// An exhausted connect budget is a connect-phase failure; anything else
    /// happened once a connection was up, so it is a head-phase transport
    /// failure -- or a head-phase protocol failure for a refused framing,
    /// as splice reports the same head. A URI this proxy failed to rebuild
    /// never reached the mirror: an internal failure.
    fn into_failure(self, operation: &'static str) -> DownloadFailure {
        let FailedRequest {
            error,
            uri,
            attempts,
            limit,
        } = *self.0;
        let upstream = match (error, limit) {
            (RequestError::InvalidUri(error), _) => {
                return InternalError::transport("rebuild the upstream request URI", error).into();
            }
            (RequestError::Cancelled, _) => return DownloadFailure::Cancelled,
            (RequestError::Framing(reason), _) => UpstreamError::head_protocol(reason),
            (RequestError::MalformedHead(error), _) => {
                UpstreamError::head_protocol(ErrorReport(&error).to_string())
            }
            (error @ RequestError::Transport(_), Some(limit)) => {
                UpstreamError::connect(operation, std::io::Error::other(error), attempts, limit)
            }
            (error @ RequestError::Transport(_), None) => {
                UpstreamError::head_transport(operation, error)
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
    request_parts: http::request::Parts,
    timing: HeadTiming,
    framing: BodyFraming,
}

/// On success the request `Parts` are handed back alongside the response,
/// so the rare redirect-follow path can rebuild a request without the caller
/// cloning the whole `HeaderMap` up front.
pub(crate) async fn request_with_retry(
    client: &HttpClient,
    request: Request<Empty<bytes::Bytes>>,
    traffic: Traffic,
) -> Result<UpstreamExchange, RequestFailure> {
    // Auto-mode's HTTPS-upgrade revert branch only fires once `attempt`
    // has crossed this threshold; below it, transient connect errors
    // retry without reverting the scheme.
    const HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS: u32 = 2;
    // If MAX_ATTEMPTS were ever <= HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS, Auto
    // mode would exhaust its retries still probing and bump
    // HTTPS_UPGRADE_FAILED instead of HTTPS_UPGRADE_REVERTED. (A wall-clock
    // `upstream_retry_budget` spent before the third attempt has the same
    // effect; the ATTEMPTED == SUCCEEDED + REVERTED + FAILED identity holds
    // either way.)
    static_assert!(upstream_retry::MAX_ATTEMPTS > HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS);

    let (mut parts, _body) = request.into_parts();

    // Key the scheme cache, and the `http_only_mirrors` match
    // `scheme_cache::resolve` does, on the canonical host every other part of
    // the proxy uses (`ClientHost`), as the splice backend's `Mirror` key
    // already is: a DNS name lowercased, an IPv6 literal in its one text
    // form. The raw spelling of a client URI or a redirect `Location` would
    // miss an http-only entry and grow one cache entry per spelling. An
    // explicit `:80` on an `http` URI goes too, as dispatch drops it from the
    // mirror: kept, it would be a scheme-cache key of its own and the HTTPS
    // upgrade below would dial TLS on port 80.
    if let Some(canonical) = canonical_upstream_authority(&parts.uri) {
        let mut uri_parts = parts.uri.into_parts();
        uri_parts.authority = Some(canonical);
        parts.uri = Uri::from_parts(uri_parts).expect("valid parts");
    }

    let orig_scheme = parts.uri.scheme().cloned();

    let mut probe = UpgradeProbe::NotProbing;
    // Whether the scheme came from `scheme_cache::resolve`. One the target
    // fixed (an `https://` URL, a redirect `Location` naming it) decides
    // nothing, so the loop leaves the scheme cache alone for it, as splice
    // does for its `scheme_override`: remembering it would let one redirect
    // override `http_only_mirrors` / `https_upgrade_mode` for the host.
    let mut scheme_decided = false;

    if let Some(os) = &orig_scheme
        && *os != http::uri::Scheme::HTTP
    {
        // A non-HTTP original scheme (e.g. an explicit https:// proxied URL) is
        // left untouched; the scheme cache is hyper-specifically not consulted.
        debug!("Not altering {os} scheme for request {}", parts.uri);
    } else if let Some(auth) = parts.uri.authority() {
        let decision = scheme_cache::resolve(auth.into(), global_config());
        let upgrade = UpgradeProbe::of(decision);
        let scheme = if upgrade.is_probing() {
            debug!(
                "No cached scheme for host {auth}, trying https upgrade from original scheme {orig_scheme:?}..."
            );
            http::uri::Scheme::HTTPS
        } else {
            let scheme = decision
                .fixed_scheme()
                .expect("non-upgrade decision has a fixed scheme");
            debug!("Using {scheme} scheme for host {auth}, original scheme is {orig_scheme:?}");
            scheme.into()
        };
        let mut uri_parts = parts.uri.clone().into_parts();
        uri_parts.scheme = Some(scheme);
        parts.uri = match Uri::from_parts(uri_parts) {
            Ok(uri) => uri,
            Err(err) => return Err(RequestFailure::invalid_uri(err, parts.uri, 0)),
        };
        // Counted only once the upgrade is really attempted, so the
        // ATTEMPTED == SUCCEEDED + REVERTED + FAILED identity holds.
        if upgrade.is_probing() {
            traffic.count(|| metrics::HTTPS_UPGRADE_ATTEMPTED.increment());
        }
        probe = upgrade;
        scheme_decided = true;
    }

    #[expect(
        clippy::items_after_statements,
        reason = "keep definition before grouped call sites"
    )]
    async fn inner_loop(
        client: &HttpClient,
        mut parts: http::request::Parts,
        orig_scheme: Option<http::uri::Scheme>,
        mut probe: UpgradeProbe,
        scheme_decided: bool,
        traffic: Traffic,
    ) -> Result<UpstreamExchange, RequestFailure> {
        // Only an upgrade attempt learns a scheme: a configured or
        // remembered one has nothing to teach, and in a full cache its entry
        // would take a learned fallback's slot.
        let learns_scheme = probe.is_probing();
        let budget = global_config().upstream_retry_budget;
        let now = coarsetime::Instant::now();
        let mut backoff = match traffic {
            Traffic::Proxied => upstream_retry::Backoff::new(budget, now),
            Traffic::WarmUp => upstream_retry::Backoff::uncounted(budget, now),
        };

        loop {
            let req_clone = Request::from_parts(parts.clone(), Empty::new());

            // The client resolves once the response head is parsed; a
            // connect it needs (no pooled connection) is part of the wait.
            let attempt_started = PreciseInstant::now();
            let _: Never = match client.request(req_clone).await {
                Ok(response) => {
                    let timing = HeadTiming {
                        attempt_started,
                        head_at: PreciseInstant::now(),
                    };
                    if probe.is_probing() {
                        traffic.count(|| metrics::HTTPS_UPGRADE_SUCCEEDED.increment());
                    }
                    if learns_scheme && let Some(auth) = parts.uri.authority() {
                        if let Some(scheme) = parts.uri.scheme().and_then(Scheme::from_uri_scheme) {
                            if scheme_cache::record_success(auth.into(), scheme) {
                                debug!(
                                    "Added cached {scheme} scheme for host {auth}, original scheme was {orig_scheme:?}"
                                );
                            }
                        } else {
                            debug!(
                                "Not caching unsupported scheme {:?} for host {auth}",
                                parts.uri.scheme()
                            );
                        }
                    }
                    // Hyper's client frames a head splice refuses (it takes
                    // the last `Transfer-Encoding` coding and ignores the
                    // rest); refuse it here too, for every consumer, so no
                    // relay, download or index fetch reads such a body.
                    let fields = response
                        .headers()
                        .iter()
                        .map(|(name, value)| (name.as_str(), value.as_bytes()));
                    let framing = match resolve_body_framing(fields) {
                        Ok(framing) => framing,
                        Err(reason) => {
                            traffic.count(|| metrics::UPSTREAM_PROTOCOL_VIOLATION.increment());
                            return Err(RequestFailure::new(FailedRequest {
                                error: RequestError::Framing(reason),
                                uri: parts.uri,
                                attempts: backoff.attempt(),
                                limit: None,
                            }));
                        }
                    };
                    traffic.count(|| metrics::record_upstream_status(response.status()));
                    return Ok(UpstreamExchange {
                        response,
                        request_parts: parts,
                        timing,
                        framing,
                    });
                }
                Err(err) if !err.is_connect() => {
                    if is_io_timed_out_in_chain(&err) {
                        traffic.count(|| metrics::HTTP_TIMEOUT_UPSTREAM_READ.increment());
                    }
                    // Counted where detected, like the framing refusal above
                    // and splice's head parser; every other failure here is
                    // counted once its owner concludes it.
                    let error = if is_head_parse_error(&err) {
                        traffic.count(|| metrics::UPSTREAM_PROTOCOL_VIOLATION.increment());
                        RequestError::MalformedHead(err)
                    } else {
                        err.into()
                    };
                    if probe.is_probing() {
                        // A non-connect transport error ends the request
                        // without retry; the attempted upgrade failed.
                        traffic.count(|| metrics::HTTPS_UPGRADE_FAILED.increment());
                    }
                    return Err(RequestFailure::new(FailedRequest {
                        error,
                        uri: parts.uri,
                        attempts: backoff.attempt(),
                        limit: None,
                    }));
                }
                Err(err) => {
                    if is_io_timed_out_in_chain(&err) {
                        traffic.count(|| metrics::HTTP_TIMEOUT_UPSTREAM_CONNECT.increment());
                    }
                    let attempt = backoff.attempt();
                    // A rejected certificate is repeated identically by every
                    // retry, so it never waits for another attempt: an Auto
                    // probe of a host whose HTTPS never verified reverts at
                    // once, anything else ends the loop.
                    let certificate_rejected = is_tls_certificate_rejection(&err);
                    let revert = probe == UpgradeProbe::Revertible
                        && if certificate_rejected {
                            parts.uri.authority().is_some_and(|auth| {
                                !scheme_cache::https_verified_before(auth.into())
                            })
                        } else {
                            attempt > HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS
                        };
                    if revert {
                        let auth = parts
                            .uri
                            .authority()
                            .expect("authority must exist for a https upgrade");
                        if certificate_rejected {
                            warn_once_or_info!(
                                "HTTPS certificate of host {auth} failed verification; falling back to plain HTTP (list the host in `http_only_mirrors` to silence this, or fix the mirror's certificate):  {}",
                                ErrorReport(&err)
                            );
                        } else {
                            debug!(
                                "Https upgrade failed for host {auth} after {attempt} connection attempts, re-trying with original scheme {orig_scheme:?}..."
                            );
                        }

                        let mut uri_parts = parts.uri.clone().into_parts();
                        uri_parts.scheme.clone_from(&orig_scheme);
                        parts.uri = match Uri::from_parts(uri_parts) {
                            Ok(uri) => uri,
                            Err(err) => {
                                traffic.count(|| metrics::HTTPS_UPGRADE_FAILED.increment());
                                return Err(RequestFailure::invalid_uri(err, parts.uri, attempt));
                            }
                        };
                        traffic.count(|| metrics::HTTPS_UPGRADE_REVERTED.increment());
                        probe = UpgradeProbe::NotProbing;
                        backoff.reset_delay();
                        // The revert iteration is another upstream attempt
                        // even though the retry budget is not consumed for it.
                        // Match `Backoff::next_retry` in counting it as a retry.
                        traffic.count(|| metrics::UPSTREAM_RETRIES.increment());
                        continue;
                    }

                    let next = if certificate_rejected {
                        Err(RetryStop::Permanent)
                    } else {
                        backoff
                            .next_retry(coarsetime::Instant::now())
                            .map_err(RetryStop::from)
                    };
                    let delay = match next {
                        Ok(delay) => delay,
                        Err(limit) => {
                            if probe.is_probing() {
                                // Always mode never reverts, so an
                                // attempted upgrade ends as a failure here.
                                traffic.count(|| metrics::HTTPS_UPGRADE_FAILED.increment());
                            }
                            if certificate_rejected {
                                // Terminal only where the proxy chose HTTPS (not
                                // for an `https://` URL the client named); the
                                // remembered scheme stays, as it is what keeps
                                // the next request from falling back.
                                if orig_scheme.as_ref() != Some(&http::uri::Scheme::HTTPS)
                                    && let Some(auth) = parts.uri.authority()
                                {
                                    warn_once_or_info!(
                                        "HTTPS certificate of host {auth} failed verification; not falling back to plain HTTP since {} (list the host in `http_only_mirrors` to fetch it over plain HTTP, or fix the mirror's certificate)",
                                        scheme_cache::no_fallback_reason(
                                            global_config().https_upgrade_mode
                                        )
                                    );
                                }
                            } else if scheme_decided
                                && let Some(auth) = parts.uri.authority()
                                && let Some(scheme) = scheme_cache::record_failure(auth.into())
                            {
                                // A learned scheme is sticky, so losing it silently
                                // changes how every later request to this host is
                                // dialled (an evicted https entry can hand the host
                                // back to plain http under Auto mode).
                                warn_once_or_info!(
                                    "Evicted cached {scheme} scheme for host {auth} after {attempt} connection attempts, original scheme was {orig_scheme:?}; the next request re-decides the scheme"
                                );
                            }

                            debug!(
                                "Upstream retries ended after {attempt} connection attempts ({limit})"
                            );
                            return Err(RequestFailure::new(FailedRequest {
                                error: err.into(),
                                uri: parts.uri,
                                attempts: attempt,
                                limit: Some(limit),
                            }));
                        }
                    };

                    debug!(
                        "Failed to connect to {} after {attempt} connection attempts, will retry in {} ms:  {}",
                        parts.uri,
                        delay.as_millis(),
                        ErrorReport(&err)
                    );

                    tokio::time::sleep(delay).await;

                    continue;
                }
            };
        }
    }

    if probe.is_probing() {
        let client = client.clone();
        let uri = parts.uri.clone();

        // Spawn a new task such that even if the client disconnects,
        // the task will continue to run and initialize the scheme cache.
        tokio::task::spawn(async move {
            let result =
                inner_loop(&client, parts, orig_scheme, probe, scheme_decided, traffic).await;
            if let Err(ref err) = result {
                // The caller owns the terminal failure report. This background
                // task only records scheme initialization context.
                debug!(
                    "Failed to initialize scheme cache for host {} in background task:  {}",
                    err.uri()
                        .authority()
                        .expect("authority exists in case of https upgrade test"),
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
                attempts: 0,
                limit: None,
            })),
        })
    } else {
        inner_loop(
            client,
            parts,
            orig_scheme,
            UpgradeProbe::NotProbing,
            scheme_decided,
            traffic,
        )
        .await
    }
}

/// Synthetic `502 Bad Gateway` for an upstream-fetch failure, carrying the real
/// transport reason as an `http::Extensions` value so an internal caller (cleanup)
/// can recover it instead of seeing only the laundered status. Real clients ignore
/// the extension (it is never serialised to the wire). Registered downloads
/// report through their guard; this adapter owns unregistered passthrough
/// failures, so it concludes them: counted once, like a download's.
#[must_use]
fn upstream_error_response(err: RequestFailure) -> Response<ProxyCacheBody> {
    let uri = err.uri().to_string();
    let err = match err.into_failure("request upstream response") {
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
    let reported = err.conclude(None, |err| {
        warn_once_or_info_logged!(
            "Upstream request failed; returning 502:  {}",
            ErrorReport(err)
        )
    });
    let mut response = quick_response(StatusCode::BAD_GATEWAY, "Upstream Error");
    response.extensions_mut().insert(UpstreamFetchError {
        reason: ErrorReport(reported.get()).to_string(),
    });
    response
}

/// Whether an upstream request is an HTTPS-upgrade probe, and whether it may
/// fall back to the original scheme.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpgradeProbe {
    /// Not an upgrade attempt: the scheme is fixed (cached, configured, or
    /// the one the client asked for).
    NotProbing,
    /// `Auto` mode with no cached scheme: revert to the original scheme once
    /// the connect attempts cross `HTTPS_UPGRADE_REVERT_AFTER_ATTEMPTS`, or
    /// at once on a rejected certificate -- unless HTTPS to the host has
    /// verified meanwhile (`scheme_cache::https_verified_before`), which makes
    /// that rejection terminal. `scheme_cache::decide` only reaches it when no
    /// cached scheme exists, so nothing is lost by reverting.
    Revertible,
    /// `Always` mode: an upgrade attempt with no fallback.
    Committed,
}

impl UpgradeProbe {
    const fn of(decision: SchemeDecision) -> Self {
        match decision {
            SchemeDecision::Http | SchemeDecision::Https => Self::NotProbing,
            SchemeDecision::AutoUpgrade => Self::Revertible,
            SchemeDecision::AlwaysUpgrade => Self::Committed,
        }
    }

    const fn is_probing(self) -> bool {
        match self {
            Self::NotProbing => false,
            Self::Revertible | Self::Committed => true,
        }
    }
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

fn retain_relay_headers(headers: &mut http::HeaderMap) {
    // Keep the Connection values alive while retain mutates the map.
    let connections: Vec<_> = headers.get_all(CONNECTION).iter().cloned().collect();
    let relayed =
        RelayedHeaders::from_connection_values(connections.iter().map(HeaderValue::as_bytes));
    headers.retain(|name, _| relayed.keeps(name.as_str()));
}

/// Finish an uncached passthrough: drop the upstream lines a relay must not
/// forward ([`RelayedHeaders`]), account the upstream body, apply the client
/// rate check and append our `Via`.
///
/// The upstream's framing lines go too: hyper's server frames the body
/// itself from its size hint (`Content-Length` for a known length, chunked
/// or close-delimited otherwise, per the client's version), and it refuses
/// to write a head whose own framing lines contradict each other -- the
/// client would get a closed connection instead of a response.
#[must_use]
fn passthrough_response(
    response: Response<Incoming>,
    subject: Subject,
) -> Response<ProxyCacheBody> {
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
#[expect(
    clippy::too_many_arguments,
    reason = "the fields of one Serveable::InProgress plus the request context; \
              a carrier struct would only rename them"
)]
fn serve_unfinished_file(
    conn_details: ConnectionDetails,
    file: RegularCacheFile,
    file_path: CachePath,
    status: Arc<StatusCell>,
    content_length: ContentLength,
    mut receiver: tokio::sync::watch::Receiver<()>,
    upstream_metadata: &UpstreamMetadata,
    role: Role,
) -> Response<ProxyCacheBody> {
    let config = global_config();

    let cache_info = CacheInfo::with_meta(file.metadata(), upstream_metadata);

    let content_type = content_type_for_cached_file(&conn_details.debname);
    let (tx, rx) = tokio::sync::mpsc::channel(64);

    // The feeder owns no delivery counters or summaries: queued bytes have
    // not yet been consumed by Hyper. The outer body owns that progress.
    tokio::task::spawn(async move {
        hint_sequential_read(file.file(), u64::MAX, &file_path);
        let mut file = PositionalReader::new(file, 0);
        let result = async {
            let mut draining = false;
            loop {
                loop {
                    let mut buffer = bytes::BytesMut::with_capacity(config.buffer_size);
                    let count = file.read_buf(&mut buffer).await.map_err(|error| {
                        CacheError::counted_io("read growing cache file", &file_path, error)
                    })?;
                    if count == 0 {
                        break;
                    }
                    tx.send(ChannelEvent::Data(buffer.freeze()))
                        .await
                        .map_err(|_closed| DeliveryFailure::Cancelled)?;
                }
                if draining {
                    return Ok(());
                }
                match await_progress(
                    &mut receiver,
                    &status,
                    "follow growing cache file",
                    "download progress closed in nonterminal state",
                )
                .await?
                {
                    Progress::More => {}
                    Progress::Drained => draining = true,
                }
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
            partial: false,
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
                conn_details.debname, conn_details.mirror, aliased, conn_details.client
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
        conn_details.debname, conn_details.mirror, aliased, conn_details.client
    );

    let start = params.content_start();
    let content_length = params.content_length();

    let config = global_config();

    // Read at explicit offsets: a joined download's descriptor is shared
    // with every other joiner, so its file position belongs to nobody.
    let file = PositionalReader::new(cached, start);

    let content_type = content_type_for_cached_file(&conn_details.debname);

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
            partial: params.is_partial(),
        },
    );

    let head = ResponseHead::cached((&params).into(), content_type, &cache_info);

    let response = head.into_hyper(body);

    trace!("Outgoing response of cached file: {response:?}");

    response
}

/// `req` is borrowed, not consumed: this call sits at the tail of
/// [`serve_new_file_worker`], whose future is already close to
/// `clippy::large_futures` (see its definition). Moving the request in would
/// store it inline in that future -- measured at 864 bytes.
#[must_use]
async fn serve_downloading_file(
    conn_details: ConnectionDetails,
    req: &Request<Empty<()>>,
    status: Arc<StatusCell>,
    role: Role,
) -> Response<ProxyCacheBody> {
    let joined = await_serveable(&status, &conn_details).await;
    serve_joined(joined, conn_details, req, status, role)
}

/// Answer a joiner from what [`await_serveable`] made of the download: its
/// file under the validators of the same status, never ones looked up by key.
#[must_use]
fn serve_joined(
    joined: Result<Serveable, JoinFailure>,
    conn_details: ConnectionDetails,
    req: &Request<Empty<()>>,
    status: Arc<StatusCell>,
    role: Role,
) -> Response<ProxyCacheBody> {
    match joined {
        Ok(Serveable::InProgress {
            file,
            path,
            content_length,
            rx,
            meta,
        }) => serve_unfinished_file(
            conn_details,
            file,
            path,
            status,
            content_length,
            rx,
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
            let head = ResponseHead::error_with_retry(
                status_code,
                failure.retry_after().map(retry_after_secs),
            );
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

    let reason = match check_volatile_hit(&file_path, cached.metadata()) {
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
    let miss = CacheMiss::StaleVolatile {
        reason,
        file: Box::new(cached),
    };
    conn_details.count_lookup(miss.outcome());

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
/// looks the resource up again and, once the declined entry is retired,
/// originates the fetch the pre-upstream gate lets it make.
async fn serve_cache_miss(
    conn_details: ConnectionDetails,
    req: Request<Empty<()>>,
    cache_path: CachePath,
    miss: CacheMiss,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    loop {
        return match appstate.active_downloads.register(conn_details.key()) {
            Admission::Originator(origination) => {
                conn_details.count_fetch_role(FetchRole::Originator);
                if matches!(miss, CacheMiss::NotFound) {
                    trace!("File {cache_path} not found, serving new version...");
                }
                serve_new_file(conn_details, origination, req, miss, cache_path, appstate).await
            }
            Admission::LateJoiner { status } => {
                conn_details.count_fetch_role(FetchRole::Joiner);
                match miss {
                    CacheMiss::NotFound => {
                        trace!(
                            "File {} not found, serving in-download version...",
                            cache_path
                        );
                        debug!(
                            "Serving file {} already in download from mirror {} for client {}...",
                            conn_details.debname, conn_details.mirror, conn_details.client
                        );
                    }
                    CacheMiss::StaleVolatile { .. } => {
                        debug!(
                            "Serving file {} already in cache / download from mirror {} for client {}...",
                            conn_details.debname, conn_details.mirror, conn_details.client
                        );
                    }
                }
                let joined = await_serveable(&status, &conn_details).await;
                if let Err(failure) = &joined
                    && failure.exempts(&conn_details.client)
                {
                    drop(status);
                    // The decline publishes its status before it retires the
                    // entry: let that removal land instead of re-joining it.
                    tokio::task::yield_now().await;
                    continue;
                }
                serve_joined(joined, conn_details, &req, status, Role::LateJoiner)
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
    target: Option<(std::fs::File, Arc<DownloadWriteLease>)>,
    buffer: Vec<u8>,
    path: &'a Path,
}

impl<'a> DownloadWriter<'a> {
    fn new(file: CacheFile, barrier: &DownloadBarrier, path: &'a Path, capacity: usize) -> Self {
        Self {
            target: Some((file.into_std(), barrier.write_lease())),
            buffer: Vec::with_capacity(capacity),
            path,
        }
    }

    fn take_target(&mut self) -> Result<(std::fs::File, Arc<DownloadWriteLease>), CacheError> {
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

    async fn drain(&mut self) -> Result<std::fs::File, DownloadFailure> {
        self.flush().await?;
        Ok(self.take_target()?.0)
    }
}

async fn download_file_worker(
    body: &mut MaybeRated<Incoming>,
    writer: &mut DownloadWriter<'_>,
    content_length: ContentLength,
    bytes: &mut u64,
    barrier: &mut DownloadBarrier,
) -> Result<(PreciseInstant, FinishedCacheFile), DownloadFailure> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| match error {
            RateCheckedBodyErr::RateTimeout(rate) => UpstreamError::rate(rate),
            RateCheckedBodyErr::Inner(error) => upstream_body_error(error),
        })?;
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
        // reject (`RejectReason::ZeroContentLength` carries the rationale),
        // only detectable here at the end of the body: fail the download
        // rather than commit a 0-byte file. The 200 head is already out, so
        // the client sees an aborted transfer, not splice's 502.
        ContentLength::Unknown(_) if *bytes == 0 => {
            return Err(UpstreamError::protocol("empty body without Content-Length").into());
        }
        ContentLength::Exact(_) | ContentLength::Unknown(_) => {}
    }
    let upstream_done = PreciseInstant::now();
    Ok((
        upstream_done,
        FinishedCacheFile::from_flushed(writer.drain().await?),
    ))
}

async fn download_file(
    conn_details: &ConnectionDetails,
    warn_on_override: bool,
    (body, content_length): (Incoming, ContentLength),
    (outfile, outpath): (CacheFile, CachePath),
    dbarrier: DownloadBarrier,
    resume_offset: u64,
    // When the answering request went out (the rate log's window), and when
    // its head was parsed (the throughput window's start).
    (request_sent, head_at): (PreciseInstant, PreciseInstant),
) {
    let config = global_config();

    let start = PreciseInstant::now();

    debug!(
        "Starting download of file {} from mirror {} for client {}...",
        conn_details.debname, conn_details.mirror, conn_details.client
    );

    let mut bytes = 0;
    let mut writer = DownloadWriter::new(outfile, &dbarrier, &outpath, config.buffer_size);
    let mut body = MaybeRated::new(body, RateChecker::from_config(config));
    let result = dbarrier
        // Detached from the connection that started it: the client either
        // already has its response or joins the registry entry.
        .run(Consequence::Abandon, async |barrier| {
            download_file_worker(&mut body, &mut writer, content_length, &mut bytes, barrier).await
        })
        .await;
    let (dbarrier, (t_upstream_done, outfile)) = match result {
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
        let rbarrier = dbarrier.begin_rename();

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
    let volatile = if conn_details.cached_flavor() == CachedFlavor::Volatile {
        "volatile "
    } else {
        ""
    };
    info!(
        "Finished download of {volatile}file {} from mirror {}{} for client {} in {} ({}){}",
        conn_details.debname,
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

    let cmd = DatabaseCommand::Transfer(DbCmdTransfer {
        mirror: conn_details.mirror.clone(),
        debname: conn_details.debname.clone(),
        size: total_bytes,
        elapsed,
        client_ip: conn_details.client.ip(),
        kind: TransferKind::Download,
    });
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
            "Upstream mirror {source} answered {status} for {what} without a Location header; forwarding the response to the client"
        );
        return None;
    };
    let parsed = location
        .to_str()
        .ok()
        .and_then(|lc_str| lc_str.parse::<Uri>().ok());
    if parsed.is_none() {
        warn_once_or_debug!(
            "Upstream mirror {source} sent an unparsable Location header {location:?} on {status} for {what}; forwarding the response to the client"
        );
    }
    if let Some(authority) = parsed.as_ref().and_then(Uri::authority)
        && let Err(err) = uri_authority::port(authority)
    {
        warn_once_or_info!(
            "Upstream mirror {source} sent an invalid redirect port in `{authority}` ({err}) on {status} for {what}; not following the redirect"
        );
        return None;
    }
    parsed
}

/// Logs why a redirect is not followed. `followed_redirect_location` has
/// already checked explicit port validity.
fn redirect_permitted(moved_uri: &Uri) -> bool {
    let Some(scheme) = moved_uri.scheme() else {
        debug!("Moved URI `{moved_uri}` is relative; not following the redirect");
        return false;
    };
    if *scheme != http::uri::Scheme::HTTP && *scheme != http::uri::Scheme::HTTPS {
        debug!("Scheme of moved URI `{moved_uri}` not supported");
        return false;
    }
    let Some(authority) = moved_uri.authority() else {
        debug!("Moved URI has no host; not following the redirect");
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
fn reopen_stale(miss: CacheMiss, path: &Path) -> Result<CacheMiss, CacheError> {
    let CacheMiss::StaleVolatile { reason, file } = miss else {
        return Ok(CacheMiss::NotFound);
    };
    drop(file);
    match CacheFile::open_read_inline(path) {
        Ok(file) => Ok(CacheMiss::StaleVolatile {
            reason,
            file: Box::new(file.into_regular_typed(path, "inspect cache file")?),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(CacheMiss::NotFound),
        Err(err) => Err(CacheError::counted_io("reopen cache file", path, err)),
    }
}

/// Decline `ibarrier`'s download as `why` and build the response its joiners
/// answer too ([`Declined::response_parts`], with its `Retry-After`).
fn decline_with_response(
    ibarrier: &mut InitBarrier,
    why: Declined,
) -> (Settled, Response<ProxyCacheBody>) {
    let settled = ibarrier.decline(why);
    let (status, msg) = why.response_parts();
    let head = ResponseHead::error_with_retry(status, why.retry_after().map(retry_after_secs));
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
                Ok(text) => Quoted(text.escape_debug()).fmt(f),
                // Not visible ASCII: `Debug` escapes the bytes and supplies
                // its own double quotes.
                Err(_err @ ToStrError { .. }) => fmt::Debug::fmt(value, f),
            }
        }
    }
}

/// The registered-download owner retains every terminal setup failure before
/// returning its response. Successful transitions disarm the initial guard.
#[must_use]
async fn serve_new_file(
    conn_details: ConnectionDetails,
    origination: Origination,
    req: Request<Empty<()>>,
    miss: CacheMiss,
    cache_path: CachePath,
    appstate: AppState,
) -> Response<ProxyCacheBody> {
    let status = Arc::clone(&origination.status);
    let barrier = InitBarrier::new(
        origination,
        appstate.active_downloads.clone(),
        &conn_details,
        req.uri().path(),
    );
    match barrier
        .run_settled(async |barrier| {
            serve_new_file_worker(
                &conn_details,
                barrier,
                status,
                &req,
                miss,
                cache_path,
                &appstate,
            )
            .await
        })
        .await
    {
        Ok(response) => response,
        Err(reported) => {
            // The runner already reported the cause; the status/body pair is
            // the failure's own, and only an upstream cause carries a
            // transport reason cleanup can recover.
            let (status, body) = reported.failure().response_parts();
            let mut response = quick_response(status, body);
            if let DownloadFailure::Upstream(_) = reported.failure() {
                response.extensions_mut().insert(UpstreamFetchError {
                    reason: ErrorReport(reported.failure()).to_string(),
                });
            }
            response
        }
    }
}

#[must_use]
fn build_fwd_request(
    uri: Uri,
    host: Option<&HeaderValue>,
    mode: FetchMode<'_, &UpstreamMetadata>,
) -> Request<Empty<bytes::Bytes>> {
    // `Via` names this proxy so a request looping back into it (an
    // `allowed_mirrors` entry covering the proxy's own name) is refused
    // by `preflight_via` instead of served. `Accept-Encoding: identity`:
    // a request without the field accepts any content coding (RFC 9110
    // §12.5.3), and a coded body would be cached without its
    // `Content-Encoding`.
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(USER_AGENT, HeaderValue::from_static(APP_USER_AGENT));
    if let Some(host) = host {
        builder = builder.header(HOST, host);
    }
    let mut request = builder
        .header(VIA, HeaderValue::from_static(APP_VIA))
        .header(ACCEPT_ENCODING, HeaderValue::from_static("identity"))
        .body(Empty::new())
        .expect("request should be valid");

    if let FetchMode::Revalidate(UpstreamMetadata {
        etag,
        last_modified,
    }) = mode
    {
        // The upstream's own `Last-Modified`, never the local mtime:
        // that only dates the last fetch or revalidation, so a copy
        // replayed or lagging behind the upstream would keep drawing
        // 304s. Without a stored date, `If-None-Match` alone asks.
        if let Some(date) = last_modified {
            let r = request.headers_mut().append(
                IF_MODIFIED_SINCE,
                HeaderValue::try_from(date.time().format()).expect("HTTP datetime should be valid"),
            );
            assert!(!r, "header does not exist by previous construction");
        }

        let r = request
            .headers_mut()
            .append(CACHE_CONTROL, HeaderValue::from_static("max-age=300"));
        assert!(!r, "header does not exist by previous construction");

        if let Some(etag) = etag.as_deref() {
            let r = request.headers_mut().append(
                IF_NONE_MATCH,
                HeaderValue::try_from(etag).expect("ETag is validated by read_etag"),
            );
            assert!(!r, "header does not exist by previous construction");
        }
    }

    if let FetchMode::Resume(resume) = mode {
        let resume_offset = resume.offset();
        let r = request.headers_mut().append(
            RANGE,
            HeaderValue::try_from(format!("bytes={resume_offset}-")).expect("range value is valid"),
        );
        assert!(!r, "header does not exist by previous construction");

        {
            let if_range = resume.if_range();
            let r = request.headers_mut().append(
                IF_RANGE,
                HeaderValue::try_from(if_range.as_ref()).expect("If-Range value is valid"),
            );
            assert!(!r, "header does not exist by previous construction");
        }
    }

    request
}

/// One upstream exchange of [`serve_new_file_worker`] (its first request, a
/// followed redirect, the refetch after a resume anomaly), with the instant
/// its request was sent. A failure ends the revalidation as failed.
async fn fetch_upstream(
    client: &HttpClient,
    request: Request<Empty<bytes::Bytes>>,
    revalidation: &mut Revalidation,
) -> Result<(UpstreamExchange, PreciseInstant), DownloadFailure> {
    let sent = PreciseInstant::now();
    match request_with_retry(client, request, Traffic::Proxied).await {
        Ok(exchange) => Ok((exchange, sent)),
        Err(error) => {
            revalidation.failed();
            Err(error.into_failure("request upstream response"))
        }
    }
}

/// Runs inline in the connection future, which puts it within roughly 2 KiB
/// of clippy's 16 KiB `large_futures` threshold. Hence the by-reference
/// parameters below: growing this body, or taking a large value by move, will
/// trip the lint at `process_cache_request`. Box the offending inner future
/// rather than the runner.
async fn serve_new_file_worker(
    conn_details: &ConnectionDetails,
    ibarrier: &mut InitBarrier,
    status: Arc<StatusCell>,
    req: &Request<Empty<()>>,
    miss: CacheMiss,
    cache_path: CachePath,
    appstate: &AppState,
) -> Result<(Settled, Response<ProxyCacheBody>), DownloadFailure> {
    // TODO: upstream constant
    const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

    let config = global_config();

    // The stale copy was opened before this request owned the entry: a
    // download that committed in between replaced it. Everything below reads
    // the copy at the path now -- its size for the quota, and its validators,
    // which are looked up by key.
    let miss = reopen_stale(miss, &cache_path)?;
    // A stale copy's size was read when it was opened, so the quota
    // reservation needs no second metadata fetch.
    let (warn_on_override, prev_file_size) = match &miss {
        CacheMiss::StaleVolatile { reason: _, file } => (false, file.metadata().len()),
        CacheMiss::NotFound => (true, 0),
    };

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
    // RFC 3986 §3.2.2: IPv6 addresses must be bracketed in Host headers.
    // The upstream authority, not the canonical mirror: an aliased request
    // dials the host the client named, a remapped one its group's main
    // host. Replaced together with `req_uri` when a redirect is followed,
    // so every later request (a refetch after a resume anomaly) names the
    // host it is sent to.
    let upstream_authority = conn_details.upstream_authority();
    let mut host =
        HeaderValue::from_str(&upstream_authority).expect("connection host should be valid");

    let mut req_uri = upstream_uri(req.uri(), &upstream_authority);

    if let Some(why) = verify_throttle::refusal(conn_details, "Rejecting") {
        return Ok(decline_with_response(ibarrier, why));
    }

    let prefetched_upstream_metadata = match &miss {
        CacheMiss::StaleVolatile {
            reason: _,
            file: cached,
        } => Some(cache_metadata::store().resolve(&conn_details.key(), cached.file(), &cache_path)),
        CacheMiss::NotFound => None,
    };
    let revalidate = prefetched_upstream_metadata.as_deref();

    // Permanent files only; see `partial_file::PartialDownload` for the
    // open-once and keep-on-drop rules this relies on.
    let mut partial = if conn_details.cached_flavor() == CachedFlavor::Permanent
        && matches!(miss, CacheMiss::NotFound)
    {
        partial_file::prepare_partial_resume(ibarrier, partial_file::ResumeLog::Unprefixed).await?
    } else {
        partial_file::PartialDownload::Scratch
    };

    let fwd_request = build_fwd_request(
        Uri::clone(&req_uri),
        Some(&host),
        partial.fetch_mode(conn_details.cached_flavor(), revalidate),
    );
    trace!("Forwarded request: {fwd_request:?}");

    let mut revalidation = Revalidation::new(
        conn_details,
        revalidate.map(|meta| (meta.etag.is_some(), meta.last_modified.is_some())),
    );
    // The timing of the exchange whose answer is used: replaced below with
    // every followed redirect and refetch, like the response.
    let (
        UpstreamExchange {
            response: mut fwd_response,
            timing: mut head_timing,
            framing: mut body_framing,
            ..
        },
        mut upstream_request_sent,
    ) = fetch_upstream(&appstate.https_client, fwd_request, &mut revalidation).await?;

    trace!("Forwarded response: {fwd_response:?}");

    if let Some(moved_uri) =
        followed_redirect_location(&fwd_response, &conn_details.mirror, &conn_details.debname)
    {
        debug!("Requested URI: {}, Moved URI: {moved_uri:?}", req.uri());

        if redirect_permitted(&moved_uri) {
            host = host_header_from_uri(&moved_uri);
            req_uri = Cow::Owned(moved_uri);

            let redirected_request = build_fwd_request(
                Uri::clone(&req_uri),
                Some(&host),
                partial.fetch_mode(conn_details.cached_flavor(), revalidate),
            );

            trace!("Forwarded redirected request: {redirected_request:?}");

            (
                UpstreamExchange {
                    response: fwd_response,
                    timing: head_timing,
                    framing: body_framing,
                    ..
                },
                upstream_request_sent,
            ) = fetch_upstream(
                &appstate.https_client,
                redirected_request,
                &mut revalidation,
            )
            .await?;

            trace!("Forwarded redirected response: {fwd_response:?}");
        }
    }

    // `miss` was only needed by reference for the conditional headers of
    // the requests above; a retry below is an unconditional fresh fetch.
    let cached = match miss {
        CacheMiss::StaleVolatile { reason: _, file } => Some(file),
        CacheMiss::NotFound => None,
    };

    let mut head = UpstreamHead::from_response(&fwd_response, body_framing);

    if cached.is_some() && head.status != StatusCode::NOT_MODIFIED {
        debug!(
            "File {cache_path} did not revalidate (status={})",
            head.status
        );
    }

    let plan = match plan_download(
        &head,
        partial.fetch_mode(conn_details.cached_flavor(), cached),
        config.max_object_size,
    ) {
        Ok(plan) => plan,
        Err(anomaly) => {
            static GATES: ResumeGates = ResumeGates::new();
            GATES.log(
                anomaly,
                format_args!(
                    "Failed to resume {} from mirror {}: {}",
                    conn_details.debname,
                    conn_details.mirror,
                    anomaly.detail(partial.offset())
                ),
            );
            partial.discard_resume().await?;

            if anomaly.needs_refetch() {
                // Deliberately no validators and no Range: the partial file
                // has been discarded.
                let retry_request = build_fwd_request(
                    Uri::clone(&req_uri),
                    Some(&host),
                    FetchMode::Fresh(conn_details.cached_flavor()),
                );

                (
                    UpstreamExchange {
                        response: fwd_response,
                        timing: head_timing,
                        framing: body_framing,
                        ..
                    },
                    upstream_request_sent,
                ) = fetch_upstream(&appstate.https_client, retry_request, &mut revalidation)
                    .await?;
                head = UpstreamHead::from_response(&fwd_response, body_framing);
            }

            // A resume never revalidates: there is no cached copy to serve.
            plan_fresh_download(
                &head,
                conn_details.cached_flavor(),
                None,
                config.max_object_size,
            )
        }
    };
    revalidation.responded(head.status);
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
                    conn_details.debname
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
        DownloadPlan::Passthrough => {
            // Released before the entry is retired: a request arriving in
            // between would find the partial still claimed and download to a
            // scratch file.
            drop(partial);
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
                let Some(slot) = passthrough_limiter::admit(
                    config.max_passthrough_relays,
                    &req_uri,
                    &conn_details.client,
                ) else {
                    return Ok(decline_with_response(ibarrier, Declined::RelayRefused));
                };
                Some(slot)
            };
            let settled = ibarrier.decline(Declined::Passthrough(fwd_response.status()));

            // Routine 4xx for cleanup-synthetic clients go to DEBUG:
            // `cleanup::fetch` deliberately walks `.xz -> .gz -> raw`, and
            // on S3-hosted flat repos every miss surfaces as 403 (not 404).
            if fwd_response.status() == StatusCode::NOT_FOUND || cleanup_probe {
                debug!(
                    "Request for file {} from mirror {} with URI `{req_uri}` failed with status {}",
                    conn_details.debname,
                    conn_details.mirror,
                    fwd_response.status()
                );
            } else {
                warn_once_or_info!(
                    "Request for file {} from mirror {} with URI `{req_uri}` failed with status {}; forwarding the response to the client",
                    conn_details.debname,
                    conn_details.mirror,
                    fwd_response.status()
                );
            }

            // Cleanup probes read only the status; relaying the upstream error
            // body just makes the consumer drop it undrained (a spurious
            // "aborted passthrough" log), and these are not client passthroughs.
            let Some(relay_slot) = relay_slot else {
                return Ok((settled, quick_response(fwd_response.status(), "")));
            };

            return Ok((
                settled,
                passthrough_response(
                    fwd_response,
                    Subject::Passthrough {
                        host: conn_details.mirror.format_authority().to_string(),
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

            reason.record_metrics(Some(&conn_details.mirror));
            log_once::warn_once_or_info_gated(
                GATES.for_reason(reason),
                format_args!(
                    "Upstream response rejected for {} from mirror {}: {}; returning 502",
                    conn_details.debname,
                    conn_details.mirror,
                    reason.detail()
                ),
            );
            // As for a passthrough: the claim goes before the entry.
            drop(partial);
            return Ok(decline_with_response(ibarrier, Declined::Rejected(reason)));
        }
        DownloadPlan::Download {
            total,
            body,
            resume_offset,
        } => {
            if resume_offset > 0
                && let (ContentLength::Exact(total_nz), ContentLength::Exact(remaining_nz)) =
                    (total, body)
            {
                #[expect(clippy::cast_precision_loss, reason = "only for display purpose")]
                let remaining_percent = remaining_nz.get() as f32 / total_nz.get() as f32 * 100.0;
                info!(
                    "Resuming download of {} from mirror {} at {} ({} ({:.1}%) remaining of {} total)",
                    conn_details.debname,
                    conn_details.mirror,
                    HumanFmt::Size(resume_offset),
                    HumanFmt::Size(remaining_nz.get()),
                    remaining_percent,
                    HumanFmt::Size(total_nz.get())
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
            partial.reserved_partial(),
            &conn_details.debname,
        )
        .await
    {
        Ok(reservation) => reservation,
        Err(_err @ QuotaExceeded) => {
            // The claim on the partial goes before the entry.
            drop(partial);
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
        &conn_details.debname,
    );

    let filename = Path::new(&conn_details.debname);
    assert!(
        filename.is_relative(),
        "path construction must not contain absolute components"
    );

    // A resumed `206` keeps the partial's validators it does not repeat
    // (`inherit_resumed`); read them before `into_target` consumes the partial.
    let upstream_metadata = Arc::new(
        UpstreamMetadata::from_upstream(upstream_etag, upstream_last_modified)
            .inherit_resumed(partial.resumed_validators()),
    );
    let (_parts, body) = fwd_response.into_parts();
    // Persist the validators (and the expected total, so a resume can detect
    // an upstream change) early, so they survive an interrupted download.
    // Only a permanent `.partial` is ever resumed; a volatile temp file is
    // removed on failure, so it skips the size.
    let expected_size = match (conn_details.cached_flavor(), total_content_length) {
        (CachedFlavor::Permanent, ContentLength::Exact(total)) => Some(total.get()),
        (CachedFlavor::Volatile, _) | (CachedFlavor::Permanent, ContentLength::Unknown(_)) => None,
    };
    let DownloadTarget {
        writer: outfile,
        reader,
        guard,
    } = partial
        .into_target(
            filename,
            Some(TargetMetadata {
                validators: Arc::clone(&upstream_metadata),
                expected_size,
            }),
        )
        .await?;

    if resume_offset > 0 {
        info!(
            "Resuming and serving file {} from mirror {} for client {} at {}...",
            conn_details.debname,
            conn_details.mirror,
            conn_details.client,
            HumanFmt::Size(resume_offset)
        );
    } else {
        info!(
            "Downloading and serving new file {} from mirror {} for client {}...",
            conn_details.debname, conn_details.mirror, conn_details.client
        );
    }

    let outpath = CachePath::clone(&guard);
    let (settled, dbarrier) = ibarrier.download(
        guard,
        reader,
        total_content_length,
        reservation,
        Arc::clone(&upstream_metadata),
    );

    {
        let cd = conn_details.clone();
        tokio::task::spawn(async move {
            download_file(
                &cd,
                warn_on_override,
                (body, body_content_length),
                (outfile, outpath),
                dbarrier,
                resume_offset,
                (upstream_request_sent, head_timing.head_at),
            )
            .await;
        });
    }

    // The parallel-download hack: hand the client a `Retry-After` nudge and
    // let the spawned `download_file` above finish on its own; the retry
    // late-joins it. `splice/mod.rs` gates on the same `should_nudge`.
    if should_nudge(
        config,
        conn_details.cached_flavor(),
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
        serve_downloading_file(conn_details.clone(), req, status, Role::Originator).await,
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

            serve_cache_miss(conn_details, req, cache_path, CacheMiss::NotFound, appstate).await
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
/// late-joiner attach, before deciding it cannot answer the request itself.
/// The plan carries those results so [`pre_process_client_request`] enters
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
/// passthroughs itself, so only [`Self::JoinDownload`] exists there.
#[cfg_attr(
    not(feature = "sendfile"),
    expect(dead_code, reason = "constructed only by the sendfile backend")
)]
#[derive(Debug)]
pub(crate) enum HandoffPlan {
    /// Dispatch routed through the cache pipeline and sendfile's lookup found
    /// nothing it could serve.  Hit/miss accounting is done; hyper only
    /// fetches (or joins the in-flight fetch).
    #[cfg(not(feature = "splice"))]
    CacheMiss {
        conn_details: ConnectionDetails,
        cache_path: CachePath,
        miss: CacheMiss,
    },
    /// Dispatch routed through the cache pipeline and sendfile attached to a
    /// download already in flight, but cannot frame the response itself
    /// (upstream sent no `Content-Length`).  Late-joiner and miss accounting
    /// are done; hyper streams the in-flight download.
    JoinDownload {
        conn_details: ConnectionDetails,
        status: Arc<StatusCell>,
    },
    /// Dispatch declined to cache; `record_uncacheable` already ran inside
    /// the dispatcher.  Hyper forwards the request uncached.
    #[cfg(not(feature = "splice"))]
    Passthrough(PassthroughRequest),
}

#[inline]
async fn pre_process_client_request_wrapper(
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
    let mut response = pre_process_client_request(client, req, appstate, handoff, upgrades).await;
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    metrics::record_client_status(response.status());
    Ok(response)
}

/// The response to a shared pre-flight or dispatch rejection, ending the
/// connection as [`RejectReason::closes_connection`] says, as in the
/// sendfile backend.
#[must_use]
fn reject_response(reason: RejectReason) -> Response<ProxyCacheBody> {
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
    let (parts, _body) = req.into_parts();
    Request::from_parts(parts, Empty::new())
}

/// Entry point for every request hyper serves.  With a [`HandoffPlan`] the
/// request was already pre-flighted and dispatched by the sendfile backend
/// (which also bumped `REQUESTS_TOTAL` for it); without one this is the
/// proxy entry and everything runs here.
#[must_use]
async fn pre_process_client_request(
    client: ClientInfo,
    req: Request<Incoming>,
    appstate: AppState,
    handoff: Option<HandoffPlan>,
    upgrades: Arc<Upgrades>,
) -> Response<ProxyCacheBody> {
    trace!("Incoming request: {req:?}");

    let handoff_passthrough: Option<PassthroughRequest> = match handoff {
        #[cfg(not(feature = "splice"))]
        Some(HandoffPlan::CacheMiss {
            conn_details,
            cache_path,
            miss,
        }) => {
            let req = strip_request_body(client, req);
            return serve_cache_miss(conn_details, req, cache_path, miss, appstate).await;
        }
        Some(HandoffPlan::JoinDownload {
            conn_details,
            status,
        }) => {
            let req = strip_request_body(client, req);
            debug!(
                "Serving file {} already in download from mirror {} for client {}...",
                conn_details.debname, conn_details.mirror, conn_details.client
            );
            return serve_downloading_file(conn_details, &req, status, Role::LateJoiner).await;
        }
        #[cfg(not(feature = "splice"))]
        Some(HandoffPlan::Passthrough(passthrough)) => Some(passthrough),
        None => None,
    };

    let (req, passthrough) = if let Some(passthrough) = handoff_passthrough {
        (strip_request_body(client, req), passthrough)
    } else {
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

        let (requested_host, requested_port) = match preflight_target(
            req.uri(),
            || req.headers().get(HOST).map(HeaderValue::as_bytes),
            &client,
            &acls,
        ) {
            Ok(RequestTarget::Proxy { host, port }) => (host, port),
            Ok(RequestTarget::WebUi) => {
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

        let req = strip_request_body(client, req);

        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or_else(|| req.uri().path(), PathAndQuery::as_str);
        match dispatch_request(path_and_query, requested_host, requested_port, &client) {
            DispatchOutcome::Cache(conn_details) => {
                return process_cache_request(conn_details, req, appstate).await;
            }
            DispatchOutcome::Reject(reason) => return reject_response(reason),
            DispatchOutcome::Passthrough(passthrough) => (req, passthrough),
        }
    };

    let PassthroughRequest {
        reason: passthrough_reason,
        upstream_host,
        canonical_host,
        requested_port,
        request_received_at: passthrough_request_received_at,
    } = passthrough;

    assert_eq!(req.method(), Method::GET, "Filtered at function start");

    //
    // Simple proxy (without any caching)
    //

    let Some(relay_slot) =
        passthrough_limiter::admit(global_config().max_passthrough_relays, req.uri(), &client)
    else {
        return quick_response(
            StatusCode::SERVICE_UNAVAILABLE,
            passthrough_limiter::REFUSAL_BODY,
        );
    };

    warn_once_or_info!(
        "Proxying (without caching) request {} for client {client} ({})",
        req.uri(),
        passthrough_reason.label()
    );

    // Built from scratch like the cache fetch (and the splice passthrough):
    // no client header is forwarded. Client credentials
    // (`Proxy-Authorization`), hop-by-hop fields and a `Content-Length` for
    // the body `strip_request_body` dropped must never reach the shared
    // upstream pool. The upstream `Host` is the request-target authority,
    // never the client's own header, and the client's own `Accept-Encoding`
    // stays behind too: a coding the upstream picked for it could be one it
    // cannot decode. The redirect follow below reuses these headers.
    let (mut parts, _body) = req.into_parts();
    let upstream_authority = upstream_host.format_authority(requested_port);
    if let Cow::Owned(uri) = upstream_uri(&parts.uri, &upstream_authority) {
        parts.uri = uri;
    }
    let host = parts
        .uri
        .authority()
        .map(|_| host_header_from_uri(&parts.uri));
    let fwd_request = build_fwd_request(
        parts.uri,
        host.as_ref(),
        FetchMode::Fresh(CachedFlavor::Permanent),
    );

    trace!("Forwarded request: {fwd_request:?}");

    let mut fwd_request_sent = PreciseInstant::now();
    // The returned parts serve the origin extraction and the rare
    // redirect-follow below. A passthrough records no time to first byte
    // (`mirror_perf`).
    let UpstreamExchange {
        response: mut fwd_response,
        request_parts: mut parts,
        ..
    } = match request_with_retry(&appstate.https_client, fwd_request, Traffic::Proxied).await {
        Ok(exchange) => exchange,
        Err(err) => return upstream_error_response(err),
    };
    let request_path = parts.uri.path().to_owned();

    trace!("Forwarded response: {fwd_response:?}");

    // Only a 2xx proves the index exists; `from_path` mints nothing the
    // cache itself would refuse. The row names the alias' main host, like a
    // cached request's.
    if fwd_response.status().is_success()
        && let Some(origin) =
            Origin::from_path(parts.uri.path(), canonical_host, requested_port, &client)
    {
        debug!("Extracted origin: {origin:?}");

        // TODO: cache some of them?
        let cmd = DatabaseCommand::Origin(origin, OriginSighting::Upstream);
        send_db_command(cmd).await;
    }

    if let Some(moved_uri) =
        followed_redirect_location(&fwd_response, &upstream_authority, parts.uri.path())
    {
        debug!("Requested URI: {}, Moved URI: {moved_uri}", parts.uri);

        if redirect_permitted(&moved_uri) {
            // Update the Host header so it matches the redirect target,
            // otherwise the header from the original request would be
            // sent to a different mirror.
            let redirected_host = host_header_from_uri(&moved_uri);
            parts.headers.insert(HOST, redirected_host);
            parts.uri = moved_uri;
            let redirected_request = Request::from_parts(parts, Empty::new());

            trace!("Redirected request: {redirected_request:?}");

            fwd_request_sent = PreciseInstant::now();
            fwd_response = match request_with_retry(
                &appstate.https_client,
                redirected_request,
                Traffic::Proxied,
            )
            .await
            {
                Ok(UpstreamExchange { response, .. }) => response,
                Err(err) => return upstream_error_response(err),
            };

            trace!("Redirected response: {fwd_response:?}");
        }
    }

    passthrough_response(
        fwd_response,
        Subject::Passthrough {
            host: upstream_authority.into_owned(),
            path: request_path,
            client,
            request_received_at: passthrough_request_received_at,
            request_sent: fwd_request_sent,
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

/// Build a `Host` header value matching the authority of the absolute `uri`,
/// in its canonical spelling (`scheme_cache::canonical_upstream_authority`),
/// the one `request_with_retry` dials and the splice backend sends.
///
/// IPv6 hosts are kept bracketed per RFC 3986 §3.2.2, and any explicit
/// port but an `http` URI's `:80` is appended.
fn host_header_from_uri(uri: &Uri) -> HeaderValue {
    let auth = uri
        .authority()
        .expect("an upstream URI names its authority");
    let canonical = canonical_upstream_authority(uri);
    let auth = canonical.as_ref().unwrap_or(auth);
    let host = auth.host();
    let value = match uri_authority::port(auth).expect("validated upstream authority") {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    HeaderValue::try_from(value).expect("host value is valid")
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
/// `handoff` is `Some` when the sendfile backend hands over a connection
/// whose first request it already parsed and dispatched: the plan applies to
/// the first request hyper's service sees and to nothing after it (later
/// keep-alive requests on the connection run the full pipeline here).
pub(crate) async fn handle_hyper_connection<T>(
    stream: T,
    client: ClientInfo,
    appstate: AppState,
    handoff: Option<HandoffPlan>,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // The plan pairs with the first service invocation only (see
    // `HandoffPlan`): a request hyper cannot parse ends the connection with
    // hyper's own 400 rather than skipping to the next one, and `take()`
    // makes every later invocation run the full pipeline.
    let handoff = parking_lot::Mutex::new(handoff);

    serve_client_connection(stream, client, global_config(), move |req, upgrades| {
        pre_process_client_request_wrapper(
            client,
            req,
            appstate.clone(),
            handoff.lock().take(),
            upgrades,
        )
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
                let response =
                    pre_process_client_request_wrapper(client, req, appstate, plan, upgrades).await;
                if let Ok(response) = &response {
                    // Ignored when already set: the gated stream admits one
                    // request, so there is no second invocation to record.
                    if keep_alive.set(response_keeps_alive(response)).is_err() {}
                }
                response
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
/// (`passthrough_response`). hyper frames an HTTP/1.0 response of unknown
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
        cache_layout::CachedFlavor, upstream_head::FetchMode, xattr_helpers::XattrValue as _,
    };

    /// Runtime shutdown cancels the spawned HTTPS-upgrade probe: that fails
    /// the request instead of panicking (a release build aborts on a panic).
    #[test]
    fn an_upgrade_probe_cancelled_by_shutdown_fails_the_request() {
        use futures_util::FutureExt as _;

        use super::{
            DownloadFailure, Empty, HttpClient, HttpConnector, Request, Traffic,
            TransportConnector, request_with_retry,
        };

        crate::test_support::install_runtime_details();
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        #[cfg(feature = "tls_rustls")]
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(
                rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
            )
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
        let client: HttpClient =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(TransportConnector::new(
                    hyper_timeout::TimeoutConnector::new(https),
                ));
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
        assert!(matches!(
            failure.into_failure("request upstream"),
            DownloadFailure::Cancelled
        ));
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
            let (active, barrier) = download_barrier(
                &connection_details("writer.deb"),
                guard,
                &quota,
                Some(reserved),
            )
            .await;
            let reserved = quota.current_size();
            let mut writer = DownloadWriter::new(file, &barrier, &path, 8192);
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
        let fresh = super::build_fwd_request(
            uri.clone(),
            Some(&host),
            FetchMode::Fresh(CachedFlavor::Permanent),
        );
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
        let conditional =
            super::build_fwd_request(uri.clone(), Some(&host), FetchMode::Revalidate(&metadata));
        assert_eq!(conditional.headers()[IF_MODIFIED_SINCE], date);
        assert_eq!(conditional.headers()[IF_NONE_MATCH], "\"v1\"");
        assert_eq!(conditional.headers()[CACHE_CONTROL], "max-age=300");
        assert!(!conditional.headers().contains_key(RANGE));

        let tag = crate::http_etag::ETag::parse("\"v1\"")
            .unwrap()
            .into_strong()
            .unwrap();
        let resumed = super::build_fwd_request(
            uri,
            Some(&host),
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
        let failure = RequestFailure::invalid_uri(error, uri, 1).into_failure("request upstream");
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
        use super::{CacheMiss, reopen_stale};
        use crate::cache_layout::MissReason;
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("InRelease");
        let stale = |path: &std::path::Path| CacheMiss::StaleVolatile {
            reason: MissReason::Expired,
            file: Box::new(
                super::CacheFile::open_read_inline(path)
                    .unwrap()
                    .into_regular(path)
                    .map_err(|super::CacheAccessFailure(_)| ())
                    .unwrap(),
            ),
        };
        std::fs::write(&path, b"old").unwrap();
        let miss = stale(&path);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"newer").unwrap();
        let current = std::fs::metadata(&path).unwrap().ino();
        let reopened = reopen_stale(miss, &path).unwrap();
        assert!(
            matches!(&reopened, CacheMiss::StaleVolatile { reason: _, file }
                if file.metadata().ino() == current && file.metadata().len() == 5),
            "the copy at the path, not the one opened earlier"
        );

        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            reopen_stale(reopened, &path),
            Ok(CacheMiss::NotFound)
        ));
        assert!(matches!(
            reopen_stale(CacheMiss::NotFound, &path),
            Ok(CacheMiss::NotFound)
        ));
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
