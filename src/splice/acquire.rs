//! Acquiring an upstream exchange for a cache-miss download:
//! [`standard_upstream_connect`] owns the retry/backoff envelope over pool
//! checkout + connect + send + read-headers, [`follow_redirect`] and
//! [`discard_partial_and_retry`] replace the exchange on a redirect or a
//! non-resumable partial. The result is an [`UpstreamExchange`] (connection,
//! parsed head, header buffer and body-prefix boundary).

use std::{num::NonZero, time::Duration};

use bytes::BytesMut;
use tracing::debug;

use crate::cache_layout::ConnectionDetails;
use crate::config::WireHost;
use crate::error::ErrorReport;
use crate::log_value::WithoutUserinfo;
use crate::mirror_perf::HeadTiming;
use crate::partial_file;
use crate::precise_instant::PreciseInstant;
use crate::scheme_cache::SchemeDecision;
use crate::upstream_head::{BodyFraming, RejectGates, ResponseRejection};
use crate::upstream_retry::RetryStop;
use crate::uri_authority;
use crate::{
    Scheme, global_config, log_once, metrics,
    permitted_host_cache::{HostReject, permitted_host, permitted_port},
    scheme_cache, upstream_retry, warn_once_or_info,
};

use super::http::{
    HeadError, MAX_ERROR_BODY_DRAIN, RequestConditions, UpstreamRequest, UpstreamResponse,
    send_and_read_headers,
};
use super::upstream::{
    ConnLabel, PoolCheckout, ResponseBody, Transience, UpstreamConn, UpstreamEndpoint,
    connect_upstream, endpoint_port, pool_checkout,
};
use crate::transfer_error::{DownloadFailure, UpstreamError};

/// One upstream request/response in flight: the pool-guarded connection the
/// response arrived on, its parsed head, and the bytes read alongside it
/// (`header_buf[header_end..]` is the body prefix).
pub(super) struct UpstreamExchange {
    pub(super) conn: ResponseBody,
    pub(super) response: UpstreamResponse,
    pub(super) header_buf: BytesMut,
    pub(super) header_end: usize,
    pub(super) reused: bool,
    /// When the attempt that produced this exchange started: the request
    /// write on a pooled connection, the connect of a fresh one. With the
    /// head's `head_at`, the time to first byte (`mirror_perf`).
    pub(super) attempt_started: PreciseInstant,
}

impl UpstreamExchange {
    /// Dropping the exchange before body completion closes the connection.
    fn new(
        conn: UpstreamConn,
        endpoint: UpstreamEndpoint<'_>,
        port: u16,
        (response, header_buf, header_end): (UpstreamResponse, BytesMut, usize),
        (reused, attempt_started): (bool, PreciseInstant),
    ) -> Self {
        let poolable = !response.connection_close;
        Self {
            conn: ResponseBody::new(conn, endpoint.host.clone(), port, poolable),
            response,
            header_buf,
            header_end,
            reused,
            attempt_started,
        }
    }

    #[must_use]
    pub(super) const fn head_timing(&self) -> HeadTiming {
        HeadTiming {
            attempt_started: self.attempt_started,
            head_at: self.response.head_at,
        }
    }

    /// Consume an abandoned response, returning its connection to the pool
    /// only if its body can be drained within a small byte and total-time
    /// budget.
    ///
    /// Close-delimited and explicitly closing responses are dropped at once,
    /// and so is a 1xx head, whose final response is still to come.
    /// Timeout/error cancellation drops the response owner, so a partial drain
    /// can never make the connection reusable.
    pub(super) async fn dispose(self, log_prefix: &str) {
        const MAX_DRAIN_TIME: Duration = Duration::from_millis(250);

        let Self {
            conn,
            response,
            header_buf,
            header_end,
            reused: _,
            attempt_started: _,
        } = self;
        if !conn.permits_reuse()
            || response.framing == BodyFraming::CloseDelimited
            || response.status_code.is_informational()
        {
            return;
        }

        let result = tokio::time::timeout(
            MAX_DRAIN_TIME,
            response
                .framing
                .read_to_vec(conn, &header_buf[header_end..], MAX_ERROR_BODY_DRAIN),
        )
        .await;
        match result {
            Ok(Ok(_body)) => {}
            // Not drainable: the connection is simply not pooled. The
            // response was abandoned and the request did not fail, so nothing
            // counts and the mirror is not blamed.
            Ok(Err(err)) => {
                debug!(
                    "{log_prefix} not reusing the upstream connection after a {} response, its body could not be drained within {} bytes:  {}",
                    response.status_code,
                    MAX_ERROR_BODY_DRAIN,
                    ErrorReport(&err)
                );
            }
            Err(_timeout @ tokio::time::error::Elapsed { .. }) => {
                debug!(
                    "{log_prefix} not reusing the upstream connection after a {} response, its body exceeded the {} ms drain budget",
                    response.status_code,
                    MAX_DRAIN_TIME.as_millis()
                );
            }
        }
        // The body reader returns only a fully consumed, reusable connection.
    }

    /// Log suffix naming this exchange's connection flavour.
    #[must_use]
    pub(super) fn label(&self) -> ConnLabel {
        let Self {
            conn,
            response: _,
            header_buf: _,
            header_end: _,
            reused,
            attempt_started: _,
        } = self;
        ConnLabel {
            tls: conn.is_tls(),
            reused: *reused,
        }
    }
}

/// Standard upstream connect→request→read-headers→parse pipeline.
/// Tries a pooled connection first; falls back to a fresh connection on failure.
///
/// Times out after the configured HTTP timeout.
pub(super) async fn standard_upstream_connect(
    endpoint: UpstreamEndpoint<'_>,
    request: UpstreamRequest<'_>,
    scheme_override: Option<Scheme>,
) -> Result<UpstreamExchange, UpstreamError> {
    let UpstreamRequest {
        authority: host_authority,
        path: upstream_path,
        conditions: _,
    } = request;
    // A forced scheme (an `https://` redirect target, a refetch keeping its
    // discarded connection's scheme) carries no decision, and so does none of
    // the scheme-cache / upgrade-metric bookkeeping below.
    let (resolved_scheme, decision) = if let Some(scheme) = scheme_override {
        (Some(scheme), None)
    } else {
        let decision = scheme_cache::resolve(endpoint.into(), global_config());
        // `None` = Auto upgrade, i.e. try HTTPS then fall back to HTTP.
        (decision.fixed_scheme(), Some(decision))
    };

    // In Auto mode without a cached scheme there is no pool key to look up
    // by; `POOL_MISS_NO_SCHEME` keeps `POOL_NEW == sum(POOL_MISS_*)`.
    if let Some(scheme) = resolved_scheme {
        let is_tls = matches!(scheme, Scheme::Https);
        let port = endpoint_port(endpoint, is_tls);
        match pool_checkout(endpoint.host, port, is_tls) {
            PoolCheckout::Live(mut pooled) => {
                let attempt_started = PreciseInstant::now();
                match send_and_read_headers(&mut pooled, request).await {
                    Ok(head) => {
                        metrics::POOL_REUSED.increment();
                        return Ok(UpstreamExchange::new(
                            pooled,
                            endpoint,
                            port,
                            head,
                            (true, attempt_started),
                        ));
                    }
                    Err(HeadError::Transport(err)) => {
                        // The pooled socket's fault (the peer hung up between
                        // the liveness probe and the head, a NAT dropped the
                        // idle flow, the TLS session failed): worth one fresh
                        // connection.
                        metrics::POOL_MISS_FAILED.increment();
                        debug!(
                            "splice proxy: pooled connection to {host_authority} failed, \
                             opening fresh:  {}",
                            ErrorReport(&err)
                        );
                    }
                    Err(HeadError::Protocol(reason)) => {
                        // Broken bytes on a *reused* connection may be the
                        // previous exchange's: stray body bytes past a
                        // 304/204 or a chunked terminator that arrived after
                        // the liveness probe looked. A fresh connection tells
                        // a broken answer from a poisoned socket; one that
                        // fails the same way ends the request there.
                        metrics::POOL_MISS_FAILED.increment();
                        debug!(
                            "splice proxy: pooled connection to {host_authority} answered \
                             unparsably, opening fresh:  {reason}"
                        );
                    }
                }
            }
            PoolCheckout::Dead => {
                metrics::POOL_MISS_DEAD.increment();
                debug!("splice proxy: pooled connection to {host_authority} is dead, discarding");
            }
            PoolCheckout::Empty => {
                metrics::POOL_MISS_EMPTY.increment();
            }
        }
    } else {
        metrics::POOL_MISS_NO_SCHEME.increment();
    }

    debug!("splice proxy: no pooled connection to {host_authority}, opening fresh...");

    metrics::POOL_NEW.increment();

    // The timing of the HTTPS-upgrade accounting and its deliberate
    // divergences from hyper are documented on the counters in metrics.rs.
    if decision.is_some_and(SchemeDecision::is_upgrade_attempt) {
        metrics::HTTPS_UPGRADE_ATTEMPTED.increment();
    }

    let mut backoff = upstream_retry::Backoff::new(
        global_config().upstream_retry_budget,
        coarsetime::Instant::now(),
    );
    // Restarted with every connect attempt: the one that connects is the
    // attempt the exchange's time to first byte counts from.
    let mut attempt_started;
    let mut up = loop {
        // A concurrent probe can supersede cached HTTP while we try a
        // pooled connection or wait in backoff. Leave forced schemes alone.
        let scheme = if decision == Some(SchemeDecision::CachedHttp)
            && scheme_cache::https_verified_before(endpoint.into())
        {
            Some(Scheme::Https)
        } else {
            resolved_scheme
        };
        attempt_started = PreciseInstant::now();
        let (failed_scheme, err) = match connect_upstream(endpoint, scheme).await {
            Ok(conn) => break conn,
            Err(err) => err,
        };
        let attempt = backoff.attempt();
        // A permanent failure repeats identically on every retry, so it skips
        // the budget.
        let permanent = err.transience != Transience::Transient;
        let next = if permanent {
            Err(RetryStop::Permanent)
        } else {
            backoff.next_retry(coarsetime::Instant::now())
        };
        let delay = match next {
            Ok(delay) => delay,
            Err(limit) => {
                if let Some(decision) = decision {
                    if err.transience == Transience::CertificateRejected {
                        // Terminal because the policy chose HTTPS; the remembered
                        // scheme stays, as it is what keeps the next request from
                        // falling back (mirroring the hyper backend).
                        warn_once_or_info!(
                            "splice proxy: HTTPS certificate of endpoint {} failed verification; not falling back to plain HTTP since {} (list its host in `http_only_mirrors` to fetch it over plain HTTP, or fix the mirror's certificate)",
                            endpoint.format_authority(),
                            scheme_cache::no_fallback_reason(global_config().https_upgrade_mode)
                        );
                    } else if decision == SchemeDecision::CachedHttp
                        && scheme_cache::forget_http(endpoint.into())
                    {
                        warn_once_or_info!(
                            "splice proxy: evicted cached HTTP fallback for endpoint {} after connect failure. The next request will probe HTTPS",
                            endpoint.format_authority()
                        );
                    }
                    if decision.is_upgrade_attempt() {
                        metrics::HTTPS_UPGRADE_FAILED.increment();
                    }
                }
                // Not logged here: the attempt count and the reason that ended
                // the loop ride on the error, and whoever concludes it logs it
                // once-gated.
                return Err(
                    UpstreamError::connect("connect upstream", err.err, attempt, limit)
                        .with_target(format!("{failed_scheme}://{host_authority}{upstream_path}")),
                );
            }
        };
        debug!(
            "splice proxy: failed to connect to {host_authority} after {attempt} connection attempts, will retry in {} ms:  {}",
            delay.as_millis(),
            ErrorReport(&err.err)
        );
        tokio::time::sleep(delay).await;
    };
    let scheme = up.scheme();
    // Only an upgrade attempt learns a scheme: a configured or remembered
    // one has nothing to teach, and in a full cache its entry would take
    // a learned fallback's slot.
    if decision.is_some_and(SchemeDecision::is_upgrade_attempt) {
        if scheme_cache::record_success(endpoint.into(), scheme) {
            debug!(
                "splice proxy: cached {scheme} scheme for {}",
                endpoint.format_authority()
            );
        }
        match scheme {
            Scheme::Https => metrics::HTTPS_UPGRADE_SUCCEEDED.increment(),
            Scheme::Http => metrics::HTTPS_UPGRADE_REVERTED.increment(),
        }
    }

    let head = send_and_read_headers(&mut up, request)
        .await
        .map_err(|err| {
            err.into_upstream()
                .with_target(format!("{scheme}://{host_authority}{upstream_path}"))
        })?;

    let port = endpoint_port(endpoint, up.is_tls());
    Ok(UpstreamExchange::new(
        up,
        endpoint,
        port,
        head,
        (false, attempt_started),
    ))
}

/// Request `upstream_path` and follow one permitted redirect, as the client
/// download path does: a mirror that redirects its indexes would otherwise
/// fail every fetch and never be reconciled against them.
#[cfg(any(test, not(feature = "hyper")))]
pub(super) async fn request_index(
    conn_details: &ConnectionDetails,
    upstream_path: &str,
) -> Result<UpstreamExchange, UpstreamError> {
    let mirror = &conn_details.mirror;
    let request = UpstreamRequest::plain(mirror.format_authority(), upstream_path);
    let exchange = standard_upstream_connect(mirror.into(), request, None).await?;
    if !exchange.response.is_redirect() {
        return Ok(exchange);
    }
    let (exchange, _target) = Box::pin(follow_redirect(
        exchange,
        conn_details,
        upstream_path,
        request.conditions,
    ))
    .await?;
    Ok(exchange)
}

/// Where a followed redirect landed: the endpoint the retry/resume logic must
/// keep talking to, its `Host` authority and the redirected path.
pub(super) struct RedirectTarget {
    /// Used only for upstream dispatch/formatting; never persisted.
    host: WireHost,
    port: Option<NonZero<u16>>,
    pub(super) authority: String,
    pub(super) path: String,
}

impl RedirectTarget {
    pub(super) fn endpoint(&self) -> UpstreamEndpoint<'_> {
        UpstreamEndpoint {
            host: &self.host,
            port: self.port,
        }
    }
}

/// The origin-form target sent to the next mirror and reused for a retry.
/// An absolute URI may have a query but no path. In that case the request
/// still needs the leading slash (RFC 9112 section 3.2.1).
fn redirect_path(uri: &http::Uri) -> String {
    let target = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    if target.starts_with('?') {
        format!("/{target}")
    } else {
        target.to_owned()
    }
}

/// Follow a 3xx redirect if the Location target is valid and allowed.
///
/// Returns the replacement exchange and the [`RedirectTarget`] it landed
/// on. If the redirect is not followable (invalid URI, disallowed host),
/// logs and returns the original exchange with `None` so a client gets the 3xx
/// and cleanup treats it as an unsuccessful fetch.
///
/// `original_path` is the target of the request that drew the redirect;
/// the target is fetched with the same `conditions`.
pub(super) async fn follow_redirect(
    exchange: UpstreamExchange,
    conn_details: &ConnectionDetails,
    original_path: &str,
    conditions: RequestConditions<'_>,
) -> Result<(UpstreamExchange, Option<RedirectTarget>), UpstreamError> {
    let cleanup = conn_details.client.is_cleanup_synthetic();
    let prefix = if cleanup {
        "splice cleanup:"
    } else {
        "splice proxy:"
    };
    let status = exchange.response.status_code;
    let Some(location) = exchange.response.location.as_deref() else {
        warn_once_or_info!(
            "{prefix} upstream {} answered {status} for {} without a Location header; not following the redirect",
            conn_details.mirror,
            conn_details.cache_name
        );
        return Ok((exchange, None));
    };
    let Some(moved_uri) = location
        .parse::<http::Uri>()
        .ok()
        .and_then(uri_authority::without_userinfo)
    else {
        debug!(
            "{prefix} {status} with unusable Location `{}`, not following",
            WithoutUserinfo(location.escape_debug())
        );
        return Ok((exchange, None));
    };
    if moved_uri.scheme().is_none() {
        // A relative Location (`/pool/...`) is legal per RFC 9110 and common
        // on redirectors, but this backend only follows absolute targets, so
        // the resource is forwarded uncached on every request. Checked before
        // the scheme branch, which would report it as a non-HTTP scheme.
        warn_once_or_info!(
            "{prefix} upstream {} sent {status} for {} with relative Location `{}`; not following the redirect and not caching the response",
            conn_details.mirror,
            conn_details.cache_name,
            moved_uri.path().escape_debug()
        );
        return Ok((exchange, None));
    }
    let Some(redirect_scheme) = moved_uri.scheme().and_then(Scheme::from_uri_scheme) else {
        debug!(
            "{prefix} {status} redirect to non-HTTP scheme `{}`, not following",
            moved_uri.scheme_str().unwrap_or_default()
        );
        return Ok((exchange, None));
    };
    let Some(moved_authority) = moved_uri.authority() else {
        debug_assert!(false, "a URI with a scheme has an authority");
        warn_once_or_info!(
            "{prefix} upstream {} sent {status} for {} with a redirect target without a host; not following the redirect and not caching the response",
            conn_details.mirror,
            conn_details.cache_name
        );
        return Ok((exchange, None));
    };
    let moved_port = match uri_authority::port(moved_authority) {
        Ok(port) => port,
        Err(err) => {
            warn_once_or_info!(
                "{prefix} upstream {} sent an invalid redirect port ({err}) on {status} for {}; not following the redirect",
                conn_details.mirror,
                conn_details.cache_name
            );
            return Ok((exchange, None));
        }
    };
    let moved_host = moved_authority.host();
    let moved_domain = match permitted_host(moved_host) {
        Ok(host) => host,
        Err(HostReject::Forbidden) => {
            debug!(
                "{prefix} {status} redirect host `{moved_host}` not in allowed_mirrors, not following"
            );
            return Ok((exchange, None));
        }
        Err(HostReject::Unsupported(err)) => {
            // Upstream-controlled and per request, like its sibling branches.
            warn_once_or_info!(
                "{prefix} upstream {} sent {status} for {} with an invalid redirect host `{}` ({err}); not following the redirect and not caching the response",
                conn_details.mirror,
                conn_details.cache_name,
                moved_host.escape_debug()
            );
            return Ok((exchange, None));
        }
    };

    if !permitted_port(moved_port, redirect_scheme == Scheme::Https) {
        debug!(
            "{prefix} {status} redirect target `{moved_uri}` names a port outside allowed_mirror_ports, not following"
        );
        return Ok((exchange, None));
    }

    // Reject self-redirects: following one would repeat the same request (and
    // potentially loop on a misconfigured mirror).
    let moved_path = redirect_path(&moved_uri);
    let moved_port_effective = endpoint_port(
        UpstreamEndpoint {
            host: &moved_domain,
            port: moved_port,
        },
        redirect_scheme == Scheme::Https,
    );
    // The endpoint that answered, not the request's mirror: on the
    // `discard_partial_and_retry` refetch this response came from an earlier
    // redirect's target.
    let dial_endpoint = exchange.conn.endpoint();
    let original_port_effective = endpoint_port(dial_endpoint, exchange.conn.is_tls());
    if redirect_scheme == exchange.conn.scheme()
        && moved_domain == *dial_endpoint.host
        && moved_port_effective == original_port_effective
        && moved_path == original_path
    {
        debug!(
            "{prefix} {status} redirect target `{moved_uri}` matches original request, not following"
        );
        return Ok((exchange, None));
    }

    debug!(
        "{prefix} following {status} redirect from {} to {moved_uri}",
        conn_details.mirror
    );

    // Give the connection back before dialling the target: a redirect that
    // stays on this host (a path rewrite, a `by-hash` bounce) then reuses it.
    exchange.dispose(prefix).await;

    let redirect_port = uri_authority::normalize_http_port(moved_port, moved_uri.scheme());
    let endpoint = UpstreamEndpoint {
        host: &moved_domain,
        port: redirect_port,
    };
    let redirect_authority = endpoint.format_authority().into_owned();

    // An `https://` target is fetched over TLS whatever the policy says. An
    // `http://` one is decided like any upstream (scheme cache,
    // `http_only_mirrors`, `https_upgrade_mode`), as hyper's
    // `request_with_retry` does: forcing plaintext would let a redirect
    // downgrade a mirror the operator requires TLS for.
    let redirect_override = match redirect_scheme {
        Scheme::Https => Some(Scheme::Https),
        Scheme::Http => None,
    };
    let exchange = standard_upstream_connect(
        endpoint,
        UpstreamRequest {
            authority: &redirect_authority,
            path: &moved_path,
            conditions,
        },
        redirect_override,
    )
    .await
    .map_err(|err| {
        debug!(
            "{prefix} failed to connect after a {status} redirect from {} to `{moved_uri}`",
            conn_details.mirror
        );
        // Cleanup reports this failure with its own index URI. An upstream
        // redirect may carry a signed query in its request target.
        if cleanup {
            err.with_target(redirect_authority.clone())
        } else {
            err
        }
    })?;

    Ok((
        exchange,
        Some(RedirectTarget {
            authority: redirect_authority,
            path: moved_path,
            host: moved_domain,
            port: redirect_port,
        }),
    ))
}

/// Log the planner's refusal of an upstream response.
pub(super) fn warn_upstream_reject(reason: ResponseRejection, conn_details: &ConnectionDetails) {
    /// One gate per reason: a mirror tripping `max_object_size` must not
    /// mute the first genuine protocol violation.
    static GATES: RejectGates = RejectGates::new();

    log_once::warn_once_or_info_gated(
        GATES.for_reason(reason),
        format_args!(
            "splice proxy: upstream response rejected for {} from mirror {}: {}; returning 502",
            conn_details.cache_name,
            conn_details.mirror,
            reason.detail()
        ),
    );
}

/// Discard a stale partial download file and retry the upstream request from
/// scratch (the 416 and invalid-Content-Range recovery).
pub(super) async fn discard_partial_and_retry(
    partial: &mut partial_file::PartialDownload,
    endpoint: UpstreamEndpoint<'_>,
    host_authority: &str,
    upstream_path: &str,
    exchange: UpstreamExchange,
    conn_details: &ConnectionDetails,
) -> Result<UpstreamExchange, DownloadFailure> {
    // Try a bounded drain before refetching. Preserve the scheme used by
    // the discarded connection -- after a redirect to an `https://` target
    // it was fixed by the `Location` URL and never cached for the target
    // host, so re-deciding it (an HTTP decision for an `http_only_mirrors`
    // target) would look the pooled connection up under the wrong key.
    let scheme = exchange.conn.scheme();
    exchange.dispose("splice proxy:").await;
    partial.discard_resume().await?;
    let mut exchange = standard_upstream_connect(
        endpoint,
        UpstreamRequest::plain(host_authority, upstream_path),
        Some(scheme),
    )
    .await?;
    // The caller's redirect handling already ran on the discarded response,
    // so follow one redirect here if the refetch also lands on a 3xx.
    if exchange.response.is_redirect() {
        (exchange, _) = Box::pin(follow_redirect(
            exchange,
            conn_details,
            upstream_path,
            RequestConditions::Fresh(crate::cache_layout::CachedFlavor::Permanent),
        ))
        .await?;
    }
    Ok(exchange)
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;

    use crate::test_support::{connected_tcp_pair, install_runtime_details};

    use super::*;

    #[tokio::test]
    async fn cached_http_retry_uses_https_after_concurrent_verification() {
        install_runtime_details();
        #[cfg(feature = "tls_rustls")]
        crate::init_splice_tls_client_config(crate::test_support::probe_tls_config());
        #[cfg(feature = "tls_hyper")]
        crate::init_splice_native_tls_connector(crate::build_native_tls_connector().unwrap());

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let host = WireHost::new("127.0.0.1").unwrap();
        let endpoint = UpstreamEndpoint {
            host: &host,
            port: NonZero::new(socket.local_addr().unwrap().port()),
        };
        assert!(scheme_cache::record_success(endpoint.into(), Scheme::Http));
        let authority = endpoint.format_authority();
        let request = UpstreamRequest::plain(&authority, "/");
        crate::test_support::assert_https_retry(
            socket,
            endpoint.into(),
            1,
            standard_upstream_connect(endpoint, request, None),
        )
        .await;
        assert_eq!(metrics::HTTPS_UPGRADE_ATTEMPTED.get(), 0);
    }

    #[test]
    fn redirect_target_has_a_path_and_preserves_the_query() {
        for (location, expected) in [
            ("http://mirror", "/"),
            ("http://mirror?file=a%2Fb&v=1", "/?file=a%2Fb&v=1"),
            ("https://mirror:8443/?", "/?"),
            ("https://mirror/apt/pkg.deb?sig=a+b", "/apt/pkg.deb?sig=a+b"),
        ] {
            assert_eq!(redirect_path(&location.parse().unwrap()), expected);
        }
    }

    /// Whether `dispose` pools the keep-alive connection an exchange with
    /// response `head` arrived on.
    async fn pooled_after_dispose(name: &str, head: &[u8]) -> bool {
        install_runtime_details();
        let host = WireHost::new(name).unwrap();
        // The peer stays open: a pooled connection must check out live.
        let (conn, mut peer) = connected_tcp_pair().await;
        peer.write_all(head).await.unwrap();
        let mut conn = UpstreamConn::Tcp(conn);
        let head = send_and_read_headers(&mut conn, UpstreamRequest::plain(name, "/file"))
            .await
            .unwrap();
        let endpoint = UpstreamEndpoint {
            host: &host,
            port: None,
        };
        UpstreamExchange::new(conn, endpoint, 80, head, (false, PreciseInstant::now()))
            .dispose("test:")
            .await;
        matches!(pool_checkout(&host, 80, false), PoolCheckout::Live(_))
    }

    /// An interim head leaves its final response unread on the socket, so
    /// the connection must not be pooled although it is keep-alive and its
    /// forced zero-length framing drains at once.
    #[tokio::test]
    async fn dispose_never_pools_a_connection_after_an_interim_response() {
        assert!(
            pooled_after_dispose(
                "dispose-final.invalid",
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
            )
            .await,
            "a drained final response is pooled"
        );
        assert!(
            !pooled_after_dispose(
                "dispose-interim.invalid",
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"
            )
            .await
        );
    }

    #[tokio::test]
    async fn cleanup_follows_one_permitted_redirect() {
        use crate::{
            client_info::ClientInfo,
            config::{Config, ConfigDomainName, HttpsUpgradeMode},
            deb_mirror::{Mirror, MirrorKind},
            test_support,
        };
        use tokio::{
            io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = Config::default();
        config.allowed_mirrors = vec![ConfigDomainName::new("127.0.0.1").unwrap()];
        config.allowed_mirror_ports = vec![NonZero::new(port).unwrap()];
        config.https_upgrade_mode = HttpsUpgradeMode::Never;
        test_support::install_config(config);
        let mut details = test_support::connection_details("Packages");
        details.client = ClientInfo::new_cleanup();
        details.resource_kind = crate::cache_layout::ResourceKind::FlatIndex;
        details.upstream_host = WireHost::new("127.0.0.1").unwrap();
        details.mirror = Mirror::new(
            details.upstream_host.clone(),
            NonZero::new(port),
            "apt".into(),
            MirrorKind::Flat,
        );

        let redirect = |target: &str| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        };
        let moved = redirect(&format!("127.0.0.1:{port}/moved?sig=x"));
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nindex";
        for (first, next, status) in [
            (moved.clone(), Some(ok.to_owned()), 200),
            (
                moved,
                Some(redirect(&format!("127.0.0.1:{port}/again"))),
                302,
            ),
            (redirect(&format!("127.0.0.2:{port}/other")), None, 302),
            (redirect("127.0.0.1:1/other"), None, 302),
        ] {
            let upstream = async {
                for (response, path) in [Some(first), next]
                    .into_iter()
                    .flatten()
                    .zip(["/apt/Packages", "/moved?sig=x"])
                {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let mut lines = BufReader::new(&mut client).lines();
                    assert_eq!(
                        lines.next_line().await.unwrap().unwrap(),
                        format!("GET {path} HTTP/1.1")
                    );
                    while !lines.next_line().await.unwrap().unwrap().is_empty() {}
                    client.write_all(response.as_bytes()).await.unwrap();
                }
            };
            let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(request_index(&details, "/apt/Packages"), upstream)
            })
            .await
            .expect("cleanup fetch completed");
            assert_eq!(response.unwrap().response.status_code.as_u16(), status);
        }
    }
}
