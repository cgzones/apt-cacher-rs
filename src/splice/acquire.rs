//! Acquiring an upstream exchange for a cache-miss download:
//! [`standard_upstream_connect`] owns the retry/backoff envelope over pool
//! checkout + connect + send + read-headers, [`fetch_upstream`] and
//! [`discard_partial_and_retry`] replace the exchange on a redirect or a
//! non-resumable partial. The result is an [`UpstreamExchange`] (connection,
//! parsed head, header buffer and body-prefix boundary).

use std::time::Duration;

use bytes::BytesMut;
use tracing::debug;

use crate::cache_layout::ConnectionDetails;
use crate::error::ErrorReport;
use crate::mirror_perf::HeadTiming;
use crate::partial_file;
use crate::precise_instant::PreciseInstant;
use crate::scheme_cache::SchemeDecision;
use crate::upstream_head::BodyFraming;
use crate::upstream_redirect::{Redirect, RedirectTarget, redirect_target};
use crate::upstream_retry::RetryStop;
use crate::{Scheme, global_config, metrics, scheme_cache, upstream_retry, warn_once_or_info};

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
    // Explicit HTTPS bypasses the scheme cache. Only a refetch can carry
    // forward an HTTP connection's scheme.
    let decision = match scheme_override {
        Some(Scheme::Https) => None,
        Some(Scheme::Http) => Some(scheme_cache::resolve_http_refetch(
            endpoint.into(),
            global_config(),
        )),
        None => Some(scheme_cache::resolve(endpoint.into(), global_config())),
    };
    let resolved_scheme = decision.map_or(Some(Scheme::Https), SchemeDecision::fixed_scheme);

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
        let scheme = if decision == Some(SchemeDecision::HttpFallback)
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
                    } else if decision == SchemeDecision::HttpFallback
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

/// Cleanup follows the same redirects as a client download so that it can
/// reconcile mirrors that redirect their indexes.
#[cfg(any(test, not(feature = "hyper")))]
pub(super) async fn request_index(
    conn_details: &ConnectionDetails,
    upstream_path: &str,
) -> Result<UpstreamExchange, UpstreamError> {
    let mirror = &conn_details.mirror;
    let request = UpstreamRequest::plain(mirror.format_authority(), upstream_path);
    let (exchange, _) = fetch_upstream(mirror.into(), request, None, conn_details).await?;
    Ok(exchange)
}

impl RedirectTarget {
    fn endpoint(&self) -> UpstreamEndpoint<'_> {
        UpstreamEndpoint {
            host: &self.host,
            port: self.port,
        }
    }
}

/// Fetch a cacheable resource or cleanup index. Keep a followed target for
/// a possible unconditional retry of the same resource.
pub(super) async fn fetch_upstream(
    endpoint: UpstreamEndpoint<'_>,
    request: UpstreamRequest<'_>,
    scheme_override: Option<Scheme>,
    details: &ConnectionDetails,
) -> Result<(UpstreamExchange, Option<RedirectTarget>), UpstreamError> {
    let exchange = standard_upstream_connect(endpoint, request, scheme_override).await?;
    let Some(target) = redirect_target(exchange.response.status_code, details, || Redirect {
        location: exchange.response.location.as_deref(),
        scheme: exchange.conn.scheme(),
        endpoint: exchange.conn.endpoint().into(),
        path: request.path,
    }) else {
        return Ok((exchange, None));
    };

    // Keep the uncommon redirect's owned TLS state off the hot path.
    let exchange = Box::pin(follow_redirect(
        exchange,
        details,
        &target,
        request.conditions,
    ))
    .await?;
    Ok((exchange, Some(target)))
}

async fn follow_redirect(
    exchange: UpstreamExchange,
    details: &ConnectionDetails,
    target: &RedirectTarget,
    conditions: RequestConditions<'_>,
) -> Result<UpstreamExchange, UpstreamError> {
    // Release the connection first so a same-host redirect can reuse it.
    let cleanup = details.client.is_cleanup_synthetic();
    exchange
        .dispose(if cleanup {
            "splice cleanup:"
        } else {
            "splice proxy:"
        })
        .await;

    let endpoint = target.endpoint();
    let authority = endpoint.format_authority();
    // An explicit HTTPS target requires TLS. HTTP goes through the normal
    // upgrade policy, so a redirect cannot force a downgrade.
    let scheme_override = (target.scheme == Scheme::Https).then_some(Scheme::Https);
    standard_upstream_connect(
        endpoint,
        UpstreamRequest {
            authority: &authority,
            path: target.path.as_str(),
            conditions,
        },
        scheme_override,
    )
    .await
    .map_err(|err| {
        // Cleanup reports its own index URI. A redirect can have a signed query.
        if cleanup {
            err.with_target(authority.as_ref())
        } else {
            err
        }
    })
}

/// Discard an unusable partial and retry without Range at the last target,
/// preserving its scheme even when a redirect explicitly required HTTPS.
pub(super) async fn discard_partial_and_retry(
    partial: &mut partial_file::PartialDownload,
    exchange: UpstreamExchange,
    details: &ConnectionDetails,
    upstream_path: &str,
    redirect: Option<&RedirectTarget>,
) -> Result<UpstreamExchange, DownloadFailure> {
    let scheme = exchange.conn.scheme();
    exchange.dispose("splice proxy:").await;
    partial.discard_resume().await?;

    let (endpoint, path) = match redirect {
        Some(target) => (target.endpoint(), target.path.as_str()),
        None => (details.upstream_endpoint(), upstream_path),
    };
    let (exchange, _) = fetch_upstream(
        endpoint,
        UpstreamRequest {
            authority: &endpoint.format_authority(),
            path,
            conditions: partial.fetch_mode(None),
        },
        Some(scheme),
        details,
    )
    .await?;
    Ok(exchange)
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;
    use tokio::io::AsyncWriteExt as _;

    use crate::config::WireHost;

    use crate::test_support::{connected_tcp_pair, install_runtime_details};

    use super::*;

    async fn check_http_retry(scheme_override: Option<Scheme>) {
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
        if scheme_override.is_some() {
            assert!(scheme_cache::forget_http(endpoint.into()));
        }
        let authority = endpoint.format_authority();
        let request = UpstreamRequest::plain(&authority, "/");
        crate::test_support::assert_https_retry(
            socket,
            endpoint.into(),
            1,
            standard_upstream_connect(endpoint, request, scheme_override),
        )
        .await;
        assert_eq!(metrics::HTTPS_UPGRADE_ATTEMPTED.get(), 0);
    }

    #[tokio::test]
    async fn cached_http_retry_uses_https_after_concurrent_verification() {
        check_http_retry(None).await;
    }

    #[tokio::test]
    async fn http_refetch_keeps_an_evicted_fallback_until_https_is_verified() {
        check_http_retry(Some(Scheme::Http)).await;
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
