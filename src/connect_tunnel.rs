//! CONNECT-tunnel target validation, admission and relay shared by every
//! HTTP backend.
//!
//! The per-request proxy-client ACL is *not* handled here; the backends
//! enforce `allowed_proxy_clients` for `CONNECT` in
//! `request_dispatch::preflight_method` before reaching this module.
//!
//! The mirror ACL is fail-closed like `allowed_mirrors`: an empty
//! `https_tunnel_allowed_mirrors` permits no target.  A CONNECT relay is an
//! open TCP forwarder to any host on the permitted ports, so "no list" must
//! not mean "every host".  The *port* ACL is the deliberate opposite: an
//! empty `https_tunnel_allowed_ports` skips the port check entirely, because
//! the host list has already bounded the reachable targets by then.
//!
//! An established tunnel is torn down after `client_idle_timeout` without a
//! byte in either direction: otherwise a parked CONNECT socket pins two fds
//! and an upstream connection for as long as the peer likes.
//!
//! A tunnel that reaches this daemon's own listener is refused once dialled,
//! whatever the lists permit: through it a proxy client would reach the web
//! interface as a loopback client. Only the connected socket shows that (a
//! listed name can resolve to any of this host's addresses), so the check
//! cannot run before the dial; a port forwarded to the daemon through NAT
//! escapes it.

use core::num::NonZero;
use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use http::{StatusCode, uri::Uri};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tracing::{error, info};

use crate::{
    client_counter::{ActiveCount, ActiveGuard},
    client_info::ClientInfo,
    client_trouble::{self, Trouble},
    config::{Config, DomainName},
    error::{ErrorReport, is_peer_disconnect},
    humanfmt::HumanFmt,
    limits,
    main_loop::LISTEN_ADDR,
    metrics,
    per_ip_counter::{PerIpCounter, PerIpPermit},
    upstream_dial, uri_authority, warn_once_or_debug, warn_once_or_info,
    write_stall::is_client_write_stall,
};

/// No per-IP peak gauge: the dashboard's tunnel peak is the *global*
/// [`metrics::CONNECT_TUNNEL_ACTIVE_PEAK`], maintained by [`ACTIVE_TUNNELS`]
/// whether or not the per-IP cap is configured.
static TUNNEL_CONNECTIONS: std::sync::LazyLock<PerIpCounter> =
    std::sync::LazyLock::new(|| PerIpCounter::new(None, &metrics::TUNNEL_PER_CLIENT_CAP_CLOCK));

/// Every admitted tunnel across all source IPs, capped or not.
static ACTIVE_TUNNELS: ActiveCount = ActiveCount::new(&metrics::CONNECT_TUNNEL_ACTIVE_PEAK);

/// The most tunnels any single source IP holds right now, the live figure
/// `https_tunnel_max_connections_per_client` is compared against.
#[must_use]
pub(crate) fn busiest_client_tunnels() -> usize {
    TUNNEL_CONNECTIONS.busiest()
}

#[must_use]
pub(crate) fn active_tunnels() -> usize {
    ACTIVE_TUNNELS.get()
}

/// A CONNECT target that passed [`validate_connect_target`]: a permitted
/// host, parsed like every other host (an IPv6 target arrives bracketed,
/// `[2001:db8::1]:443`), and its port.
#[derive(Clone, Debug)]
pub(crate) struct TunnelTarget {
    host: DomainName,
    port: NonZero<u16>,
}

impl TunnelTarget {
    /// What `upstream_dial::connect` dials: the bare host text (an IPv6
    /// address without brackets, which a resolver would read as a name) and
    /// the port.
    #[must_use]
    fn dial_addr(&self) -> (&str, u16) {
        let Self { host, port } = self;
        (host.as_str(), port.get())
    }
}

impl std::fmt::Display for TunnelTarget {
    /// The URI authority, `host:port` or `[v6]:port`, for log lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { host, port } = self;
        write!(f, "{host}:{port}")
    }
}

/// A rejected CONNECT request: the status/body the backend should return to
/// the client. The log line and the metric bump have already happened.
pub(crate) struct ConnectReject {
    pub status: StatusCode,
    pub msg: &'static str,
}

const INVALID_ADDRESS: ConnectReject = ConnectReject {
    status: StatusCode::BAD_REQUEST,
    msg: "Invalid CONNECT address",
};

const TARGET_NOT_PERMITTED: ConnectReject = ConnectReject {
    status: StatusCode::FORBIDDEN,
    msg: "HTTPS tunnel target not permitted",
};

/// Admission owns both the optional per-IP slot and the unconditional count.
/// Backends retain this permit through upgrade, dialing, and the whole relay.
pub(crate) struct TunnelPermit {
    // Match the backend guards' teardown: stop counting active, then free the slot.
    _active: ActiveGuard,
    _slot: Option<PerIpPermit>,
}

/// Authorize a CONNECT request: its target against tunnel policy, then the
/// client's tunnel slot, so a refused target takes no slot.
pub(crate) fn authorize(
    config: &Config,
    client: &ClientInfo,
    uri: &Uri,
) -> Result<(TunnelTarget, TunnelPermit), ConnectReject> {
    let target = validate_connect_target(config, client, uri)?;
    Ok((target, admit(config, client)?))
}

fn admit(config: &Config, client: &ClientInfo) -> Result<TunnelPermit, ConnectReject> {
    let slot = if let Some(max) = config.https_tunnel_max_connections_per_client {
        let Some(guard) =
            TUNNEL_CONNECTIONS.try_acquire(client.ip(), max, config.client_ipv6_prefix_len)
        else {
            info!(
                "Rejecting https tunnel request for client {client}, concurrent connection limit ({max}) reached"
            );
            metrics::TUNNEL_REJECTED_CAPACITY.increment();
            client_trouble::record(client, Trouble::CapRefused);
            return Err(ConnectReject {
                status: StatusCode::TOO_MANY_REQUESTS,
                msg: "Too many concurrent HTTPS tunnel connections",
            });
        };
        Some(guard)
    } else {
        None
    };
    Ok(TunnelPermit {
        _slot: slot,
        _active: ACTIVE_TUNNELS.enter(),
    })
}

/// A failed dial, or one that reached this daemon's own listener, is counted
/// and logged here; the backend writes the 502 or 403. The tunnel counts as
/// accepted (`TUNNEL_CONNECTS_TOTAL`) here too, past the own-listener check,
/// so a failed dial stays a subset of it and that refusal no part.
pub(crate) async fn connect_upstream(
    config: &Config,
    client: &ClientInfo,
    target: &TunnelTarget,
) -> Result<TcpStream, ConnectReject> {
    let (host, port) = target.dial_addr();
    let (upstream, peer, local) = async {
        let upstream = upstream_dial::connect(host, port, config.http_timeout).await?;
        let peer = upstream.peer_addr()?;
        let local = upstream.local_addr()?;
        Ok::<_, std::io::Error>((upstream, peer, local))
    }
    .await
    .map_err(|err| {
        metrics::TUNNEL_CONNECTS_TOTAL.increment();
        metrics::TUNNEL_TRANSFER_FAILED.increment();
        if err.kind() == ErrorKind::TimedOut {
            info!(
                "Tunnel connect to {target} for client {client} timed out after {}; returning 502:  {}",
                HumanFmt::Time(config.http_timeout),
                ErrorReport(&err)
            );
        } else {
            warn_once_or_info!(
                "Failed to connect the tunnel to {target} for client {client}; returning 502:  {}",
                ErrorReport(&err)
            );
        }
        ConnectReject {
            status: StatusCode::BAD_GATEWAY,
            msg: "Upstream Error",
        }
    })?;
    // `LISTEN_ADDR` is set before the first accept; the configured address
    // stands in only for a unit test that never bound one.
    let listener = LISTEN_ADDR
        .get()
        .copied()
        .unwrap_or_else(|| SocketAddr::from((config.bind_addr, config.bind_port.get())));
    if reaches_own_listener(peer, local, listener, is_host_address) {
        warn_once_or_info!(
            "CONNECT target {target} from client {client} reaches this proxy's own listener at {peer}; rejecting the tunnel request with 403"
        );
        metrics::TUNNEL_REJECTED_POLICY.increment();
        return Err(TARGET_NOT_PERMITTED);
    }
    metrics::TUNNEL_CONNECTS_TOTAL.increment();
    // TLS handshake records and HTTP headers are interactive; the tunnel
    // cannot coalesce them on the client's behalf.
    if config.upstream_tcp_nodelay
        && let Err(err) = upstream.set_nodelay(true)
    {
        warn_once_or_debug!(
            "Failed to set TCP_NODELAY on the upstream tunnel to {target}; continuing with Nagle enabled:  {}",
            ErrorReport(&err)
        );
    }
    Ok(upstream)
}

/// Whether a socket connected from `local` to `peer` reached the daemon's
/// `listener`. A listener bound to one address owns the port there only; a
/// wildcard one owns it on every address of this host (an IPv4 one not for
/// an IPv6 peer). The source address alone misses some: Linux dials a
/// secondary IPv4 address from its subnet's primary one, so
/// `is_host_address` is asked when the cheaper tests fail.
fn reaches_own_listener(
    peer: SocketAddr,
    local: SocketAddr,
    listener: SocketAddr,
    is_host_address: impl FnOnce(IpAddr) -> bool,
) -> bool {
    let peer_ip = peer.ip().to_canonical();
    let listen_ip = listener.ip().to_canonical();
    peer.port() == listener.port()
        && if listen_ip.is_unspecified() {
            (listen_ip.is_ipv6() || peer_ip.is_ipv4())
                && (peer_ip.is_loopback()
                    || peer_ip == local.ip().to_canonical()
                    || is_host_address(peer_ip))
        } else {
            peer_ip == listen_ip
        }
}

/// Whether an interface of this host carries `ip`. A failed listing counts
/// as yes: the tunnel is refused rather than possibly reaching the daemon.
fn is_host_address(ip: IpAddr) -> bool {
    match nix::ifaddrs::getifaddrs() {
        Ok(addrs) => addrs
            .filter_map(|ifa| ifa.address)
            .filter_map(|addr| {
                addr.as_sockaddr_in()
                    .map(|v4| IpAddr::V4(v4.ip()))
                    .or_else(|| addr.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
            })
            .any(|host| host.to_canonical() == ip),
        Err(errno) => {
            warn_once_or_info!(
                "Failed to list this host's addresses to tell whether a CONNECT tunnel to {ip} reaches this proxy; treating it as one that does:  {}",
                ErrorReport(&errno)
            );
            true
        }
    }
}

/// Validate a CONNECT request's authority against tunnel policy.
fn validate_connect_target(
    config: &Config,
    client: &ClientInfo,
    uri: &Uri,
) -> Result<TunnelTarget, ConnectReject> {
    let authority_len = uri.authority().map_or(0, |auth| auth.as_str().len());
    let uri = uri_authority::without_userinfo(uri.clone());
    let address = uri.as_ref().and_then(Uri::authority).and_then(|auth| {
        let port = uri_authority::port(auth).ok().flatten()?;
        Some((auth, port))
    });

    if !config.https_tunnel_enabled {
        info!(
            "Rejecting https tunnel request for client {client} to {}: https tunneling is disabled (`https_tunnel_enabled`)",
            address.map_or("an invalid address", |(auth, _port)| auth.as_str())
        );
        metrics::TUNNEL_REJECTED_POLICY.increment();
        return Err(ConnectReject {
            status: StatusCode::FORBIDDEN,
            msg: "HTTPS tunneling disabled",
        });
    }

    // Bound the authority length, userinfo included. hyper already
    // bounds the request line, but defending here keeps the CONNECT path
    // self-contained against any future relaxation of those limits.
    if authority_len > limits::MAX_AUTHORITY_LEN {
        warn_once_or_info!(
            "Oversized CONNECT authority from client {client} ({authority_len} bytes); rejecting the tunnel request with 400"
        );
        return Err(INVALID_ADDRESS);
    }

    // Not quoted: an unescaped `#` in a password hides that it is userinfo.
    let Some((auth, port)) = address else {
        warn_once_or_info!(
            "Invalid CONNECT address from client {client}, expected `host:port`; rejecting the tunnel request with 400"
        );
        return Err(INVALID_ADDRESS);
    };
    // The same parser as a proxied request's host: an IPv6 target is
    // bracketed in the authority, and matches the list entry it names in
    // any spelling.
    let host = match DomainName::new(auth.host()) {
        Ok(host) => host,
        Err(err) => {
            warn_once_or_info!(
                "Invalid CONNECT address `{auth}` from client {client} ({err}); rejecting the tunnel request with 400"
            );
            return Err(INVALID_ADDRESS);
        }
    };

    // Fail-open, unlike the mirror ACL below: an empty list narrows nothing.
    // `Config::validate` warns when tunneling is on and the list is empty.
    if !config.https_tunnel_allowed_ports.is_empty()
        && config
            .https_tunnel_allowed_ports
            .binary_search(&port)
            .is_err()
    {
        info!("Rejecting https tunnel request for client {client} to disallowed port {port}");
        metrics::TUNNEL_REJECTED_POLICY.increment();
        return Err(ConnectReject {
            status: StatusCode::FORBIDDEN,
            msg: "HTTPS tunnel port not permitted",
        });
    }

    // Fail-closed: an empty list permits nothing (see the module doc). The
    // list is sorted at config load by the same `Ord` searched here.
    if config
        .https_tunnel_allowed_mirrors
        .binary_search(&host)
        .is_err()
    {
        info!(
            "Rejecting https tunnel request for client {client} due to disallowed host {}",
            host.format_authority(None)
        );
        metrics::AUTHZ_REJECTED_TUNNEL_MIRROR.increment();
        client_trouble::record(client, Trouble::MirrorRefused);
        return Err(TARGET_NOT_PERMITTED);
    }

    Ok(TunnelTarget { host, port })
}

#[derive(Debug)]
enum TunnelCopyError {
    /// No byte crossed the tunnel in either direction for the idle timeout.
    Idle(Duration),
    Io(std::io::Error),
}

/// How a tunnel relay ended, with the bytes that crossed it either way --
/// counted on the client side as they move, so a tunnel that ends idle or
/// failed reports its traffic too, not only one that closed cleanly.
#[derive(Debug)]
pub(crate) struct TunnelOutcome {
    /// Bytes read from the client for the upstream, plus any the backend
    /// forwarded itself before the relay started (see `run_connect_tunnel`).
    pub(crate) from_client: u64,
    from_server: u64,
    end: Result<(), TunnelCopyError>,
}

/// Relay `client` and `upstream` into each other until one side closes or
/// the tunnel sits idle for `idle_timeout`, and return how it ended with the
/// bytes moved each way.
///
/// The idle watchdog cancels `copy_bidirectional` only after a full
/// `idle_timeout` without progress, so no in-flight buffered bytes are lost:
/// by construction the copy loop has been parked on both `poll_read`s for
/// that long. After a transfer error, `from_client` may include one
/// buffer's worth read from the client but never delivered upstream.
pub(crate) async fn copy_bidirectional_idle<C, U>(
    client: C,
    upstream: &mut U,
    buf_size: usize,
    idle_timeout: Duration,
) -> TunnelOutcome
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let activity = ActivityClock::new();
    let mut client = IdleTracked {
        inner: client,
        activity: &activity,
        read: 0,
        written: 0,
    };

    let watchdog = async {
        loop {
            let left = idle_timeout.saturating_sub(activity.since_last());
            if left.is_zero() {
                return TunnelCopyError::Idle(idle_timeout);
            }
            tokio::time::sleep(left).await;
        }
    };

    let end = tokio::select! {
        copied = tokio::io::copy_bidirectional_with_sizes(&mut client, upstream, buf_size, buf_size) => {
            copied.map(|(_to_upstream, _to_client)| ()).map_err(TunnelCopyError::Io)
        }
        idle = watchdog => Err(idle),
    };
    TunnelOutcome {
        from_client: client.read,
        from_server: client.written,
        end,
    }
}

/// Log the outcome of a finished tunnel relay and bump its metrics; the
/// bytes that crossed count whichever way the tunnel ended.
pub(crate) fn report_tunnel_outcome(
    outcome: &TunnelOutcome,
    client: &ClientInfo,
    target: &TunnelTarget,
    elapsed: Duration,
) {
    let TunnelOutcome {
        from_client,
        from_server,
        end,
    } = outcome;
    metrics::BYTES_TUNNELED_CLIENT_TO_UPSTREAM.increment_by(*from_client);
    metrics::BYTES_TUNNELED_UPSTREAM_TO_CLIENT.increment_by(*from_server);
    match end {
        Ok(()) => {
            info!(
                "Tunneled client {client} wrote {} and received {} from {target} in {}",
                HumanFmt::Size(*from_client),
                HumanFmt::Size(*from_server),
                HumanFmt::Time(elapsed)
            );
        }
        Err(TunnelCopyError::Idle(idle)) => {
            metrics::TUNNEL_IDLE_CLOSED.increment();
            info!(
                "Closing idle tunnel for client {client} to {target} after {} without traffic (client_idle_timeout)",
                HumanFmt::Time(*idle)
            );
        }
        Err(TunnelCopyError::Io(err)) => {
            metrics::TUNNEL_TRANSFER_FAILED.increment();
            if is_client_write_stall(err) {
                // The client stopped reading (`WriteStallTimeout`): counted
                // like a stalled body write of either backend.
                metrics::HTTP_TIMEOUT_CLIENT_BODY.increment();
                client_trouble::record(client, Trouble::Slow);
                info!(
                    "Tunnel for client {client} to {target} stalled; closing the tunnel:  {}",
                    ErrorReport(err)
                );
            } else if err.kind() == ErrorKind::TimedOut {
                // OS-level `ETIMEDOUT` (TCP keepalive / `TCP_USER_TIMEOUT`)
                // is a network condition, not a code error; log at info.
                info!(
                    "Tunnel for client {client} to {target} timed out:  {}",
                    ErrorReport(err)
                );
            } else if is_peer_disconnect(err) {
                info!(
                    "Tunnel for client {client} to {target} closed by peer:  {}",
                    ErrorReport(err)
                );
            } else {
                error!(
                    "Failed to tunnel the connection for client {client} to {target}; closing the tunnel:  {}",
                    ErrorReport(err)
                );
            }
        }
    }
}

/// Coarse "last progress" stamp shared between the relay's client stream and
/// the idle watchdog, in milliseconds since the clock was created.
struct ActivityClock {
    base: coarsetime::Instant,
    last_millis: AtomicU64,
}

impl ActivityClock {
    fn new() -> Self {
        Self {
            base: coarsetime::Instant::now(),
            last_millis: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let millis = self.base.elapsed().as_millis();
        self.last_millis.store(millis, Ordering::Relaxed);
    }

    fn since_last(&self) -> Duration {
        let now = self.base.elapsed().as_millis();
        let last = self.last_millis.load(Ordering::Relaxed);
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// Stream wrapper stamping [`ActivityClock`] on every successful read or
/// write, and counting the bytes.  Wrapping the client side alone sees both
/// directions: bytes from the upstream are written *to* the client, bytes
/// from the client are read *from* it.
struct IdleTracked<'a, S> {
    inner: S,
    activity: &'a ActivityClock,
    read: u64,
    written: u64,
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTracked<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
            self.read += (buf.filled().len() - before) as u64;
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTracked<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled
            && n > 0
        {
            self.activity.touch();
            self.written += n as u64;
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::local_client;

    #[test]
    fn a_wildcard_listener_owns_its_port_on_loopback_and_the_local_address() {
        let addr = |text: &str| text.parse::<SocketAddr>().expect("socket address");
        let local = addr("192.0.2.7:40000");
        for (listener, takes_ipv6) in [
            ("[::]:3142", true),
            ("0.0.0.0:3142", false),
            ("[::ffff:0.0.0.0]:3142", false),
        ] {
            for (peer, own) in [
                ("127.0.0.1:3142", true),
                ("127.1.2.3:3142", true),
                ("[::1]:3142", takes_ipv6),
                ("[::ffff:127.0.0.1]:3142", true),
                ("192.0.2.7:3142", true),
                ("[::ffff:192.0.2.7]:3142", true),
                ("127.0.0.1:443", false),
                ("192.0.2.8:3142", false),
            ] {
                assert_eq!(
                    reaches_own_listener(addr(peer), local, addr(listener), |_| false),
                    own,
                    "{peer} via {listener}"
                );
            }
            let local = addr("[2001:db8::7]:40000");
            assert_eq!(
                reaches_own_listener(addr("[2001:db8::7]:3142"), local, addr(listener), |_| false),
                takes_ipv6,
                "own IPv6 address via {listener}"
            );
            // Linux dials a secondary IPv4 address from its subnet's primary
            // one, so only the host's address list tells it is local.
            let secondary = addr("192.0.2.9:3142");
            let is_host = |ip: IpAddr| ip == secondary.ip();
            assert!(
                reaches_own_listener(secondary, addr("192.0.2.7:40000"), addr(listener), is_host),
                "secondary address via {listener}"
            );
            assert!(!reaches_own_listener(
                addr("192.0.2.10:3142"),
                addr("192.0.2.7:40000"),
                addr(listener),
                is_host
            ));
        }
    }

    #[test]
    fn the_host_address_list_has_loopback_but_no_documentation_address() {
        assert!(is_host_address(IpAddr::from([127, 0, 0, 1])));
        // TEST-NET-3: documentation only, never assigned to a host.
        assert!(!is_host_address(IpAddr::from([203, 0, 113, 254])));
    }

    #[test]
    fn a_bound_listener_owns_its_port_on_its_address_only() {
        let addr = |text: &str| text.parse::<SocketAddr>().expect("socket address");
        for (listener, local, peer, own) in [
            ("127.0.0.1:3142", "127.0.0.1:40000", "127.0.0.1:3142", true),
            (
                "127.0.0.1:3142",
                "127.0.0.1:40000",
                "[::ffff:127.0.0.1]:3142",
                true,
            ),
            (
                "[::ffff:127.0.0.1]:3142",
                "127.0.0.1:40000",
                "127.0.0.1:3142",
                true,
            ),
            ("127.0.0.1:3142", "127.0.0.2:40000", "127.0.0.2:3142", false),
            ("127.0.0.1:3142", "127.0.0.1:40000", "[::1]:3142", false),
            ("127.0.0.1:3142", "127.0.0.1:40000", "127.0.0.1:443", false),
            ("[::1]:3142", "[::1]:40000", "[::1]:3142", true),
            ("[::1]:3142", "127.0.0.1:40000", "127.0.0.1:3142", false),
            ("192.0.2.7:3142", "192.0.2.7:40000", "192.0.2.7:3142", true),
            ("192.0.2.7:3142", "192.0.2.8:40000", "192.0.2.8:3142", false),
            ("192.0.2.7:3142", "127.0.0.1:40000", "127.0.0.1:3142", false),
        ] {
            assert_eq!(
                reaches_own_listener(addr(peer), addr(local), addr(listener), |_| true),
                own,
                "{peer} from {local} via {listener}"
            );
        }
    }

    #[test]
    fn admission_counts_uncapped_tunnels_and_releases_capped_slots() {
        let mut config = Config::default();
        let client = local_client();
        let before = active_tunnels();
        let uncapped = admit(&config, &client)
            .map_err(|rejection| rejection.status)
            .expect("uncapped admission");
        assert_eq!(active_tunnels(), before + 1);
        drop(uncapped);
        assert_eq!(active_tunnels(), before);
        config.https_tunnel_max_connections_per_client = NonZero::new(1);
        let capped = admit(&config, &client)
            .map_err(|rejection| rejection.status)
            .expect("first slot");
        assert!(admit(&config, &client).is_err());
        assert_eq!(active_tunnels(), before + 1);
        drop(capped);
        assert_eq!(active_tunnels(), before);
        assert!(admit(&config, &client).is_ok());
    }

    fn tunnel_config(allowed: &[&str]) -> Config {
        let mut mirrors: Vec<DomainName> = allowed
            .iter()
            .map(|host| DomainName::new(host).expect("valid host"))
            .collect();
        mirrors.sort_unstable();
        let mut config = Config::default();
        config.https_tunnel_enabled = true;
        config.https_tunnel_allowed_mirrors = mirrors;
        config.https_tunnel_allowed_ports = Vec::new();
        config
    }

    fn validate(config: &Config, target: &str) -> Result<TunnelTarget, StatusCode> {
        let uri: Uri = target.parse().expect("authority-form URI");
        validate_connect_target(config, &local_client(), &uri).map_err(|reject| reject.status)
    }

    #[test]
    fn an_ipv6_target_matches_its_listed_address() {
        let config = tunnel_config(&["2001:db8::1", "deb.debian.org"]);
        for spelling in ["[2001:db8::1]:443", "[2001:DB8:0::1]:443"] {
            let target = validate(&config, spelling).expect("permitted");
            assert_eq!(target.dial_addr(), ("2001:db8::1", 443), "{spelling}");
            assert_eq!(target.to_string(), "[2001:db8::1]:443", "{spelling}");
        }
        assert_eq!(
            validate(&config, "DEB.Debian.ORG:443")
                .expect("permitted")
                .to_string(),
            "deb.debian.org:443"
        );
        assert_eq!(
            validate(&config, "[2001:db8::2]:443").err(),
            Some(StatusCode::FORBIDDEN)
        );
    }

    /// Userinfo is ignored, but counts towards the length limit.
    #[test]
    fn connect_userinfo_is_dropped_but_counts_as_length() {
        let config = tunnel_config(&["deb.debian.org"]);
        assert_eq!(
            validate(&config, "user:pw@deb.debian.org:443")
                .expect("permitted")
                .to_string(),
            "deb.debian.org:443"
        );
        let long = "u".repeat(limits::MAX_AUTHORITY_LEN);
        for target in [
            format!("{long}@deb.debian.org:443"),
            "[user@]deb.debian.org:443".to_owned(),
        ] {
            assert_eq!(
                validate(&config, &target).err(),
                Some(StatusCode::BAD_REQUEST),
                "{target}"
            );
        }
    }

    #[test]
    fn a_zone_identifier_target_is_a_bad_request() {
        let config = tunnel_config(&["fe80::1"]);
        assert_eq!(
            validate(&config, "[fe80::1%25eth0]:443").err(),
            Some(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn a_connect_target_requires_a_valid_nonzero_port() {
        let config = tunnel_config(&["::1", "deb.debian.org"]);
        for host in ["[::1]", "deb.debian.org"] {
            for port in ["", "0", "65536", "nonsense", "+443"] {
                let target = format!("{host}:{port}");
                assert_eq!(
                    validate(&config, &target).err(),
                    Some(StatusCode::BAD_REQUEST),
                    "{target}"
                );
            }
        }
    }
}
