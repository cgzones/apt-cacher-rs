//! Request pre-flight and URI dispatch shared by the hyper backend in
//! `hyper_conn.rs` and the sendfile backend in `sendfile_conn.rs`.
//!
//! The pre-flight gates ([`preflight_headers`], [`preflight_method`] and
//! [`preflight_target`]) take explicit parameters (no `global_config()`); the
//! backends feed them the parsed headers and request line and map refusals
//! onto their response type. The host allowlist stays in
//! `permitted_host_cache::authorize_cache_access`, which the backends call on
//! the returned [`RequestTarget::Proxy`] host.
//!
//! The request-classification pipeline, in order:
//!
//!   1. [`normalize_uri_path`]     - collapse `//` runs / strip `.` segments
//!   2. diff-request gate          - reject (410) normalized pdiff URLs when
//!      configured. Otherwise a strict patch name is cacheable and an
//!      unrecognized `.diff/T-` shape passes through without a warning.
//!   3. [`parse_request_path`]     - structural shape-match into `ResourceFile`
//!   4. [`classify_request`]       - per-field URL-decode + allowlist validate
//!   5. unsafe-cache-path gate     - empty/dot segments, control bytes once
//!      decoded, on a classified request
//!   6. flat-blocklist collision   - host-level `flat/` claimed by structured
//!   7. unsafe-proxy-path gate     - traversal/control bytes in passthrough
//!
//! Backends translate the returned [`DispatchOutcome`] into their response
//! type.  Classification logging, metric bumping and `record_uncacheable`
//! happen here.  [`dispatch_request`] runs exactly once per client request:
//! the sendfile backend's `NotApplicable` handoff carries its outcome to
//! hyper (`hyper_conn::HandoffPlan`) instead of letting hyper re-dispatch.
//!
//! [`classify_request`]: crate::cache_layout::classify_request
//! [`normalize_uri_path`]: crate::deb_mirror::normalize_uri_path
//! [`parse_request_path`]: crate::deb_mirror::parse_request_path

use std::{cell::LazyCell, net::SocketAddr, num::NonZero};

use http::{StatusCode, uri::Uri};
use tracing::{trace, warn};

use crate::{
    build_info::APP_VIA_PSEUDONYM,
    cache_layout::{self, ClassifyError, ConnectionDetails, MAX_CACHE_NAME_LEN, StorageError},
    client_info::ClientInfo,
    client_trouble::{self, Trouble},
    config::{Alias, CacheHost, Config, IpNetOrAddr, WireHost, resolve_alias_group},
    deb_mirror::{
        Mirror, is_diff_request_path, is_unsafe_cache_path, is_unsafe_proxy_path,
        normalize_uri_path, parse_request_path,
    },
    error::ErrorReport,
    flat_blocklist, global_config, info_once, metrics,
    precise_instant::PreciseInstant,
    uncacheables::record_uncacheable,
    upstream_head::{ContentLengthError, parse_content_length_list},
    uri_authority, warn_once_or_debug, warn_once_or_info,
    web::host_gate::WebifHosts,
};

/// Reason the pre-flight or the dispatcher refused a request with a fixed
/// response.  Logging and metric bumping have already been done by the
/// function that returned the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestRejection {
    /// A method HTTP defines (RFC 9110 §9, `PATCH` from RFC 5789) other than
    /// `GET` or `CONNECT`: 405 with `Allow` (RFC 9110 §15.5.6).
    UnsupportedMethod,
    /// A method this proxy does not recognize at all: 501 (RFC 9110
    /// §15.6.2).  Methods are case-sensitive, so `get` is one.
    UnknownMethod,
    /// A `CONNECT` or absolute-form `GET` from a client outside
    /// `allowed_proxy_clients`.
    UnauthorizedClient,
    /// Absolute-form `GET` with a scheme other than `http` (HTTPS goes
    /// through `CONNECT`).
    UnsupportedScheme,
    /// Origin-form (web-interface) request from a client outside
    /// `allowed_webif_clients`.
    UnauthorizedWebif,
    /// Origin-form (web-interface) request whose `Host` names neither an IP
    /// literal, `localhost`, the system hostname nor a `webif_hostnames`
    /// entry: a DNS-rebinding page addressing the daemon under its own name
    /// (see [`crate::web::host_gate`]).
    MisdirectedWebif,
    /// Absolute-form `GET` naming an invalid or zero port.
    InvalidPort,
    /// A `GET` whose request target carries no absolute path: the
    /// authority-form (`host:port`, the shape of a `CONNECT` target) or the
    /// asterisk-form. Also one [`drop_userinfo`] cannot clean.
    InvalidTarget,
    /// URL-decoding a request field produced invalid UTF-8.
    BadEncoding,
    /// A decoded field failed its allowlist validator
    /// (`valid_mirrorname`, `valid_path_segment`, etc.).
    InvalidValue,
    /// The passthrough gate found `..`/`.` traversal segments or a
    /// control byte in the percent-decoded path, or the cache-route gate an
    /// empty or dot segment or a control byte in the decoded normalized path.
    UnsafePath,
    /// Configured to refuse pdiff requests, and this is one
    /// (`/Packages.diff/T-...`, `/Sources.diff/T-...`,
    /// `/Translation-XX.diff/T-...`).
    DiffRequest,
    /// The request's `Via` already names this proxy: it was asked to fetch
    /// from itself (a wildcard `allowed_mirrors` entry covering its own
    /// name).  Forwarding would loop and would let the loopback hop evaluate
    /// the web-interface ACL for the outer client.
    LoopDetected,
}

impl RequestRejection {
    /// Whether the connection ends after this refusal, in every backend.
    /// Only the pdiff refusal keeps it (per the request's own `Connection`
    /// semantics): it answers a well-formed request, after which apt fetches
    /// the full index on the same connection.  An authorization refusal
    /// closes so a refused client cannot keep its connection slot by asking
    /// again; every other refusal answers a malformed or hostile request and
    /// closes to defend against header smuggling.
    #[must_use]
    pub(crate) const fn closes_connection(self) -> bool {
        match self {
            Self::DiffRequest => false,
            Self::UnsupportedMethod
            | Self::UnknownMethod
            | Self::UnauthorizedClient
            | Self::UnsupportedScheme
            | Self::UnauthorizedWebif
            | Self::MisdirectedWebif
            | Self::InvalidPort
            | Self::InvalidTarget
            | Self::BadEncoding
            | Self::InvalidValue
            | Self::UnsafePath
            | Self::LoopDetected => true,
        }
    }

    #[must_use]
    pub(crate) const fn response_parts(self) -> (StatusCode, &'static str) {
        match self {
            Self::UnsupportedMethod => (StatusCode::METHOD_NOT_ALLOWED, "Method not supported"),
            Self::UnknownMethod => (StatusCode::NOT_IMPLEMENTED, "Method not implemented"),
            Self::UnauthorizedClient | Self::UnauthorizedWebif => {
                (StatusCode::FORBIDDEN, "Unauthorized client")
            }
            Self::UnsupportedScheme => (StatusCode::BAD_REQUEST, "Unsupported URI scheme"),
            Self::MisdirectedWebif => (StatusCode::MISDIRECTED_REQUEST, "Misdirected request"),
            Self::InvalidPort => (StatusCode::BAD_REQUEST, "Invalid port"),
            Self::InvalidTarget => (StatusCode::BAD_REQUEST, "Invalid request target"),
            Self::BadEncoding => (StatusCode::BAD_REQUEST, "Unsupported URL encoding"),
            Self::InvalidValue | Self::UnsafePath => {
                (StatusCode::BAD_REQUEST, "Unsupported request")
            }
            Self::DiffRequest => (StatusCode::GONE, "Diff requests are not supported"),
            Self::LoopDetected => (StatusCode::LOOP_DETECTED, "Proxy loop detected"),
        }
    }
}

/// The client allowlists the pre-flight consults, borrowed from [`Config`],
/// and the web interface's `Host` names.
///
/// A view rather than `&Config` so unit tests can build one from slices
/// without parsing a TOML document.  `webif_clients` already has the
/// "inherit `allowed_proxy_clients`" fallback applied.
pub(crate) struct ClientAcls<'a> {
    proxy_clients: &'a [IpNetOrAddr],
    webif_clients: &'a [IpNetOrAddr],
    webif_hosts: &'a WebifHosts,
}

impl<'a> ClientAcls<'a> {
    #[must_use]
    pub(crate) fn new(config: &'a Config, webif_hosts: &'a WebifHosts) -> Self {
        Self {
            proxy_clients: &config.allowed_proxy_clients,
            webif_clients: config
                .allowed_webif_clients
                .as_deref()
                .unwrap_or(&config.allowed_proxy_clients),
            webif_hosts,
        }
    }
}

impl ClientAcls<'_> {
    /// An IPv6 wildcard listener accepts both families. A socket bound to a
    /// specific native IPv6 address only accepts IPv6, even with V6ONLY off.
    /// IPv4-mapped addresses are canonicalized the same way as client peers.
    pub(crate) fn warn_if_unreachable(&self, listener: SocketAddr) {
        let ip = listener.ip().to_canonical();
        if ip.is_ipv6() && ip.is_unspecified() {
            return;
        }
        let denies_family = |acl: &[IpNetOrAddr]| {
            !acl.is_empty() && acl.iter().all(|entry| entry.is_ipv4() != ip.is_ipv4())
        };

        match (
            denies_family(self.proxy_clients),
            denies_family(self.webif_clients),
        ) {
            (true, true) => warn!(
                "Neither allowed_proxy_clients nor the effective allowed_webif_clients admits any client on listener {listener}. Every connection will be closed without a response"
            ),
            (true, false) => warn!(
                "allowed_proxy_clients admits no client on listener {listener}. The proxy will refuse all requests from this listener"
            ),
            (false, true) => warn!(
                "The effective allowed_webif_clients admits no client on listener {listener}. The web interface will refuse all requests from this listener"
            ),
            (false, false) => {}
        }
    }

    /// Whether any request from `client` could be served: it passes the
    /// proxy-client or the web-interface list.  The accept loop closes a
    /// connection that passes neither before it takes a connection slot, so
    /// a host outside every list cannot hold slots until
    /// `client_idle_timeout` by sending nothing.
    #[must_use]
    pub(crate) fn admits(&self, client: &ClientInfo) -> bool {
        // The `Host` names only gate the web interface's requests, which
        // an accept-time check has not seen yet.
        let Self {
            proxy_clients,
            webif_clients,
            webif_hosts: _,
        } = self;
        client_permitted(proxy_clients, client) || client_permitted(webif_clients, client)
    }
}

/// Whether `client` passes `acl`.  An empty list permits everyone.
#[must_use]
pub(crate) fn client_permitted(acl: &[IpNetOrAddr], client: &ClientInfo) -> bool {
    if acl.is_empty() {
        return true;
    }
    let client_ip = client.ip();
    acl.iter().any(|ac| ac.contains(&client_ip))
}

/// What an accepted request method asks the proxy to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestKind {
    /// A `GET`; continue with [`preflight_target`].
    Get,
    /// A `CONNECT` from a client permitted by `allowed_proxy_clients`.  The
    /// backend parses the authority-form target and hands it to
    /// `connect_tunnel::validate_connect_target`.
    Connect,
}

/// `GET` and `CONNECT` are the only methods served, and `CONNECT` passes the
/// proxy-client ACL here (a `GET` passes it in [`preflight_target`]).  Any
/// other method HTTP defines is refused with 405, an unrecognized one with
/// 501 (RFC 9110 §15.5.6, §15.6.2).  Logs and bumps metrics for every
/// rejection.
pub(crate) fn preflight_method(
    method: &str,
    client: &ClientInfo,
    acls: &ClientAcls<'_>,
) -> Result<RequestKind, RequestRejection> {
    match method {
        "GET" => Ok(RequestKind::Get),
        "CONNECT" => {
            if !client_permitted(acls.proxy_clients, client) {
                return Err(refuse_proxy_client(client));
            }
            Ok(RequestKind::Connect)
        }
        m @ ("HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "TRACE" | "PATCH") => {
            warn_once_or_info!(
                "Unsupported request method `{m}` from client {client}; returning 405"
            );
            Err(RequestRejection::UnsupportedMethod)
        }
        m => {
            warn_once_or_info!(
                "Unrecognized request method `{}` from client {client}; returning 501",
                m.escape_debug(),
            );
            Err(RequestRejection::UnknownMethod)
        }
    }
}

fn refuse_proxy_client(client: &ClientInfo) -> RequestRejection {
    warn_once_or_info!("Unauthorized proxy client {client}; returning 403");
    metrics::AUTHZ_REJECTED_CLIENT.increment();
    client_trouble::record(client, Trouble::Unauthorized);
    RequestRejection::UnauthorizedClient
}

/// Validate the request fields before method dispatch, including cache hits
/// and CONNECT. Absolute-form does not waive HTTP/1.1's Host requirement.
pub(crate) fn preflight_headers<'a>(
    is_http11: bool,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), &'static str> {
    let mut hosts = 0;
    let mut length = None;
    let mut transfer_encoding = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            hosts += 1;
            if hosts > 1 {
                return Err("Multiple Host headers");
            }
            if !value.is_empty() {
                let authority = http::uri::Authority::try_from(value)
                    .map_err(|_utf8err| "Invalid Host header")?;
                // Host permits a trailing DNS root dot, including the web
                // interface's `localhost.` and configured names. Strip only
                // one so empty labels such as `localhost..` stay invalid.
                let host = authority.host();
                let host = host.strip_suffix('.').unwrap_or(host);
                if authority.as_str().contains('@') || crate::config::DomainName::new(host).is_err()
                {
                    return Err("Invalid Host header");
                }
                uri_authority::port(&authority).map_err(|_err| "Invalid port")?;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            length = Some(
                parse_content_length_list(value, length).map_err(|err| match err {
                    ContentLengthError::NonUtf8 | ContentLengthError::Unparsable => {
                        "Invalid Content-Length"
                    }
                    ContentLengthError::Conflict { prev: _, len: _ } => {
                        "Conflicting Content-Length"
                    }
                })?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding || !value.eq_ignore_ascii_case(b"chunked") || !is_http11 {
                return Err("Unsupported request Transfer-Encoding");
            }
            transfer_encoding = true;
        }
    }
    if is_http11 && hosts == 0 {
        return Err("Missing Host header");
    }
    if transfer_encoding && length.is_some() {
        return Err("Ambiguous request framing");
    }
    Ok(())
}

/// Loop gate: a `Via` element whose received-by token is this proxy's
/// pseudonym means the request has already passed through here (RFC 9110
/// §7.6.3).  `via_values` are the raw `Via` header values of the request,
/// comma lists included.
pub(crate) fn preflight_via<'a>(
    via_values: impl IntoIterator<Item = &'a str>,
    client: &ClientInfo,
) -> Result<(), RequestRejection> {
    let names_us = via_values
        .into_iter()
        .flat_map(|value| value.split(','))
        .any(|element| element.split_whitespace().nth(1) == Some(APP_VIA_PSEUDONYM));
    if names_us {
        warn_once_or_info!(
            "Request from client {client} already passed through this proxy (Via names `{APP_VIA_PSEUDONYM}`); returning 508"
        );
        metrics::PROXY_LOOP_REJECTED.increment();
        return Err(RequestRejection::LoopDetected);
    }
    Ok(())
}

/// Where an accepted `GET` is headed.
#[derive(Debug)]
pub(crate) enum RequestTarget<'a> {
    /// Origin-form request (no authority): the web interface.  The
    /// web-interface ACL has passed.
    Webif,
    /// Absolute-form request to a mirror from a client permitted by
    /// `allowed_proxy_clients`.  `host` is the raw authority host, still to
    /// be validated by `permitted_host_cache::authorize_cache_access`;
    /// `port` is `None` for the default port. `path_and_query` retains the
    /// original query and has an absolute path.
    Proxy {
        host: &'a str,
        port: Option<NonZero<u16>>,
        path_and_query: &'a str,
    },
}

/// Clean a request target of its userinfo before anything can log it.
pub(crate) fn drop_userinfo(uri: Uri, client: &ClientInfo) -> Result<Uri, RequestRejection> {
    uri_authority::without_userinfo(uri).ok_or_else(|| {
        warn_once_or_info!("Invalid request target from client {client}; returning 400");
        RequestRejection::InvalidTarget
    })
}

/// Target gate for a `GET`.  For an absolute-form request the proxy-client
/// ACL runs before the port sanity check, so a refused client gets its 403
/// whatever port it named.  [`preflight_headers`] has already checked
/// protocol framing, including the HTTP/1.1 `Host` requirement.
///
/// `host_header` yields the raw value of the request's `Host` header, if
/// any.  It is only consulted for origin-form requests, so the sendfile
/// backend's linear header scan is skipped on the proxy path.  Logs and
/// bumps metrics for every rejection.
pub(crate) fn preflight_target<'a, 'h>(
    uri: &'a Uri,
    host_header: impl FnOnce() -> Option<&'h [u8]>,
    client: &ClientInfo,
    acls: &ClientAcls<'_>,
) -> Result<RequestTarget<'a>, RequestRejection> {
    // Proxy GET requests always use http://, HTTPS goes through CONNECT.
    if let Some(scheme) = uri.scheme()
        && *scheme != http::uri::Scheme::HTTP
    {
        warn_once_or_info!("Unsupported URI scheme `{scheme}` from client {client}; returning 400");
        return Err(RequestRejection::UnsupportedScheme);
    }

    // Only the origin-form and the absolute-form name a resource path.  An
    // authority-form target (`GET host:port`) parses into a URI with an
    // authority but no path, which neither the dispatcher nor the upstream
    // relay can forward.
    let Some(path_and_query) = uri.path_and_query().filter(|pq| pq.path().starts_with('/')) else {
        warn_once_or_info!(
            "Unsupported request target `{uri}` from client {client}; returning 400"
        );
        return Err(RequestRejection::InvalidTarget);
    };

    let Some(authority) = uri.authority() else {
        let host = host_header();

        // No authority means it's a direct request to the web interface.
        if !client_permitted(acls.webif_clients, client) {
            warn_once_or_info!(
                "Unauthorized web-interface access by client {client}; returning 403"
            );
            metrics::AUTHZ_REJECTED_WEBIF.increment();
            client_trouble::record(client, Trouble::Unauthorized);
            return Err(RequestRejection::UnauthorizedWebif);
        }

        // DNS rebinding: a browser page that re-pointed its own name at us
        // passes the client ACL above but still names itself in `Host`.
        // An HTTP/1.0 request without `Host` has no name to check.
        if let Some(host) = host
            && !acls.webif_hosts.permits(host)
        {
            warn_once_or_info!(
                "Web-interface request from client {client} has the unrecognized Host header `{}`; returning 421",
                host.escape_ascii()
            );
            metrics::AUTHZ_REJECTED_WEBIF_HOST.increment();
            client_trouble::record(client, Trouble::Unauthorized);
            return Err(RequestRejection::MisdirectedWebif);
        }
        return Ok(RequestTarget::Webif);
    };

    if !client_permitted(acls.proxy_clients, client) {
        return Err(refuse_proxy_client(client));
    }

    let port = match uri_authority::port(authority) {
        // The scheme is `http` (checked above), whose default port names the
        // same resource as none (RFC 3986 §6.2.3): `host:80` and `host` are
        // one mirror, with one cache tree and one database row, and an
        // HTTPS upgrade dials 443 instead of TLS on port 80.
        Ok(port) => uri_authority::normalize_http_port(port, Some(&http::uri::Scheme::HTTP)),
        Err(err) => {
            // Not quoted: an unescaped `/` or `#` in a password makes it the port.
            warn_once_or_info!(
                "Unsupported request port from client {client} ({err}); returning 400"
            );
            return Err(RequestRejection::InvalidPort);
        }
    };

    Ok(RequestTarget::Proxy {
        host: authority.host(),
        port,
        path_and_query: path_and_query.as_str(),
    })
}

/// Why the cache pipeline declined and the request must be forwarded
/// uncached.  Only named in logs: the relays forward regardless of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PassthroughReason {
    /// The parser did not recognise a known repository shape.
    Unrecognized,
    /// The parser matched a Pool URL but the filename failed the
    /// `.deb`/`.udeb`/`.ddeb` extension check or the strict flat-pool
    /// `<name>_<ver>_<arch>.<ext>` shape check.
    NonDebPool,
    /// A structured mirror has registered `mirror_path == "flat"` (or
    /// `"flat/..."`) on this host, claiming the host-level `flat/`
    /// anchor.  Flat caching is disabled for the host
    /// (see [`crate::flat_blocklist`]).
    FlatBlocked,
    /// A structured request whose mirror path is `flat` or starts with
    /// `flat/`: its cache files would land in the host's flat-repository
    /// tree (`<host>/flat/...`), sharing names with a flat repository's.
    /// The reactive [`Self::FlatBlocked`] only fires once the colliding
    /// mirror row is in the database, after its first file was cached.
    FlatAnchoredMirror,
    /// An otherwise cacheable request carries a query string.  The query is
    /// forwarded upstream but no part of the cache name, so caching the
    /// answer would serve the query variant to every later plain request.
    QueryString,
    /// A distribution, component or architecture holding a `_`, which the
    /// `dists/` cache names use as their field separator (see
    /// [`ClassifyError::JoinedFieldUnderscore`]).
    JoinedFieldUnderscore,
    /// A `Packages` index under a directory that is neither `binary-<arch>`
    /// nor a pseudo-architecture, whose cache name could spell a
    /// component-scoped index's (see
    /// [`ClassifyError::PackagesOutsideArchitecture`]).
    PackagesOutsideArchitecture,
    /// Every field is valid, but the cache name they join into is longer
    /// than [`MAX_CACHE_NAME_LEN`], so the cache file could not be created.
    NameTooLong,
}

impl PassthroughReason {
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Unrecognized => "unrecognized resource path",
            Self::NonDebPool => "unsupported pool filename",
            Self::FlatBlocked => "flat host blocked by structured collision",
            Self::FlatAnchoredMirror => "structured mirror path under the flat-repository tree",
            Self::QueryString => "query string on a cacheable path",
            Self::JoinedFieldUnderscore => "`_` in a distribution, component or architecture",
            Self::PackagesOutsideArchitecture => "Packages index outside an architecture directory",
            Self::NameTooLong => "cache name too long",
        }
    }
}

/// Dispatcher verdict.  Logging, metric bumping and `record_uncacheable`
/// are already done by [`dispatch_request`]; the backend records
/// `origin_fields` only once the request is answered.
#[derive(Debug)]
pub(crate) enum DispatchOutcome {
    /// Route through the cache pipeline.
    Cache(ConnectionDetails),
    Reject(RequestRejection),
    /// Forward to upstream uncached.
    Passthrough(PassthroughRequest),
}

/// A request the cache pipeline declined, on its way to a relay.  A
/// sendfile handoff (`HandoffPlan::Passthrough`) carries it to hyper as is.
#[derive(Debug)]
pub(crate) struct PassthroughRequest {
    pub(crate) reason: PassthroughReason,
    /// The host the upstream is dialled at: the one the client named, or
    /// the group's main host when `remaps` lists that name.
    pub(crate) upstream_host: WireHost,
    /// The alias' main host, or the host the client named when it is no
    /// alias: the host a passthrough's `Origin` row is recorded under.
    pub(crate) main_host: WireHost,
    pub(crate) requested_port: Option<NonZero<u16>>,
    pub(crate) request_received_at: PreciseInstant,
}

/// Split a request target's path-and-query at its first `?`, which RFC 3986
/// reserves as the query delimiter (a literal `?` in the path is `%3F`).
pub(crate) fn split_query(path_and_query: &str) -> (&str, Option<&str>) {
    match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    }
}

/// Classify an incoming request URL and decide how to route it.
///
/// `path_and_query` is the **raw** request-line path (not yet normalised)
/// with its query string, if any; the dispatcher normalises the path
/// internally for parsing while keeping the raw form for logs and the
/// uncacheables ring.
pub(crate) fn dispatch_request(
    path_and_query: &str,
    requested_host: WireHost,
    requested_port: Option<NonZero<u16>>,
    client: &ClientInfo,
) -> DispatchOutcome {
    let request_received_at = PreciseInstant::now();
    let cfg = global_config();
    let decision = decide_request(
        path_and_query,
        requested_host,
        requested_port,
        client,
        &cfg.aliases,
        cfg.reject_pdiff_requests,
        flat_blocklist::is_blocked,
        request_received_at,
    );
    if let DispatchOutcome::Passthrough(passthrough) = &decision {
        // Exactly-once: dispatch runs once per request, including a handoff.
        record_uncacheable(
            &passthrough.upstream_host,
            requested_port,
            split_query(path_and_query).0,
        );
    }
    decision
}

/// Routing decision without the global config, the flat blocklist or the
/// uncacheables store, so unit tests can drive every branch (it does bump
/// reject metrics and the `warn_once` state).
#[expect(
    clippy::too_many_arguments,
    reason = "single production call site; grouping the params would not aid clarity"
)]
fn decide_request(
    path_and_query: &str,
    requested_host: WireHost,
    requested_port: Option<NonZero<u16>>,
    client: &ClientInfo,
    aliases: &[Alias],
    reject_pdiff_requests: bool,
    is_flat_blocked: impl FnOnce(&CacheHost, Option<NonZero<u16>>) -> bool,
    request_received_at: PreciseInstant,
) -> DispatchOutcome {
    let (uri_path, query) = split_query(path_and_query);
    trace!("Dispatching request from client {client} (host=`{requested_host}` path=`{uri_path}`)");

    // Detect pdiff URLs first: refused with 410 when configured, before the
    // parser would cache a strict patch name; otherwise a shape the parser
    // does not match passes through without a misleading "Unrecognized
    // resource path" warning.  Checked on the normalized path the parser
    // reads, so a `Packages.diff//T-...` spelling cannot reach the cache
    // past the gate; normalizing only drops empty and `.` segments, so every
    // raw match still matches.
    let normalized = normalize_uri_path(uri_path);
    let is_diff = LazyCell::new(|| is_diff_request_path(&normalized));

    if reject_pdiff_requests && *is_diff {
        // Several per `apt update`; the count lives in PDIFF_REJECTED.
        info_once!(
            "Rejecting diff request {uri_path} for client {client} with 410, as `reject_pdiff_requests` is set (further rejections counted in PDIFF_REJECTED)"
        );
        metrics::PDIFF_REJECTED.increment();
        return DispatchOutcome::Reject(RequestRejection::DiffRequest);
    }

    // Resolve the alias exactly once, for both verdicts: the `Mirror` every
    // store keys on, and a passthrough's `Origin` row, name the alias' main
    // host, while the upstream fetch still dials the host the client named,
    // unless the group is a remap: its main host is dialled as well.
    let alias = resolve_alias_group(aliases, &requested_host);
    let aliased_host = alias.map(|alias| &alias.main);
    let main_host = || aliased_host.map_or_else(|| requested_host.clone(), CacheHost::to_wire_host);
    let remapped_host = alias
        .filter(|alias| alias.remap)
        .map(|alias| alias.main.to_wire_host());

    let passthrough_reason: PassthroughReason = match parse_request_path(&normalized) {
        None => {
            if !*is_diff {
                warn_once_or_debug!(
                    "Unrecognized resource path {uri_path} from client {client}; forwarding it upstream uncached"
                );
            }
            PassthroughReason::Unrecognized
        }
        Some(resource) => match cache_layout::classify_request(&resource, client) {
            Ok(class) => {
                // The upstream is asked for the path as sent, while the cache
                // name comes from the validated fields alone: a dot segment
                // the validators missed would cache one resource under
                // another's name.
                if is_unsafe_cache_path(&normalized) {
                    warn_once_or_info!(
                        "Rejecting unsafe cache path {uri_path} for client {client} with 400"
                    );
                    metrics::UNSAFE_PATH_REJECTED.increment();
                    return DispatchOutcome::Reject(RequestRejection::UnsafePath);
                }

                if class.origin_too_long {
                    warn_once_or_info!(
                        "Not recording an origin for {uri_path} on host `{requested_host}` from client {client}: its `Packages.xz` cache name would exceed {MAX_CACHE_NAME_LEN} bytes, so cleanup could not fetch that index and it protects none of its packages"
                    );
                }

                let cache_id = aliased_host.unwrap_or_else(|| requested_host.as_cache_host());
                let layout = class.resource_kind.layout();
                if query.is_some() {
                    warn_once_or_info!(
                        "Query string on cacheable path {uri_path} from client {client}; forwarding it upstream uncached"
                    );
                    PassthroughReason::QueryString
                } else if let Err(reason) = class.validate_storage() {
                    match reason {
                        StorageError::NameTooLong => {
                            warn_once_or_info!(
                                "Uncacheable path {uri_path} from client {client} (its {}-byte cache name exceeds {MAX_CACHE_NAME_LEN} bytes); forwarding it upstream uncached",
                                class.cache_name.len()
                            );
                            PassthroughReason::NameTooLong
                        }
                        StorageError::FlatAnchoredMirror => {
                            warn_once_or_info!(
                                "Uncacheable path {uri_path} from client {client} (a structured mirror path under `flat` would share the host's flat-repository cache tree); forwarding it upstream uncached"
                            );
                            PassthroughReason::FlatAnchoredMirror
                        }
                    }
                } else if layout.is_flat() && is_flat_blocked(cache_id, requested_port) {
                    warn_once_or_info!(
                        "Flat caching disabled for host `{requested_host}` due to colliding structured mirror; passing {uri_path} through uncached for client {client}"
                    );
                    PassthroughReason::FlatBlocked
                } else {
                    let mirror = Mirror::new(
                        main_host(),
                        requested_port,
                        class.mirror_path,
                        layout.mirror_kind(),
                    );

                    let (upstream_host, remapped_from) = match remapped_host {
                        Some(main) => (main, Some(requested_host)),
                        None => (requested_host, None),
                    };
                    return DispatchOutcome::Cache(ConnectionDetails {
                        client: *client,
                        request_received_at,
                        mirror,
                        upstream_host,
                        remapped_from,
                        cache_name: class.cache_name,
                        resource_kind: class.resource_kind,
                        origin_fields: class.origin_fields.map(Box::new),
                    });
                }
            }
            Err(ClassifyError::BadEncoding { kind, raw, source }) => {
                warn_once_or_info!(
                    "Failed to decode {kind} `{}` from client {client}; rejecting with 400:  {}",
                    raw.escape_debug(),
                    ErrorReport(&source)
                );
                return DispatchOutcome::Reject(RequestRejection::BadEncoding);
            }
            Err(ClassifyError::InvalidValue { kind, decoded }) => {
                warn_once_or_info!(
                    "Unsupported {kind} `{}` from client {client}; rejecting with 400",
                    decoded.escape_debug()
                );
                // The field validators are the cached route's path-safety
                // gate: a `..`, a `/` smuggled as `%2F` or a control byte in
                // a decoded field is refused here, before the whole-path
                // `is_unsafe_cache_path` check could see it.
                metrics::UNSAFE_PATH_REJECTED.increment();
                return DispatchOutcome::Reject(RequestRejection::InvalidValue);
            }
            Err(ClassifyError::EncodedSeparator { kind, raw }) => {
                warn_once_or_info!(
                    "Unsupported {kind} `{}` from client {client} (an encoded `/` would split it into other segments); rejecting with 400",
                    raw.escape_debug()
                );
                metrics::UNSAFE_PATH_REJECTED.increment();
                return DispatchOutcome::Reject(RequestRejection::InvalidValue);
            }
            Err(ClassifyError::JoinedFieldUnderscore { kind, decoded }) => {
                warn_once_or_info!(
                    "Uncacheable {kind} `{}` from client {client} (`_` separates cache-name fields); forwarding it upstream uncached",
                    decoded.escape_debug()
                );
                PassthroughReason::JoinedFieldUnderscore
            }
            Err(ClassifyError::PackagesOutsideArchitecture { architecture }) => {
                warn_once_or_info!(
                    "Uncacheable Packages index under `{}` from client {client} (outside an architecture directory); forwarding it upstream uncached",
                    architecture.escape_debug()
                );
                PassthroughReason::PackagesOutsideArchitecture
            }
            Err(ClassifyError::NonDebPool { filename }) => {
                warn_once_or_info!(
                    "Unsupported pool filename `{}` from client {client}; forwarding it upstream uncached",
                    filename.escape_debug()
                );
                PassthroughReason::NonDebPool
            }
        },
    };

    // The safety gate that applies to all passthrough requests.
    if is_unsafe_proxy_path(uri_path) {
        warn_once_or_info!(
            "Rejecting unsafe passthrough path {uri_path} ({}) for client {client} with 400",
            passthrough_reason.label()
        );
        metrics::UNSAFE_PATH_REJECTED.increment();
        return DispatchOutcome::Reject(RequestRejection::UnsafePath);
    }

    DispatchOutcome::Passthrough(PassthroughRequest {
        reason: passthrough_reason,
        main_host: main_host(),
        upstream_host: remapped_host.unwrap_or(requested_host),
        requested_port,
        request_received_at,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::cache_layout::{CacheLayout, CachedFlavor};
    use crate::test_support::local_client;

    const OPEN_ACLS: ClientAcls<'static> = ClientAcls {
        proxy_clients: &[],
        webif_clients: &[],
        webif_hosts: &WebifHosts::NONE,
    };

    /// A `Host` header naming the daemon as a browser on the same machine
    /// would.
    const LOCALHOST: Option<&[u8]> = Some(b"localhost:3142");

    /// ACLs that admit only a host the loopback test client is not.
    const OTHER_HOST_ACLS: ClientAcls<'static> = ClientAcls {
        proxy_clients: &[IpNetOrAddr::Addr(IpAddr::V4(Ipv4Addr::new(
            192, 168, 99, 99,
        )))],
        webif_clients: &[IpNetOrAddr::Addr(IpAddr::V4(Ipv4Addr::new(
            192, 168, 99, 99,
        )))],
        webif_hosts: &WebifHosts::NONE,
    };

    #[test]
    fn acls_admit_a_client_passing_either_list() {
        let local = [IpNetOrAddr::Addr(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        let other = OTHER_HOST_ACLS.proxy_clients;
        for (proxy_clients, webif_clients, admitted) in [
            (&[][..], &[][..], true),
            (other, other, false),
            (&local[..], other, true),
            (other, &local[..], true),
            (other, &[][..], true),
        ] {
            let acls = ClientAcls {
                proxy_clients,
                webif_clients,
                webif_hosts: &WebifHosts::NONE,
            };
            assert_eq!(
                acls.admits(&local_client()),
                admitted,
                "proxy {proxy_clients:?}, webif {webif_clients:?}"
            );
        }
    }

    #[test]
    fn preflight_headers_words_content_length_refusals() {
        /// The `Content-Length` lines of one request, and the verdict.
        type Case = (&'static [&'static [u8]], Result<(), &'static str>);
        let cases: [Case; 9] = [
            (&[b"5"], Ok(())),
            (&[b"5, 5", b" 5\t"], Ok(())),
            (&[b"5", b"6"], Err("Conflicting Content-Length")),
            (&[b"5, 6"], Err("Conflicting Content-Length")),
            (&[b"+5"], Err("Invalid Content-Length")),
            (&[b"5,"], Err("Invalid Content-Length")),
            (&[b""], Err("Invalid Content-Length")),
            (&[b"99999999999999999999"], Err("Invalid Content-Length")),
            (&[b"\xff"], Err("Invalid Content-Length")),
        ];
        for (values, expected) in cases {
            let headers = std::iter::once(("Host", &b"localhost"[..]))
                .chain(values.iter().map(|value| ("Content-Length", *value)));
            assert_eq!(preflight_headers(true, headers), expected, "{values:?}");
        }
    }

    #[test]
    fn preflight_headers_accepts_a_single_dns_root_dot() {
        for host in ["localhost.", "LocalHost.:3142", "apt.corp.example.:"] {
            assert_eq!(
                preflight_headers(true, [("Host", host.as_bytes())].into_iter()),
                Ok(()),
                "{host}"
            );
        }
        for host in [
            ".",
            "localhost..",
            "localhost..:3142",
            ".localhost",
            "apt..corp.example.",
            "user@localhost.",
        ] {
            assert_eq!(
                preflight_headers(true, [("Host", host.as_bytes())].into_iter()),
                Err("Invalid Host header"),
                "{host}"
            );
        }
        for host in ["localhost.:0", "localhost.:65536"] {
            assert_eq!(
                preflight_headers(true, [("Host", host.as_bytes())].into_iter()),
                Err("Invalid port"),
                "{host}"
            );
        }
    }

    #[test]
    fn preflight_method_accepts_get_and_connect() {
        assert_eq!(
            preflight_method("GET", &local_client(), &OPEN_ACLS),
            Ok(RequestKind::Get)
        );
        assert_eq!(
            preflight_method("CONNECT", &local_client(), &OPEN_ACLS),
            Ok(RequestKind::Connect)
        );
        // The proxy-client ACL only gates CONNECT here; GET is checked later
        // by preflight_target.
        assert_eq!(
            preflight_method("GET", &local_client(), &OTHER_HOST_ACLS),
            Ok(RequestKind::Get)
        );
    }

    #[test]
    fn preflight_method_rejects_other_methods() {
        for m in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH"] {
            assert_eq!(
                preflight_method(m, &local_client(), &OPEN_ACLS),
                Err(RequestRejection::UnsupportedMethod),
                "{m}"
            );
        }
        // Methods are case-sensitive (RFC 9110 §9.1): `get` is not `GET`.
        for m in ["get", "PROPFIND", "BREW"] {
            assert_eq!(
                preflight_method(m, &local_client(), &OPEN_ACLS),
                Err(RequestRejection::UnknownMethod),
                "{m}"
            );
        }
    }

    #[test]
    fn preflight_method_rejects_connect_from_unlisted_client() {
        assert_eq!(
            preflight_method("CONNECT", &local_client(), &OTHER_HOST_ACLS),
            Err(RequestRejection::UnauthorizedClient)
        );
    }

    #[test]
    fn preflight_target_rejects_non_http_scheme() {
        let uri: Uri = "ftp://deb.example.com/debian/dists/sid/Release"
            .parse()
            .unwrap();
        assert_eq!(
            preflight_target(&uri, || LOCALHOST, &local_client(), &OPEN_ACLS).unwrap_err(),
            RequestRejection::UnsupportedScheme
        );
    }

    #[test]
    fn preflight_headers_require_host_on_http11_only() {
        assert_eq!(
            preflight_headers(true, std::iter::empty()),
            Err("Missing Host header")
        );
        assert_eq!(
            preflight_headers(true, [("Host", b"localhost".as_slice())].into_iter()),
            Ok(())
        );
        assert_eq!(preflight_headers(false, std::iter::empty()), Ok(()));
    }

    #[test]
    fn preflight_target_origin_form_enforces_webif_acl() {
        let uri: Uri = "/".parse().unwrap();
        assert_eq!(
            preflight_target(&uri, || LOCALHOST, &local_client(), &OTHER_HOST_ACLS).unwrap_err(),
            RequestRejection::UnauthorizedWebif
        );
        // The proxy-client ACL is not consulted for the web interface once a
        // dedicated webif list is given.
        let webif_only = ClientAcls {
            proxy_clients: OTHER_HOST_ACLS.proxy_clients,
            webif_clients: &[],
            webif_hosts: &WebifHosts::NONE,
        };
        assert!(matches!(
            preflight_target(&uri, || LOCALHOST, &local_client(), &webif_only),
            Ok(RequestTarget::Webif)
        ));
    }

    #[test]
    fn preflight_target_origin_form_refuses_unrecognized_host() {
        let uri: Uri = "/logs".parse().unwrap();
        assert_eq!(
            preflight_target(
                &uri,
                || Some(b"rebind.attacker.example:3142".as_slice()),
                &local_client(),
                &OPEN_ACLS
            )
            .unwrap_err(),
            RequestRejection::MisdirectedWebif
        );
        // HTTP/1.0 can pass the header gate without a Host field.
        assert!(matches!(
            preflight_target(&uri, || None, &local_client(), &OPEN_ACLS),
            Ok(RequestTarget::Webif)
        ));
        assert!(matches!(
            preflight_target(
                &uri,
                || Some(b"127.0.0.1:3142".as_slice()),
                &local_client(),
                &OPEN_ACLS
            ),
            Ok(RequestTarget::Webif)
        ));
        // The client ACL is still decided first.
        assert_eq!(
            preflight_target(
                &uri,
                || Some(b"attacker.example".as_slice()),
                &local_client(),
                &OTHER_HOST_ACLS
            )
            .unwrap_err(),
            RequestRejection::UnauthorizedWebif
        );
        // The proxy path does not look at `Host` at all.
        let uri: Uri = "http://deb.example.com/debian/dists/sid/Release"
            .parse()
            .unwrap();
        assert!(matches!(
            preflight_target(
                &uri,
                || Some(b"attacker.example".as_slice()),
                &local_client(),
                &OPEN_ACLS
            ),
            Ok(RequestTarget::Proxy { .. })
        ));
    }

    #[test]
    fn preflight_target_preserves_the_proxy_path_and_query() {
        let uri = "http://deb.example.com/debian//Packages?key=a%2Fb"
            .parse()
            .unwrap();
        assert!(matches!(
            preflight_target(&uri, || None, &local_client(), &OPEN_ACLS),
            Ok(RequestTarget::Proxy {
                path_and_query: "/debian//Packages?key=a%2Fb",
                ..
            })
        ));
    }

    #[test]
    fn preflight_target_absolute_form_yields_host_and_port() {
        fn expect_proxy<'a>(
            target: &Result<RequestTarget<'a>, RequestRejection>,
        ) -> (&'a str, Option<NonZero<u16>>) {
            let Ok(RequestTarget::Proxy { host, port, .. }) = target else {
                unreachable!("expected Proxy target, got {target:?}");
            };
            (*host, *port)
        }

        let client = local_client();
        let uri: Uri = "http://deb.example.com/debian/dists/sid/Release"
            .parse()
            .unwrap();
        let (host, port) = expect_proxy(&preflight_target(&uri, || None, &client, &OPEN_ACLS));
        assert_eq!(host, "deb.example.com");
        assert_eq!(port, None);

        let uri: Uri = "http://deb.example.com:8080/debian/dists/sid/Release"
            .parse()
            .unwrap();
        let (host, port) = expect_proxy(&preflight_target(&uri, || None, &client, &OPEN_ACLS));
        assert_eq!(host, "deb.example.com");
        assert_eq!(port, NonZero::new(8080));

        // An explicit default port is no port: one mirror, not two.
        for (target, expected_host) in [
            (
                "http://deb.example.com:80/debian/dists/sid/Release",
                "deb.example.com",
            ),
            (
                "http://[2001:db8::1]:80/debian/dists/sid/Release",
                "[2001:db8::1]",
            ),
        ] {
            let uri: Uri = target.parse().unwrap();
            let (host, port) = expect_proxy(&preflight_target(&uri, || None, &client, &OPEN_ACLS));
            assert_eq!(host, expected_host, "{target}");
            assert_eq!(port, None, "{target}");
        }
        let uri: Uri = "http://deb.example.com:443/debian/dists/sid/Release"
            .parse()
            .unwrap();
        let (_, port) = expect_proxy(&preflight_target(&uri, || None, &client, &OPEN_ACLS));
        assert_eq!(port, NonZero::new(443), "only the http default folds");

        let uri: Uri = "http://deb.example.com:8080/debian/dists/sid/Release"
            .parse()
            .unwrap();

        // The target gate does not inspect Host on absolute-form requests;
        // the header gate has already enforced its presence for HTTP/1.1.
        // The proxy-client ACL applies here, not the web-interface ACL.
        let proxy_only = ClientAcls {
            proxy_clients: OPEN_ACLS.proxy_clients,
            ..OTHER_HOST_ACLS
        };
        assert!(matches!(
            preflight_target(&uri, || None, &client, &proxy_only),
            Ok(RequestTarget::Proxy { .. })
        ));
        assert_eq!(
            preflight_target(&uri, || None, &client, &OTHER_HOST_ACLS).unwrap_err(),
            RequestRejection::UnauthorizedClient
        );
    }

    #[test]
    fn preflight_target_refuses_an_unauthorized_client_before_the_port_check() {
        for port in ["0", "65536", "nonsense", "8080"] {
            let uri: Uri = format!("http://deb.example.com:{port}/debian/dists/sid/Release")
                .parse()
                .expect("authority syntax");
            assert_eq!(
                preflight_target(&uri, || None, &local_client(), &OTHER_HOST_ACLS).unwrap_err(),
                RequestRejection::UnauthorizedClient,
                "{uri}"
            );
        }
    }

    #[test]
    fn preflight_target_rejects_a_target_without_an_absolute_path() {
        // Authority-form (the shape of a `CONNECT` target) and asterisk-form
        // name no resource path; a `GET` carrying one must not reach the
        // dispatcher or the upstream relay.
        for target in [
            "deb.example.com:80",
            "deb.example.com:8080",
            "127.0.0.1:3142",
            "*",
        ] {
            let uri: Uri = target.parse().unwrap();
            assert_eq!(
                preflight_target(&uri, || LOCALHOST, &local_client(), &OPEN_ACLS).unwrap_err(),
                RequestRejection::InvalidTarget,
                "{target}"
            );
        }
        // An absolute-form target without a path still names the root.
        let uri: Uri = "http://deb.example.com".parse().unwrap();
        assert!(matches!(
            preflight_target(&uri, || None, &local_client(), &OPEN_ACLS),
            Ok(RequestTarget::Proxy { .. })
        ));
    }

    #[test]
    fn preflight_target_rejects_invalid_explicit_ports() {
        for host in ["deb.example.com", "192.0.2.1", "[::1]"] {
            for port in ["0", "65536", "nonsense", "+80"] {
                let uri: Uri = format!("http://{host}:{port}/debian/dists/sid/Release")
                    .parse()
                    .expect("authority syntax");
                assert_eq!(
                    preflight_target(&uri, || None, &local_client(), &OPEN_ACLS).unwrap_err(),
                    RequestRejection::InvalidPort,
                    "{uri}"
                );
            }
        }
    }

    #[test]
    fn preflight_reject_reasons_map_to_fixed_responses() {
        assert_eq!(
            RequestRejection::UnsupportedMethod.response_parts(),
            (StatusCode::METHOD_NOT_ALLOWED, "Method not supported")
        );
        assert_eq!(
            RequestRejection::UnknownMethod.response_parts(),
            (StatusCode::NOT_IMPLEMENTED, "Method not implemented")
        );
        assert_eq!(
            RequestRejection::UnauthorizedClient.response_parts(),
            (StatusCode::FORBIDDEN, "Unauthorized client")
        );
        assert_eq!(
            RequestRejection::UnauthorizedWebif.response_parts(),
            (StatusCode::FORBIDDEN, "Unauthorized client")
        );
        assert_eq!(
            RequestRejection::UnsupportedScheme.response_parts(),
            (StatusCode::BAD_REQUEST, "Unsupported URI scheme")
        );
        assert_eq!(
            RequestRejection::MisdirectedWebif.response_parts(),
            (StatusCode::MISDIRECTED_REQUEST, "Misdirected request")
        );
        assert_eq!(
            RequestRejection::InvalidPort.response_parts(),
            (StatusCode::BAD_REQUEST, "Invalid port")
        );
        assert_eq!(
            RequestRejection::InvalidTarget.response_parts(),
            (StatusCode::BAD_REQUEST, "Invalid request target")
        );
        assert_eq!(
            RequestRejection::BadEncoding.response_parts(),
            (StatusCode::BAD_REQUEST, "Unsupported URL encoding")
        );
        assert_eq!(
            RequestRejection::InvalidValue.response_parts(),
            (StatusCode::BAD_REQUEST, "Unsupported request")
        );
        assert_eq!(
            RequestRejection::UnsafePath.response_parts(),
            (StatusCode::BAD_REQUEST, "Unsupported request")
        );
        assert_eq!(
            RequestRejection::DiffRequest.response_parts(),
            (StatusCode::GONE, "Diff requests are not supported")
        );
        assert_eq!(
            RequestRejection::LoopDetected.response_parts(),
            (StatusCode::LOOP_DETECTED, "Proxy loop detected")
        );
    }

    fn fake_host() -> WireHost {
        WireHost::new("deb.example.com").unwrap()
    }

    fn never_flat_blocked(_: &CacheHost, _: Option<NonZero<u16>>) -> bool {
        false
    }

    fn decide_default(path: &str) -> DispatchOutcome {
        decide_request(
            path,
            fake_host(),
            None,
            &local_client(),
            &[],
            false,
            never_flat_blocked,
            PreciseInstant::now(),
        )
    }

    fn expect_cache(decision: DispatchOutcome) -> ConnectionDetails {
        assert!(
            matches!(decision, DispatchOutcome::Cache(_)),
            "expected Cache outcome, got {decision:?}"
        );
        let conn_details = if let DispatchOutcome::Cache(conn_details) = decision {
            Some(conn_details)
        } else {
            None
        };
        conn_details.expect("asserted above")
    }

    #[test]
    fn cache_outcome_for_pool_deb() {
        let decision = decide_default("/debian/pool/main/f/firefox/firefox_1.0_amd64.deb");
        let conn_details = expect_cache(decision);
        assert_eq!(conn_details.layout(), CacheLayout::StructuredPool);
        assert_eq!(conn_details.cache_name, "firefox_1.0_amd64.deb");
        assert!(conn_details.origin_fields.is_none());
    }

    #[test]
    fn cache_outcome_packages_with_real_arch_records_origin() {
        let decision = decide_default("/debian/dists/sid/main/binary-amd64/Packages.gz");
        let conn_details = expect_cache(decision);
        assert_eq!(conn_details.layout(), CacheLayout::Dists);
        let origin = conn_details
            .origin_fields
            .as_ref()
            .expect("binary-amd64 must record an origin");
        assert_eq!(origin.distribution, "sid");
        assert_eq!(origin.component, "main");
        assert_eq!(origin.architecture, "binary-amd64");
    }

    #[test]
    fn cache_outcome_resolves_alias_once_and_keeps_the_upstream_host() {
        use crate::config::Alias;
        let main = WireHost::new("deb.debian.org").expect("valid host");
        let alias = WireHost::new("ftp.ca.debian.org").expect("valid host");
        let aliases = [Alias {
            main: main.clone().into_cache_host(),
            aliases: vec![alias.clone()],
            remap: false,
        }];
        let decision = decide_request(
            "/debian/pool/main/f/firefox/firefox_1.0_amd64.deb",
            alias.clone(),
            None,
            &local_client(),
            &aliases,
            true,
            never_flat_blocked,
            PreciseInstant::now(),
        );
        let conn_details = expect_cache(decision);
        // The identity every store keys on is the alias' main host ...
        assert_eq!(conn_details.mirror.host(), &main);
        assert_eq!(conn_details.key().mirror.site().host, main.as_cache_host());
        // ... while the dial still goes to the mirror the client named.
        assert_eq!(conn_details.upstream_host, alias);
        assert_eq!(conn_details.remapped_from, None);
        assert_eq!(conn_details.upstream_authority(), "ftp.ca.debian.org");
    }

    /// A passthrough's `Origin` row is alias-resolved too: the verdict carries the
    /// alias' main host for it, next to the host the relay dials.
    #[test]
    fn passthrough_outcome_resolves_alias_once_and_keeps_the_upstream_host() {
        use crate::config::Alias;
        let main = WireHost::new("deb.debian.org").expect("valid host");
        let alias = WireHost::new("ftp.ca.debian.org").expect("valid host");
        let aliases = [Alias {
            main: main.clone().into_cache_host(),
            aliases: vec![alias.clone()],
            remap: false,
        }];
        for (host, resolved) in [(&alias, &main), (&main, &main)] {
            let decision = decide_request(
                "/debian/dists/sid/main/binary-amd64/Packages?x=1",
                host.clone(),
                None,
                &local_client(),
                &aliases,
                true,
                never_flat_blocked,
                PreciseInstant::now(),
            );
            assert!(
                matches!(
                    decision,
                    DispatchOutcome::Passthrough(PassthroughRequest {
                        reason: PassthroughReason::QueryString,
                        ..
                    })
                ),
                "expected a QueryString passthrough, got {decision:?}"
            );
            let hosts = if let DispatchOutcome::Passthrough(PassthroughRequest {
                reason: _,
                upstream_host,
                main_host,
                requested_port: _,
                request_received_at: _,
            }) = decision
            {
                Some((upstream_host, main_host))
            } else {
                None
            };
            let (upstream_host, main_host) = hosts.expect("asserted above");
            assert_eq!(&upstream_host, host);
            assert_eq!(&main_host, resolved);
        }
    }

    /// A `remaps` group differs from an alias in one thing: the fetch goes
    /// to the main host too, for a cached request and a passthrough alike.
    #[test]
    fn remapped_alias_is_fetched_from_the_main_host() {
        use crate::config::Alias;
        let main = WireHost::new("deb.debian.org").expect("valid host");
        let alias = WireHost::new("debian.internal").expect("valid host");
        let aliases = [Alias {
            main: main.clone().into_cache_host(),
            aliases: vec![alias.clone()],
            remap: true,
        }];
        let decide = |path| {
            decide_request(
                path,
                alias.clone(),
                None,
                &local_client(),
                &aliases,
                true,
                never_flat_blocked,
                PreciseInstant::now(),
            )
        };

        let conn_details =
            expect_cache(decide("/debian/pool/main/f/firefox/firefox_1.0_amd64.deb"));
        assert_eq!(conn_details.mirror.host(), &main);
        assert_eq!(conn_details.upstream_host, main);
        assert_eq!(conn_details.remapped_from.as_ref(), Some(&alias));
        assert_eq!(conn_details.upstream_authority(), "deb.debian.org");

        let passthrough = match decide("/debian/dists/sid/main/binary-amd64/Packages?x=1") {
            DispatchOutcome::Passthrough(passthrough) => Some(passthrough),
            DispatchOutcome::Cache(_) | DispatchOutcome::Reject(_) => None,
        }
        .expect("a query string is passed through");
        assert_eq!(passthrough.upstream_host, main);
        assert_eq!(passthrough.main_host, main);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Cache,
        Reject(RequestRejection),
        Passthrough(PassthroughReason),
    }

    fn verdict(decision: &DispatchOutcome) -> Verdict {
        match decision {
            DispatchOutcome::Cache(_) => Verdict::Cache,
            DispatchOutcome::Reject(reason) => Verdict::Reject(*reason),
            DispatchOutcome::Passthrough(passthrough) => Verdict::Passthrough(passthrough.reason),
        }
    }

    #[test]
    fn routing_verdicts() {
        use PassthroughReason as P;
        use RequestRejection as R;
        use Verdict::{Cache, Passthrough, Reject};

        let pool_at = |len: usize| {
            let stem = "f".repeat(len - "_1_all.deb".len());
            format!("/debian/pool/main/f/foo/{stem}_1_all.deb")
        };
        let (at_limit, too_long) = (pool_at(MAX_CACHE_NAME_LEN), pool_at(MAX_CACHE_NAME_LEN + 1));
        let (name_max, too_long_query) = (pool_at(255), format!("{too_long}?x=1"));
        // Each field within its own cap, the joined name far past NAME_MAX.
        let joined = format!(
            "/debian/dists/{}/{}/binary-{}/Release",
            "a".repeat(128),
            "b".repeat(128),
            "c".repeat(120)
        );
        let pool = |rest: &str| format!("/debian/pool/main/{rest}");
        let dists = |rest: &str| format!("/debian/dists/{rest}");

        let cases: [(&str, Verdict); 23] = [
            ("/foo/bar.txt", Passthrough(P::Unrecognized)),
            // The query does not change the verdict for anything uncacheable.
            ("/foo/bar.txt?x=1", Passthrough(P::Unrecognized)),
            (&pool("f/foo/README.txt"), Passthrough(P::NonDebPool)),
            (
                &dists("sid_main_binary-amd64/Release"),
                Passthrough(P::JoinedFieldUnderscore),
            ),
            (
                &dists("sid/main/Translation-en/Packages"),
                Passthrough(P::PackagesOutsideArchitecture),
            ),
            // Query handling precedes the constructed name/layout checks.
            (
                &pool("f/firefox/firefox_1.0_amd64.deb?x=1"),
                Passthrough(P::QueryString),
            ),
            (
                &dists("sid/main/binary-amd64/Packages.gz?"),
                Passthrough(P::QueryString),
            ),
            ("/apt/Packages.gz?a=b&c=d", Passthrough(P::QueryString)),
            (&too_long_query, Passthrough(P::QueryString)),
            ("/flat/dists/sid/InRelease?x=1", Passthrough(P::QueryString)),
            (&joined, Passthrough(P::NameTooLong)),
            (&too_long, Passthrough(P::NameTooLong)),
            (&name_max, Passthrough(P::NameTooLong)),
            (&at_limit, Cache),
            // A structured mirror path under `flat` maps onto the host's flat
            // tree: `/flat/x/pool/main/f/foo/foo_1_amd64.deb` would be cached
            // as the flat entry `/x/foo_1_amd64.deb`.
            (
                "/flat/x/pool/main/f/foo/foo_1.0_amd64.deb",
                Passthrough(P::FlatAnchoredMirror),
            ),
            (
                "/flat/dists/sid/InRelease",
                Passthrough(P::FlatAnchoredMirror),
            ),
            // Only the `flat` segment itself is reserved.
            ("/flatter/pool/main/f/foo/foo_1.0_amd64.deb", Cache),
            // A flat request the blocklist does not hit.
            ("/apt/Packages.gz", Cache),
            ("/foo/../etc/passwd", Reject(R::UnsafePath)),
            // Cache poisoning: the traversal would reach the cache as
            // `debian/victim_1.0_amd64.deb` while the upstream is asked for
            // `/victim_1.0_amd64.deb`.
            (
                "/debian/pool/updates/../../../victim_1.0_amd64.deb",
                Reject(R::InvalidValue),
            ),
            (
                &pool("%2e%2e/%2e%2e/victim_1.0_amd64.deb"),
                Reject(R::InvalidValue),
            ),
            (
                "/debian/dists/../../evil/by-hash/SHA256/4f8878062744fae5ff91f1ad0f3efecc760514381bf029d06bdf7023cfc379ba",
                Reject(R::InvalidValue),
            ),
            // `%ff%fe` survives `parse_request_path` (percent-escapes are kept
            // raw there) and fails UTF-8 validation in `classify_request`.
            (
                &pool("f/foo/foo%ff%fe_1.0_amd64.deb"),
                Reject(R::BadEncoding),
            ),
        ];
        for (path, expected) in cases {
            assert_eq!(verdict(&decide_default(path)), expected, "{path}");
        }
    }

    #[test]
    fn passthrough_flat_blocked_when_blocklist_hits() {
        let decision = decide_request(
            "/apt/Packages.gz",
            fake_host(),
            None,
            &local_client(),
            &[],
            true,
            |_, _| true,
            PreciseInstant::now(),
        );
        assert_eq!(
            verdict(&decision),
            Verdict::Passthrough(PassthroughReason::FlatBlocked)
        );
    }

    /// With `reject_pdiff_requests` set, the pdiff gate fires before parsing:
    /// before the parser could cache a strict patch name, and before the
    /// unsafe-path gate.
    #[test]
    fn pdiff_gate_rejects_before_parsing_when_configured() {
        let unsafe_pdiff = "/debian/dists/sid/main/binary-amd64/Packages.diff/T-example/../escape";
        assert!(is_diff_request_path(unsafe_pdiff));
        assert!(is_unsafe_proxy_path(unsafe_pdiff));
        for path in [
            "/debian/dists/sid/main/binary-amd64/Packages.diff/T-12345",
            unsafe_pdiff,
            "/debian/dists/sid/main/binary-amd64/Packages.diff/T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
            // Spellings the parser normalizes into a cacheable patch name
            // must not slip past the gate.
            "/debian/dists/sid/main/binary-amd64/Packages.diff//T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
            "/debian/dists/sid/main/binary-amd64/Packages.diff/./T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
            "/debian/dists/sid/main/i18n/Translation-en.diff//T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        ] {
            let decision = decide_request(
                path,
                fake_host(),
                None,
                &local_client(),
                &[],
                true,
                never_flat_blocked,
                PreciseInstant::now(),
            );
            assert_eq!(
                verdict(&decision),
                Verdict::Reject(RequestRejection::DiffRequest),
                "{path}"
            );
        }
    }

    /// With the pdiff gate disabled a strict patch name is cached as a
    /// permanent `dists/` entry; any other `.diff/T-` shape, which the
    /// parser does not match, stays a plain unrecognized passthrough.
    #[test]
    fn pdiff_requests_when_not_rejected() {
        let details = expect_cache(decide_default(
            "/debian/dists/sid/main/binary-amd64/Packages.diff/T-2024-09-24-2005.48-F-2024-09-23-2021.00.gz",
        ));
        assert_eq!(details.layout(), CacheLayout::Dists);
        assert_eq!(details.cached_flavor(), CachedFlavor::Permanent);

        assert_eq!(
            verdict(&decide_default(
                "/debian/dists/sid/main/binary-amd64/Packages.diff/T-12345"
            )),
            Verdict::Passthrough(PassthroughReason::Unrecognized)
        );
    }

    /// A field the safety validator refuses is an unsafe-path rejection.
    #[test]
    fn a_refused_field_counts_as_an_unsafe_path() {
        for path in [
            // `%2F` decodes to `/`, which `valid_filename` refuses; the
            // decode happens per field, so the structural parse succeeds.
            "/debian/pool/main/f/foo/foo%2Fbar_1.0_amd64.deb",
            // Decoded, `public%2Fubuntu` would name the same cache file as
            // `public/ubuntu` while the upstream is asked for the `%2F` form.
            "/public%2Fubuntu/dists/noble/InRelease",
        ] {
            let unsafe_before = metrics::UNSAFE_PATH_REJECTED.get();
            assert_eq!(
                verdict(&decide_default(path)),
                Verdict::Reject(RequestRejection::InvalidValue),
                "{path}"
            );
            assert_eq!(
                metrics::UNSAFE_PATH_REJECTED.get(),
                unsafe_before + 1,
                "{path}"
            );
        }
    }
}
