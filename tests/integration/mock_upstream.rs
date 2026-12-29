//! Mock upstream servers for the integration tests: plain-TCP HTTP mocks with
//! various behaviours (slow/trickle delivery, conditional requests, chunked
//! bodies, resumable ranges, error statuses) plus TLS variants.
//!
//! Every mock is a [`MockUpstream`] handle over one accept loop. A responder
//! closure `Fn(&MockRequest, usize) -> Reply` decides per parsed request
//! (and its 1-based request number) what happens on the wire -- a plain
//! response, a truncated or paced body, or a bare close -- and the handle
//! records what arrived: accepted connections, request paths and headers,
//! bytes flushed by paced replies. Named constructors (`fixed`, `routing`,
//! `paced`, `simple`, `resumable`, ...) only pre-package a responder; new
//! mocks build on [`MockUpstream::serve`], not on hand-rolled accept loops.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read as _, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hashbrown::HashMap;
use parking_lot::{Condvar, Mutex};

/// The fixed `Last-Modified` date most mocks attach to their responses.
pub(crate) const MOCK_LAST_MODIFIED: &str = "Wed, 01 Jan 2025 00:00:00 GMT";

/// The `Content-Type` header line a pool mirror sends with a `.deb`.
const DEB_CONTENT_TYPE: &str = "Content-Type: application/vnd.debian.binary-package";

/// How long a lingering mock (see [`Reply::Linger`]) keeps a connection open
/// waiting for the peer to close it.
const LINGER_TIMEOUT: Duration = Duration::from_secs(5);

fn reason_phrase(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason())
        .unwrap_or("Unknown")
}

// ---------------------------------------------------------------------------
// Raw-TCP CONNECT-tunnel target
// ---------------------------------------------------------------------------

/// A raw-TCP tunnel endpoint for the `CONNECT` integration tests.
///
/// A CONNECT tunnel carries opaque bytes (a TLS session in production), not
/// HTTP, so it needs its own primitive rather than the HTTP mocks below. For
/// every accepted connection it spawns a reader thread that drains bytes into a
/// scratch buffer until EOF — i.e. it HOLDS the connection open instead of
/// closing early. Holding open keeps the proxy's server-side
/// `copy_bidirectional` live and the per-client `TunnelPermit` slot
/// occupied, which the concurrency-limit tests depend on; the reader only exits
/// once the proxy closes its write side (relaying a client disconnect), which
/// is what lets those slots free again.
pub(crate) struct TunnelUpstream {
    addr: SocketAddr,
    received: Arc<AtomicUsize>,
}

impl TunnelUpstream {
    /// The `127.0.0.1:<port>` (or `[::1]:<port>`) address; its `Display` is
    /// the exact `CONNECT` target string.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The ephemeral port the mock is listening on — feed it to
    /// `https_tunnel_allowed_ports`.
    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Total bytes drained from all accepted tunnel connections so far — used
    /// to confirm the proxy actually relayed client bytes through the tunnel.
    pub(crate) fn bytes_received(&self) -> usize {
        self.received.load(Ordering::Relaxed)
    }
}

/// Spawn a [`TunnelUpstream`]: an accept loop on `127.0.0.1:0` whose per-
/// connection threads hold each accepted connection open (draining to EOF) for
/// the test's duration. The returned handle keeps the listener thread alive;
/// bind it in the test.
pub(crate) fn spawn_tunnel_upstream() -> TunnelUpstream {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind tunnel upstream");
    spawn_tunnel_upstream_on(listener)
}

/// [`spawn_tunnel_upstream`] on a caller-provided listener, e.g. one on the
/// IPv6 loopback (`testbed::ipv6_loopback`).
pub(crate) fn spawn_tunnel_upstream_on(listener: TcpListener) -> TunnelUpstream {
    let addr = listener.local_addr().expect("local_addr");
    let received = Arc::new(AtomicUsize::new(0));
    let acc = Arc::clone(&received);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let acc = Arc::clone(&acc);
            std::thread::spawn(move || {
                let mut scratch = [0u8; 8192];
                // Hold the connection open, draining until the proxy closes its
                // write side (which it does when the client disconnects).
                loop {
                    match stream.read(&mut scratch) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            acc.fetch_add(n, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    TunnelUpstream { addr, received }
}

// ---------------------------------------------------------------------------
// Request / response primitives
// ---------------------------------------------------------------------------

/// A parsed HTTP request head as seen by a mock upstream.
#[derive(Clone, Debug)]
pub(crate) struct MockRequest {
    /// The request line without the trailing CRLF, e.g. `GET /path HTTP/1.1`.
    pub(crate) line: String,
    /// Header `(name, value)` pairs; names lowercased, values trimmed.
    pub(crate) headers: Vec<(String, String)>,
}

impl MockRequest {
    /// Keep the reader across pooled requests so any bytes already read
    /// from the next head stay available. Ignore incomplete requests.
    fn read(reader: &mut impl BufRead) -> Option<Self> {
        let mut lines = reader.lines();
        let line = lines.next()?.ok()?;
        if line.is_empty() {
            return None;
        }
        let mut headers = Vec::new();
        loop {
            let header = lines.next()?.ok()?;
            if header.is_empty() {
                return Some(Self { line, headers });
            }
            let (name, value) = header.split_once(':')?;
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }

    /// The request path, e.g. `/debian/dists/sid/InRelease`.
    pub(crate) fn path(&self) -> &str {
        self.line.split_whitespace().nth(1).unwrap_or("/")
    }

    /// Whether this is a `GET` for a path ending in `suffix`.
    pub(crate) fn is_get_of(&self, suffix: &str) -> bool {
        self.line.starts_with("GET ") && self.path().ends_with(suffix)
    }

    /// Case-insensitive header lookup (`name` must be lowercase).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// How the `Content-Length` header of a [`ResponseSpec`] is derived.
#[derive(Clone, Copy)]
enum ContentLength {
    /// The true body length.
    FromBody,
    /// A lie, for truncation mocks: announce this many bytes.
    Announced(usize),
    /// No header at all (chunked or close-delimited bodies).
    Omitted,
}

/// A response for [`write_response`]: status, extra header lines (without
/// CRLF), and body. `Content-Length` is emitted automatically from the body
/// length unless [`Self::announced_len`] overrides it (for truncation mocks)
/// or [`Self::without_content_length`] drops it.
#[derive(Clone)]
pub(crate) struct ResponseSpec {
    status: u16,
    extra_headers: Vec<String>,
    body: Vec<u8>,
    content_length: ContentLength,
}

impl ResponseSpec {
    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self {
            status,
            extra_headers: Vec::new(),
            body: body.as_ref().to_vec(),
            content_length: ContentLength::FromBody,
        }
    }

    /// `200` + `body` with the Debian package content type and the fixed
    /// `Last-Modified`, as a pool mirror serves a `.deb`.
    pub(crate) fn deb(body: impl AsRef<[u8]>) -> Self {
        Self::new(200, body)
            .header(DEB_CONTENT_TYPE)
            .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}"))
    }

    /// The answer to an open-ended `Range: bytes={start}-` request against
    /// `body`: 206 with `Content-Range` for a satisfiable offset, 416 past the
    /// end, plain 200 when no range was requested.
    pub(crate) fn ranged(body: &[u8], range_start: Option<usize>) -> Self {
        let len = body.len();
        match range_start {
            Some(start) if start >= len => {
                Self::new(416, b"").header(format!("Content-Range: bytes */{len}"))
            }
            Some(start) => Self::new(206, &body[start..])
                .header(format!("Content-Range: bytes {start}-{}/{len}", len - 1)),
            None => Self::new(200, body),
        }
    }

    /// A `Transfer-Encoding: chunked` body: `chunks` on the wire in that
    /// framing, terminated by the zero-length chunk, with no `Content-Length`.
    pub(crate) fn chunked(status: u16, chunks: &[&[u8]]) -> Self {
        let mut body = Vec::new();
        for chunk in chunks {
            body.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            body.extend_from_slice(chunk);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");
        Self::new(status, body)
            .header("Transfer-Encoding: chunked")
            .without_content_length()
    }

    /// Append an extra header line, e.g. `"Content-Type: text/plain"`.
    pub(crate) fn header(mut self, line: impl Into<String>) -> Self {
        self.extra_headers.push(line.into());
        self
    }

    /// Announce this `Content-Length` instead of the true body length.
    pub(crate) fn announced_len(mut self, len: usize) -> Self {
        self.content_length = ContentLength::Announced(len);
        self
    }

    /// Announce `Connection: close` unless the responder chose a
    /// `Connection` header itself. For a reply that closes after the
    /// response: without it, hyper's client pools the connection and can
    /// hand it to the next request before the close arrives, failing that
    /// request (`SendRequest`) -- a flake under load, not a daemon bug.
    fn announcing_close(self) -> Self {
        let chosen = self.extra_headers.iter().any(|h| {
            h.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("connection"))
        });
        if chosen {
            self
        } else {
            self.header("Connection: close")
        }
    }

    /// Emit no `Content-Length` header (close-delimited or chunked bodies).
    pub(crate) fn without_content_length(mut self) -> Self {
        self.content_length = ContentLength::Omitted;
        self
    }

    /// Serialize the head: status line, `Content-Length`, the extra headers,
    /// blank line.
    fn head(&self) -> String {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\n",
            self.status,
            reason_phrase(self.status)
        );
        let content_length = match self.content_length {
            ContentLength::FromBody => Some(self.body.len()),
            ContentLength::Announced(len) => Some(len),
            ContentLength::Omitted => None,
        };
        if let Some(len) = content_length {
            write!(head, "Content-Length: {len}\r\n").expect("String write");
        }
        for h in &self.extra_headers {
            head.push_str(h);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        head
    }
}

/// Serialize `spec` onto `stream`: head, body, flush.
/// Write head and body as **one** `write_all`.
///
/// Two writes usually coalesce into one segment, but not reliably under load:
/// the head can go out on its own while the body is still being queued. Tests
/// that describe a body prefix arriving "in the same segment as the head"
/// (`smuggled_response`, and every relay test that depends on the daemon
/// seeing head and body in one read) then see the daemon read only the head,
/// and the behaviour under test never triggers. Building one buffer makes the
/// precondition hold by construction rather than by luck.
fn write_response(stream: &mut impl Write, spec: &ResponseSpec) -> std::io::Result<()> {
    let head = spec.head();
    let mut out = Vec::with_capacity(head.len() + spec.body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&spec.body);
    stream.write_all(&out)?;
    stream.flush()
}

/// What a [`MockUpstream`] responder does with one connection.
pub(crate) enum Reply {
    /// Write the response, then close the connection.
    Respond(ResponseSpec),
    /// Write the response, then keep the connection open and answer every
    /// further request the peer sends on it (each through the responder
    /// again, recorded like the first) until the peer closes it or
    /// [`LINGER_TIMEOUT`] elapses: a keep-alive upstream, for pool-reuse
    /// tests and for chunked bodies whose end must not be signalled by EOF.
    /// `connection_count()` still counts connections, so a reused connection
    /// shows up as one accept and several `recorded_paths()`.
    Linger(ResponseSpec),
    /// Write the head (announcing the full body length), then only the first
    /// `send_bytes` of the body in 512-byte flushed chunks, then close: an
    /// upstream that dies mid-body.
    Truncate {
        spec: ResponseSpec,
        send_bytes: usize,
    },
    /// Write the head, then the body in `chunk`-byte pieces, each flushed
    /// (bumping [`MockUpstream::sent_bytes`]) and followed by a `delay`
    /// sleep -- so the first piece rides out right behind the head and the
    /// connection closes `delay` after the last one. Tests time their rate
    /// windows against that shape (`splice_slow_client_still_caches_correctly`
    /// needs the last byte in before the daemon's window fills). With
    /// `lead`, the sleep instead *precedes* every piece, for a mock whose
    /// first byte must not land at t=0.
    Paced {
        spec: ResponseSpec,
        chunk: usize,
        delay: Duration,
        lead: bool,
    },
    /// Write the head and the first `send_bytes` of the body (flushed,
    /// bumping [`MockUpstream::sent_bytes`]), then wait until the test opens
    /// `gate` -- or [`Gate::MAX_WAIT`] passes -- before writing the rest and
    /// closing: an upstream a test holds mid-body until the daemon reached a
    /// state it can observe, without betting on a sleep.
    Held {
        spec: ResponseSpec,
        send_bytes: usize,
        gate: Gate,
    },
    /// Write these bytes verbatim, then close: for heads the `ResponseSpec`
    /// serializer cannot produce (bare-LF line endings, deliberate garbage).
    Raw(Vec<u8>),
    /// Write these bytes straight onto the TCP socket beneath the TLS
    /// session, then close: a corrupted record, as a middlebox mangling the
    /// stream produces, for a client that has a request in flight. On a
    /// plain mock it is [`Self::Raw`].
    #[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
    Garble(Vec<u8>),
    /// Close without responding: a dead upstream.
    Close,
}

/// A one-shot gate a [`Reply::Held`] waits on; cloning shares it, so the
/// test keeps one clone to [`Self::open`] while the responder hands another
/// to the reply.
#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    /// How long a held reply waits for [`Self::open`] before it gives up
    /// and sends the rest anyway: a test that failed before opening the
    /// gate must not wedge the mock thread.
    pub(crate) const MAX_WAIT: Duration = Duration::from_secs(30);

    pub(crate) fn open(&self) {
        let (open, cond) = &*self.0;
        *open.lock() = true;
        cond.notify_all();
    }

    /// Block until [`Self::open`], or [`Self::MAX_WAIT`] passed. For a
    /// responder that must hold before even the response head.
    pub(crate) fn wait(&self) {
        let (open, cond) = &*self.0;
        cond.wait_while_for(&mut open.lock(), |open| !*open, Self::MAX_WAIT);
    }
}

/// Whether the connection should be held open after the reply was written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterReply {
    Close,
    Linger,
}

/// Put `reply` on the wire. Errors are the peer's (the proxy aborting
/// mid-response on purpose) and end the connection.
fn write_reply(
    stream: &mut impl Write,
    reply: &Reply,
    sent_bytes: &AtomicUsize,
) -> std::io::Result<AfterReply> {
    match reply {
        Reply::Respond(spec) => {
            write_response(stream, spec)?;
            Ok(AfterReply::Close)
        }
        Reply::Linger(spec) => {
            write_response(stream, spec)?;
            Ok(AfterReply::Linger)
        }
        Reply::Truncate { spec, send_bytes } => {
            stream.write_all(spec.head().as_bytes())?;
            let send = (*send_bytes).min(spec.body.len());
            for chunk in spec.body[..send].chunks(512) {
                stream.write_all(chunk)?;
                stream.flush()?;
            }
            Ok(AfterReply::Close)
        }
        Reply::Paced {
            spec,
            chunk,
            delay,
            lead,
        } => {
            stream.write_all(spec.head().as_bytes())?;
            for piece in spec.body.chunks(*chunk) {
                if *lead {
                    std::thread::sleep(*delay);
                }
                stream.write_all(piece)?;
                stream.flush()?;
                sent_bytes.fetch_add(piece.len(), Ordering::Release);
                if !*lead {
                    std::thread::sleep(*delay);
                }
            }
            Ok(AfterReply::Close)
        }
        Reply::Held {
            spec,
            send_bytes,
            gate,
        } => {
            let (prefix, rest) = spec.body.split_at((*send_bytes).min(spec.body.len()));
            let mut out = spec.head().into_bytes();
            out.extend_from_slice(prefix);
            stream.write_all(&out)?;
            stream.flush()?;
            sent_bytes.fetch_add(prefix.len(), Ordering::Release);
            gate.wait();
            stream.write_all(rest)?;
            stream.flush()?;
            sent_bytes.fetch_add(rest.len(), Ordering::Release);
            Ok(AfterReply::Close)
        }
        Reply::Raw(bytes) => {
            stream.write_all(bytes)?;
            stream.flush()?;
            Ok(AfterReply::Close)
        }
        #[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
        Reply::Garble(bytes) => {
            stream.write_all(bytes)?;
            stream.flush()?;
            Ok(AfterReply::Close)
        }
        Reply::Close => Ok(AfterReply::Close),
    }
}

/// A responder that answers every request with a copy of `spec`.
fn fixed_reply(spec: ResponseSpec) -> impl Fn(&MockRequest, usize) -> Reply {
    let spec = spec.announcing_close();
    move |_, _| Reply::Respond(spec.clone())
}

/// Path -> answer table for [`MockUpstream::routes`].
type RouteTable = Arc<Mutex<HashMap<String, Route>>>;

#[derive(Clone)]
enum Route {
    Body(Vec<u8>),
    /// A 304 to a request with `If-Modified-Since`, else the body.
    Unmodified(Vec<u8>),
    /// A 304 whatever the request.
    Always304,
}

// ---------------------------------------------------------------------------
// The handle
// ---------------------------------------------------------------------------

/// Handle to a running mock upstream: its address plus everything it
/// recorded. Cloning shares the recorders; the listener lives until the
/// process exits.
#[derive(Clone)]
pub(crate) struct MockUpstream {
    /// The listening address; its IP is the host of [`Self::url`].
    addr: SocketAddr,
    /// Includes failed TLS probes and peers that close before sending a request.
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<MockRequest>>>,
    sent_bytes: Arc<AtomicUsize>,
    routes: RouteTable,
    #[cfg(not(feature = "webpki-roots"))]
    ca_pem: Option<String>,
    /// The SNI host name of every TLS connection that sent a request, in
    /// accept order; `None` for a handshake without SNI.
    #[cfg(not(feature = "webpki-roots"))]
    server_names: Arc<Mutex<Vec<Option<String>>>>,
}

impl MockUpstream {
    /// The ephemeral port the mock listens on.
    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }

    /// `http://<host>:<port><path>` -- the URL a client sends the proxy; the
    /// host is `127.0.0.1`, or `[::1]` for a mock on the IPv6 loopback.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// `<host>:<port>/<rel>` -- the cache-relative path (mirror directory
    /// plus mirror-relative file path) of something fetched from this mock.
    /// The host directory is the URI authority, so an IPv6 host is bracketed.
    pub(crate) fn cache_rel(&self, rel: &str) -> String {
        format!("{}/{rel}", self.addr)
    }

    /// Accepted connections so far (see the field doc for what that counts).
    pub(crate) fn connection_count(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    /// Every request path parsed so far, in arrival order.
    pub(crate) fn recorded_paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .iter()
            .map(|req| req.path().to_owned())
            .collect()
    }

    pub(crate) fn recorded_requests(&self) -> Vec<MockRequest> {
        self.requests.lock().clone()
    }

    #[track_caller]
    pub(crate) fn only_request(&self) -> MockRequest {
        let mut requests = self.recorded_requests();
        assert_eq!(
            requests.len(),
            1,
            "expected one upstream request: {requests:?}"
        );
        requests.pop().expect("one request")
    }

    /// Body bytes flushed by [`Reply::Paced`] replies so far.
    pub(crate) fn sent_bytes(&self) -> usize {
        self.sent_bytes.load(Ordering::Acquire)
    }

    /// The self-signed CA certificate (PEM) of a [`Self::tls`] mock.
    #[cfg(not(feature = "webpki-roots"))]
    pub(crate) fn ca_pem(&self) -> &str {
        self.ca_pem.as_deref().expect("not a TLS mock")
    }

    /// The SNI host name each TLS connection of a [`Self::tls`] mock sent
    /// with its handshake, `None` without one (a client dialling an IP
    /// literal sends none, RFC 6066 §3), for every connection that got as
    /// far as a request.
    #[cfg(not(feature = "webpki-roots"))]
    pub(crate) fn recorded_server_names(&self) -> Vec<Option<String>> {
        self.server_names.lock().clone()
    }

    /// Register (or replace) the body served for an exact request path by a
    /// [`Self::routes`] mock. Takes effect for the next request.
    pub(crate) fn route(&self, path: &str, body: &[u8]) {
        self.set_route(path, Route::Body(body.to_vec()));
    }

    /// [`Self::route`] answering 304 to a request with `If-Modified-Since`.
    pub(crate) fn route_unmodified(&self, path: &str, body: &[u8]) {
        self.set_route(path, Route::Unmodified(body.to_vec()));
    }

    /// [`Self::route`] answering 304 even to an unconditional request.
    pub(crate) fn route_always_304(&self, path: &str) {
        self.set_route(path, Route::Always304);
    }

    fn set_route(&self, path: &str, route: Route) {
        self.routes.lock().insert(path.to_owned(), route);
    }

    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            connections: Arc::new(AtomicUsize::new(0)),
            requests: Arc::default(),
            sent_bytes: Arc::new(AtomicUsize::new(0)),
            routes: Arc::default(),
            #[cfg(not(feature = "webpki-roots"))]
            ca_pem: None,
            #[cfg(not(feature = "webpki-roots"))]
            server_names: Arc::default(),
        }
    }

    /// Record a parsed request head; returns its 1-based request number,
    /// counted across every connection (a request riding a pooled connection
    /// is the next number, not its connection's).
    fn record(&self, req: &MockRequest) -> usize {
        let mut requests = self.requests.lock();
        requests.push(req.clone());
        requests.len()
    }

    // -- constructors -------------------------------------------------------

    /// Bind an ephemeral listener on 127.0.0.1 and answer every request, on a
    /// fresh thread per connection, with `reply(&request, request_number)`.
    pub(crate) fn serve<F>(reply: F) -> Self
    where
        F: Fn(&MockRequest, usize) -> Reply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind mock upstream");
        Self::serve_on(listener, reply)
    }

    /// Like [`Self::serve`], but on a caller-provided listener -- for tests
    /// that need the port known (and refusing connections) before the
    /// upstream comes up, e.g. to drive the proxy's connect-retry loop.
    pub(crate) fn serve_on<F>(listener: TcpListener, reply: F) -> Self
    where
        F: Fn(&MockRequest, usize) -> Reply + Send + Sync + 'static,
    {
        let addr = listener.local_addr().expect("local_addr");
        let this = Self::new(addr);
        let handle = this.clone();
        let reply = Arc::new(reply);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let handle = handle.clone();
                let reply = Arc::clone(&reply);
                std::thread::spawn(move || {
                    handle.connections.fetch_add(1, Ordering::Relaxed);
                    handle.handle_connection(stream, &*reply);
                });
            }
        });
        this
    }

    /// One plain-TCP connection: parse, record, reply; while the responder
    /// asks to linger, do the same for the next request on the connection.
    /// The read timeout ends an idle keep-alive connection, so a pooled
    /// connection the proxy never reuses sees a clean close, not a reset.
    fn handle_connection(&self, stream: TcpStream, reply: impl Fn(&MockRequest, usize) -> Reply) {
        stream
            .set_read_timeout(Some(LINGER_TIMEOUT))
            .expect("set_read_timeout");
        let mut reader = BufReader::new(stream);
        while let Some(req) = MockRequest::read(&mut reader) {
            let req_num = self.record(&req);
            let reply = reply(&req, req_num);
            match write_reply(reader.get_mut(), &reply, &self.sent_bytes) {
                Ok(AfterReply::Linger) => {}
                Ok(AfterReply::Close) | Err(_) => return,
            }
        }
    }

    /// One response for everyone: drain the request head, write `spec`, close.
    pub(crate) fn fixed(spec: ResponseSpec) -> Self {
        Self::serve(fixed_reply(spec))
    }

    /// Every request answered with `bytes` verbatim (see [`Reply::Raw`]).
    pub(crate) fn raw(bytes: &[u8]) -> Self {
        let bytes = bytes.to_vec();
        Self::serve(move |_, _| Reply::Raw(bytes.clone()))
    }

    /// [`Self::fixed`] on a caller-provided listener (see [`Self::serve_on`]).
    pub(crate) fn fixed_on(listener: TcpListener, spec: ResponseSpec) -> Self {
        Self::serve_on(listener, fixed_reply(spec))
    }

    /// Like [`Self::fixed`], but holding each connection open after the
    /// response (see [`Reply::Linger`]).
    #[cfg(feature = "splice")]
    pub(crate) fn linger(spec: ResponseSpec) -> Self {
        Self::serve(move |_, _| Reply::Linger(spec.clone()))
    }

    /// Routing mock: `respond` maps each parsed request to a [`ResponseSpec`];
    /// the connection closes after it, announced by `Connection: close`
    /// unless the spec sets its own `Connection` header
    /// ([`ResponseSpec::announcing_close`]). Requested paths are recorded
    /// like everywhere else -- assert on [`Self::recorded_paths`].
    pub(crate) fn routing<F>(respond: F) -> Self
    where
        F: Fn(&MockRequest) -> ResponseSpec + Send + Sync + 'static,
    {
        Self::serve(move |req, _| Reply::Respond(respond(req).announcing_close()))
    }

    /// A path table filled through [`Self::route`], served with
    /// `Connection: close` and a lingering drain so the client sees a clean
    /// close; unknown paths 404. For the by-hash integrity tests, which
    /// re-route a path mid-test.
    pub(crate) fn routes() -> Self {
        let routes = RouteTable::default();
        let table = Arc::clone(&routes);
        let mut this = Self::serve(move |req, _| {
            let route = table.lock().get(req.path()).cloned();
            let not_modified = || ResponseSpec::new(304, Vec::new()).without_content_length();
            let spec = match route {
                Some(Route::Always304) => not_modified(),
                Some(Route::Unmodified(_)) if req.header("if-modified-since").is_some() => {
                    not_modified()
                }
                Some(Route::Body(body) | Route::Unmodified(body)) => ResponseSpec::new(200, body),
                None => ResponseSpec::new(404, Vec::new()),
            };
            Reply::Linger(spec.header("Connection: close"))
        });
        this.routes = routes;
        this
    }

    /// Paced delivery of `spec` (no lead pause): see [`Reply::Paced`].
    pub(crate) fn paced(spec: ResponseSpec, chunk: usize, delay: Duration) -> Self {
        Self::serve(move |_, _| Reply::Paced {
            spec: spec.clone(),
            chunk,
            delay,
            lead: false,
        })
    }

    // -- pre-packaged responders --------------------------------------------

    /// A fixed 200 body with the given content type and the fixed `Last-Modified`.
    #[cfg(feature = "splice")]
    pub(crate) fn simple(body: &[u8], content_type: &str) -> Self {
        Self::fixed(
            ResponseSpec::new(200, body)
                .header(format!("Content-Type: {content_type}"))
                .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}")),
        )
    }

    /// A configurable status code and text/plain body.
    pub(crate) fn status(status: u16, body: &[u8]) -> Self {
        Self::fixed(ResponseSpec::new(status, body).header("Content-Type: text/plain"))
    }

    /// A 10 KB octet-stream body (repeating `0..=255`, see
    /// [`resume_test_body`]) delivered in 500-byte chunks with a 100 ms pause
    /// after each. Announces the close that follows every paced reply, so a
    /// pooling backend never reuses the connection into the mock's FIN.
    pub(crate) fn slow() -> Self {
        Self::paced(
            ResponseSpec::new(200, resume_test_body(10_000))
                .header("Content-Type: application/octet-stream")
                .header("Connection: close"),
            500,
            Duration::from_millis(100),
        )
    }

    /// `body` as an octet-stream trickled in 4 KiB chunks with a 50 ms pause
    /// after each, giving joining clients time to connect while the download
    /// is in progress. Announces the close that follows every paced reply,
    /// so a pooling backend never reuses the connection into the mock's FIN.
    pub(crate) fn trickle(body: &[u8]) -> Self {
        Self::paced(
            ResponseSpec::new(200, body)
                .header("Content-Type: application/octet-stream")
                .header("Connection: close"),
            4096,
            Duration::from_millis(50),
        )
    }

    /// `body` as an octet-stream in `chunk_size` pieces `chunk_delay` apart;
    /// [`Self::sent_bytes`] tracks the flushed prefix. Announces the close
    /// that follows every paced reply, like [`Self::trickle`].
    pub(crate) fn metered(body: &[u8], chunk_size: usize, chunk_delay: Duration) -> Self {
        Self::paced(
            ResponseSpec::new(200, body)
                .header("Content-Type: application/octet-stream")
                .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}"))
                .header("Connection: close"),
            chunk_size,
            chunk_delay,
        )
    }

    /// Answers 304 whenever the request is conditional (`If-Modified-Since`
    /// or `If-None-Match` present), else 200 with `body`. Assert on
    /// [`Self::recorded_requests`] for what the proxy sent.
    pub(crate) fn conditional(body: &[u8], content_type: &str) -> Self {
        let body = body.to_vec();
        let content_type = content_type.to_owned();
        Self::routing(move |req| {
            if req.header("if-modified-since").is_some() || req.header("if-none-match").is_some() {
                ResponseSpec::new(304, Vec::new()).without_content_length()
            } else {
                ResponseSpec::new(200, &body)
                    .header(format!("Content-Type: {content_type}"))
                    .header(format!("Last-Modified: {MOCK_LAST_MODIFIED}"))
            }
        })
    }

    /// Range-capable mock for the resume tests.
    ///
    /// `fail_schedule` is a list of `(request_number, bytes_to_send)` pairs.
    /// When the upstream receives request number N (1-based, counted across
    /// connections: a request on a pooled connection is the next number) and
    /// N is in the schedule, it sends only `bytes_to_send` bytes of body
    /// before closing the connection. All other requests are served normally
    /// with full Range support and the connection is kept open for pooling.
    ///
    /// Every response carries the strong `ETag: "resume-fixed"` — the proxy
    /// only attempts a resume when the partial carries a stored upstream `ETag`
    /// (see `prepare_partial_resume` in `src/partial_file.rs`), so an ETag-less mock
    /// would silently degrade every resume test into a fresh-download test.
    pub(crate) fn resumable(body: &[u8], fail_schedule: &[(usize, usize)]) -> Self {
        Self::resumable_spec(body, fail_schedule, true)
    }

    /// [`Self::resumable`] whose responses carry no `Last-Modified`, so the
    /// proxy synthesizes one.
    #[cfg(feature = "splice")]
    pub(crate) fn resumable_undated(body: &[u8], fail_schedule: &[(usize, usize)]) -> Self {
        Self::resumable_spec(body, fail_schedule, false)
    }

    fn resumable_spec(body: &[u8], fail_schedule: &[(usize, usize)], dated: bool) -> Self {
        let body = body.to_vec();
        let schedule: Vec<(usize, usize)> = fail_schedule.to_vec();
        Self::serve(move |req, req_num| {
            let mut spec =
                ResponseSpec::ranged(&body, parse_range_start(req)).header(DEB_CONTENT_TYPE);
            if dated {
                spec = spec.header(format!("Last-Modified: {MOCK_LAST_MODIFIED}"));
            }
            let fail_after = schedule
                .iter()
                .find(|(n, _)| *n == req_num)
                .map(|(_, bytes)| *bytes);
            let connection = if fail_after.is_some() || spec.status == 416 {
                "close"
            } else {
                "keep-alive"
            };
            let spec = spec
                .header("ETag: \"resume-fixed\"")
                .header("Accept-Ranges: bytes")
                .header(format!("Connection: {connection}"));
            match fail_after {
                Some(send_bytes) => Reply::Truncate { spec, send_bytes },
                None => Reply::Linger(spec),
            }
        })
    }

    /// Range-capable like [`Self::resumable`], but no response carries a
    /// validator: a `206` need not repeat `Last-Modified` (RFC 9110
    /// §15.3.7), and this one repeats neither. Only resumes a seeded partial
    /// that carries a stored `ETag` (the proxy's resume gate), and closes
    /// after each response.
    pub(crate) fn resumable_without_validators(body: &[u8]) -> Self {
        Self::ranged_closing(body, None)
    }

    /// Range-capable, but ignores `If-Range`: every response carries `ETag:
    /// {etag}` and a `Range` request always gets its 206 -- the upstream bug
    /// a resume must catch when the partial was stored under another tag.
    /// Closes after each response.
    pub(crate) fn ignoring_if_range(body: &[u8], etag: &str) -> Self {
        Self::ranged_closing(body, Some(etag))
    }

    /// Range-capable, ignoring `If-Range`, closing after each response; the
    /// only validator is `etag`, if any.
    fn ranged_closing(body: &[u8], etag: Option<&str>) -> Self {
        let body = body.to_vec();
        let etag = etag.map(|etag| format!("ETag: {etag}"));
        Self::serve(move |req, _| {
            let mut spec =
                ResponseSpec::ranged(&body, parse_range_start(req)).header(DEB_CONTENT_TYPE);
            if let Some(etag) = &etag {
                spec = spec.header(etag.clone());
            }
            Reply::Respond(
                spec.header("Accept-Ranges: bytes")
                    .header("Connection: close"),
            )
        })
    }

    /// Always serves `body_v2` with a new `ETag`. When a Range + If-Range
    /// request arrives with the old entity's `ETag`, the Range is ignored and
    /// the full new body returned with 200 (per RFC 9110 §13.1.5).
    pub(crate) fn changed(body_v2: &[u8], old_etag: &str) -> Self {
        let v2 = body_v2.to_vec();
        let old_etag = old_etag.to_owned();
        Self::serve(move |req, _| {
            let if_range_stale = req
                .header("if-range")
                .is_some_and(|ir| ir.eq_ignore_ascii_case(&old_etag));
            let range_start = if if_range_stale {
                None
            } else {
                parse_range_start(req)
            };
            Reply::Linger(
                ResponseSpec::ranged(&v2, range_start)
                    .header(DEB_CONTENT_TYPE)
                    .header("Last-Modified: Thu, 02 Jan 2025 12:00:00 GMT")
                    .header("ETag: \"resume-v2\"")
                    .header("Accept-Ranges: bytes")
                    .header("Connection: keep-alive"),
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Range helpers (resume tests)
// ---------------------------------------------------------------------------

/// A deterministic body of `size` bytes -- repeating `0..=255`, so any slice
/// of it identifies its own offset. The default test payload everywhere a
/// body's *content* has to be verified.
pub(crate) fn resume_test_body(size: usize) -> Vec<u8> {
    (0u8..=255).cycle().take(size).collect()
}

/// Parse an open-ended `Range: bytes=N-` request header into its offset.
pub(crate) fn parse_range_start(req: &MockRequest) -> Option<usize> {
    req.header("range")
        .and_then(|r| r.strip_prefix("bytes="))
        .and_then(|s| s.strip_suffix('-'))
        .and_then(|n| n.parse::<usize>().ok())
}

// ---------------------------------------------------------------------------
// TLS mocks
// ---------------------------------------------------------------------------

/// Options for [`MockUpstream::tls`].
#[derive(Default)]
pub(crate) struct TlsOpts<'a> {
    /// Protocol versions to offer; empty means the rustls defaults
    /// (TLS 1.2 + 1.3).
    pub(crate) versions: &'a [&'static rustls::SupportedProtocolVersion],
    /// Also answer plain HTTP on the same port, like a mirror serving both
    /// schemes: a connection whose first byte is not a TLS handshake record
    /// is handled as by [`MockUpstream::serve`].
    pub(crate) also_plain: bool,
    /// From this 1-based accepted connection on, present a second, unrelated
    /// self-signed certificate that [`MockUpstream::ca_pem`] does not cover --
    /// what an interceptor, or a mirror whose certificate broke, shows.
    pub(crate) impostor_from: Option<usize>,
    /// Whether to accept a TLS handshake on this 1-based connection.
    /// Plain HTTP bypasses the callback when `also_plain` is set.
    pub(crate) accept_tls: Option<Arc<dyn Fn(usize) -> bool + Send + Sync>>,
}

/// Build a rustls server config with a fresh self-signed certificate for
/// `127.0.0.1`, `::1` and `localhost`. If `versions` is empty, uses rustls
/// defaults (TLS 1.2 + 1.3).
/// Returns the config and the CA certificate. Each certificate gets its
/// own subject, so several mocks' PEMs concatenated form a usable trust
/// bundle: OpenSSL looks an issuer up by subject name and would otherwise
/// find only the first of several identically named roots.
fn tls_server_config(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<rustls::ServerConfig>, rcgen::Certificate) {
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    let mut params =
        rcgen::CertificateParams::new(["127.0.0.1", "::1", "localhost"].map(str::to_owned))
            .expect("mock certificate names");
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!(
            "apt-cacher-rs mock upstream {}",
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ),
    );
    let key_pair = rcgen::KeyPair::generate().expect("mock TLS key");
    let cert = params.self_signed(&key_pair).expect("mock TLS certificate");

    let certs = vec![cert.der().clone()];
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).expect("parse key");
    let versions = if versions.is_empty() {
        rustls::DEFAULT_VERSIONS
    } else {
        versions
    };
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let server_config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(versions)
        .expect("mock TLS versions supported by AWS-LC")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    (Arc::new(server_config), cert)
}

impl MockUpstream {
    /// TLS analogue of [`Self::serve`] with a fresh self-signed certificate
    /// ([`Self::ca_pem`]): per connection, complete a rustls handshake, read
    /// and record the request head, write `reply`. A [`Reply::Linger`] keeps
    /// the connection open for the next request, like the plain mock; every
    /// other reply closes it right away with `close_notify` + FIN --
    /// mirroring production upstreams that honor `Connection: close`
    /// aggressively.
    pub(crate) fn tls<F>(opts: TlsOpts<'_>, reply: F) -> Self
    where
        F: Fn(&MockRequest, usize) -> Reply + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind TLS upstream");
        Self::tls_on(listener, opts, reply)
    }

    /// [`Self::tls`] on a caller-provided listener, e.g. one on the IPv6
    /// loopback (`testbed::ipv6_loopback`); the certificate covers `::1`
    /// too.
    pub(crate) fn tls_on<F>(listener: TcpListener, opts: TlsOpts<'_>, reply: F) -> Self
    where
        F: Fn(&MockRequest, usize) -> Reply + Send + Sync + 'static,
    {
        let TlsOpts {
            versions,
            also_plain,
            impostor_from,
            accept_tls,
        } = opts;
        let (server_config, cert) = tls_server_config(versions);
        let impostor_config = impostor_from.map(|_| tls_server_config(versions).0);
        let addr = listener.local_addr().expect("local_addr");
        let this = Self {
            #[cfg(not(feature = "webpki-roots"))]
            ca_pem: Some(cert.pem()),
            ..Self::new(addr)
        };
        drop(cert);
        let handle = this.clone();
        let reply = Arc::new(reply);

        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(tcp_stream) = stream else { break };
                let server_config = Arc::clone(&server_config);
                let impostor_config = impostor_config.clone();
                let accept_tls = accept_tls.clone();
                let handle = handle.clone();
                let reply = Arc::clone(&reply);
                std::thread::spawn(move || {
                    let conn_num = handle.connections.fetch_add(1, Ordering::Relaxed) + 1;

                    if also_plain {
                        // A TLS connection opens with a handshake record
                        // (content type 22); anything else is plain HTTP.
                        let mut first = [0u8; 1];
                        tcp_stream
                            .set_read_timeout(Some(LINGER_TIMEOUT))
                            .expect("set_read_timeout");
                        match tcp_stream.peek(&mut first) {
                            Ok(1) if first[0] != 0x16 => {
                                handle.handle_connection(tcp_stream, &*reply);
                                return;
                            }
                            Ok(_) | Err(_) => {}
                        }
                    }

                    if accept_tls.is_some_and(|accept| !accept(conn_num)) {
                        return;
                    }

                    let server_config = match (impostor_from, impostor_config) {
                        (Some(from), Some(impostor)) if conn_num >= from => impostor,
                        _ => server_config,
                    };
                    let mut tls_conn =
                        rustls::ServerConnection::new(server_config).expect("tls server conn");
                    let mut tcp_ref = &tcp_stream;
                    let mut reader =
                        BufReader::new(rustls::Stream::new(&mut tls_conn, &mut tcp_ref));

                    tcp_stream
                        .set_read_timeout(Some(LINGER_TIMEOUT))
                        .expect("set_read_timeout");
                    #[cfg(not(feature = "webpki-roots"))]
                    let mut sni_recorded = false;
                    loop {
                        let Some(req) = MockRequest::read(&mut reader) else {
                            return;
                        };
                        #[cfg(not(feature = "webpki-roots"))]
                        if !sni_recorded {
                            sni_recorded = true;
                            handle
                                .server_names
                                .lock()
                                .push(reader.get_ref().conn.server_name().map(str::to_owned));
                        }
                        let req_num = handle.record(&req);

                        let reply = reply(&req, req_num);
                        #[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
                        if let Reply::Garble(bytes) = &reply {
                            // Beneath the session: the bytes go out as they
                            // are, the connection is then simply closed.
                            drop((&tcp_stream).write_all(bytes));
                            return;
                        }
                        match write_reply(reader.get_mut(), &reply, &handle.sent_bytes) {
                            Ok(AfterReply::Linger) => {}
                            Ok(AfterReply::Close) | Err(_) => break,
                        }
                    }
                    drop(reader.get_mut().flush());
                    tls_conn.send_close_notify();
                    drop(tls_conn.write_tls(&mut &tcp_stream));
                });
            }
        });

        this
    }

    /// [`Self::tls`] answering every request with `spec`.
    pub(crate) fn tls_fixed(opts: TlsOpts<'_>, spec: ResponseSpec) -> Self {
        Self::tls(opts, fixed_reply(spec))
    }
}

/// A responder serving one of `bodies` as a `.deb` by request file name:
/// the first `(key, body)` whose key is a substring of the requested file
/// name wins, so keys must not be substrings of each other. Unknown names
/// get an empty body.
#[cfg(all(feature = "splice", not(feature = "webpki-roots")))]
pub(crate) fn deb_by_name_reply(
    bodies: Vec<(&str, Vec<u8>)>,
) -> impl Fn(&MockRequest, usize) -> Reply {
    let bodies: Vec<(String, Vec<u8>)> =
        bodies.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    move |req, _| {
        let filename = req.path().rsplit('/').next().unwrap_or("");
        let body = bodies
            .iter()
            .find(|(k, _)| filename.contains(k.as_str()))
            .map_or_default(|(_, v)| v.clone());
        Reply::Respond(ResponseSpec::deb(body))
    }
}
