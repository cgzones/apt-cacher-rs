# Threat model

What the daemon guarantees against hostile input and against outside changes
to its cache directory, and what it does not.

For those two, a new defence, test or review finding is in scope only if it
protects a guarantee listed here. That is no reason to remove protection that
goes further: it may stay, without being a promise, and a gap in it is no
security finding. Removing it needs a reason of its own, such as cost or
complexity.

Everything else is judged on its own merits as an ordinary bug: incorrect
behaviour, a full disk, I/O errors, a corrupt database. So is "Crashes and
power loss" below, a reliability promise.

## Clients

Access is decided per service: `allowed_proxy_clients` for the proxy,
`allowed_webif_clients` for the web interface. Being on one list never grants
the other service; an unset `allowed_webif_clients` inherits the proxy list.
An **empty list admits everyone** who can reach the listener. A client neither
list admits is closed at accept without a response and takes no connection
slot. A client only one list admits takes a slot, and gets a 403 when it asks
for the other service. Connection floods from clients neither list admits are
the firewall's job.

Admitted clients, those of the web interface included, are **semi-trusted**.
Whatever they send, they must not be able to:

- crash the daemon, hang it (see "Hangs") or grow its memory without limit;
- read or write outside the cache directory (request paths are validated
  before they become cache names or upstream paths);
- make the daemon contact a host or port outside the configured lists
  (`allowed_mirrors` and `allowed_mirror_ports`; for CONNECT
  `https_tunnel_allowed_mirrors` and `https_tunnel_allowed_ports`; redirects
  are checked against the mirror lists);
- change what another client is served: a resource is cached under the name
  derived from the request target, never from a client-chosen header or a
  query string;
- have any header of a proxied HTTP request forwarded upstream: the daemon
  builds every upstream request itself. Forwarding credentials would put one
  client's private response into a cache shared by all, so supporting
  authenticated repositories means changing this document first;
- have the value of a credential header logged at `info` or above. The one
  line that logs the value of any request header (hyper's warning about a
  header it does not forward) withholds it for names that look like
  credentials (`auth`, `token`, `key`, `cookie`, `secret`, `passw`,
  `session`, `-api` in them); the value of a credential header named
  otherwise is logged. Other lines quote only headers that carry no
  credentials, such as a malformed `Range` or `If-Modified-Since`;
- have the userinfo of a URL (`http://user:password@host/`) logged at any
  level, be it from a request target, a `Referer` or a redirect's
  `Location`. An unescaped `/`, `?` or `#` in a password ends the authority:
  in `http://user:1234/x@host/` the host is `user`, and `1234` and `/x@host/`
  are logged as its port and path. A URL in a header that holds none, such as a malformed `Range`
  or an `ETag`, is logged like any other text.

Not guaranteed:

- protection against an admitted client using up bandwidth, connection slots
  or disk space within the configured caps and quota. A limit set to `0`
  gives up its protection. The proxy is not meant to be reachable from the
  internet or by fully untrusted clients (README, "Security"). Features that
  happen to help here, such as freeing a slow client's upstream slot, are
  features, not defences;
- privacy between clients. Any admitted client that knows the URL of a cached
  file can fetch it, so a secret URL is no access control;
- secrecy of credentials in the path or query of a URL, in header values in
  `trace` logs, or inside a CONNECT tunnel, which is relayed unread;
- that a mirror learns nothing about a client: it sees request paths and
  timing;
- a fixed bound on two structures of the database task: its cache of mirror
  rows, which grows with the distinct mirror paths clients name until cleanup
  purges stale rows, and the sends that wait while its queue is full.

## Web interface

Besides its clients, the attackers are a malicious page open in an admitted
user's browser, and any client or mirror whose text it shows. Guaranteed:

- the page cannot read the web interface through DNS rebinding (the `Host`
  check);
- text that clients or mirrors control neither runs as script nor forges log
  entries (escaping, the content security policy);
- a proxy client gains no access by having the daemon request its own web
  interface: the `Via` loop check refuses a proxied request, and a CONNECT
  tunnel that reaches the daemon's listener is refused with 403. With a
  specific `bind_addr` that is exactly the bound address and port; with a
  wildcard one it is the listening port on any address of this host, IPv4
  only when that wildcard is `0.0.0.0`. Another service on the same port at
  a different address stays reachable.

Not guaranteed:

- secrecy among those admitted. There is no login and no TLS; the client list
  is the only access control, and everyone it admits sees the logs, the other
  clients' addresses and traffic, and the mirror URLs, with any credentials in
  their paths;
- recognising a tunnel to a port forwarded to the daemon through NAT or
  container port mapping as one to the daemon; keep such addresses out of the
  tunnel lists;
- open question: some characters reach the logs unescaped (a request path
  may hold a Unicode line separator or a bidirectional override), which may
  mislead a reader of the logs page. CR and LF cannot reach the logs.

## Upstream mirrors

A configured mirror, and anyone on the path to one that is not reached over
verified HTTPS, is **untrusted and bounded**. Whatever it sends, it must not:

- crash the daemon or hang it (see "Hangs");
- make it use memory or disk beyond its configured or built-in limits (object
  size, quota, header and decoder caps), unless the operator turned the limit
  off. Cleanup has two deliberate exceptions:
  - its index downloads may exceed `disk_quota` and dig into `min_disk_free`,
    or a full cache could never shrink. `max_object_size` still bounds each,
    in every build;
  - it buffers up to 256 MiB of `Packages` data for each of up to ten mirrors
    at once, about 2.5 GiB in all;
- get a body cached whose checksum is known to be wrong (with
  `verify_checksums`). Known are: the checksum of a by-hash file, which is in
  its URL, and that of a `.deb` in a structured pool or of a `Packages`
  index while the checksum registry holds it. The registry is empty at
  startup and refills in the background. Every other file is cached
  unchecked;
- affect the files of an unrelated mirror, or register checksums for it;
- have a response cached under another resource's name, or delivered for
  another request, cached or not.

For files and checksums a mirror is a host, a port and a repository path,
cached in a directory of its own. The host lists go by name, and connection
reuse and the remembered scheme by host and port, so mirrors on one host
share those.

The hosts of an `aliases` group are one mirror: each can supply the files
served for all of them. Within one mirror a pool file is identified by its
name alone, so two pool directories offering the same file name share one
cache entry. A redirect lets its permitted target answer, but only for the
request that was redirected.

Not guaranteed:

- authenticity of what is served. apt verifies signatures and hashes itself;
  the proxy's checksum verification keeps bad bytes out of the cache, it is
  no trust anchor;
- availability and freshness of a mirror, or isolation of shared capacity
  such as download slots, quota, DNS lookups and the checksum registry. At
  `verify_checksums_max_entries` the registry evicts from the mirror holding
  the most checksums, oldest first, and from mirrors that no exact
  (non-wildcard) `allowed_mirrors` entry names before any other, so mirrors
  reached through a wildcard can evict each other's, and a
  named mirror's go only after all of theirs. An evicted checksum is unknown,
  not wrong: the file is cached unverified;
- that cached files stay. A mirror decides what its indexes list, and
  cleanup removes what none of them lists any more. For a structured mirror
  whose index it cannot get (a failed fetch, an empty, truncated or
  unreadable index, a database error), cleanup keeps the packages. A scope
  whose compressed `Packages` cache name would exceed the cache's file-name
  limit registers no origin, so its index protects none of its packages. A flat
  repository in a structured repository's pool goes by that repository's indexes
  when they complete. Otherwise cleanup reads the top directory's index
  first, then the index alongside the packages for any it did not list.
  A checksum mismatch against the first index that lists a package removes
  it. Unlisted packages get a three-day grace period if the local index
  completed, or if it was absent (404 or 410 for all formats) and the top
  index completed. Otherwise they age out after eight weeks. This includes
  a local index that timed out, failed to parse or returned 403 or 5xx
  without a successful alternative format. A mirror the lists no longer
  permit keeps its packages. An index that parses but lists nothing counts
  as complete.

### HTTPS

Only `https_upgrade_mode = 'Always'` is a guarantee: verified HTTPS without a
fallback, also for a followed `http://` redirect, except for
`http_only_mirrors`.

`Auto` can fall back to plain HTTP on first contact, including when a
certificate fails verification. An attacker who can block the initial HTTPS
probe can force this fallback. The daemon retries HTTPS after at most one
hour. Once it remembers verified HTTPS for a host and port, subsequent
requests require HTTPS until restart. A failed connection or a late HTTP
response from a concurrent probe cannot undo that decision.

The cache holds at most 1024 host-and-port pairs. It makes room by evicting
HTTP fallbacks. If all slots hold HTTPS, new pairs remain unremembered and
each request to them carries the same risk as first contact.

### Names and addresses

The host lists restrict **names and ports, not addresses**. Listing a name
means trusting its DNS, which may point at loopback or an internal service;
wildcards need particular care. Private addresses are not refused, because
mirrors on a local network use them. An empty port list, for mirrors or for
tunnels, permits every port; an empty host list permits none.

## File descriptors

Protection is **best effort**. Caps and timeouts make it harder for clients
and mirrors to use up the daemon's descriptors, but do not rule it out: a
connection can hold several, and finished downloads waiting for their commit
have no cap.

Running out may fail requests. It must not crash the daemon, which must
recover once descriptors are free again. A descriptor leak is a bug; a
finding that only shows that they can run out within the caps is not a
security finding.

## Hangs

No client, mirror or outside change may hang **the daemon as a whole**.
Capacity used up within the caps is no hang.

A single request or response should have a timeout on every network wait. A
missing one is a bug, but it breaks this guarantee only if it can hang the
whole daemon. `min_download_rate` bounds a slow but steady body, unless it is
`0`. A response head read by hyper has only a timeout per read, and a CONNECT
tunnel only an idle timeout: a trickle can hold either open, which uses up
one connection within the caps.

A path in the cache directory that could name a FIFO is never opened in
blocking mode. This excludes the log file: the operator chooses its path, and
a FIFO there can block the daemon.

Not covered:

- storage that stops responding;
- slow DNS. Lookups share a thread pool with cache file operations and may
  outlive their request. Many stalled lookups can delay those operations
  until some finish or time out.

## The cache directory

Outside changes are treated as **accidents, not attacks**: a backup tool, a
stray `mv`, an administrator's mistake. As shipped, only root and the
daemon's own user can write to the directory.

While the daemon runs, it is the **only supported writer**, with one
exception below. A second instance is refused at startup by a lock on the
directory.

### Supported changes

**Deleting finished files**, also while the daemon runs. Requests after the
file's download has ended fetch it again, and deliveries that already have it
open, those that joined its download included, continue from it. A request
overlapping the deletion, or arriving while that download is still ending,
may fail or get the deleted file. The quota counts the deleted file until the
next scan, and may refuse downloads early until then. Not finished files:
anything below a `tmp/` directory, and the daemon's own entries at the top of
the cache directory (its lock file, `.apt-cacher-rs.tmp/`). Without the lock
file a second instance starts.

**Moving or restoring the cache while the daemon is stopped.** What it finds
at startup is its **own state**, left by an earlier run or version, by a
crash, or put there by an operator, and it serves it. This covers regular
files in the expected layout, with their contents and extended attributes
unchanged, together with the matching database. Without that database, quota
and cleanup may be wrong.

### Any other change

Every other outside change, whether made while the daemon runs or while it is
stopped, gets **safety only**. That includes renaming, replacing, truncating
or rewriting a file, removing anything else, changing a mode, and planting a
symlink, FIFO, directory or hard link. Guaranteed:

- no crash and no hang, also from an extreme timestamp (clamped to the years
  1970 to 9999) or a tampered extended attribute (a stored `Last-Modified`
  that is not one line of visible ASCII is discarded, never sent). Refusing
  to start with an error that names the entry is no crash;
- when the daemon refuses an entry or an operation fails because of the
  change, a log line an operator can act on and, while it runs, the matching
  counter, subject to [log flood control](logging.md#flood-control).
  The daemon logs but does not count failed extended-attribute reads and
  writes or hyper's failed existence check before a rename;
- a symlink planted at a cache file's own path is refused, never followed,
  for reads and writes;
- a download never appends to a partial found to have another hard link when
  it inspects the partial or when the resume starts. A hard link made after
  that is not detected and sees the bytes written afterwards. Finished files
  get only metadata updates in place (extended attributes, the modification
  time of an index), which other links to them see too.

Not guaranteed:

- correct bytes for the affected resource, a completed or committed
  download, a successful answer, or exact quota accounting (the periodic
  scan repairs it);
- anything about a symlinked directory inside the cache. Scans and cleanup
  do not descend into it, and cleanup unlinks one it walks past. Downloads
  are written through it and served from it, even outside the cache
  directory. The exception is `.apt-cacher-rs.tmp`, which every start
  empties: the daemon refuses to start while it is a symlink;
- that the change is detected or undone. Cleanup unlinks symlinks, FIFOs and
  other non-regular entries it walks past, old stray directories below
  `tmp/`, and files whose checksum no longer matches; that is housekeeping,
  not a promise. An undetected change needs no log line, and
  neither does a deleted file, which is an ordinary miss.

### The daemon's own work

The daemon's **own** concurrent work is fully in scope: downloads, joiners,
cleanup, scans and shutdown racing each other must stay correct, and such a
race is a bug. Stopping the daemon ends its unfinished transfers and cleanup
as failed or cancelled, never as a crash. Known bug: while a refreshed index file is committed, hyper can
for a moment pair its new bytes with the previous `ETag` and `Last-Modified`,
or answer a 304 for them.

## Crashes and power loss

A file the daemon commits under a final cache name is **never partly
written**, also after a crash or a power loss: its data is flushed to disk
before it gets that name. This needs a filesystem and disk that honour
`fsync`, and does not cover files an operator put there or files committed by
versions that did not flush every download.

An interrupted download is resumed only from data known to be on disk, so
a write error or a power loss cannot leave a gap in the file it completes.

Not guaranteed: that the most recent commits survive a power loss. The
rename is not flushed, so the last files committed may be missing afterwards
and are downloaded again. A download in flight stops; what it wrote is
resumed later only as far as it is known to be on disk.

## Trusted

The configuration, the operator and root, including the paths they choose
for the log file and the database; the resolver, the TLS trust store, the
kernel and the filesystem. Running out of a system-wide resource is a fault
of the environment.

A process running as the daemon's user can do whatever the daemon can; what
it changes in the cache directory is an outside change like any other.

## What this means for tests and reviews

- A test of an unsupported outside change asserts the safety guarantees: the
  daemon fails the affected request cleanly, logs where required, and keeps
  working afterwards. It may pin the failure answer the daemon gives today.
  It does not assert that the affected request is still served correctly.
- A test of a supported change asserts what is promised for it: after a
  deletion, that later requests fetch the file again and get the right bytes.
- A test may use an outside change as the only practical way to inject a
  failure the daemon must handle anyway (a directory at the rename target
  stands for a full or read-only disk). It then asserts that handling in
  full, and says which failure the change stands for.
- A test of a race between the daemon's own tasks, or of supported state
  present at startup, asserts full correctness, even where it sets the scene
  with plain file operations. A file the test writes while the daemon runs,
  at a path the daemon has not touched yet, stands for such state.
  Unsupported state at startup gets the safety assertions only.
- A test of protection that goes beyond this document may stay as long as the
  code does. It says so, is removed with the code, and is no reason to keep
  it.
- A review finding that needs an unsupported outside change is in scope only
  if it breaks a safety guarantee.
