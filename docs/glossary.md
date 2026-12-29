# Glossary

One word per concept, binding for identifiers, comments, log and web interface text, documentation, commit messages and plans. Dated reports under `docs/` are exempt.

How to read an entry:

- **Not:** retired words for the same concept. Use the entry's term.
- **Distinct from:** the neighbour the term gets confused with.
- **Legacy:** frozen names (config keys, CLI flags, database names) that keep an old word. Use the exact name for them and the term for the concept.
- A type in backticks anchors the term in the code.

A new concept gets its entry here in the change that introduces it; a plan adds the entry as its first task and defines no terms of its own. Terms used by one area only are defined there: cleanup's in the module docs under `src/cleanup/`, the test harness's in `tests/integration/README.md`, log wording in `docs/logging.md`.

## Upstream side

- **mirror**: one apt repository base on one server, `(host, port, path, kind)` after alias resolution; the identity that cache entries, database rows and log lines carry. `Mirror`. Not: archive. Legacy: `allowed_mirrors`, `http_only_mirrors` and `https_tunnel_allowed_mirrors` match hosts without a path (the last one any CONNECT target); `mirrors_v2.path` holds the mirror path.
- **mirror kind**: structured (`dists/` plus `pool/`) or flat (apt's flat repository format; a package at a non-standard `pool/` path is cached as flat too). `MirrorKind`.
- **mirror path**: the URL path prefix of a mirror on its host; for a flat mirror, the whole directory path.
- **repository**: apt's general noun for what a mirror serves, as in "flat repository" and in user-facing text. A specific host and path is a mirror.
- **archive root**: the structured repository above a flat mirror's path (everything before the first `/pool/`), whose indexes cleanup reconciles that flat mirror against. `IndexSource::ArchiveRoot`. Otherwise "archive" appears only in "Debian archive".
- **host**: a DNS name or IP address alone, without port or path. `WireHost` is the wire form: what is dialled and sent in `Host:`, and the host of an alias-resolved `Mirror`. `CacheHost` is the alias-resolved form that names the directory in the cache.
- **upstream**: the remote side of a fetch, as a role. Distinct from mirror (an identity) and endpoint (what is dialled).
- **endpoint**: the host and port a fetch dials; the scheme cache chooses the scheme per endpoint. `UpstreamEndpoint`. For an alias it differs from the mirror's host.
- **site**: a mirror's location below the cache directory, `(CacheHost, port, path)`. `MirrorSite`.
- **alias**, **main host**, **remap**: the hosts of an alias group share one cache identity, the group's main host, and an alias is still dialled by its own name; a remap is dialled as the main host too. `Alias`. Not: canonical host, common name. Legacy: config keys `aliases`, `remaps`.

## Repository structure

- **distribution**: the `<X>` of `dists/<X>/`. Not: suite, codename (both are `Release` fields and may differ from the directory name). `dist` is its abbreviation in path templates and local names.
- **component**, **architecture**: the two segments below a distribution. The architecture is the decoded URL segment (`binary-amd64`), which is also what `origins.architecture` stores.
- **pseudo-architecture**: `dep11`, `i18n` or `source` at the architecture depth. Only a `binary-<arch>` segment mints an origin row.
- **origin row**: `(mirror, distribution, component, architecture)` for which an upstream answered a client's index request; cleanup derives the `Packages` indexes it fetches from the recent ones. `Origin`, `OriginFields`. "origin" always carries its noun: origin row, origin server (HTTP's sense). Distinct from originator.
- **index**: an apt repository index file, such as the `Release` family, `Packages`, `Sources`, `Translation`, dep11 data, a pdiff patch or a by-hash object. Plural "indexes". Not: metadata, indices. Other sense: SQL index.
- **`Release`**: the files `Release`, `InRelease` and `Release.gpg` of a distribution or at a flat mirror's base, capitalised and in code font; a component has its own `Release`. The verb "release" (a slot, a reservation) is plain English.
- **by-hash**: a content-addressed index object, `by-hash/<ALGO>/<hex>`, whose digest is its cache name. Identifiers spell it `ByHash`, `by_hash` or `byhash`.
- **by-hash backstop**: the age at which cleanup sweeps a by-hash file that no `Release` digest set covers. One that a current set covers but no longer lists goes after the shorter grace span. Legacy: `byhash_retention_days`.
- **pool**: apt's `pool/` tree and the package files in it. Other senses: connection pool, blocking pool.

## Request dispatch

- **classify**: decode and validate a request path into a resource kind and a cache name. `classify_request`. The **resource kind** (`ResourceKind`) alone determines the cached flavor and the cache layout.
- **cached flavor**: permanent (never revalidated: package files, by-hash objects, pdiff patches) or volatile (revalidated once older than `VOLATILE_CACHE_MAX_AGE`: indexes requested by name). `CachedFlavor`. Distinct from index: by-hash objects and pdiff patches are indexes, yet permanent.
- **passthrough**: the dispatcher's decision, taken before any fetch, to forward a request without caching it (unrecognized path, query string, ...), and a request so decided. `PassthroughRequest`, `PassthroughReason`. Not: simple proxy, pass-through. Distinct from relay.
- **uncacheable**: the resource (host, port and path) a passthrough was decided for; the web interface lists the recent ones. `Uncacheable`.
- **relay**: forwarding an upstream response to the client without storing it. It answers a passthrough, and also a request on a cached route whose upstream answer is not cached (a 404, a redirect). `RelaySlot`. Legacy: `max_passthrough_relays` caps relays.
- **tunnel**: a CONNECT forwarded opaquely to an allowed host and port; it takes no relay slot.
- **userinfo**: the optional part of a URL's authority before the `@`, commonly `user` or `user:password` (RFC 3986). Never sent upstream or part of a mirror's identity; the [threat model](threat-model.md#clients) says where logs withhold it. `WithoutUserinfo`. Not: user info.
- **requester**: who a cached request is served for: a client, or cleanup fetching an index (a cleanup-synthetic request). `ClientInfo` carries either.
- **client**: an apt client making a request, identified by IP. Other senses: web interface client, upstream HTTP client. Cleanup is a requester, never a client.

## Cache storage

- **cache**: the on-disk package cache. In-memory ones carry their name: scheme cache, metadata store, readiness cache.
- **cache directory**: the configured top directory. Not: cache root. Legacy: CLI flag `--cache-path`.
- **cache path**: a path below the cache directory, usually one file's. `CachePath`.
- **cache name**: the file name of a resource in the cache, for any resource kind. Not: debname. Distinct from filename (the last segment of the URL). Legacy: `downloads.debname`, `deliveries.debname`.
- **cache layout**: the subtree a resource kind is stored in for a site. `CacheLayout`.
- **cache entry**: `(mirror, cache name, cache layout)`, the identity of one cached resource and the key of active downloads. `CacheEntryKey`.
- **metadata**: the upstream validators (`ETag`, `Last-Modified`) of a cache file or an in-flight download, persisted in xattrs and kept in the metadata store. `UpstreamMetadata`, `CacheMetadataStore`. Other sense: file metadata (stat data).
- **partial**: the `.partial` file of a permanent download in the mirror's `tmp/`, kept for resume. Distinct from scratch file: a randomly named file in the scratch directory (`.apt-cacher-rs.tmp/` below the cache directory, cleared at startup), which a volatile download writes to, as does a permanent one whose partial is claimed. A 206 response is "ranged". Legacy: `deliveries.partial` marks a ranged delivery.
- **download file**: the file a download writes to before its commit, a partial or a scratch file; say which when only one is meant. `DownloadPath` guards its path. Not: temp file. Distinct from cache file: the committed one.
- **partial claim**: the process-wide claim on a partial's path that downloads and cleanup's reap share. `PartialClaim`.
- **quota reservation**: a download's charge against the cache quota, net of the file it replaces and the partial it adopts; the commit finalises it. `QuotaReservation`.

## Download lifecycle

- **fetch**: any request the proxy makes to an upstream: for a download, a relay, or cleanup.
- **download**: a fetch whose body is written to the cache. The `downloads` table records committed ones. Legacy: `max_upstream_downloads` also counts fetches that end as relays.
- **upstream slot**: one unit of `max_upstream_downloads`, held from a download's registration until its body ends. `UpstreamSlot`.
- **delivery**: one response body sent to one client, from a cache file, an in-flight download or a relay. `ClientDelivery` guards each; the `deliveries` table records completed ones of cached resources. Not: client download. Legacy: `min_download_rate` floors deliveries too.
- **serve**: to answer a request, as a verb. `SERVED_*` counts bodies fully delivered.
- **in flight**: registered in active downloads and not yet retired.
- **originator**: the request that registers an active-downloads entry and drives its fetch. Not: owner.
- **joiner**: a request that finds an in-flight entry and is answered from it instead of fetching: it joins, and gets the download's outcome. Not: late joiner, attach. Other senses of join: path join, SQL join.
- **attached client**: in splice, the client socket a download also writes to while it runs. Distinct from joiner (a role) and from detached download (a splice download that continues without a client).
- A **registration** holds the entry and its status until a download starts or setup ends. `Registration` shares the entry with any partial claim so a retry cannot race an outstanding operation on that path.
- The **status** tells joiners how far a download has come and how it ended. A `GrowingFile` carries a `StatusReader` with the open file and its validators. In `Draining`, new joiners get the failure immediately. Existing readers get it when the drain ends or is cancelled.
- The **write lease** keeps the partial claimed, the quota reserved and the entry registered while a write can still land. `LeasedFile` moves the descriptor and its `DownloadWriteLease` into each blocking write.
- To **drain** a writer is to finish its pending writes and return the descriptor and lease together as a `DrainedFile` for commit or salvage.
- Each **barrier** owns the download until it hands off to the next, from `InitBarrier` through `ReservedDownload` and `DownloadBarrier` to `RenameBarrier`. A failed transfer ends through `FailedDownload`.
- **decline**: end an `InitBarrier` for a request answered without downloading.
- **commit**: verify a finished download and rename it into the cache. Its blocking job owns the download as a `PendingCommit`. Other senses: SQL commit, git commit.
- **salvage**: keep a failed download's bytes as a resumable partial. `FailedDownload`.
- **revalidate**: ask the upstream again about a stale volatile file, conditionally when validators are stored.
- **touch**: renew a volatile file's mtime after a 304. Other sense: index touch, a cached index served without a commit, which may trigger its ingest.
- **demotion**: in splice, moving a slow attached client from the live stream to the cache file, so the download ends at the upstream's pace and frees its upstream slot sooner.
- **conclude**: end a typed failure once, by its owner: bump its counters, log it, return the `Reported` proof.
- **backend**: one of the transfer implementations hyper, sendfile and splice; the fetching backends are hyper and splice. Other sense: TLS backend.

## Integrity

- **checksum registry**: the in-memory map of expected digests. `ChecksumRegistry`.
- **ingest**: parse a `Release` or `Packages` file into the checksum registry; the startup ingest of cached indexes is the restore.
- **ingest ledger**: the ingest state of each cached index path (ingested under the current epoch, running, failed). `IngestLedger`.
- **verify throttle**: the 503 backoff armed when a download fails checksum verification.

## Removal

- **sweep**: cleanup removing cache files by policy.
- **reap**: removing abandoned partials and foreign files from a mirror's `tmp/`.
- **evict**: dropping an entry from a bounded in-memory store, an idle pooled connection included.
- **purge**: deleting database rows. Not: prune, scrub.
- **reconcile**: cleanup comparing a tree's cache files against the set its indexes reference. Other sense: quota reconcile.

## Web interface

- **web interface**: the built-in pages on the proxy port. Identifiers write `webif`. Not: web UI, local interface. Legacy: config keys `allowed_webif_clients`, `webif_hostnames`.
- **dashboard**: the `/` page of the web interface only.

## Words that need their noun

The "Other sense" notes above and this section bind text that speaks across modules: plans, documentation, commit messages, log and web interface text. Inside a module whose subject fixes the meaning, the bare word is fine.

- **stale**: name what is stale: stale volatile file, stale partial, stale origin row.
- **registry**: checksum registry, active-downloads registry, `MirrorRegistry`.
- **entry**: cache entry, registry entry, directory entry, log entry.
- **slot**: upstream slot, relay slot, ingest slot.
- **kind**, **layout**, **flavor**: mirror kind, resource kind, cache layout, cached flavor.
- **flat**: a flat repository, a flat mirror, or the `flat/` subtree of the cache; describe a directory without subdirectories in other words.
- **admit**, **verdict**, **plan**, **gate**, **scope**, **target**, **settle**, **sink**: each names several unrelated things in the code; name the specific one (`DownloadPlan`, the quota gate, `ResumeGates`).
