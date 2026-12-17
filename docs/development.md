# Development

## Checking a change

Start with `cargo nextest run --locked --all-targets`. For changes to shared
code, feature gates or imports, use the four
[test configurations](../tests/integration/README.md#running-the-suite)
with Nextest, `cargo check` and `cargo clippy`. Keep `--all-targets` for each.
The default build omits splice. Building splice without Hyper catches
accidental dependencies on Hyper.

[CI](../.github/workflows/rust.yml) runs Nextest with those four configurations
on pull requests and pushes to `main`. Weekly and manual runs test every
supported feature combination. All runs build, lint and generate documentation
for every combination.

When measuring coverage, include a run with `--features splice` so the report
covers the splice backend too.

Before changing how the proxy handles hostile input or external changes
to the cache, check the [threat model](threat-model.md). It also explains
which guarantees a test can assume. Follow the [logging guide](logging.md)
for diagnostics. In the commit message, explain the problem, the reason
for the chosen fix and any changes users will notice.

Use the words of the [glossary](glossary.md) in code, messages and
documentation. Add an entry there for a new concept.

## Updating SQLx queries

CI builds with `SQLX_OFFLINE=true` and uses the query metadata committed
in [`.sqlx/`](../.sqlx/). Refresh it after changes to checked queries or
the schema. Install `sqlite3` and the SQLx CLI, then run these commands
from the repository root. Use a development database, as migrations
modify it in place.

```sh
if [ ! -e apt-cacher-rs.db ]; then
    sqlite3 apt-cacher-rs.db < db.sqlite
fi

DATABASE_URL=sqlite://apt-cacher-rs.db cargo sqlx migrate run
DATABASE_URL=sqlite://apt-cacher-rs.db cargo sqlx prepare
git status --short -- .sqlx
```

The [migrations](../migrations/) bring the [legacy schema](../db.sqlite)
up to date. Review the added and removed snapshots and commit them with
the change. A failed `cargo sqlx prepare` can leave unrelated snapshots
missing. Check the diff again after retrying.

## Which backends need a change?

A connection can move between backends. For example, sendfile can serve a
cache hit directly and hand a miss to splice or Hyper. Check each path that
can handle the affected operation, including its response, logging and
accounting.

| Operation | Where to look |
|---|---|
| Parse client requests, serve cached files and handle CONNECT | [Hyper](../src/hyper_conn.rs) and [sendfile](../src/sendfile_conn.rs) |
| Fetch from mirrors and relay responses | Hyper and [splice](../src/splice/mod.rs) |
| Classify requests and derive cache keys | [Request dispatch](../src/request_dispatch.rs) and [cache layout](../src/cache_layout.rs) |
| Decide how to handle an upstream response | [Upstream response planner](../src/upstream_head.rs) |
| Construct proxy-generated responses | [Response headers](../src/response_head.rs) |

Both cached serve paths handle client `Range` requests. During a streaming
cache miss, [splice can deliver a requested range](../tests/integration/splice_range.rs)
while Hyper sends the whole body. Hyper uses an upstream `Range` to resume
a partial download independently of the range the client requested.

## What must agree across modules?

- **Mirror identity.** An alias shares the main host's cache and database
  entries while the proxy contacts the requested host. A remap also sends
  the fetch to the main host. Use the identities that
  [dispatch](../src/request_dispatch.rs) supplies, including for passthroughs.
- **Download lifetime.** A client can disconnect while a download continues,
  or receive the last byte before verification and rename. Follow the
  [download lifecycle](../src/guards.rs) when handling failure or cancellation.
  Readers joining a download get the [open file](../src/fs_open.rs) and its
  validators together from the [download state](../src/active_downloads.rs).
  Reopening a reused path could give them bytes from another download.
- **Accounting.** Count a request once across a handoff. Credit full delivery
  only on completion and count bytes where they move. For instance, sendfile
  can deliver part of a splice response. When adding a [metric](../src/metrics.rs),
  check that the [dashboard](../src/web/metrics_page.rs) displays it.
- **Cache space.** Serving, scans and cleanup share the [cache paths](../src/cache_paths.rs)
  and [quota accounting](../src/cache_quota.rs), including rounding each
  file separately and counting retained partials. A disagreement can make
  the next scan report a spurious change in cache size.
- **Cleanup traffic.** Cleanup needs indexes to decide what it can delete.
  Its [internal requests](../src/client_info.rs) can pass the quota and
  free-space limits so a full cache can shrink. Keep them out of client
  traffic counts and origin registration, or cleanup could keep an unused
  repository active by itself.
