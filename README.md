# apt-cacher-rs

[![Version info](https://img.shields.io/crates/v/apt-cacher-rs.svg)](https://crates.io/crates/apt-cacher-rs)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE?raw=true)

`apt-cacher-rs` is a simple caching proxy daemon for Debian-style repositories.
It is inspired by and an alternative to [`apt-cacher`](https://salsa.debian.org/LeePen/apt-cacher) and [`apt-cacher-ng`](https://www.unix-ag.uni-kl.de/~bloch/acng/).

## Build the Debian package

Before you can create a Debian package, the following commands must be run once to install the necessary dependencies:

```bash
apt-get -y install dpkg-dev
cargo install cargo-deb
```

Then run the following command to build the Debian package in `target/debian/apt-cacher-rs.deb`:

```bash
cargo deb
```

## Build container image

`apt-cacher-rs` can be easily run inside a container.

Build an image with the following command based on the in-tree [Dockerfile](Dockerfile):

```bash
podman build -t apt-cacher-rs:dev -f Dockerfile .
```

The image expects a `volume` mounted at */data* to store the database and cached files.
You must also provide a configuration file via a mount on */app/apt-cacher-rs.conf*: the entrypoint passes this path explicitly, so the file must exist, and the built-in defaults do not permit any mirrors anyway.
For example you can start a container via:

```bash
podman run -p 3142:3142/tcp --read-only --rm -v apt-cacher-rs-data:/data:nodev,noexec,nosuid -v /srv/apt-cacher-rs.conf:/app/apt-cacher-rs.conf:ro apt-cacher-rs:dev
```

The image's `ENTRYPOINT` hard-codes `--config-file=/app/apt-cacher-rs.conf`, `--cache-path=/data/cache` and `--database-path=/data/apt-cacher-rs.db`; any extra arguments passed to `podman run` are appended after these flags.
To use different paths, override the entrypoint via `--entrypoint`.

## Command-line options

The most relevant flags (see `apt-cacher-rs --help` for the full list):

- `--config-file=<PATH>`: path to the configuration file (default */etc/apt-cacher-rs/apt-cacher-rs.conf*).
  If the default file is missing the built-in defaults are used; a missing non-default file is an error.
- `--cache-path=<PATH>`: overrides the `cache_directory` field from the configuration file (or its default).
- `--database-path=<PATH>`: overrides the `database_path` field from the configuration file (or its default).
- `--bind=<ADDR[:PORT]>`: overrides the `bind_addr` and/or `bind_port` fields from the configuration file (or their defaults).
  Accepted forms are `ADDR` (e.g. `127.0.0.1`, `::1`, `[::1]`), `ADDR:PORT` (e.g. `127.0.0.1:3143`, `[::1]:3143`) and `:PORT` (e.g. `:3143`).
  An IPv6 address with a port must be bracketed: `::1:3143` is the IPv6 address `::1:3143`, not port 3143 on `::1`.
  An omitted component keeps its configured value.

## How to use

Install the Debian package via dpkg on a local network server and add the following configuration file on every client system that should utilize the proxy:

*/etc/apt/apt.conf.d/30proxy*
```
Acquire::http::Proxy "http://<proxy_ip>:3142/";
```

Debian testing and unstable publish *pdiffs*: small patches (`Packages.diff/`, `Sources.diff/`, `Translation-*.diff/`) that let APT update its package lists without downloading them whole.
The proxy caches these patches like packages, though without checking them against their published checksums (APT does), and deletes them about two days after download, since the mirrors replace them within hours.
On a local network, fetching the full, already cached lists is often faster than fetching and applying patches; to turn pdiffs off, add `Acquire::PDiffs "false";` to the client configuration above.
Alternatively, `reject_pdiff_requests = true` makes the proxy answer patch requests with *410 Gone*: APT then falls back to the full list with no client change, and no patches are kept in the cache.
Newer APT releases may drop that fallback, which is why caching is the default and the client setting is the more durable way to avoid pdiffs.

To cache packages from a repository whose source URL uses *https://*, change that URL to *http://*.
This leaves the connection from the client to the proxy unencrypted, but APT still rejects altered packages: it authenticates the signed `Release` files and checks each download against the hashes listed there (individual `.deb` packages normally carry no GPG signature).
The proxy's default `https_upgrade_mode = 'Auto'` tries HTTPS first. An attacker can force an HTTP fallback on first contact. Once the proxy remembers verified HTTPS for a mirror host and port, subsequent requests require HTTPS until restart.
`https_upgrade_mode = 'Always'` requires upstream HTTPS, except for hosts listed in `http_only_mirrors`.
Either mode protects only the proxy-to-mirror connection.

For cacheable downloads and cleanup index requests, the proxy follows at most one redirect per GET (301, 302, 307 or 308).
The `Location` must be an absolute HTTP or HTTPS URL allowed by `allowed_mirrors` and `allowed_mirror_ports`.
The proxy skips redirects back to the same URL, taking any HTTPS upgrade into account.
If a failed resume requires a fresh GET, it starts at the endpoint that answered and may follow one redirect of its own.
For uncached requests such as `/README.txt` or paths with a query string, the proxy returns the first redirect to the client.

APT sends *https://* sources through the same proxy as CONNECT tunnels, which the proxy refuses unless `https_tunnel_enabled` is set and the host is listed in `https_tunnel_allowed_mirrors`.
Tunneled content is encrypted end to end and is not cached.
To bypass the proxy for such a host instead, add `Acquire::https::Proxy::<host> "DIRECT";` on the client.

## Web interface

`apt-cacher-rs` contains a minimal web interface for some statistics at *`http://<proxy-ip>:3142/`*, important logs can be viewed at *`http://<proxy-ip>:3142/logs`*, and readiness checks are available at *`http://<proxy-ip>:3142/healthcheck`* (returns 200 if healthy, 503 with a JSON body describing any failures).
The pages are complete without JavaScript (`?refresh=N` reloads the page every *N* seconds, `?open=` keeps collapsed sections open, `?theme=light|dark|auto` picks the colours); with it, auto-refresh updates the figures in place and keeps open sections, scroll position and selection, the tables sort by any column and filter by text, and the Metrics section filters by name, highlight or non-zero value and marks every counter that moved since the page was opened, which an "Activity since page open" panel collects with a sparkline each; the logs page follows new entries and filters them by level or text; the theme link switches in place and the choice is remembered in the browser (an explicit `theme=` wins); relative times keep counting; and the keys `/` (filter), `r` (refresh now) and `p` (pause or unpause auto-refresh, or Follow on the logs page) work on both pages (the footer turns them off).
As a defence against DNS rebinding the web interface only answers requests addressed to an IP address, `localhost` or the system hostname; list any other DNS name it is reached by in the `webif_hostnames` configuration option, other names are answered with *421 Misdirected Request*.

## Cleanup

Packages in the cache that are no longer referenced by any known mirror are removed every 24h, unless they have been downloaded less than 3 days ago.
The list of known mirrors is gathered by inspecting proxied package list requests (i.e. by *apt update*).
The cleanup can also be manually triggered by sending the signal `USR2` to the `apt-cacher-rs` process.

`apt-cacher-rs` also reacts to these maintenance signals:
- `USR1`: reopen the active log file (when logging to a file)

## Crate features

`apt-cacher-rs` exposes several optional cargo features (the default set is `hyper`, `tls_rustls`, `sendfile`):

- `hyper` *(default)*: enables the hyper fallback backend for requests that cannot be served by zero-copy paths.
- `sendfile` *(default)*: serve cached files to clients with zero-copy `sendfile(2)`.
- `tls_rustls` *(default)*: use [`rustls`](https://github.com/rustls/rustls) as the TLS backend for upstream connections.
- `tls_hyper`: use the system-provided TLS implementation (`hyper-tls`/native TLS) instead of `rustls`; disable default features when enabling this.
- `webpki-roots`: bundle Mozilla's CA root set with `rustls` instead of relying on the system trust store.
- `splice`: proxy upstream responses to clients using `splice(2)` (implies `sendfile`).
- At least one HTTP backend must be enabled: `hyper` or `splice`. A `splice`-only build stays operational and routes requests through the splice/sendfile path.

## Tests

Run `cargo nextest run --locked --all-targets` for the unit and integration
tests. Nextest runs each test in its own process so tests can reliably
measure changes to process-wide counters. The [integration test guide](tests/integration/README.md)
covers feature combinations, prerequisites and running individual scenarios.

## Development

The [development guide](docs/development.md) covers local checks, updating
SQLx queries and how the HTTP backends share work. See the
[logging guide](docs/logging.md) when adding or changing diagnostics.

## Security

The proxy interface should not be made publicly available to the internet or completely untrusted clients.
That could lead to Denial of Service issues, like congesting the network traffic or exhausting the filesystem's capacity.
The [threat model](docs/threat-model.md) describes the guarantees for clients,
upstream mirrors and changes to the cache directory.

## License

[MIT License](LICENSE?raw=true)
