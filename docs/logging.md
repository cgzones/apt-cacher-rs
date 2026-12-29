# Logging

The daemon writes to stderr or the configured log file. The web interface
also keeps a [bounded history](../src/logstore.rs) of warnings and errors
at `/logs`, independent of the output log level. An operator reading that
page may see a single warning long after the surrounding events. Give it
enough context to explain what happened and what the daemon did next.

## Choosing a level

| Level | When to use it | Example |
|---|---|---|
| `error` | An operation unexpectedly failed, even if other work can continue | Cleanup failed to read a cache directory |
| `warn` | A fallback, suspect input or configuration problem deserves attention | A damaged partial forced a fresh download |
| `info` | Normal operation, including expected refusals and client disconnects | A client reached its CONNECT tunnel limit |
| `debug` | Decisions useful when diagnosing a request | The proxy chose an upstream connection |
| `trace` | Protocol dumps and events inside transfer loops | A chunk arrived |

Two requests can both receive a 403 for different reasons. An unauthorized
proxy client warrants a warning on first occurrence. Refusing a tunnel
because tunnelling is disabled is routine and belongs at `info`.

At `info`, report the outcome of a request. For long operations such as
cleanup, a start message is useful when there is also a completion or
failure message. Keep intermediate decisions at `debug`.

## Reporting a failure once

Log a failure where the code decides the outcome and has the context to
explain it. Callers propagating the same failure should preserve its cause.
If several clients share a failed download, each may need an `info` line
about its own response. The upstream failure gets one report and one
count, however many clients were waiting.

For [transfer failures](../src/transfer_error.rs), identify the operation
that failed before choosing a level. A stalled client and a stalled mirror
can both produce a timeout. The owner ending the delivery or download
calls `conclude` to select the severity, log the cause and update its
counters. A `Reported` value means this has already been logged.

Keep cache I/O failures visible in both logs and metrics. When using the
[cache walker](../src/cache_walk.rs), let it report and count anomalies.
The caller supplies the context and decides whether to continue.

## Flood control

Limit repeated warnings when a client can trigger the same condition on
every request. Keep a counter when the frequency matters. The
[logging macros](../src/log_once.rs) remember the first occurrence at
each call site for the lifetime of the process.

| Macro | First occurrence | Repeats | Example |
|---|---|---|---|
| `warn_once_or_info!` | `warn` | `info` | Unauthorized proxy request |
| `warn_once_or_debug!` | `warn` | `debug` | Recurring fallback |
| `warn_once!` | `warn` | Suppressed | Unavailable kernel feature |
| `info_once!` | `info` | Suppressed | Filesystem lacks birth times |

For download failures while connecting or reading response headers, a
bounded `KeyedGate` warns once per upstream authority, then logs at `info`.
This lets operators see outages on different hosts. Once the gate fills,
even new hosts log at `info`, since clients can choose many hosts through
a wildcard. An upstream body failure warrants a warning for each failed
download.

Keep a separate warning for each affected file when the operator can act
on each one. The startup scan and cleanup can report a stray entry on each
pass. The dashboard can repeat the same scan on a viewer's schedule, so
it reports those entries at `debug`.

## Writing a useful message

- Identify the file and mirror, plus the client for a delivery. For a disk
  failure, give the on-disk path. For a configuration warning, name the
  option the operator can change.
- Start failures with `Failed to` and a specific action. Say whether the
  daemon kept the file, skipped the mirror, retried or returned an error.
  Reserve `Served` for a completed delivery. Only describe a disconnect
  when the peer is known to have disconnected.
- Use [`HumanFmt`](../src/humanfmt.rs) for sizes, durations and rates.
  Keep offsets, expected and actual byte counts, and HTTP statuses exact.
- Format errors with [`ErrorReport`](../src/error.rs) to include the chain
  of causes. Use [`SqlxErrorReport`](../src/sqlite_error.rs) for SQLx errors
  so the SQLite cause appears once with its symbolic code. Separate an
  appended error from the message with a colon and two spaces.
- Use the same wording for equivalent events across backends. Share the
  formatter where possible. Update tests that check a changed message.
  Log wording can change between releases.

## Privacy and escaping

Anyone admitted to the web interface can read warnings and errors. Avoid
logging secrets at any level. Apply header redaction before formatting a
value. The [Hyper header formatter](../src/hyper_conn.rs) recognises likely
credential headers by name, so unusual names can escape detection. A
parsed request or redirect target has lost its userinfo
(`user:password@host`). Validate its port before logging the authority.
In `http://user:password#x@host/` the parser takes the password for the
port. Omit the raw `Location` when reporting an unusable redirect.
Wrap other raw text that may carry userinfo in
[`WithoutUserinfo`](../src/log_value.rs). URL paths and
queries are logged and may also contain secrets. Review logs before
sharing them, especially `debug` and `trace` output, which can include
request headers. See the [threat model](threat-model.md#clients) for the
limits of redaction.

Use backticks around free-form values such as paths and header values.
Format `CachePath` and `DatabasePath` directly and use `.log_path()` for a
standard path. [`Quoted`](../src/log_value.rs) adds delimiters only. Escape
decoded path segments and raw host header text with `.escape_debug()` so
control characters cannot create extra log lines. For parsed hosts, use
the authority form to keep IPv6 addresses and ports unambiguous.

Label a value by what the [glossary](glossary.md) calls it. `host` is a bare
host. A host printed with its port is an `endpoint` when the line is about
dialling it, and part of a `mirror` (`host[:port]/path`) when the line is
about cached content.
