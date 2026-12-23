#[cfg(feature = "hyper")]
use std::borrow::Cow;
use std::{
    net::{IpAddr, Ipv6Addr},
    num::{NonZero, TryFromIntError},
    path::Path,
    time::Duration,
};

use sqlx::{
    ConnectOptions as _, Error, Executor as _, Pool, Sqlite, SqliteConnection, query, query_as,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use tracing::{debug, info, trace, warn};

use crate::{
    cache_layout::{MAX_CACHE_NAME_LEN, origin_index_name_len},
    cache_paths::MirrorSite,
    client_info::CLEANUP_CLIENT_ADDR,
    config::{Alias, DatabasePath, DomainName, WireHost},
    deb_mirror::{Mirror, MirrorKind, OriginFields},
    error::ErrorReport,
    flat_blocklist,
    humanfmt::HumanFmt,
    limits::RETENTION_TIME,
    warn_once_or_info,
};

/// Decode a `mirrors_v2.kind` column. `cleanup_invalid_rows` purges
/// out-of-range encodings at startup, so the `Structured` fallback is defence
/// in depth; it warns because a `Flat` row read as `Structured` makes cleanup
/// reconcile against an index that does not exist.
fn decode_mirror_kind(kind: i64, path: &str) -> MirrorKind {
    if let Some(kind) = MirrorKind::from_db_int(kind) {
        kind
    } else {
        warn_once_or_info!(
            "Mirror row for `{}` has out-of-range kind value {kind}; treating the mirror as structured",
            path.escape_debug()
        );
        MirrorKind::Structured
    }
}

/// Whole seconds of `d` as the `i64` `SQLite` stores timestamps and intervals
/// in. An out-of-range duration is an argument error rather than truncated,
/// so the caller's query never runs on a wrong cutoff.
fn duration_as_secs_i64(d: Duration) -> Result<i64, Error> {
    i64::try_from(d.as_secs())
        .map_err(|err: TryFromIntError| Error::InvalidArgument(err.to_string()))
}

/// Whether a stored path field is `/`-joined segments none of which is
/// empty, `.`, `..` or holds a control byte: what every row written through
/// the request validators satisfies, and what a path joined below the cache
/// directory must.
#[must_use]
fn is_plain_relative_path(path: &str) -> bool {
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.bytes().any(|b| b.is_ascii_control())
    })
}

/// Conservative upper bound on the number of bind parameters allowed in a
/// single `SQLite` statement.
///
/// `SQLite` caps this at `SQLITE_MAX_VARIABLE_NUMBER`, whose compile-time default
/// is 999 on builds < 3.32 and 32766 on newer ones. We can't depend on the
/// runtime build so the lower historical value is hard-coded; batched
/// statements that approach the limit must chunk their inputs.
const SQLITE_MAX_BIND_PARAMETERS: usize = 999;

/// `PRAGMA journal_size_limit`, in bytes: what a reset WAL is truncated to.
const JOURNAL_SIZE_LIMIT: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct Database {
    conn: Pool<Sqlite>,
}

#[derive(Clone, Debug)]
pub(crate) struct MirrorEntry {
    pub(crate) host: WireHost,
    /// Raw port from database. `0` means no explicit port; use `port()` to get `Option<NonZero<u16>>`.
    port: u16,
    pub(crate) path: String,
    /// Raw `mirrors_v2.kind` (INTEGER) value; decoded on demand by
    /// [`decode_mirror_kind`].
    kind: i64,
}

impl MirrorEntry {
    #[must_use]
    pub(crate) const fn port(&self) -> Option<NonZero<u16>> {
        NonZero::new(self.port)
    }

    #[must_use]
    pub(crate) fn kind(&self) -> MirrorKind {
        decode_mirror_kind(self.kind, &self.path)
    }

    #[cfg(feature = "hyper")]
    #[must_use]
    pub(crate) fn format_authority(&self) -> Cow<'_, str> {
        self.host.format_authority(self.port())
    }

    /// The on-disk identity of this mirror. Rows store the
    /// alias-resolved host -- `decide_request` resolves aliases before any
    /// row is minted and `merge_alias_rows` folds legacy alias rows at
    /// startup -- so this is the same projection as
    /// `ConnectionDetails::site`.
    #[must_use]
    pub(crate) fn site(&self) -> MirrorSite<'_> {
        MirrorSite {
            host: self.host.as_cache_host(),
            port: self.port(),
            path: &self.path,
        }
    }
}

#[cfg(test)]
impl MirrorEntry {
    pub(crate) fn new_for_test(
        host: WireHost,
        port: Option<NonZero<u16>>,
        path: String,
        kind: MirrorKind,
    ) -> Self {
        Self {
            host,
            port: port.map_or(0, NonZero::get),
            path,
            kind: kind.as_db_int(),
        }
    }
}

impl From<MirrorEntry> for Mirror {
    fn from(entry: MirrorEntry) -> Self {
        let MirrorEntry {
            host,
            port,
            path,
            kind,
        } = entry;
        let kind = decode_mirror_kind(kind, &path);
        Self::new(host, NonZero::new(port), path.into(), kind)
    }
}

/// Displays as `host[:port]/path`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MirrorUri<'a> {
    host: &'a WireHost,
    port: Option<NonZero<u16>>,
    path: &'a str,
}

impl std::fmt::Display for MirrorUri<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        write!(f, "/{}", self.path)
    }
}

#[derive(Debug)]
pub(crate) struct MirrorStatEntry {
    pub(crate) host: WireHost,
    /// Raw port from database. `0` means no explicit port; use `port()` to get `Option<NonZero<u16>>`.
    port: u16,
    path: String,
    /// Raw `mirrors_v2.kind` (INTEGER) value; decoded on demand by
    /// [`decode_mirror_kind`].
    kind: i64,
    pub(crate) first_seen: i64,
    pub(crate) last_seen: i64,
    pub(crate) last_cleanup: i64,
    pub(crate) total_download_size: i64,
    pub(crate) total_delivery_size: i64,
    pub(crate) download_count: i64,
    pub(crate) delivery_count: i64,
}

impl MirrorStatEntry {
    #[must_use]
    pub(crate) const fn port(&self) -> Option<NonZero<u16>> {
        NonZero::new(self.port)
    }

    #[must_use]
    pub(crate) fn kind(&self) -> MirrorKind {
        decode_mirror_kind(self.kind, &self.path)
    }

    #[must_use]
    pub(crate) fn uri(&self) -> MirrorUri<'_> {
        MirrorUri {
            host: &self.host,
            port: self.port(),
            path: &self.path,
        }
    }

    /// See [`MirrorEntry::site`].
    #[must_use]
    pub(crate) fn site(&self) -> MirrorSite<'_> {
        MirrorSite {
            host: self.host.as_cache_host(),
            port: self.port(),
            path: &self.path,
        }
    }
}

#[derive(Debug)]
pub(crate) struct OriginEntry {
    pub(crate) host: WireHost,
    /// Raw port from database. `0` means no explicit port; use `port()` to get `Option<NonZero<u16>>`.
    port: u16,
    pub(crate) mirror_path: String,
    pub(crate) distribution: String,
    pub(crate) component: String,
    pub(crate) architecture: String,
    pub(crate) last_seen: i64,
}

impl OriginEntry {
    #[must_use]
    pub(crate) const fn port(&self) -> Option<NonZero<u16>> {
        NonZero::new(self.port)
    }

    /// Whether this origin was seen within [`RETENTION_TIME`] of `now` (seconds
    /// since the epoch). Cleanup reconciles only against active origins: a stale
    /// one's `Packages` index no longer describes what the mirror still serves.
    ///
    /// Only a hand-edited row can carry a pre-epoch or overflowing
    /// `last_seen`; those read as stale / active respectively rather than
    /// aborting the cleanup task.
    #[must_use]
    pub(crate) fn is_active(&self, now: Duration) -> bool {
        let Ok(last_seen) = u64::try_from(self.last_seen) else {
            return false;
        };
        Duration::from_secs(last_seen)
            .checked_add(RETENTION_TIME)
            .is_none_or(|deadline| deadline > now)
    }

    /// The URI of the origin row's uncompressed `Packages` index.
    #[must_use]
    pub(crate) fn uri(&self) -> String {
        format!(
            "http://{}/{}/dists/{}/{}/{}/Packages",
            self.host.format_authority(self.port()),
            self.mirror_path,
            self.distribution,
            self.component,
            self.architecture,
        )
    }

    #[must_use]
    pub(crate) fn mirror_uri(&self) -> MirrorUri<'_> {
        MirrorUri {
            host: &self.host,
            port: self.port(),
            path: &self.mirror_path,
        }
    }
}

#[cfg(test)]
impl OriginEntry {
    pub(crate) fn new_for_test(
        host: WireHost,
        mirror_path: String,
        distribution: String,
        last_seen: i64,
    ) -> Self {
        Self {
            host,
            port: 0,
            mirror_path,
            distribution,
            component: "main".to_owned(),
            architecture: "amd64".to_owned(),
            last_seen,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ClientStatEntry {
    pub(crate) client_ip: IpAddr,
    pub(crate) last_seen: i64,
    pub(crate) total_downloaded: i64,
    pub(crate) total_delivered: i64,
    pub(crate) request_count: i64,
}

#[derive(Debug)]
pub(crate) struct TopPackageEntry {
    pub(crate) cache_name: String,
    pub(crate) delivery_count: i64,
    pub(crate) total_delivered: i64,
    pub(crate) package_size: i64,
}

/// The dashboard's two Top-Packages rankings.
#[derive(Debug)]
pub(crate) struct TopPackages {
    /// Most deliveries first.
    pub(crate) by_count: Vec<TopPackageEntry>,
    /// Most bytes delivered first.
    pub(crate) by_size: Vec<TopPackageEntry>,
}

/// Bytes downloaded from upstream and delivered to clients over the
/// dashboard's two reporting windows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BandwidthWindows {
    /// `(downloaded, delivered)` over the last 24 hours.
    pub(crate) day: (i64, i64),
    /// `(downloaded, delivered)` over the last 7 days.
    pub(crate) week: (i64, i64),
}

/// Pre-converted SQL-ready row for a `deliveries` insert. Constructed once by
/// the producer side of the batch pipeline so the per-event hot path stays
/// out of `i64::try_from` and IPv6-mapping conversions.
#[derive(Debug)]
pub(crate) struct DeliveryRow {
    pub(crate) mirror_id: i64,
    pub(crate) cache_name: String,
    pub(crate) size: i64,
    pub(crate) duration: i64,
    pub(crate) partial: u8,
    pub(crate) client_ip: [u8; 16],
}

/// Pre-converted SQL-ready row for a `downloads` insert.
#[derive(Debug)]
pub(crate) struct DownloadRow {
    pub(crate) mirror_id: i64,
    pub(crate) cache_name: String,
    pub(crate) size: i64,
    pub(crate) duration: i64,
    pub(crate) client_ip: [u8; 16],
}

/// A mirror row without origins.
#[derive(Debug)]
pub(crate) struct OrphanMirror {
    pub(crate) id: i64,
    pub(crate) entry: MirrorEntry,
}

/// Pre-converted SQL-ready row for an `origins` upsert.
///
/// [`Self::same_scope`] supports batch-level dedup in the DB task: every
/// Packages request for an origin enqueues the same row.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OriginRow {
    pub(crate) mirror_id: i64,
    pub(crate) fields: OriginFields,
    /// Whether this sighting may create the row, or only refresh an existing
    /// one's `last_seen`; `false` for a cache hit. See
    /// [`crate::deb_mirror::OriginSighting`].
    pub(crate) create: bool,
}

impl OriginRow {
    /// Whether two rows name the same origin, ignoring [`Self::create`].
    #[must_use]
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        self.mirror_id == other.mirror_id && self.fields == other.fields
    }
}

async fn delete_mirror_rows(tx: &mut SqliteConnection, id: i64) -> Result<(), Error> {
    query!(r"DELETE FROM origins WHERE mirror_id = ?;", id)
        .execute(&mut *tx)
        .await?;
    query!(r"DELETE FROM downloads WHERE mirror_id = ?;", id)
        .execute(&mut *tx)
        .await?;
    query!(r"DELETE FROM deliveries WHERE mirror_id = ?;", id)
        .execute(&mut *tx)
        .await?;
    query!(r"DELETE FROM mirrors_v2 WHERE id = ?;", id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Recognize network filesystems whose Linux statfs magic identifies them
/// unambiguously. In particular, generic FUSE can also back local storage.
fn network_filesystem(kind: nix::sys::statfs::FsType) -> Option<&'static str> {
    use nix::sys::statfs::{
        AFS_SUPER_MAGIC, CODA_SUPER_MAGIC, NCP_SUPER_MAGIC, NFS_SUPER_MAGIC, SMB_SUPER_MAGIC,
    };

    // Linux UAPI linux/magic.h. statfs can return a signed 32-bit type, so
    // compare the low 32 bits of the magic on every supported architecture.
    let [a, b, c, d, ..] = kind.0.to_le_bytes();
    let magic = u32::from_le_bytes([a, b, c, d]);
    match kind {
        NFS_SUPER_MAGIC => Some("NFS"),
        SMB_SUPER_MAGIC => Some("SMB"),
        AFS_SUPER_MAGIC => Some("AFS"),
        CODA_SUPER_MAGIC => Some("Coda"),
        NCP_SUPER_MAGIC => Some("NCP"),
        _ => match magic {
            0xff53_4d42 | 0xfe53_4d42 => Some("SMB/CIFS"),
            0x00c3_6400 => Some("CephFS"),
            0x6b41_4653 => Some("AFS"),
            0x0102_1997 => Some("9p"),
            _ => None,
        },
    }
}

/// SQLite needs local shared-memory and locking semantics for WAL. Check
/// before opening the database so a failed WAL initialization still leaves
/// a diagnostic. When SQLite will create the file, check its directory.
pub(crate) async fn warn_if_database_on_network_filesystem(path: &DatabasePath) {
    use nix::{errno::Errno, sys::statfs::statfs};

    let owned = path.as_ref().to_owned();
    let result = tokio::task::spawn_blocking(move || {
        let path = owned.as_path();
        match statfs(path) {
            Err(Errno::ENOENT) => {
                let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
                statfs(parent.unwrap_or_else(|| Path::new(".")))
            }
            result => result,
        }
    })
    .await;

    match result {
        Ok(Ok(stat)) => {
            if let Some(name) = network_filesystem(stat.filesystem_type()) {
                warn!(
                    "Database {path} is on a {name} network filesystem, where SQLite WAL is unsupported. Move the database to a local filesystem"
                );
            }
        }
        Ok(Err(err)) => debug!(
            "Could not identify the filesystem for database {path}:  {}",
            ErrorReport(&err)
        ),
        Err(err) => debug!(
            "Could not complete the filesystem probe for database {path}:  {}",
            ErrorReport(&err)
        ),
    }
}

/// On-disk footprint of the `SQLite` database: the main file plus its `-wal`
/// sidecar, which in WAL mode can hold a sizeable share of the rows (an
/// unclean shutdown leaves it uncheckpointed). `None` when the main file
/// cannot be stat'ed; a missing/unreadable WAL simply contributes zero.
async fn database_file_size(path: &DatabasePath) -> Option<u64> {
    let db_path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let main = std::fs::metadata(&db_path)?.len();
        let mut wal = db_path.into_os_string();
        wal.push("-wal");
        let wal = std::fs::metadata(wal).map_or(0, |md| md.len());
        Ok(main.saturating_add(wal))
    })
    .await
    .unwrap_or_else(|err| Err(std::io::Error::other(err)))
    .inspect_err(|err| {
        warn!(
            "Failed to stat database {path}; reporting its on-disk size as unknown:  {}",
            ErrorReport(err)
        );
    })
    .ok()
}

impl Database {
    pub(crate) async fn connect(
        path: &DatabasePath,
        slow_timeout: Duration,
    ) -> Result<Self, Error> {
        debug!("Opening database {path} with slow timeout of {slow_timeout:?}...");

        // WAL lets readers (web interface, cleanup) run concurrently with
        // the batch-flush writer instead of excluding it across pool
        // connections, and keeps synchronous=NORMAL corruption-safe: an
        // OS/power crash can only lose the last uncheckpointed transactions,
        // never corrupt the file. That loss is fine for reconstructible cache
        // metadata, and it avoids the DELETE-journal churn plus per-flush
        // fsyncs of sqlx's FULL default.
        //
        // The path goes in as a filename, never through a `sqlite://` URL:
        // URL parsing cuts at `?` into connection parameters and
        // percent-decodes, so `/srv/db?mode=memory` would open a throwaway
        // in-memory database and `%41` would open `A`.
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            // SQLite never shrinks the WAL on its own: after a large delete
            // (usage retention, cleanup) it kept its peak size for good.
            // With a limit, the first commit into a WAL a checkpoint has
            // reset truncates it back to this size, or to what that commit
            // itself wrote if more (the checkpoint alone truncates nothing).
            // Four times the ~4 MiB a 1000-page autocheckpoint lets it
            // reach, so routine use never truncates and regrows it.
            .pragma("journal_size_limit", JOURNAL_SIZE_LIMIT.to_string())
            // These two take `log::LevelFilter`, the crate's only remaining
            // `log` use — don't drop the `log` dep to "modernize" onto tracing.
            .log_statements(log::LevelFilter::Trace)
            .log_slow_statements(log::LevelFilter::Warn, slow_timeout);
        // No ping before each acquire: for SQLite it is a round trip to the
        // connection's worker thread, which answers it unconditionally, so it
        // catches nothing short of a dead worker -- whose next query fails
        // just the same.
        let conn = SqlitePoolOptions::new()
            .test_before_acquire(false)
            .connect_with(opts)
            .await?;

        if let Some(size) = database_file_size(path).await {
            info!("Database {path} opened (size: {})", HumanFmt::Size(size));
        } else {
            info!("Database {path} opened");
        }

        Ok(Self { conn })
    }

    /// Create the four legacy tables (mirrors, origins, downloads, deliveries)
    /// inside a transaction.  These are the pre-migration tables that all
    /// subsequent `sqlx::migrate!` migrations assume already exist.
    async fn create_legacy_tables(&self) -> Result<(), Error> {
        let mut tx = self.conn.begin().await?;

        tx.execute(
            r"
            CREATE TABLE IF NOT EXISTS mirrors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                first_seen INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP)),
                last_seen INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP)),
                last_cleanup INTEGER NOT NULL DEFAULT 0,
                CONSTRAINT first UNIQUE (host, path)
            ) STRICT;
            ",
        )
        .await?;

        tx.execute(
            r"
            CREATE TABLE IF NOT EXISTS origins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mirror_id INTEGER NOT NULL,
                distribution TEXT NOT NULL,
                component TEXT NOT NULL,
                architecture TEXT NOT NULL,
                first_seen INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP)),
                last_seen INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP)),
                CONSTRAINT first UNIQUE (mirror_id, distribution, component, architecture)
            ) STRICT;
            ",
        )
        .await?;

        tx.execute(
            r"
            CREATE TABLE IF NOT EXISTS downloads (
                mirror_id INTEGER NOT NULL,
                debname TEXT NOT NULL,
                size INTEGER NOT NULL,
                duration INTEGER NOT NULL,
                client_ip BLOB NOT NULL,
                timestamp INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP))
            ) STRICT;
            ",
        )
        .await?;

        tx.execute(
            r"
            CREATE TABLE IF NOT EXISTS deliveries (
                mirror_id INTEGER NOT NULL,
                debname TEXT NOT NULL,
                size INTEGER NOT NULL,
                duration INTEGER NOT NULL,
                partial INTEGER NOT NULL,
                client_ip BLOB NOT NULL,
                timestamp INTEGER NOT NULL DEFAULT (unixepoch(CURRENT_TIMESTAMP))
            ) STRICT;
            ",
        )
        .await?;

        tx.commit().await
    }

    pub(crate) async fn init_tables(&self) -> Result<(), Error> {
        trace!("Initializing database tables...");
        self.create_legacy_tables().await?;
        trace!("Performing database migrations...");
        sqlx::migrate!().run(&self.conn).await?;
        Ok(())
    }

    pub(crate) async fn get_mirrors(&self) -> Result<Vec<MirrorEntry>, Error> {
        query_as!(
            MirrorEntry,
            r#"
              SELECT host AS "host: WireHost", port AS "port: u16", path, kind AS "kind!: i64"
              FROM mirrors_v2;
        "#,
        )
        .fetch_all(&self.conn)
        .await
    }

    #[cfg(feature = "hyper")]
    pub(crate) async fn get_recent_mirrors(
        &self,
        active: Duration,
    ) -> Result<Vec<MirrorEntry>, Error> {
        let max_age_secs = duration_as_secs_i64(active)?;

        query_as!(
            MirrorEntry,
            r#"
              SELECT host AS "host: WireHost", port AS "port: u16", path, kind AS "kind!: i64"
              FROM mirrors_v2
              WHERE last_seen >= unixepoch() - ?;
        "#,
            max_age_secs,
        )
        .fetch_all(&self.conn)
        .await
    }

    pub(crate) async fn get_mirrors_with_stats(&self) -> Result<Vec<MirrorStatEntry>, Error> {
        query_as!(MirrorStatEntry,
            r#"
            SELECT
                mirrors_v2.host AS "host: WireHost",
                mirrors_v2.port AS "port: u16",
                mirrors_v2.path,
                mirrors_v2.kind AS "kind!: i64",
                mirrors_v2.first_seen,
                mirrors_v2.last_seen,
                mirrors_v2.last_cleanup,
                COALESCE(downloads.total_size, 0) AS "total_download_size: i64",
                COALESCE(deliveries.total_size, 0) AS "total_delivery_size: i64",
                COALESCE(downloads.cnt, 0) AS "download_count: i64",
                COALESCE(deliveries.cnt, 0) AS "delivery_count: i64"
            FROM mirrors_v2
            LEFT JOIN
                (SELECT mirror_id, SUM(size) AS total_size, COUNT(*) AS cnt FROM downloads GROUP BY mirror_id) AS downloads
            ON mirrors_v2.id = downloads.mirror_id
            LEFT JOIN
                (SELECT mirror_id, SUM(size) AS total_size, COUNT(*) AS cnt FROM deliveries GROUP BY mirror_id) AS deliveries
            ON mirrors_v2.id = deliveries.mirror_id
            ;
        "#).fetch_all(&self.conn).await
    }

    pub(crate) async fn get_origins(&self) -> Result<Vec<OriginEntry>, Error> {
        query_as!(
            OriginEntry,
            r#"
              SELECT
                mirrors_v2.host AS "host: WireHost",
                mirrors_v2.port AS "port: u16",
                mirrors_v2.path AS mirror_path,
                origins.distribution,
                origins.component,
                origins.architecture,
                origins.last_seen
              FROM origins
              JOIN mirrors_v2 ON mirrors_v2.id = origins.mirror_id;
        "#,
        )
        .fetch_all(&self.conn)
        .await
    }

    pub(crate) async fn get_origins_by_mirror(
        &self,
        host: &WireHost,
        port: Option<NonZero<u16>>,
        path: &str,
    ) -> Result<Vec<OriginEntry>, Error> {
        let port = port.map_or(0, NonZero::get);

        query_as!(
            OriginEntry,
            r#"
              SELECT
                mirrors_v2.host AS "host: WireHost",
                mirrors_v2.port AS "port: u16",
                mirrors_v2.path AS mirror_path,
                origins.distribution,
                origins.component,
                origins.architecture,
                origins.last_seen
              FROM origins
              JOIN mirrors_v2 ON mirrors_v2.id = origins.mirror_id
              WHERE mirrors_v2.host = ? AND mirrors_v2.port = ? AND mirrors_v2.path = ?;
        "#,
            host,
            port,
            path
        )
        .fetch_all(&self.conn)
        .await
    }

    /// Lets `task_cleanup` gate its flat-cleanup root fallback on a
    /// pre-existing row, keeping the DB free of cleanup-synthesised mirror
    /// entries.
    pub(crate) async fn mirror_exists(
        &self,
        host: &WireHost,
        port: Option<NonZero<u16>>,
        path: &str,
    ) -> Result<bool, Error> {
        let port = port.map_or(0, NonZero::get);
        let row = query!(
            r#"SELECT id AS "id!: i64" FROM mirrors_v2 WHERE host = ? AND port = ? AND path = ? LIMIT 1;"#,
            host,
            port,
            path
        )
        .fetch_optional(&self.conn)
        .await?;
        Ok(row.is_some())
    }

    pub(crate) async fn mirror_cleanup(&self, mirror: &Mirror) -> Result<(), Error> {
        let host = mirror.host();
        let port = mirror.port().map_or(0, NonZero::get);
        let path = mirror.path();

        query!(
            r"
                UPDATE mirrors_v2
                SET last_cleanup = unixepoch(CURRENT_TIMESTAMP)
                WHERE host = ? AND port = ? AND path = ?;
        ",
            host,
            port,
            path
        )
        .execute(&self.conn)
        .await?;

        Ok(())
    }

    pub(crate) async fn get_clients_with_stats(&self) -> Result<Vec<ClientStatEntry>, Error> {
        struct RawClientStat {
            client_ip: Vec<u8>,
            last_seen: i64,
            total_downloaded: i64,
            total_delivered: i64,
            request_count: i64,
        }

        let rows = query_as!(
            RawClientStat,
            r#"
            SELECT
                client_ip AS "client_ip!: Vec<u8>",
                MAX(last_seen) AS "last_seen!: i64",
                SUM(dl_size) AS "total_downloaded!: i64",
                SUM(del_size) AS "total_delivered!: i64",
                SUM(del_count) AS "request_count!: i64"
            FROM (
                SELECT client_ip, MAX(timestamp) AS last_seen, SUM(size) AS dl_size, 0 AS del_size, 0 AS del_count
                FROM downloads GROUP BY client_ip
                UNION ALL
                SELECT client_ip, MAX(timestamp) AS last_seen, 0 AS dl_size, SUM(size) AS del_size, COUNT(*) AS del_count
                FROM deliveries GROUP BY client_ip
            )
            GROUP BY client_ip;
            "#
        )
        .fetch_all(&self.conn)
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let octets: [u8; 16] = match r.client_ip.try_into() {
                    Ok(o) => o,
                    Err(blob) => {
                        // One line per bad row per dashboard render otherwise.
                        warn_once_or_info!(
                            "Dropping clients-stats row with malformed client_ip blob ({} bytes) from the dashboard; restart the daemon to purge it from the database",
                            blob.len()
                        );
                        return None;
                    }
                };
                let ip = Ipv6Addr::from(octets).to_canonical();
                // The cleanup-synthetic sentinel has download rows but never
                // delivery rows, so its entry would render as "0 requests
                // with bytes downloaded". Cleanup is excluded from
                // client-facing metrics; keep the per-client table
                // consistent with that.
                if ip == CLEANUP_CLIENT_ADDR.ip() {
                    return None;
                }
                Some(ClientStatEntry {
                    client_ip: ip,
                    last_seen: r.last_seen,
                    total_downloaded: r.total_downloaded,
                    total_delivered: r.total_delivered,
                    request_count: r.request_count,
                })
            })
            .collect())
    }

    /// One statement for both windows: the four scalar subselects each ride
    /// `idx_{downloads,deliveries}_timestamp`, and the windows degrade
    /// together on error, which is what the single "N/A" fallback in the
    /// Cache Statistics section expects.
    pub(crate) async fn get_bandwidth_windows(
        &self,
        day_epoch: i64,
        week_epoch: i64,
    ) -> Result<BandwidthWindows, Error> {
        struct Row {
            day_downloaded: i64,
            day_delivered: i64,
            week_downloaded: i64,
            week_delivered: i64,
        }

        let row = query_as!(
            Row,
            r#"
            SELECT
                COALESCE((SELECT SUM(size) FROM downloads  WHERE timestamp >= ?1), 0) AS "day_downloaded!: i64",
                COALESCE((SELECT SUM(size) FROM deliveries WHERE timestamp >= ?1), 0) AS "day_delivered!: i64",
                COALESCE((SELECT SUM(size) FROM downloads  WHERE timestamp >= ?2), 0) AS "week_downloaded!: i64",
                COALESCE((SELECT SUM(size) FROM deliveries WHERE timestamp >= ?2), 0) AS "week_delivered!: i64";
            "#,
            day_epoch,
            week_epoch
        )
        .fetch_one(&self.conn)
        .await?;

        Ok(BandwidthWindows {
            day: (row.day_downloaded, row.day_delivered),
            week: (row.week_downloaded, row.week_delivered),
        })
    }

    /// Trivial liveness query backing the `/healthcheck` database check.
    /// Uses the non-macro `query()` so no offline `.sqlx` snapshot is needed.
    pub(crate) async fn ping(&self) -> Result<(), Error> {
        query("SELECT 1;").fetch_one(&self.conn).await?;
        Ok(())
    }

    /// Both Top-Packages rankings from one pass over `deliveries`: the query
    /// returns the union of the two top-`limit` sets, at most `2 * limit`
    /// rows.
    pub(crate) async fn get_top_packages(&self, limit: u32) -> Result<TopPackages, Error> {
        struct RankedPackage {
            debname: String,
            delivery_count: i64,
            total_delivered: i64,
            package_size: i64,
            rank_by_count: i64,
            rank_by_size: i64,
        }

        // Exclude volatile resources (Release/Packages/Translation/...) — their
        // filename does not change, so they would otherwise dominate by count,
        // and their repeated re-delivery would dominate the by-size table too.
        // Permanent .deb packages always end in `.deb`, `.udeb`, or `.ddeb`
        // (see `deb_mirror::VALID_DEB_EXTENSIONS`).
        //
        // `debname` as the secondary sort key is a tie-break: without it equal
        // counts order arbitrarily, which is untestable and makes consecutive
        // dashboard loads reshuffle rows.
        let rows = query_as!(
            RankedPackage,
            r#"
            WITH agg AS (
                SELECT
                    debname,
                    COUNT(*) AS delivery_count,
                    SUM(size) AS total_delivered,
                    MAX(size) AS package_size
                FROM deliveries
                WHERE debname LIKE '%.deb'
                   OR debname LIKE '%.udeb'
                   OR debname LIKE '%.ddeb'
                GROUP BY debname
            ),
            ranked AS (
                SELECT
                    debname,
                    delivery_count,
                    total_delivered,
                    package_size,
                    ROW_NUMBER() OVER (ORDER BY delivery_count DESC, debname ASC) AS rank_by_count,
                    ROW_NUMBER() OVER (ORDER BY total_delivered DESC, debname ASC) AS rank_by_size
                FROM agg
            )
            SELECT
                debname AS "debname!: String",
                delivery_count AS "delivery_count!: i64",
                total_delivered AS "total_delivered!: i64",
                package_size AS "package_size!: i64",
                rank_by_count AS "rank_by_count!: i64",
                rank_by_size AS "rank_by_size!: i64"
            FROM ranked
            WHERE rank_by_count <= ?1 OR rank_by_size <= ?1
            ORDER BY rank_by_count;
            "#,
            limit
        )
        .fetch_all(&self.conn)
        .await?;

        let limit = i64::from(limit);
        let mut by_count = Vec::new();
        // (rank, entry) so the by-size ranking can be restored without
        // re-deriving it from the totals — the tie-break lives in SQL.
        let mut by_size: Vec<(i64, TopPackageEntry)> = Vec::new();
        for row in rows {
            let entry = || TopPackageEntry {
                cache_name: row.debname.clone(),
                delivery_count: row.delivery_count,
                total_delivered: row.total_delivered,
                package_size: row.package_size,
            };
            if row.rank_by_size <= limit {
                by_size.push((row.rank_by_size, entry()));
            }
            if row.rank_by_count <= limit {
                by_count.push(entry());
            }
        }
        // `ORDER BY rank_by_count` already ordered `by_count`.
        by_size.sort_unstable_by_key(|&(rank, _)| rank);

        Ok(TopPackages {
            by_count,
            by_size: by_size.into_iter().map(|(_rank, entry)| entry).collect(),
        })
    }

    /// One entry per valid `mirrors_v2` row, to hydrate the in-memory
    /// mirror-id cache at startup.
    pub(crate) async fn load_all_mirror_ids(&self) -> Result<Vec<(i64, Mirror)>, Error> {
        struct Row {
            id: i64,
            host: String,
            port: u16,
            path: String,
            kind: i64,
        }

        let rows = query_as!(
            Row,
            r#"
              SELECT id AS "id!: i64", host, port AS "port!: u16", path, kind AS "kind!: i64"
              FROM mirrors_v2;
            "#,
        )
        .fetch_all(&self.conn)
        .await?;

        Ok(rows
            .into_iter()
            .filter_map(|r| {
                // Reconstruct DomainName via its parser so an Ipv4/Ipv6 row
                // round-trips to the right enum variant. cleanup_invalid_rows
                // ran at startup and rejects exactly the same hosts (via
                // DomainName::new) plus any out-of-range kind values, so a
                // hit on either guard below would mean on-disk corruption
                // that bypassed cleanup.
                let row_id = r.id;
                let host = match DomainName::new(&r.host) {
                    Ok(h) => h,
                    Err(err) => {
                        warn_once_or_info!(
                            "Dropping mirror row id={row_id} with invalid host `{}` ({err}) while hydrating the mirror-id cache",
                            r.host.escape_debug()
                        );
                        return None;
                    }
                };
                let Some(kind) = MirrorKind::from_db_int(r.kind) else {
                    warn_once_or_info!(
                        "Dropping mirror row id={row_id} with out-of-range kind value {} while hydrating the mirror-id cache",
                        r.kind
                    );
                    return None;
                };
                Some((
                    row_id,
                    Mirror::new(
                        WireHost::from(host),
                        NonZero::new(r.port),
                        r.path.into(),
                        kind,
                    ),
                ))
            })
            .collect())
    }

    /// Upsert a mirror row and return `(id, was_inserted)` in a single round
    /// trip via `RETURNING`. `was_inserted` is `first_seen = last_seen`: equal
    /// on a fresh INSERT, since ON CONFLICT rewrites `last_seen` (and
    /// conditionally `kind`) but never `first_seen`. An ON-CONFLICT update
    /// landing in the same unixepoch second as the original INSERT also
    /// compares equal - a harmless false positive (a repeated "Encountered
    /// new mirror" debug line at worst).
    ///
    /// The `kind` column on ON-CONFLICT latches to `Structured` (0) whenever
    /// any structured request arrives for an existing row, so the blocklist
    /// seed at next startup cannot lose a collision that surfaced only after
    /// a flat row already existed for the same `(host, port, path)`.
    ///
    /// The explicit transaction is load-bearing although the upsert is one
    /// statement: `fetch_one` stops at the `RETURNING` row and sqlx resets
    /// the statement without reporting the reset's result, so under
    /// autocommit a failed commit (full disk, WAL I/O error) would still hand
    /// back the id. The caller caches that id for good, and once the
    /// rolled-back `AUTOINCREMENT` value is reused another mirror's rows
    /// would land under it. `commit` surfaces the failure instead. Drop the
    /// transaction once <https://github.com/transact-rs/sqlx/pull/4563> is
    /// released.
    pub(crate) async fn upsert_mirror_id(&self, mirror: &Mirror) -> Result<(i64, bool), Error> {
        let host = mirror.host();
        let port = mirror.port().map_or(0, NonZero::get);
        let path = mirror.path();
        let kind = mirror.kind().as_db_int();
        let mut tx = self.conn.begin().await?;
        let row = query!(
            r#"
            INSERT INTO mirrors_v2
            (host, port, path, kind)
            VALUES
            (?, ?, ?, ?)
            ON CONFLICT
            DO UPDATE SET
              last_seen = unixepoch(CURRENT_TIMESTAMP),
              kind = CASE
                WHEN excluded.kind = 0 THEN 0
                ELSE mirrors_v2.kind
              END
            RETURNING id, kind AS "kind!: i64", (first_seen = last_seen) AS "was_inserted!: bool";
        "#,
            host,
            port,
            path,
            kind,
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        // A structured mirror at `path = "flat"` (or `flat/<anything>`)
        // writes into the `<host>/flat/` tree the host-level flat layout
        // reserves, so the blocklist makes flat URLs for the host pass
        // through uncached.
        //
        // Gated on the post-upsert `kind` rather than `was_inserted`: a
        // structured request can latch an existing flat row to structured,
        // and the blocklist must see that transition too.
        if MirrorKind::from_db_int(row.kind) == Some(MirrorKind::Structured) {
            // `mirror` is alias-resolved (at dispatch), so its host is
            // the on-disk host directory the blocklist keys on.
            flat_blocklist::record_mirror(
                mirror.host().as_cache_host(),
                mirror.port(),
                mirror.path(),
            );
        }
        Ok((row.id, row.was_inserted))
    }

    /// Bulk-update `mirrors_v2.last_seen` for a set of (id, `last_seen`) pairs.
    ///
    /// Uses `MAX(existing, new)` so a stale timestamp arriving after a fresh
    /// one cannot move `last_seen` backwards. `UPDATE FROM` scans the values
    /// once and looks up each target by primary key, avoiding a correlated
    /// values scan for every row. Chunked by [`SQLITE_MAX_BIND_PARAMETERS`];
    /// all chunks share one transaction. Returns the total rows affected.
    pub(crate) async fn batch_update_mirror_last_seen(
        &self,
        pairs: &[(i64, i64)],
    ) -> Result<u64, Error> {
        const BINDS_PER_ROW: usize = 2;
        const CHUNK_SIZE: usize = SQLITE_MAX_BIND_PARAMETERS / BINDS_PER_ROW;

        if pairs.is_empty() {
            return Ok(0);
        }

        let mut tx = self.conn.begin().await?;
        let mut affected = 0u64;
        for chunk in pairs.chunks(CHUNK_SIZE) {
            let mut qb: sqlx::QueryBuilder<Sqlite> =
                sqlx::QueryBuilder::new("WITH new_seen(id, ts) AS (");
            qb.push_values(chunk, |mut b, &(id, ts)| {
                b.push_bind(id).push_bind(ts);
            });
            qb.push(
                ") UPDATE mirrors_v2 \
                  SET last_seen = MAX(mirrors_v2.last_seen, new_seen.ts) \
                  FROM new_seen WHERE mirrors_v2.id = new_seen.id",
            );
            // Not persistent: the SQL text changes with the chunk's row
            // count, so caching it would park up to one prepared statement
            // per distinct batch size in the connection's LRU (capacity
            // 100) and evict the fixed `query!` statements.
            let res = qb.build().persistent(false).execute(&mut *tx).await?;
            affected = affected.saturating_add(res.rows_affected());
        }
        tx.commit().await?;
        Ok(affected)
    }

    /// Chunked by [`SQLITE_MAX_BIND_PARAMETERS`]; all chunks share one
    /// transaction so the flush stays atomic.
    pub(crate) async fn batch_insert_deliveries(&self, rows: &[DeliveryRow]) -> Result<(), Error> {
        const BINDS_PER_ROW: usize = 6;
        const CHUNK_SIZE: usize = SQLITE_MAX_BIND_PARAMETERS / BINDS_PER_ROW;

        if rows.is_empty() {
            return Ok(());
        }

        let mut tx = self.conn.begin().await?;
        for chunk in rows.chunks(CHUNK_SIZE) {
            let mut qb: sqlx::QueryBuilder<Sqlite> = sqlx::QueryBuilder::new(
                "INSERT INTO deliveries (mirror_id, debname, size, duration, partial, client_ip) ",
            );
            qb.push_values(chunk, |mut b, row| {
                b.push_bind(row.mirror_id)
                    .push_bind(&row.cache_name)
                    .push_bind(row.size)
                    .push_bind(row.duration)
                    .push_bind(row.partial)
                    .push_bind(&row.client_ip[..]);
            });
            // Not persistent; see `batch_update_mirror_last_seen`.
            qb.build().persistent(false).execute(&mut *tx).await?;
        }
        tx.commit().await
    }

    /// Chunked like [`Self::batch_insert_deliveries`].
    pub(crate) async fn batch_insert_downloads(&self, rows: &[DownloadRow]) -> Result<(), Error> {
        const BINDS_PER_ROW: usize = 5;
        const CHUNK_SIZE: usize = SQLITE_MAX_BIND_PARAMETERS / BINDS_PER_ROW;

        if rows.is_empty() {
            return Ok(());
        }

        let mut tx = self.conn.begin().await?;
        for chunk in rows.chunks(CHUNK_SIZE) {
            let mut qb: sqlx::QueryBuilder<Sqlite> = sqlx::QueryBuilder::new(
                "INSERT INTO downloads (mirror_id, debname, size, duration, client_ip) ",
            );
            qb.push_values(chunk, |mut b, row| {
                b.push_bind(row.mirror_id)
                    .push_bind(&row.cache_name)
                    .push_bind(row.size)
                    .push_bind(row.duration)
                    .push_bind(&row.client_ip[..]);
            });
            // Not persistent; see `batch_update_mirror_last_seen`.
            qb.build().persistent(false).execute(&mut *tx).await?;
        }
        tx.commit().await
    }

    /// Flush verified sightings and cache hits in one transaction. Only a
    /// verified sighting can create a scope; a cache hit refreshes it if present.
    pub(crate) async fn batch_upsert_origins(&self, rows: &[OriginRow]) -> Result<(), Error> {
        const CHUNK_SIZE: usize = SQLITE_MAX_BIND_PARAMETERS / 4;
        if rows.is_empty() {
            return Ok(());
        }

        let (verified, hits): (Vec<_>, Vec<_>) = rows.iter().partition(|row| row.create);
        let mut tx = self.conn.begin().await?;
        for (group, prefix, suffix) in [
            (
                verified,
                "INSERT INTO origins (mirror_id, distribution, component, architecture) ",
                " ON CONFLICT (mirror_id, distribution, component, architecture)
                  DO UPDATE SET last_seen = unixepoch(CURRENT_TIMESTAMP)",
            ),
            (
                hits,
                "UPDATE origins SET last_seen = unixepoch(CURRENT_TIMESTAMP)
                 WHERE (mirror_id, distribution, component, architecture) IN (",
                ")",
            ),
        ] {
            for chunk in group.chunks(CHUNK_SIZE) {
                let mut qb = sqlx::QueryBuilder::<Sqlite>::new(prefix);
                qb.push_values(chunk, |mut b, row| {
                    b.push_bind(row.mirror_id)
                        .push_bind(&row.fields.distribution)
                        .push_bind(&row.fields.component)
                        .push_bind(&row.fields.architecture);
                });
                qb.push(suffix);
                // Deduplication often leaves a single scope. Reuse those two
                // statements without filling the cache with other batch sizes.
                qb.build()
                    .persistent(chunk.len() == 1)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await
    }

    /// Repair usage rows an older version or a manual edit could have left
    /// with a `client_ip` that is not a 16-byte encoded address.
    ///
    /// Startup only. The daemon has never written such a row, and the DELETE
    /// holds the write lock for a full scan of both usage tables — during
    /// which the batch flusher stalls and the request path can block in
    /// `send_db_command`.
    pub(crate) async fn cleanup_invalid_usage_rows(&self) -> Result<(), Error> {
        let downloads_deleted = query!(r"DELETE FROM downloads WHERE length(client_ip) != 16;")
            .execute(&self.conn)
            .await?;

        if downloads_deleted.rows_affected() > 0 {
            warn!(
                "Removed {} download rows with invalid client_ip",
                downloads_deleted.rows_affected()
            );
        }

        let deliveries_deleted = query!(r"DELETE FROM deliveries WHERE length(client_ip) != 16;")
            .execute(&self.conn)
            .await?;

        if deliveries_deleted.rows_affected() > 0 {
            warn!(
                "Removed {} delivery rows with invalid client_ip",
                deliveries_deleted.rows_affected()
            );
        }

        Ok(())
    }

    /// Remove mirrors whose `host` no longer parses through
    /// `DomainName::new`, whose `kind` is outside the [`MirrorKind`]
    /// invariant or whose `path` is not a plain relative path
    /// ([`is_plain_relative_path`]).  Cascade to origins/downloads/deliveries.
    /// Origins whose distribution, component or architecture is not one
    /// either go too: those fields and the mirror path become directories
    /// below the cache directory that cleanup walks and sweeps, so a `..` in a
    /// corrupted or hand-edited row would point it outside the cache.
    ///
    /// The host check is `DomainName::new` itself (not
    /// `ConfigDomainName::new`), so the rows purged are exactly those
    /// downstream code — notably `flat_blocklist::init` — relies on being
    /// absent, and a future tightening of `DomainName::new` tightens this
    /// purge with it.
    ///
    /// Runs at startup and on every cleanup cycle: unlike the usage-row
    /// purge, `mirrors_v2` is bounded by the mirror count, so the scan stays
    /// cheap, and `flat_blocklist::init` needs the invariant it guarantees
    /// to hold continuously, not just after a restart.
    pub(crate) async fn cleanup_invalid_rows(&self) -> Result<(), Error> {
        struct MirrorRow {
            id: i64,
            host: String,
            path: String,
            kind: i64,
        }

        struct OriginRow {
            id: i64,
            distribution: String,
            component: String,
            architecture: String,
        }

        let mut tx = self.conn.begin().await?;

        // Origins an earlier version minted from an index directory that
        // merely shares `binary-<arch>`'s depth — Ubuntu's `cnf`, the
        // `uefi`/`signed` trees. Cleanup fetches a `Packages` for every active
        // origin, and that 404 bails the mirror's whole sweep; nothing
        // refreshes such a row any more, so left alone it would keep doing so
        // until it ages out. GLOB, not LIKE: it is case-sensitive and `?*`
        // requires a non-empty architecture, matching `is_binary_arch`.
        let stale_origins = query!(r"DELETE FROM origins WHERE architecture NOT GLOB 'binary-?*';")
            .execute(&mut *tx)
            .await?;
        if stale_origins.rows_affected() > 0 {
            warn!(
                "Removed {} origin rows whose architecture names no binary architecture",
                stale_origins.rows_affected()
            );
        }

        // Origin fields become cache paths and cleanup's index URLs; only a
        // corrupted or hand-edited database holds a traversal segment in one.
        // An earlier version also stored scopes whose `Packages` index the
        // cache cannot store: cleanup cannot fetch it, which bails the
        // mirror's whole sweep.
        let origins = query_as!(
            OriginRow,
            r#"SELECT id AS "id!: i64", distribution, component, architecture FROM origins;"#
        )
        .fetch_all(&mut *tx)
        .await?;
        for origin in origins {
            let path_safe = [
                &origin.distribution,
                &origin.component,
                &origin.architecture,
            ]
            .into_iter()
            .all(|field| is_plain_relative_path(field));
            let name_len = origin_index_name_len(
                &origin.distribution,
                &origin.component,
                &origin.architecture,
            );
            if path_safe && name_len <= MAX_CACHE_NAME_LEN {
                continue;
            }
            let fields = format!(
                "distribution `{}`, component `{}`, architecture `{}`",
                origin.distribution.escape_debug(),
                origin.component.escape_debug(),
                origin.architecture.escape_debug()
            );
            if path_safe {
                warn!(
                    "Removing origin id={} whose {name_len}-byte `Packages.xz` cache name exceeds {MAX_CACHE_NAME_LEN} bytes ({fields})",
                    origin.id
                );
            } else {
                warn!(
                    "Removing origin id={} with a path-unsafe field ({fields})",
                    origin.id
                );
            }
            query!(r"DELETE FROM origins WHERE id = ?;", origin.id)
                .execute(&mut *tx)
                .await?;
        }

        let mirrors = query_as!(
            MirrorRow,
            r#"SELECT id AS "id!: i64", host, path, kind AS "kind!: i64" FROM mirrors_v2;"#
        )
        .fetch_all(&mut *tx)
        .await?;

        for mirror in mirrors {
            let bad_host = DomainName::new(&mirror.host).is_err();
            let bad_kind = MirrorKind::from_db_int(mirror.kind).is_none();
            let bad_path = !is_plain_relative_path(&mirror.path);

            if !bad_host && !bad_kind && !bad_path {
                continue;
            }

            if bad_host {
                warn!(
                    "Removing mirror id={} with invalid host `{}`",
                    mirror.id,
                    mirror.host.escape_debug()
                );
            }
            if bad_kind {
                warn!(
                    "Removing mirror id={} (host `{}`) with out-of-range kind={}",
                    mirror.id,
                    mirror.host.escape_debug(),
                    mirror.kind
                );
            }
            if bad_path {
                warn!(
                    "Removing mirror id={} (host `{}`) with the path-unsafe path `{}`",
                    mirror.id,
                    mirror.host.escape_debug(),
                    mirror.path.escape_debug()
                );
            }

            delete_mirror_rows(&mut tx, mirror.id).await?;
        }

        tx.commit().await
    }

    /// Fold mirror rows written under a configured alias host into the row of
    /// the alias' main host: origins, downloads and deliveries are re-pointed
    /// (duplicate origins retain the earliest `first_seen` and latest `last_seen`),
    /// and an alias row with
    /// no main counterpart is simply renamed.  Rows are alias-resolved from
    /// `decide_request` on; this runs at startup for rows an earlier version
    /// wrote, and after an alias is added to the configuration.  Without it
    /// two rows would each reconcile the one shared tree against only their
    /// own indexes and grace-sweep each other's debs.  Returns the number of
    /// rows folded or renamed.
    pub(crate) async fn merge_alias_rows(&self, aliases: &[Alias]) -> Result<usize, Error> {
        let mut merged = 0usize;
        let mut tx = self.conn.begin().await?;

        for group in aliases {
            let main_host = group.main.to_wire_host();
            for alias in &group.aliases {
                // A main listed as its own alias would find each of its rows
                // as both the alias row and its main, and the merge below
                // would delete them with their origins. `Config::validate`
                // refuses such a group; fail hard rather than lose rows if
                // that check ever stops holding.
                assert!(
                    *alias != main_host,
                    "alias group {main_host} lists itself as an alias; Config::validate must refuse it"
                );
                // Re-read for each alias: an earlier member of this group
                // may already have supplied the main row for this path and port.
                let alias_rows = query!(
                    r#"SELECT a.id, a.path, m.id AS "main_id?"
                       FROM mirrors_v2 AS a
                       LEFT JOIN mirrors_v2 AS m
                         ON m.host = ? AND m.port = a.port AND m.path = a.path
                       WHERE a.host = ?;"#,
                    main_host,
                    alias
                )
                .fetch_all(&mut *tx)
                .await?;
                for alias_row in alias_rows {
                    match alias_row.main_id {
                        None => {
                            query!(
                                r"UPDATE mirrors_v2 SET host = ? WHERE id = ?;",
                                main_host,
                                alias_row.id
                            )
                            .execute(&mut *tx)
                            .await?;
                            info!(
                                "Renamed mirror row {alias}/{} to alias main host {main_host}",
                                alias_row.path
                            );
                        }
                        Some(main_id) => {
                            query!(
                                r"INSERT INTO origins (mirror_id, distribution, component, architecture, first_seen, last_seen)
                                SELECT ?, distribution, component, architecture, first_seen, last_seen
                                FROM origins WHERE mirror_id = ?
                                ON CONFLICT (mirror_id, distribution, component, architecture)
                                DO UPDATE SET first_seen = MIN(origins.first_seen, excluded.first_seen),
                                              last_seen = MAX(origins.last_seen, excluded.last_seen);",
                                main_id,
                                alias_row.id
                            )
                            .execute(&mut *tx)
                            .await?;
                            query!(r"DELETE FROM origins WHERE mirror_id = ?;", alias_row.id)
                                .execute(&mut *tx)
                                .await?;
                            query!(
                                r"UPDATE downloads SET mirror_id = ? WHERE mirror_id = ?;",
                                main_id,
                                alias_row.id
                            )
                            .execute(&mut *tx)
                            .await?;
                            query!(
                                r"UPDATE deliveries SET mirror_id = ? WHERE mirror_id = ?;",
                                main_id,
                                alias_row.id
                            )
                            .execute(&mut *tx)
                            .await?;
                            query!(r"DELETE FROM mirrors_v2 WHERE id = ?;", alias_row.id)
                                .execute(&mut *tx)
                                .await?;
                            info!(
                                "Merged mirror row {alias}/{} into alias main host {main_host}",
                                alias_row.path
                            );
                        }
                    }
                    merged += 1;
                }
            }
        }

        tx.commit().await?;
        Ok(merged)
    }

    /// Drop `origins` rows last seen before `cutoff` (seconds since the
    /// epoch): an origin no client asked for within the retention window
    /// would otherwise cost a `Packages` fetch cascade on every cleanup run
    /// and a dashboard row forever.
    pub(crate) async fn delete_stale_origins(&self, cutoff: Duration) -> Result<u64, Error> {
        let cutoff_epoch = duration_as_secs_i64(cutoff)?;

        let result = query!(r"DELETE FROM origins WHERE last_seen < ?;", cutoff_epoch)
            .execute(&self.conn)
            .await?;

        Ok(result.rows_affected())
    }

    /// Mirror rows no `origins` row references any more.  Cleanup drops the
    /// ones whose cache tree is gone as well (see
    /// [`Self::delete_mirrors`]); the row id travels along for that.
    pub(crate) async fn get_mirrors_without_origins(&self) -> Result<Vec<OrphanMirror>, Error> {
        struct Row {
            id: i64,
            host: WireHost,
            port: u16,
            path: String,
            kind: i64,
        }

        let rows = query_as!(
            Row,
            r#"
              SELECT id, host AS "host: WireHost", port AS "port: u16", path, kind AS "kind!: i64"
              FROM mirrors_v2
              WHERE NOT EXISTS (SELECT 1 FROM origins WHERE origins.mirror_id = mirrors_v2.id);
            "#,
        )
        .fetch_all(&self.conn)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| OrphanMirror {
                id: row.id,
                entry: MirrorEntry {
                    host: row.host,
                    port: row.port,
                    path: row.path,
                    kind: row.kind,
                },
            })
            .collect())
    }

    /// Delete mirror rows by id together with every row referencing them.
    /// A running daemon calls this only through
    /// `database_task::delete_mirrors`, which keeps the DB task's mirror-id
    /// cache in step.
    pub(crate) async fn delete_mirrors(&self, ids: &[i64]) -> Result<(), Error> {
        let mut tx = self.conn.begin().await?;

        for id in ids {
            delete_mirror_rows(&mut tx, *id).await?;
        }

        tx.commit().await
    }

    pub(crate) async fn delete_usage_logs(&self, keep_date: Duration) -> Result<(), Error> {
        let keep_epoch = duration_as_secs_i64(keep_date)?;

        let mut tx = self.conn.begin().await?;

        query!(
            r"
                DELETE FROM downloads
                WHERE timestamp < ?;
            ",
            keep_epoch
        )
        .execute(&mut *tx)
        .await?;

        query!(
            r"
                DELETE FROM deliveries
                WHERE timestamp < ?;
            ",
            keep_epoch
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await
    }
}

#[cfg(test)]
impl Database {
    /// The raw pool, for tests that need a statement the API never issues.
    pub(crate) fn pool(&self) -> &Pool<Sqlite> {
        &self.conn
    }

    /// A fresh schema in a temporary directory that lives as long as the
    /// returned guard.
    pub(crate) async fn temp() -> (tempfile::TempDir, Self) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Self::connect(&dir.path().join("t.db").into(), Duration::from_secs(5))
            .await
            .expect("connect");
        db.init_tables().await.expect("schema");
        (dir, db)
    }

    /// Insert a structured mirror row on the default port directly, so the
    /// `db_loop` mirror-id cache hydrates it and later commands never take
    /// the `upsert_mirror_id` miss path. That path needs no global config,
    /// but on a `flat`-colliding mirror path it records the host in
    /// `flat_blocklist`, whose `OnceLock` only `main()` initialises.
    pub(crate) async fn insert_mirror_host(&self, host: &str, path: &str) -> i64 {
        let row = query(
            "INSERT INTO mirrors_v2 (host, port, path, kind) VALUES (?, 0, ?, 0) RETURNING id",
        )
        .bind(host)
        .bind(path)
        .fetch_one(&self.conn)
        .await
        .expect("insert mirror");
        sqlx::Row::get(&row, 0)
    }
}

#[cfg(test)]
mod path_check_tests {
    use super::is_plain_relative_path;

    #[test]
    fn only_plain_relative_paths_pass() {
        for ok in [
            "debian",
            "private/debian",
            "bookworm/updates",
            "binary-amd64",
        ] {
            assert!(is_plain_relative_path(ok), "{ok}");
        }
        for bad in [
            "", "/debian", "debian/", "a//b", ".", "..", "../x", "a/../b", "a/.", "a\nb",
        ] {
            assert!(!is_plain_relative_path(bad), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod connect_tests {
    use std::time::Duration;

    use super::{Database, DatabasePath, database_file_size};

    #[tokio::test]
    async fn database_size_counts_the_wal_only_with_a_main_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let main = DatabasePath::from(dir.path().join("cache.db"));
        let wal = dir.path().join("cache.db-wal");
        std::fs::write(&main, b"main").expect("write database");
        assert_eq!(database_file_size(&main).await, Some(4));
        std::fs::write(&wal, b"sidecar").expect("write WAL");
        assert_eq!(database_file_size(&main).await, Some(11));
        std::fs::remove_file(&main).expect("remove database");
        assert_eq!(database_file_size(&main).await, None);
    }

    /// `?` and `%` are plain filename bytes: a URL-parsed path would cut
    /// at `?` into connection parameters (`mode=memory` opening a database
    /// that never reaches disk) and percent-decode `%41` to `A`.
    #[tokio::test]
    async fn opens_the_file_at_the_exact_path() {
        const NAME: &str = "odd?mode=memory%41.db";
        let dir = tempfile::tempdir().expect("tempdir");
        let path = DatabasePath::from(dir.path().join(NAME));
        assert_eq!(
            path.to_string(),
            format!("`{}`", dir.path().join(NAME).to_string_lossy())
        );

        let db = Database::connect(&path, Duration::from_secs(5))
            .await
            .expect("connect");
        db.init_tables().await.expect("schema");
        let id = db.insert_mirror_host("deb.example.org", "debian").await;
        db.conn.close().await;

        assert!(path.is_file(), "the database lives at {path}");
        for entry in std::fs::read_dir(dir.path()).expect("read_dir") {
            let name = entry.expect("dir entry").file_name();
            assert!(
                name.to_str().is_some_and(|name| name.starts_with(NAME)),
                "only the named database and its WAL files exist: {name:?}"
            );
        }

        let reopened = Database::connect(&path, Duration::from_secs(5))
            .await
            .expect("reconnect");
        let ids = reopened.load_all_mirror_ids().await.expect("mirror ids");
        assert_eq!(
            ids.first().map(|&(id, _)| id),
            Some(id),
            "the row persisted in the named file"
        );
    }

    #[tokio::test]
    async fn connections_carry_the_journal_size_limit() {
        let (_dir, db) = Database::temp().await;
        let (limit,): (i64,) = sqlx::query_as("PRAGMA journal_size_limit")
            .fetch_one(&db.conn)
            .await
            .expect("pragma");
        assert_eq!(u64::try_from(limit).ok(), Some(super::JOURNAL_SIZE_LIMIT));
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    async fn count_downloads(db: &Database) -> i64 {
        let row = query("SELECT COUNT(*) FROM downloads")
            .fetch_one(&db.conn)
            .await
            .expect("count");
        sqlx::Row::get(&row, 0)
    }

    async fn insert_mirror(db: &Database, path: &str) -> i64 {
        db.insert_mirror_host("deb.example.org", path).await
    }

    #[test]
    fn origin_row_uri_names_the_packages_index() {
        for (host, port, authority) in [
            ("deb.debian.org", 0, "deb.debian.org"),
            ("site.example.com", 80, "site.example.com:80"),
            ("2001:db8::1", 0, "[2001:db8::1]"),
            ("::1", 8080, "[::1]:8080"),
        ] {
            let origin = OriginEntry {
                host: WireHost::new(host).expect("valid host"),
                port,
                mirror_path: "private/debian".to_owned(),
                distribution: "sid".to_owned(),
                component: "main".to_owned(),
                architecture: "binary-amd64".to_owned(),
                last_seen: 0,
            };
            assert_eq!(
                origin.uri(),
                format!("http://{authority}/private/debian/dists/sid/main/binary-amd64/Packages")
            );
        }
    }

    #[tokio::test]
    async fn mirror_last_seen_updates_are_monotonic_across_chunks() {
        let (_dir, db) = Database::temp().await;
        assert_eq!(db.batch_update_mirror_last_seen(&[]).await.unwrap(), 0);
        let mut pairs = Vec::new();
        let mut expected = Vec::new();
        let mut tx = db.conn.begin().await.expect("begin seed");
        // More than two full chunks exercises the bind limit and the tail.
        for index in 0..1_001usize {
            let (id,): (i64,) = query_as(
                "INSERT INTO mirrors_v2 (host, port, path, last_seen) \
                 VALUES ('mirror.test', 0, ?, 100) RETURNING id",
            )
            .bind(format!("repo{index}"))
            .fetch_one(&mut *tx)
            .await
            .expect("seed mirror");
            let seen = if index.is_multiple_of(2) { 50 } else { 200 };
            pairs.push((id, seen));
            expected.push((id, seen.max(100)));
        }
        tx.commit().await.expect("commit seed");
        // An absent id must be ignored rather than creating a mirror.
        pairs.push((i64::MAX, 300));
        assert_eq!(
            db.batch_update_mirror_last_seen(&pairs).await.unwrap(),
            1_001
        );
        let actual: Vec<(i64, i64)> = query_as("SELECT id, last_seen FROM mirrors_v2 ORDER BY id")
            .fetch_all(&db.conn)
            .await
            .expect("read timestamps");
        assert_eq!(actual, expected);
    }

    fn origin(mirror_id: i64, distribution: &str) -> OriginRow {
        OriginRow {
            mirror_id,
            fields: OriginFields {
                distribution: distribution.to_owned(),
                component: "main".to_owned(),
                architecture: "amd64".to_owned(),
            },
            create: true,
        }
    }

    #[tokio::test]
    async fn origin_flush_caches_only_single_row_statements() {
        use sqlx::Connection as _;

        // SQLite's statement cache belongs to the connection.
        let db = Database {
            conn: SqlitePoolOptions::new()
                .max_connections(1)
                .connect("sqlite::memory:")
                .await
                .unwrap(),
        };
        db.init_tables().await.unwrap();
        let mirror = insert_mirror(&db, "debian").await;
        db.conn
            .acquire()
            .await
            .unwrap()
            .clear_cached_statements()
            .await
            .unwrap();

        let mut rows = [origin(mirror, "stable"), origin(mirror, "sid")];
        for (create, expected_cached) in [(true, 1), (false, 2)] {
            for row in &mut rows {
                row.create = create;
            }
            for chunk in [&rows[..1], &rows[..], &rows[1..]] {
                db.batch_upsert_origins(chunk).await.unwrap();
                assert_eq!(
                    db.conn.acquire().await.unwrap().cached_statements_size(),
                    expected_cached
                );
            }
        }
    }

    #[tokio::test]
    async fn mixed_origin_batch_refreshes_conflicts_and_skips_unverified_scopes() {
        let (_dir, db) = Database::temp().await;
        let mirror = insert_mirror(&db, "debian").await;
        let mut existing: Vec<_> = (0..500)
            .map(|i| origin(mirror, &format!("distribution-{i}")))
            .collect();
        db.batch_upsert_origins(&existing).await.unwrap();
        query("UPDATE origins SET first_seen = 1, last_seen = 1")
            .execute(&db.conn)
            .await
            .unwrap();
        for (i, row) in existing.iter_mut().enumerate() {
            row.create = i.is_multiple_of(2);
        }
        existing.push(origin(mirror, "new"));
        existing.push(OriginRow {
            create: false,
            ..origin(mirror, "absent")
        });
        db.batch_upsert_origins(&existing).await.unwrap();

        let refreshed: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM origins WHERE first_seen = 1 AND last_seen > 1",
        )
        .fetch_one(&db.conn)
        .await
        .unwrap();
        assert_eq!(refreshed, 500);
        let created: Vec<String> =
            sqlx::query_scalar("SELECT distribution FROM origins WHERE first_seen > 1")
                .fetch_all(&db.conn)
                .await
                .unwrap();
        assert_eq!(created, ["new"]);
    }

    #[test]
    fn origin_activity_tolerates_an_out_of_range_last_seen() {
        let entry = |last_seen| {
            OriginEntry::new_for_test(
                WireHost::new("deb.example.org").expect("valid host"),
                "debian".to_owned(),
                "sid".to_owned(),
                last_seen,
            )
        };
        let now = RETENTION_TIME + Duration::from_secs(1_000);

        assert!(
            !entry(-1).is_active(now),
            "a pre-epoch last_seen must read as stale"
        );
        assert!(
            !entry(999).is_active(now),
            "a last_seen older than the retention window must read as stale"
        );
        assert!(
            entry(1_001).is_active(now),
            "a last_seen inside the retention window must read as active"
        );
        assert!(
            entry(i64::MAX).is_active(now),
            "a far-future last_seen must read as active, not overflow"
        );
    }

    #[tokio::test]
    async fn delete_stale_origins_keeps_recent_rows() {
        let (_dir, db) = Database::temp().await;
        let fresh_id = insert_mirror(&db, "fresh").await;
        let stale_id = insert_mirror(&db, "stale").await;
        db.batch_upsert_origins(&[origin(fresh_id, "sid"), origin(stale_id, "sid")])
            .await
            .expect("upsert origins");
        query("UPDATE origins SET last_seen = 1000 WHERE mirror_id = ?")
            .bind(stale_id)
            .execute(&db.conn)
            .await
            .expect("backdate");

        db.delete_stale_origins(Duration::from_secs(2000))
            .await
            .expect("delete stale");

        let left = db.get_origins().await.expect("get origins");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].mirror_path, "fresh");
    }

    #[tokio::test]
    #[should_panic(expected = "lists itself as an alias")]
    async fn merge_alias_rows_refuses_a_self_alias() {
        use crate::config::Alias;
        let (_dir, db) = Database::temp().await;
        let main_id = db.insert_mirror_host("deb.example.org", "debian").await;
        db.batch_upsert_origins(&[origin(main_id, "sid")])
            .await
            .expect("upsert origins");

        let aliases = [Alias {
            main: WireHost::new("deb.example.org")
                .expect("host")
                .into_cache_host(),
            aliases: vec![WireHost::new("deb.example.org").expect("host")],
            remap: false,
        }];
        db.merge_alias_rows(&aliases)
            .await
            .expect("the assert fires before any query can fail");
    }

    #[tokio::test]
    async fn merge_alias_rows_folds_alias_rows_into_the_main_row() {
        use crate::config::Alias;
        let (_dir, db) = Database::temp().await;
        let main_id = db.insert_mirror_host("deb.example.org", "debian").await;
        let alias_id = db.insert_mirror_host("ftp.example.org", "debian").await;
        // An alias row with no main counterpart is renamed, not merged.
        let lone_alias_id = db.insert_mirror_host("ftp.example.org", "ubuntu").await;
        db.batch_upsert_origins(&[
            origin(main_id, "sid"),
            origin(alias_id, "sid"),
            origin(alias_id, "bookworm"),
            origin(lone_alias_id, "noble"),
        ])
        .await
        .expect("upsert origins");

        let aliases = [Alias {
            main: WireHost::new("deb.example.org")
                .expect("host")
                .into_cache_host(),
            aliases: vec![WireHost::new("ftp.example.org").expect("host")],
            remap: false,
        }];
        let merged = db.merge_alias_rows(&aliases).await.expect("merge");
        assert_eq!(merged, 2);

        let mut mirrors: Vec<(String, String)> = db
            .get_mirrors()
            .await
            .expect("mirrors")
            .into_iter()
            .map(|m| (m.host.to_string(), m.path))
            .collect();
        mirrors.sort();
        assert_eq!(
            mirrors,
            vec![
                ("deb.example.org".to_owned(), "debian".to_owned()),
                ("deb.example.org".to_owned(), "ubuntu".to_owned()),
            ]
        );
        let mut dists: Vec<(String, String)> = db
            .get_origins()
            .await
            .expect("origins")
            .into_iter()
            .map(|o| (o.mirror_path, o.distribution))
            .collect();
        dists.sort();
        assert_eq!(
            dists,
            vec![
                ("debian".to_owned(), "bookworm".to_owned()),
                ("debian".to_owned(), "sid".to_owned()),
                ("ubuntu".to_owned(), "noble".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn later_alias_finds_the_main_row_renamed_on_its_port() {
        let (_dir, db) = Database::temp().await;
        let main_id = db.insert_mirror_host("main.example", "debian").await;
        query("UPDATE mirrors_v2 SET port = 8080 WHERE id = ?")
            .bind(main_id)
            .execute(&db.conn)
            .await
            .unwrap();
        let first_id = db.insert_mirror_host("first.example", "debian").await;
        db.insert_mirror_host("second.example", "debian").await;
        let aliases = [Alias {
            main: WireHost::new("main.example").unwrap().into_cache_host(),
            aliases: vec![
                WireHost::new("first.example").unwrap(),
                WireHost::new("second.example").unwrap(),
            ],
            remap: false,
        }];
        assert_eq!(db.merge_alias_rows(&aliases).await.unwrap(), 2);
        let main: Vec<(i64, i64)> =
            query_as("SELECT id, port FROM mirrors_v2 WHERE host = 'main.example' ORDER BY port")
                .fetch_all(&db.conn)
                .await
                .unwrap();
        assert_eq!(main, [(first_id, 0), (main_id, 8080)]);
    }

    #[tokio::test]
    async fn alias_origin_merge_preserves_activity_in_either_order() {
        for reverse in [false, true] {
            let (_dir, db) = Database::temp().await;
            let hosts = ["main.example", "alias.example", "other.example"];
            for (index, host) in hosts.iter().enumerate() {
                let id = db.insert_mirror_host(host, "debian").await;
                db.batch_upsert_origins(&[origin(id, "sid"), origin(id, host)])
                    .await
                    .expect("origins");
                let times = if reverse {
                    [(30, 90), (20, 80), (10, 70)]
                } else {
                    [(10, 70), (20, 80), (30, 90)]
                };
                query("UPDATE origins SET first_seen = ?, last_seen = ? WHERE mirror_id = ?")
                    .bind(times[index].0)
                    .bind(times[index].1)
                    .bind(id)
                    .execute(&db.conn)
                    .await
                    .expect("timestamps");
            }
            let mut members = vec![
                WireHost::new(hosts[1]).expect("host"),
                WireHost::new(hosts[2]).expect("host"),
            ];
            if reverse {
                members.reverse();
            }
            let aliases = [Alias {
                main: WireHost::new(hosts[0]).expect("host").into_cache_host(),
                aliases: members,
                remap: false,
            }];
            assert_eq!(db.merge_alias_rows(&aliases).await.expect("merge"), 2);
            assert_eq!(db.merge_alias_rows(&aliases).await.expect("repeat"), 0);
            let times: (i64, i64) =
                query_as("SELECT first_seen, last_seen FROM origins WHERE distribution = 'sid'")
                    .fetch_one(&db.conn)
                    .await
                    .expect("merged timestamps");
            assert_eq!(times, (10, 90));
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM origins")
                .fetch_one(&db.conn)
                .await
                .expect("scopes");
            assert_eq!(count, 4);
            assert_eq!(
                db.delete_stale_origins(Duration::from_secs(85))
                    .await
                    .expect("purge"),
                2
            );
            let surviving: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM origins WHERE distribution = 'sid'")
                    .fetch_one(&db.conn)
                    .await
                    .expect("active scope");
            assert_eq!(surviving, 1, "recent alias activity must survive purging");
        }
    }

    #[tokio::test]
    async fn mirrors_without_origins_lists_only_orphans() {
        let (_dir, db) = Database::temp().await;
        let with_id = insert_mirror(&db, "with").await;
        let without_id = insert_mirror(&db, "without").await;
        db.batch_upsert_origins(&[origin(with_id, "sid")])
            .await
            .expect("upsert origins");

        let orphans = db.get_mirrors_without_origins().await.expect("query");
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].id, without_id);
        assert_eq!(orphans[0].entry.path, "without");

        db.delete_mirrors(&[without_id]).await.expect("delete");
        assert!(
            db.get_mirrors_without_origins()
                .await
                .expect("query")
                .is_empty()
        );
        assert_eq!(db.get_mirrors().await.expect("mirrors").len(), 1);
    }

    #[tokio::test]
    async fn origins_outside_a_binary_architecture_are_purged() {
        let (_dir, db) = Database::temp().await;
        let mirror_id = insert_mirror(&db, "ubuntu").await;
        let row = |architecture: &str| OriginRow {
            mirror_id,
            fields: OriginFields {
                distribution: "noble".to_owned(),
                component: "main".to_owned(),
                architecture: architecture.to_owned(),
            },
            create: true,
        };
        db.batch_upsert_origins(&[row("binary-amd64"), row("cnf"), row("binary-")])
            .await
            .expect("seed origins");

        db.cleanup_invalid_rows().await.expect("repair pass");

        let left = db.get_origins().await.expect("origins");
        assert_eq!(
            left.iter().map(|o| &o.architecture).collect::<Vec<_>>(),
            ["binary-amd64"],
            "only a real binary architecture survives"
        );
    }

    #[tokio::test]
    async fn oversize_origins_are_purged() {
        let (_dir, db) = Database::temp().await;
        let mirror_id = insert_mirror(&db, "debian").await;
        let row = |distribution: String| OriginRow {
            mirror_id,
            fields: OriginFields {
                distribution,
                component: "c".to_owned(),
                architecture: "binary-amd64".to_owned(),
            },
            create: true,
        };
        // Bytes outside the distribution in its `…_Packages.xz` name.
        let fixed_len = "_c_binary-amd64_Packages.xz".len();
        let at_cap = "a".repeat(MAX_CACHE_NAME_LEN - fixed_len);
        let over_cap = "a".repeat(MAX_CACHE_NAME_LEN - fixed_len + 1);
        // Fits in chars, not in bytes.
        let multibyte = "\u{e9}".repeat(MAX_CACHE_NAME_LEN - fixed_len);
        db.batch_upsert_origins(&[row(at_cap.clone()), row(over_cap), row(multibyte)])
            .await
            .expect("seed origins");

        db.cleanup_invalid_rows().await.expect("repair pass");

        let left = db.get_origins().await.expect("origins");
        assert_eq!(
            left.iter().map(|o| &o.distribution).collect::<Vec<_>>(),
            [&at_cap],
            "only the origin whose index names fit survives"
        );
    }

    #[tokio::test]
    async fn usage_row_purge_is_startup_only() {
        let (_dir, db) = Database::temp().await;
        let mirror_id = insert_mirror(&db, "purge").await;

        // A row an older version could have written: client_ip is not 16 bytes.
        query(
            "INSERT INTO downloads (mirror_id, debname, size, duration, client_ip, timestamp) \
             VALUES (?, 'a.deb', 1, 1, ?, 1)",
        )
        .bind(mirror_id)
        .bind(vec![0u8; 4])
        .execute(&db.conn)
        .await
        .expect("insert short client_ip");

        db.cleanup_invalid_rows().await.expect("periodic cleanup");
        assert_eq!(
            count_downloads(&db).await,
            1,
            "the daily cycle must not scan the usage tables"
        );

        db.cleanup_invalid_usage_rows()
            .await
            .expect("startup purge");
        assert_eq!(
            count_downloads(&db).await,
            0,
            "startup must still repair legacy rows"
        );
    }

    async fn insert_delivery(db: &Database, mirror_id: i64, cache_name: &str, size: i64, ts: i64) {
        query(
            "INSERT INTO deliveries (mirror_id, debname, size, duration, partial, client_ip, timestamp) \
             VALUES (?, ?, ?, 1, 0, X'00000000000000000000ffff7f000001', ?)",
        )
        .bind(mirror_id)
        .bind(cache_name)
        .bind(size)
        .bind(ts)
        .execute(&db.conn)
        .await
        .expect("insert delivery");
    }

    async fn insert_download(db: &Database, mirror_id: i64, cache_name: &str, size: i64, ts: i64) {
        query(
            "INSERT INTO downloads (mirror_id, debname, size, duration, client_ip, timestamp) \
             VALUES (?, ?, ?, 1, X'00000000000000000000ffff7f000001', ?)",
        )
        .bind(mirror_id)
        .bind(cache_name)
        .bind(size)
        .bind(ts)
        .execute(&db.conn)
        .await
        .expect("insert download");
    }

    fn names(entries: &[TopPackageEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.cache_name.as_str()).collect()
    }

    #[tokio::test]
    async fn top_packages_ranks_by_count_and_by_size_independently() {
        let (_dir, db) = Database::temp().await;
        let mirror = insert_mirror(&db, "debian").await;

        for _ in 0..5 {
            insert_delivery(&db, mirror, "many.deb", 10, 1_000).await;
        }
        insert_delivery(&db, mirror, "big.deb", 5_000, 1_000).await;
        insert_delivery(&db, mirror, "mid.udeb", 100, 1_000).await;
        insert_delivery(&db, mirror, "mid.udeb", 100, 1_000).await;

        let top = db.get_top_packages(3).await.expect("top packages");

        assert_eq!(names(&top.by_count), ["many.deb", "mid.udeb", "big.deb"]);
        assert_eq!(names(&top.by_size), ["big.deb", "mid.udeb", "many.deb"]);

        let many = &top.by_count[0];
        assert_eq!(many.delivery_count, 5);
        assert_eq!(many.total_delivered, 50);
        assert_eq!(many.package_size, 10, "package_size is MAX(size), one copy");
    }

    #[tokio::test]
    async fn top_packages_excludes_non_package_deliveries() {
        let (_dir, db) = Database::temp().await;
        let mirror = insert_mirror(&db, "debian").await;

        for _ in 0..2 {
            insert_delivery(&db, mirror, "Packages.xz", 9_999, 1_000).await;
        }
        insert_delivery(&db, mirror, "only.ddeb", 1, 1_000).await;

        let top = db.get_top_packages(5).await.expect("top packages");

        assert_eq!(names(&top.by_count), ["only.ddeb"]);
        assert_eq!(names(&top.by_size), ["only.ddeb"]);
    }

    #[tokio::test]
    async fn top_packages_breaks_ties_by_name() {
        let (_dir, db) = Database::temp().await;
        let mirror = insert_mirror(&db, "debian").await;

        for name in ["c.deb", "a.deb", "b.deb"] {
            insert_delivery(&db, mirror, name, 100, 1_000).await;
        }

        let top = db.get_top_packages(2).await.expect("top packages");

        assert_eq!(names(&top.by_count), ["a.deb", "b.deb"]);
        assert_eq!(names(&top.by_size), ["a.deb", "b.deb"]);
    }

    #[tokio::test]
    async fn bandwidth_windows_filter_each_cutoff_separately() {
        let (_dir, db) = Database::temp().await;
        let mirror = insert_mirror(&db, "debian").await;

        // Timestamps: 100 is inside both windows, 50 only inside the week
        // window, 10 outside both.
        insert_download(&db, mirror, "a.deb", 1, 100).await;
        insert_download(&db, mirror, "b.deb", 2, 50).await;
        insert_download(&db, mirror, "c.deb", 4, 10).await;
        insert_delivery(&db, mirror, "a.deb", 8, 100).await;
        insert_delivery(&db, mirror, "b.deb", 16, 50).await;
        insert_delivery(&db, mirror, "c.deb", 32, 10).await;

        let windows = db
            .get_bandwidth_windows(100, 50)
            .await
            .expect("bandwidth windows");

        assert_eq!(windows.day, (1, 8), "day window covers timestamp >= 100");
        assert_eq!(
            windows.week,
            (1 + 2, 8 + 16),
            "week window covers timestamp >= 50"
        );
    }

    #[tokio::test]
    async fn bandwidth_windows_report_zero_on_an_empty_database() {
        let (_dir, db) = Database::temp().await;

        let windows = db.get_bandwidth_windows(0, 0).await.expect("bandwidth");

        assert_eq!(windows.day, (0, 0));
        assert_eq!(windows.week, (0, 0));
    }
}

#[cfg(test)]
#[path = "database_migration_tests.rs"]
mod migration_tests;
