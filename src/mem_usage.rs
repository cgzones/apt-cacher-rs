//! Memory figures for the dashboard's Memory section.
//!
//! A store's [`Footprint`] is an estimate computed from capacities and
//! element sizes, never a measurement: it ignores the allocator's per-block
//! rounding and headers, so it reads somewhat under the truth. The process
//! figures beside it are measured.
//!
//! Every reader here runs on a dashboard render only, never on a request
//! path; the store footprints take each store's lock briefly, so none of
//! them may iterate a large table.

use std::ops::{Add, AddAssign};

use crate::{error::ErrorReport, warn_once_or_debug};

/// Entries and estimated heap bytes of one in-memory store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Footprint {
    pub(crate) entries: usize,
    pub(crate) bytes: usize,
}

impl Add for Footprint {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            entries: self.entries.saturating_add(rhs.entries),
            bytes: self.bytes.saturating_add(rhs.bytes),
        }
    }
}

impl AddAssign for Footprint {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

/// Heap bytes of a `Vec`/`VecDeque` with `capacity` slots of `elem` bytes.
#[must_use]
pub(crate) const fn buffer_bytes(capacity: usize, elem: usize) -> usize {
    capacity.saturating_mul(elem)
}

/// The two reference counts an `Arc` allocation carries in front of its
/// value.
pub(crate) const ARC_HEADER: usize = 2 * size_of::<usize>();

/// What `/proc/self/status` says about the process's memory, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProcessMemory {
    /// `VmRSS`: resident pages, the figure `top` and `systemd` show.
    pub(crate) resident: u64,
    /// `RssAnon`: heap, thread stacks and other private pages.
    pub(crate) anonymous: u64,
    /// `RssFile`: the binary and the shared libraries it maps.
    pub(crate) file_backed: u64,
    /// `RssShmem`: tmpfs and System V shared memory; a shared mapping of a
    /// regular file (SQLite's WAL index) counts as file-backed instead.
    pub(crate) shared: u64,
    /// `VmHWM`: the most resident the process has been.
    pub(crate) peak_resident: u64,
    /// `VmSize`: the address space, reserved or not.
    pub(crate) virtual_size: u64,
}

const PROC_SELF_STATUS: &str = "/proc/self/status";

#[must_use]
pub(crate) fn process_memory() -> Option<ProcessMemory> {
    match std::fs::read_to_string(PROC_SELF_STATUS) {
        Ok(status) => parse_status(&status),
        Err(err) => {
            warn_once_or_debug!(
                "Failed to read `{PROC_SELF_STATUS}`; the dashboard reports the process memory as N/A:  {}",
                ErrorReport(&err)
            );
            None
        }
    }
}

/// `None` without a `VmRSS` line. The per-kind `Rss*` lines exist since
/// Linux 4.5 and read as zero before that.
fn parse_status(status: &str) -> Option<ProcessMemory> {
    let mut memory = ProcessMemory::default();
    let mut saw_resident = false;
    for line in status.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let field = match key {
            "VmRSS" => {
                saw_resident = true;
                &mut memory.resident
            }
            "RssAnon" => &mut memory.anonymous,
            "RssFile" => &mut memory.file_backed,
            "RssShmem" => &mut memory.shared,
            "VmHWM" => &mut memory.peak_resident,
            "VmSize" => &mut memory.virtual_size,
            _ => continue,
        };
        // `    1234 kB`
        let kib = value
            .trim()
            .strip_suffix("kB")?
            .trim()
            .parse::<u64>()
            .ok()?;
        *field = kib.saturating_mul(1024);
    }
    saw_resident.then_some(memory)
}

/// glibc malloc's account of the heap, in bytes. The musl build runs
/// mimalloc instead, see `mimalloc_stats`.
#[cfg(target_env = "gnu")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AllocatorStats {
    /// Bytes handed out and not yet freed, arena blocks and mmapped blocks
    /// alike.
    pub(crate) in_use: u64,
    /// Bytes free inside the arenas: blocks freed and kept for reuse, which
    /// stay resident, and the untouched remainder at each arena's top,
    /// which was never resident. The allocator gives memory back by itself
    /// only from an arena's top.
    pub(crate) retained: u64,
    /// The part of `in_use` served by its own `mmap(2)` (blocks above the
    /// mmap threshold), returned to the kernel the moment it is freed.
    pub(crate) mmapped: u64,
}

/// Walks every arena under its lock, so not for a hot path.
#[cfg(target_env = "gnu")]
#[must_use]
pub(crate) fn allocator_stats() -> AllocatorStats {
    // SAFETY: `mallinfo2(3)` takes no arguments, has no preconditions and
    // returns a plain struct by value; it only reads the allocator's own
    // state under the arena locks.
    let info = unsafe { nix::libc::mallinfo2() };
    let bytes = |value: nix::libc::size_t| value as u64;
    AllocatorStats {
        in_use: bytes(info.uordblks).saturating_add(bytes(info.hblkhd)),
        retained: bytes(info.fordblks),
        mmapped: bytes(info.hblkhd),
    }
}

/// mimalloc's account of the heap, in bytes. Its `override` feature makes it
/// serve C code (SQLite, the TLS crypto) as well.
#[cfg(any(target_env = "musl", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MimallocStats {
    /// Bytes handed out and not yet freed, behind by what each thread has
    /// not reported yet (see [`tune_mimalloc`]) and by blocks in partly
    /// filled pages, which mimalloc counts late.
    pub(crate) in_use: u64,
    /// Bytes committed beyond those: blocks freed and kept for reuse, and
    /// room in each thread's pages not handed out yet. Not all resident.
    pub(crate) retained: u64,
}

#[cfg(target_env = "musl")]
#[must_use]
pub(crate) fn mimalloc_stats() -> Option<MimallocStats> {
    let stats = mimalloc::stats_json().and_then(|json| parse_mimalloc_stats(&json));
    if stats.is_none() {
        warn_once_or_debug!(
            "Failed to read mimalloc's statistics; the dashboard reports the allocator heap as N/A"
        );
    }
    stats
}

/// Make each thread report its allocations every 64 KiB instead of every
/// 4 MiB, which left [`MimallocStats::in_use`] megabytes off. Costs about
/// 0.6 us per 64 KiB allocated or freed.
///
/// Call it early: what a thread did before is reported at the old step.
#[cfg(target_env = "musl")]
pub(crate) fn tune_mimalloc() {
    mimalloc::option_set(mimalloc::sys::mi_option_stats_merge_threshold, 64 * 1024);
}

/// Reads the two figures off mimalloc's JSON, which has one statistic per
/// line; not worth a JSON parser in the binary.
#[cfg(any(target_env = "musl", test))]
fn parse_mimalloc_stats(json: &str) -> Option<MimallocStats> {
    // `"<stat>": { "total": 3, "peak": 2, "current": 1 },`
    let current = |stat: &str| {
        let figures = json.lines().find_map(|line| {
            line.trim_start()
                .strip_prefix('"')?
                .strip_prefix(stat)?
                .strip_prefix("\":")
        })?;
        let (_, value) = figures.split_once("\"current\":")?;
        let value = value.split([',', '}']).next()?.trim().parse::<i64>().ok()?;
        // Negative while a free is merged ahead of its allocation.
        Some(u64::try_from(value).unwrap_or(0))
    };
    let in_use = current("allocated")?;
    Some(MimallocStats {
        in_use,
        retained: current("committed")?.saturating_sub(in_use),
    })
}

/// The least mmap threshold [`tune_allocator`] pins: blocks of this size
/// and above come straight from `mmap(2)` and go back to the kernel the
/// moment they are freed. Above every table the daemon keeps around and the
/// default transfer buffer; below an LZMA dictionary, a `Packages` buffer
/// and a registry scope's slot log once it holds a few tens of thousands of
/// entries.
#[cfg(target_env = "gnu")]
const MIN_MMAP_THRESHOLD: usize = if MAX_MMAP_THRESHOLD < 1024 * 1024 {
    MAX_MMAP_THRESHOLD
} else {
    1024 * 1024
};

/// The most glibc accepts, half its arena heap size: 32 MiB on 64-bit,
/// which is also where its dynamic threshold stops rising, and 512 KiB on
/// 32-bit.
#[cfg(all(target_env = "gnu", target_pointer_width = "64"))]
const MAX_MMAP_THRESHOLD: usize = 32 * 1024 * 1024;
#[cfg(all(target_env = "gnu", not(target_pointer_width = "64")))]
const MAX_MMAP_THRESHOLD: usize = 512 * 1024;

/// Slack between the largest buffer and the pin. glibc compares the
/// threshold with the chunk it allocates, the request plus a header rounded
/// up to 16 bytes, so a block of exactly the buffer's size would sit above a
/// pin one byte beyond it; a page covers the header and the rounding.
#[cfg(target_env = "gnu")]
const BUFFER_HEADROOM: usize = 4096;

/// What [`tune_allocator`] did, for [`Self::log`] once logging is up.
#[cfg(target_env = "gnu")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllocatorTuning {
    Pinned(usize),
    /// glibc refused the value, so its dynamic threshold stays.
    Rejected(usize),
}

#[cfg(target_env = "gnu")]
impl AllocatorTuning {
    pub(crate) fn log(self) {
        match self {
            Self::Pinned(threshold) => {
                tracing::debug!("Allocator mmap and trim thresholds pinned at {threshold} bytes");
            }
            Self::Rejected(threshold) => {
                tracing::warn!(
                    "Failed to set the allocator's mmap and trim thresholds to {threshold} bytes; freed index buffers may stay resident"
                );
            }
        }
    }
}

#[cfg(target_env = "gnu")]
fn pinned_threshold(largest_buffer: usize) -> usize {
    largest_buffer
        .saturating_add(BUFFER_HEADROOM)
        .clamp(MIN_MMAP_THRESHOLD, MAX_MMAP_THRESHOLD)
}

/// Pin glibc's mmap threshold just above `largest_buffer`, the biggest block
/// a connection allocates, and at [`MIN_MMAP_THRESHOLD`] at least.
///
/// By default the threshold starts at 128 KiB and rises to the size of
/// every larger block freed, up to 32 MiB: the first freed 8 MiB LZMA
/// dictionary moves every later dictionary, every `Packages` buffer and
/// every reallocation of a growing table into the arenas, where a freed
/// block only leaves if it sits at the arena's top (measured on nine Debian
/// indexes: 85 MB freed but retained next to 85 MB in use). Pinned, those
/// blocks are mapped on their own and unmapped on free.
///
/// The per-connection buffers stay below the pin: a buffer per connection
/// through `mmap(2)` would be a mapping and a round of page faults per
/// transfer.
///
/// Pinning stops glibc raising its trim threshold too, which would leave it
/// at 128 KiB: an arena would hand every freed 256 KiB read batch back to the
/// kernel, for the next one to fault in again.
///
/// Call it before the process starts a second thread: glibc lists
/// `mallopt(3)` as MT-unsafe. The outcome is returned for logging because
/// logging is not up yet at that point. It overrides the `mmap_threshold`
/// and `trim_threshold` the operator may have set in `GLIBC_TUNABLES`.
#[cfg(target_env = "gnu")]
#[must_use]
pub(crate) fn tune_allocator(largest_buffer: usize) -> AllocatorTuning {
    let threshold = pinned_threshold(largest_buffer);
    let value = nix::libc::c_int::try_from(threshold).expect("at most 32 MiB");
    let set = |param| {
        // SAFETY: `mallopt(3)` takes two integers and only writes the
        // allocator's parameters; the caller keeps every other thread from
        // allocating meanwhile (see above).
        unsafe { nix::libc::mallopt(param, value) == 1 }
    };
    if set(nix::libc::M_MMAP_THRESHOLD) && set(nix::libc::M_TRIM_THRESHOLD) {
        AllocatorTuning::Pinned(threshold)
    } else {
        AllocatorTuning::Rejected(threshold)
    }
}

/// SQLite's heap, in bytes: the page caches of the pool's connections, their
/// prepared statements and schema copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SqliteMemory {
    pub(crate) used: u64,
    /// The most it has held since the process started.
    pub(crate) peak: u64,
}

#[must_use]
pub(crate) fn sqlite_memory() -> SqliteMemory {
    let bytes = |value: i64| u64::try_from(value).unwrap_or(0);
    // SAFETY: both functions take no pointer, have no preconditions and read
    // counters SQLite keeps under its own mutex; `0` asks the high-water
    // mark not to be reset.
    let used = unsafe { libsqlite3_sys::sqlite3_memory_used() };
    // SAFETY: as above.
    let peak = unsafe { libsqlite3_sys::sqlite3_memory_highwater(0) };
    SqliteMemory {
        used: bytes(used),
        peak: bytes(peak),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_listing_parses_into_bytes() {
        let status = "Name:\tapt-cacher-rs\nVmPeak:\t  123456 kB\nVmSize:\t  120000 kB\nVmHWM:\t   50000 kB\nVmRSS:\t   40000 kB\nRssAnon:\t   30000 kB\nRssFile:\t   9000 kB\nRssShmem:\t   1000 kB\nThreads:\t17\n";
        assert_eq!(
            parse_status(status),
            Some(ProcessMemory {
                resident: 40_000 * 1024,
                anonymous: 30_000 * 1024,
                file_backed: 9_000 * 1024,
                shared: 1_000 * 1024,
                peak_resident: 50_000 * 1024,
                virtual_size: 120_000 * 1024,
            })
        );
    }

    #[test]
    fn missing_lines_read_as_zero_but_the_resident_set_is_required() {
        let parsed = parse_status("VmRSS:\t 2048 kB\n").expect("VmRSS suffices");
        assert_eq!(parsed.resident, 2 * 1024 * 1024);
        assert_eq!(parsed.anonymous, 0);
        assert_eq!(parse_status("VmSize:\t 2048 kB\n"), None);
        assert_eq!(parse_status("VmRSS:\t lots\n"), None, "a malformed value");
    }

    #[test]
    fn the_live_process_reports_a_resident_set() {
        let memory = process_memory().expect("/proc/self/status is readable");
        assert!(memory.resident > 0);
        assert!(memory.peak_resident >= memory.resident);
        assert!(memory.virtual_size >= memory.resident);
        assert!(memory.anonymous + memory.file_backed + memory.shared <= memory.resident + 4096);
    }

    #[cfg(target_env = "gnu")]
    #[test]
    fn the_allocator_accounts_for_a_live_block() {
        let before = allocator_stats();
        let block = vec![1u8; 1 << 20];
        let during = allocator_stats();
        assert!(
            during.in_use >= before.in_use + (1 << 20),
            "{before:?} -> {during:?}"
        );
        drop(block);
    }

    /// Abridged from `mi_stats_get_json` of mimalloc 3.7.3. The process block
    /// and the size bins carry figures of the same names.
    const MIMALLOC_JSON: &str = r#"{
  "stat_version": 7,
  "mimalloc_version": 30703,
  "process": {
    "rss_current": 52428800,
    "commit_current": 9000,
    "commit_peak": 9001
  },
  "pages": { "total": 90, "peak": 80, "current": 70 },
  "committed": { "total": 9000000, "peak": 8000000, "current": 5000000 },
  "page_committed": { "total": 7, "peak": 7, "current": 7 },
  "allocated": { "total": 6000000, "peak": 4000000, "current": 3000000 },
  "malloc_count": 12345,
  "malloc_bins": [
    { "total": 1, "peak": 1, "current": 1, "block_size": 8 }
  ]
}
"#;

    #[test]
    fn mimalloc_figures_split_into_used_and_retained() {
        assert_eq!(
            parse_mimalloc_stats(MIMALLOC_JSON),
            Some(MimallocStats {
                in_use: 3_000_000,
                retained: 2_000_000,
            })
        );
    }

    /// The threads' counts are merged at different times, so a free can be
    /// counted before its allocation, and more in use than committed.
    #[test]
    fn mimalloc_figures_out_of_step_read_as_zero() {
        let negative = MIMALLOC_JSON.replace("\"current\": 3000000", "\"current\": -4096");
        assert_eq!(
            parse_mimalloc_stats(&negative),
            Some(MimallocStats {
                in_use: 0,
                retained: 5_000_000,
            })
        );
        let ahead = MIMALLOC_JSON.replace("\"current\": 3000000", "\"current\": 6000000");
        assert_eq!(
            parse_mimalloc_stats(&ahead),
            Some(MimallocStats {
                in_use: 6_000_000,
                retained: 0,
            })
        );
    }

    #[test]
    fn mimalloc_figures_missing_or_malformed_are_no_figures() {
        for stat in ["\"allocated\"", "\"committed\""] {
            let without = MIMALLOC_JSON.replace(stat, "\"renamed\"");
            assert_eq!(parse_mimalloc_stats(&without), None, "without {stat}");
        }
        let malformed = MIMALLOC_JSON.replace("\"current\": 3000000", "\"current\": null");
        assert_eq!(parse_mimalloc_stats(&malformed), None);
    }

    #[cfg(target_env = "musl")]
    #[test]
    fn mimalloc_accounts_for_a_live_block() {
        const SIZE: u64 = 64 << 20;
        let before = mimalloc_stats().expect("mimalloc reports its figures");
        let block = vec![1u8; 64 << 20];
        std::hint::black_box(&block);
        let during = mimalloc_stats().expect("mimalloc reports its figures");
        assert!(
            during.in_use >= before.in_use + SIZE,
            "{before:?} -> {during:?}"
        );
        drop(block);
        let after = mimalloc_stats().expect("mimalloc reports its figures");
        assert!(
            after.in_use < before.in_use + SIZE / 2,
            "{during:?} -> {after:?}"
        );
    }

    /// Without mimalloc's `override` feature C code gets musl's own heap.
    #[cfg(target_env = "musl")]
    #[test]
    fn mimalloc_serves_c_code() {
        const SIZE: usize = 64 << 20;
        let before = mimalloc_stats().expect("mimalloc reports its figures");
        // SAFETY: `malloc(3)` has no preconditions.
        let block = unsafe { nix::libc::malloc(SIZE) };
        assert!(!block.is_null(), "64 MiB are available");
        let during = mimalloc_stats().expect("mimalloc reports its figures");
        // SAFETY: `block` came from `malloc(3)` and is not used again.
        unsafe { nix::libc::free(block) };
        assert!(
            during.in_use >= before.in_use + SIZE as u64,
            "{before:?} -> {during:?}"
        );
    }

    /// By default a thread's first 4 MiB go uncounted, which is most of what
    /// a small daemon holds.
    #[cfg(target_env = "musl")]
    #[test]
    fn mimalloc_accounts_for_a_little_in_each_of_many_threads() {
        const THREADS: usize = 8;
        const BLOCKS: usize = 2048;
        tune_mimalloc();
        let before = mimalloc_stats().expect("mimalloc reports its figures");
        let held = std::sync::Barrier::new(THREADS + 1);
        let during = std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    let blocks: Vec<_> = std::iter::repeat_with(|| Box::new([1u8; 1024]))
                        .take(BLOCKS)
                        .collect();
                    held.wait();
                    held.wait();
                    drop(blocks);
                });
            }
            held.wait();
            let during = mimalloc_stats().expect("mimalloc reports its figures");
            held.wait();
            during
        });
        let live = (THREADS * BLOCKS * 1024) as u64;
        assert!(
            during.in_use >= before.in_use + live * 9 / 10,
            "{live} bytes held: {before:?} -> {during:?}"
        );
    }

    #[cfg(target_env = "gnu")]
    #[test]
    fn the_pin_sits_above_the_largest_buffer_within_glibc_s_range() {
        assert_eq!(pinned_threshold(0), MIN_MMAP_THRESHOLD);
        // The largest buffer the headroom still fits above; on 32-bit the
        // floor and the ceiling coincide and the pin is the ceiling.
        let largest = MAX_MMAP_THRESHOLD - BUFFER_HEADROOM;
        assert_eq!(pinned_threshold(largest), MAX_MMAP_THRESHOLD);
        assert!(
            pinned_threshold(largest) > largest + 16,
            "the chunk header must fit below the pin"
        );
        assert_eq!(pinned_threshold(usize::MAX), MAX_MMAP_THRESHOLD);
    }

    /// Runs in its own process under nextest, so the pin affects no other
    /// test.
    #[cfg(all(target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn a_block_of_the_largest_buffer_s_size_stays_in_the_arena() {
        let largest = 4 * 1024 * 1024;
        assert_eq!(
            tune_allocator(largest),
            AllocatorTuning::Pinned(largest + BUFFER_HEADROOM)
        );
        let before = allocator_stats().mmapped;
        let buffer: Vec<u8> = Vec::with_capacity(largest);
        std::hint::black_box(&buffer);
        assert_eq!(
            allocator_stats().mmapped,
            before,
            "a block of the buffer's size must come from the arena"
        );
        let bigger: Vec<u8> = Vec::with_capacity(2 * largest);
        std::hint::black_box(&bigger);
        assert!(
            allocator_stats().mmapped > before,
            "a block above the pin is mapped on its own"
        );
        drop(bigger);
        assert_eq!(allocator_stats().mmapped, before, "and unmapped on free");
        let held = allocator_stats().retained;
        drop(buffer);
        let freed = allocator_stats().retained;
        assert!(
            freed >= held + largest as u64 / 2,
            "a freed buffer must not be trimmed: retained {held}, then {freed}"
        );
    }

    #[test]
    fn sqlite_reports_its_heap() {
        let memory = sqlite_memory();
        assert!(memory.peak >= memory.used);
    }
}
