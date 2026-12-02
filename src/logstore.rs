//! The in-memory log ring behind the web interface's `/logs` page.
//!
//! The ring holds only warnings and errors (its layer is filtered at `WARN`),
//! never the full log stream the console/file sink receives.
//!
//! Being an `io::Write` sink, it receives raw formatted bytes rather than
//! records: a subscriber may split one line across several `write` calls and
//! pack several lines into one. Entries are therefore cut on `\n`, and the
//! tail of an unterminated line stays in `buffer` until its newline arrives.
//!
//! Readers copy entries with [`LogStore::snapshot`], releasing the shared
//! lock before rendering so that formatting cannot block logging threads.
//!
//! An entry keeps at most [`MAX_ENTRY_LEN`] bytes, as some warnings quote
//! upstream- or client-supplied values. A fragmented record keeps only a
//! bounded raw prefix while waiting for its newline; leading whitespace in
//! an oversized fragmented line counts toward that prefix too.

use std::{collections::TryReserveError, num::NonZero};

use crate::{
    mem_usage::{Footprint, buffer_bytes},
    metrics,
    ringbuffer::RingBuffer,
};

/// Longest entry the ring keeps, in bytes; a longer line is cut at a char
/// boundary and marked with [`TRUNCATION_MARK`].
const MAX_ENTRY_LEN: usize = 4 * 1024;

// Keep enough bytes to complete a UTF-8 scalar crossing the entry boundary.
const MAX_FRAGMENT_BYTES: usize = MAX_ENTRY_LEN + 3;

const TRUNCATION_MARK: &str = " [truncated]";

fn entry_from_line(line: &[u8], truncated: bool) -> String {
    // A cut record can end inside a scalar; drop that partial scalar rather
    // than decode it to U+FFFD.
    let line = if truncated
        && let Some(chunk) = line.utf8_chunks().last()
        && std::str::from_utf8(chunk.invalid()).is_err_and(|err| err.error_len().is_none())
    {
        &line[..line.len() - chunk.invalid().len()]
    } else {
        line
    };
    let decoded = String::from_utf8_lossy(line);
    let trimmed = decoded.trim();
    if trimmed.len() <= MAX_ENTRY_LEN && !truncated {
        return trimmed.to_owned();
    }
    let kept = trimmed
        .get(..trimmed.floor_char_boundary(MAX_ENTRY_LEN))
        .expect("floor_char_boundary yields a char boundary");
    let mut entry = String::with_capacity(kept.len() + TRUNCATION_MARK.len());
    entry.push_str(kept);
    entry.push_str(TRUNCATION_MARK);
    entry
}

#[derive(Debug)]
struct LogStoreImpl {
    entries: RingBuffer<String>,
    buffer: Vec<u8>,
    truncated: bool,
}

impl LogStoreImpl {
    fn try_new(capacity: NonZero<usize>) -> Result<Self, TryReserveError> {
        let entries = RingBuffer::try_new(capacity)?;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(1024)?;
        Ok(Self {
            entries,
            buffer,
            truncated: false,
        })
    }

    /// Retain a bounded prefix until the newline, discarding the rest of an
    /// oversized fragmented record. Its eventual entry still carries the mark
    /// unless only whitespace was discarded, which the trim would drop anyway.
    /// (A non-ASCII byte counts as content, so trailing Unicode whitespace
    /// past the cap still marks.)
    fn append_fragment(&mut self, fragment: &[u8]) {
        let kept = fragment.len().min(MAX_FRAGMENT_BYTES - self.buffer.len());
        let (kept, dropped) = fragment.split_at(kept);
        self.buffer.extend_from_slice(kept);
        self.truncated |= dropped
            .iter()
            .any(|&byte| !(byte.is_ascii() && char::from(byte).is_whitespace()));
    }
}

impl std::io::Write for LogStoreImpl {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for fragment in buf.split_inclusive(|&byte| byte == b'\n') {
            let Some(line) = fragment.strip_suffix(b"\n") else {
                self.append_fragment(fragment);
                continue;
            };
            // Formatters normally supply complete lines. Borrow those bytes
            // so one oversized warning does not enlarge the scratch buffer.
            let entry = if self.buffer.is_empty() {
                entry_from_line(line, false)
            } else {
                self.append_fragment(line);
                let entry = entry_from_line(&self.buffer, self.truncated);
                self.buffer.clear();
                self.truncated = false;
                entry
            };
            if self.entries.is_full() {
                metrics::LOGSTORE_EVICTIONS.increment();
            }
            self.entries.push(entry);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Lives in a `static`, so `io::Write` is implemented for the reference, as
/// std does for `&File`.
#[derive(Debug)]
pub(crate) struct LogStore {
    inner: parking_lot::RwLock<LogStoreImpl>,
}

#[derive(Debug, thiserror::Error)]
#[error("Invalid logstore_capacity of {capacity}: unable to reserve the log buffer")]
pub(crate) struct LogStoreCapacityError {
    capacity: NonZero<usize>,
    #[source]
    source: TryReserveError,
}

impl LogStore {
    pub(crate) fn try_new(capacity: NonZero<usize>) -> Result<Self, LogStoreCapacityError> {
        let inner = LogStoreImpl::try_new(capacity)
            .map_err(|source| LogStoreCapacityError { capacity, source })?;
        Ok(Self {
            inner: parking_lot::RwLock::new(inner),
        })
    }

    pub(crate) fn snapshot(&self) -> Vec<String> {
        self.inner.read().entries.iter().cloned().collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    pub(crate) fn footprint(&self) -> Footprint {
        let inner = self.inner.read();
        let text: usize = inner.entries.iter().map(String::capacity).sum();
        Footprint {
            entries: inner.entries.len(),
            bytes: buffer_bytes(inner.entries.capacity().get(), size_of::<String>())
                + text
                + inner.buffer.capacity(),
        }
    }
}

impl std::io::Write for &LogStore {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write().write(buf)
    }

    /// Nothing is buffered past a newline, so there is nothing to lock for.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn new_store(capacity: usize) -> LogStore {
        LogStore::try_new(NonZero::new(capacity).expect("non-zero capacity"))
            .expect("test log buffer fits")
    }

    #[test]
    fn a_line_split_across_writes_surfaces_only_once_terminated() {
        let store = new_store(4);

        (&store).write_all(b"hello ").expect("write");
        assert!(store.snapshot().is_empty(), "no newline seen yet");

        (&store).write_all(b"world\n").expect("write");
        assert_eq!(store.snapshot(), ["hello world"]);
    }

    #[test]
    fn one_write_is_split_on_every_newline_and_trimmed() {
        let store = new_store(4);

        (&store)
            .write_all(b"first\r\n  second  \nthird-so-far")
            .expect("write");

        assert_eq!(store.snapshot(), ["first", "second"]);

        let count = store.len();
        assert_eq!(count, 2, "the unterminated tail is not an entry yet");
    }

    #[test]
    fn overflowing_the_ring_drops_the_oldest_entry_and_counts_it() {
        let store = new_store(2);
        let before = metrics::LOGSTORE_EVICTIONS.get();

        (&store).write_all(b"one\ntwo\n").expect("write");
        assert_eq!(
            metrics::LOGSTORE_EVICTIONS.get(),
            before,
            "filling the ring is not an eviction"
        );

        (&store).write_all(b"three\n").expect("write");
        assert_eq!(store.snapshot(), ["two", "three"]);
        assert_eq!(metrics::LOGSTORE_EVICTIONS.get(), before + 1);
    }

    #[test]
    fn an_overlong_line_is_truncated_at_a_char_boundary() {
        let store = new_store(4);

        // A two-byte char straddles the cap, so the cut must back off by one.
        let mut line = "a".repeat(MAX_ENTRY_LEN - 1);
        line.push_str(&"\u{e9}".repeat(1000));
        line.push('\n');
        (&store).write_all(line.as_bytes()).expect("write");
        assert!(
            store.inner.read().buffer.capacity() <= MAX_ENTRY_LEN,
            "a complete oversized line must not enlarge the scratch buffer"
        );
        (&store).write_all(b"next\n").expect("write");

        let entries = store.snapshot();
        assert_eq!(entries.len(), 2);
        let expected = format!("{}{TRUNCATION_MARK}", "a".repeat(MAX_ENTRY_LEN - 1));
        assert_eq!(entries[0], expected);
        assert_eq!(entries[1], "next");

        // A line exactly at the cap is kept whole.
        let store = new_store(4);
        let at_cap = "b".repeat(MAX_ENTRY_LEN);
        (&store)
            .write_all(format!("{at_cap}\n").as_bytes())
            .expect("write");
        assert_eq!(store.snapshot(), [at_cap]);
    }

    #[test]
    fn fragmented_records_are_bounded_and_reset_at_the_next_newline() {
        let store = new_store(4);
        let prefix = "a".repeat(MAX_ENTRY_LEN - 1);
        (&store).write_all(prefix.as_bytes()).unwrap();
        // Split the scalar at the entry boundary across writes.
        (&store).write_all(&[0xc3]).unwrap();
        (&store).write_all(&[0xa9]).unwrap();
        let chunk = vec![b'x'; 1024];
        for _ in 0..1024 {
            (&store).write_all(&chunk).unwrap();
        }
        assert!(
            store.snapshot().is_empty(),
            "the record still needs its newline"
        );
        assert!(store.inner.read().buffer.len() <= MAX_FRAGMENT_BYTES);
        (&store).write_all(b"discarded tail\nnext\n").unwrap();
        assert_eq!(
            store.snapshot(),
            [format!("{prefix}{TRUNCATION_MARK}"), "next".to_owned()]
        );

        // An ordinary fragmented scalar and an exactly-at-cap record stay whole.
        (&store).write_all(&[0xc3]).unwrap();
        (&store).write_all(&[0xa9, b'\n']).unwrap();
        let at_cap = "b".repeat(MAX_ENTRY_LEN);
        for part in at_cap.as_bytes().chunks(1024) {
            (&store).write_all(part).unwrap();
        }
        (&store).write_all(b"\n").unwrap();
        let entries = store.snapshot();
        assert_eq!(entries[2], "\u{e9}");
        assert_eq!(entries[3], at_cap);

        // Whitespace past the cap is trimmed, not truncated content.
        (&store).write_all(at_cap.as_bytes()).unwrap();
        (&store).write_all(b" \t\x0b ").unwrap();
        (&store).write_all(b"\n").unwrap();
        assert_eq!(store.snapshot()[3], at_cap);

        // Leading whitespace shifts the cap into a scalar: the partial scalar
        // is dropped, not decoded to U+FFFD.
        let shifted = "a".repeat(MAX_ENTRY_LEN - 8);
        (&store).write_all(b"          ").unwrap();
        (&store).write_all(shifted.as_bytes()).unwrap();
        (&store).write_all("\u{e9} tail".as_bytes()).unwrap();
        (&store).write_all(b"\n").unwrap();
        assert_eq!(store.snapshot()[3], format!("{shifted}{TRUNCATION_MARK}"));
    }

    #[test]
    fn invalid_utf8_is_replaced_rather_than_dropped() {
        let store = new_store(4);

        (&store).write_all(b"bad \xff byte\n").expect("write");

        assert_eq!(store.snapshot(), ["bad \u{fffd} byte"]);
    }
}
