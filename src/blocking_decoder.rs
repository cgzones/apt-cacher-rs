//! Pure-Rust streaming decompressors for the compressed `Packages`
//! indexes: xz ([`xz_decoder`]) and gzip ([`gz_decoder`]).
//!
//! Each drives a blocking decoder (`lzma_rust2::XzReader`,
//! `flate2::bufread::GzDecoder`) in a tokio blocking task that sends its
//! output in [`CHUNK_SIZE`] chunks over a channel, read back through
//! tokio-util's `StreamReader`, so callers can treat it as any other
//! `AsyncRead` and the decode work stays off the async workers. The task
//! reads its input synchronously, so the input is a blocking reader: a
//! `tokio::fs::File` behind a `SyncIoBridge` would run every read as a
//! second blocking-pool task that the decode thread sits blocked on.
//!
//! The xz decoder is built through `new_mem_limit`: the LZMA2 dictionary
//! size comes verbatim from the (untrusted) block header.
//! [`crate::limits::MAX_XZ_DICT_SIZE`] bounds it. The gzip decoder is
//! flate2's default pure-Rust backend (`miniz_oxide`; `deny.toml` bans the C
//! ones) and decodes the first member only, ignoring trailing bytes, as
//! the async-compression decoder it replaced did.
//!
//! One `XzReader::read` decodes until it has output or the input ends, and
//! the decoder otherwise notices a consumer that went away only when it
//! next *sends*, which an output-free stream (empty blocks, 18 bytes each)
//! never does. The hang-up check therefore sits in the input
//! ([`HangUpCheck`]), consulted on every 64 KiB refill. `XzReader` rather
//! than the push-style `XzStream`: the latter keeps 16 bytes per block until
//! the index (~0.9x the compressed size for a stream of empty blocks).
//!
//! The callers' size caps alone bound what a stream can cost: the decode
//! works per input byte (empty blocks yield no output) and per output byte.
//! That relies on lzma-rust2 >= 0.22, where the window grows with the output
//! instead of each block zero-filling its declared dictionary up front: an
//! empty block costs ~1 us of CPU, so a stream of them at
//! [`crate::limits::MAX_COMPRESSED_PACKAGES_SIZE`] holds the thread for
//! ~7 s, the same order as decoding
//! [`crate::limits::MAX_DECOMPRESSED_PACKAGES_SIZE`] of real index (~5 s).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use flate2::bufread::GzDecoder;
use futures_util::Stream;
use lzma_rust2::{XzReader, lzma2_get_memory_usage};
use tokio::sync::mpsc;
use tokio_util::io::StreamReader;

use crate::humanfmt::HumanFmt;
use crate::limits::MAX_XZ_DICT_SIZE;

/// Size of each decoded chunk sent to the consumer, and of each input
/// refill.
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
enum Format {
    Xz,
    Gz,
}

impl Format {
    const fn name(self) -> &'static str {
        match self {
            Self::Xz => "xz",
            Self::Gz => "gzip",
        }
    }
}

/// Async reader over a blocking decode.
pub(crate) type DecoderStream = StreamReader<DecodedChunks, Bytes>;

/// What the decode task sends: output, then exactly one `End` with the
/// decode's result.
enum Chunk {
    Data(Bytes),
    End(io::Result<()>),
}

/// The consumer side of the decode task's channel, as the stream of chunks
/// `StreamReader` reads.
///
/// A channel that closes without an `End` means the task died (a panic or a
/// runtime shutdown): that is an error, never a clean end of stream.
pub(crate) struct DecodedChunks {
    rx: mpsc::Receiver<Chunk>,
    format: Format,
    ended: bool,
}

impl Stream for DecodedChunks {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let next = match ready!(self.rx.poll_recv(cx)) {
            Some(Chunk::Data(chunk)) => return Poll::Ready(Some(Ok(chunk))),
            Some(Chunk::End(Ok(()))) => None,
            Some(Chunk::End(Err(err))) => Some(Err(err)),
            None => Some(Err(io::Error::other(format!(
                "{} blocking task aborted",
                self.format.name()
            )))),
        };
        self.ended = true;
        Poll::Ready(next)
    }
}

/// Multi-stream xz files are accepted (matches the `xz` CLI default).
pub(crate) fn xz_decoder<R>(reader: R) -> DecoderStream
where
    R: io::Read + Send + 'static,
{
    spawn_decoder(Format::Xz, reader)
}

/// The first gzip member only, like `gzip -d` of a single-member file;
/// what follows it is ignored.
pub(crate) fn gz_decoder<R>(reader: R) -> DecoderStream
where
    R: io::Read + Send + 'static,
{
    spawn_decoder(Format::Gz, reader)
}

fn spawn_decoder<R>(format: Format, reader: R) -> DecoderStream
where
    R: io::Read + Send + 'static,
{
    // One chunk in flight: with the one `StreamReader` holds and the one
    // being decoded, the decode stays ahead of the consumer without
    // buffering more than three chunks.
    let (tx, rx) = mpsc::channel(1);

    tokio::task::spawn_blocking(move || {
        let result = decode_stream(
            format,
            reader,
            |chunk| {
                tx.blocking_send(Chunk::Data(chunk))
                    .map_err(|_closed| consumer_gone())
            },
            || tx.is_closed(),
        );
        if tx.blocking_send(Chunk::End(result)).is_err() {
            // The consumer hung up; the result is lost by design.
        }
    });

    StreamReader::new(DecodedChunks {
        rx,
        format,
        ended: false,
    })
}

fn consumer_gone() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "consumer went away; abandoning the decode",
    )
}

/// The decoder's memory limit in KiB: exactly what `lzma_rust2` counts for a
/// block with a [`MAX_XZ_DICT_SIZE`] dictionary (the dictionary plus, as of
/// 0.25, a 64 KiB input buffer and 40 KiB of decoder state), so a `-9` index
/// decodes and every larger dictionary is refused.
fn xz_mem_limit_kb() -> u32 {
    let dict_size = u32::try_from(MAX_XZ_DICT_SIZE.get()).expect("64 MiB fits u32");
    lzma2_get_memory_usage(dict_size)
}

/// Adds the limit to an out-of-memory error, which the crate words as
/// `needed memory too big for mem_limit_kb` for a refused dictionary and
/// without figures: `XzReader` does not say what the block needed. Any
/// other error passes through.
fn name_mem_limit(err: io::Error) -> io::Error {
    // An `ENOMEM` from the input read is the system's, not the decoder's,
    // and must keep its errno: ingest retries an error that carries one.
    if err.kind() != io::ErrorKind::OutOfMemory || err.raw_os_error().is_some() {
        return err;
    }
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        format!(
            "xz decode out of memory under the {} decoder limit: {err}",
            HumanFmt::BinarySize(u64::from(xz_mem_limit_kb()) * 1024)
        ),
    )
}

/// Fails every read with `BrokenPipe` once `abandoned` reports that the
/// consumer is gone (see the module doc for why the check sits here), and
/// retries an `Interrupted` read: flate2 passes one through mid-stream, the
/// decode would end on it, and the consumer, which retries `Interrupted`
/// itself (`limits::read_line_capped`), would read the end of stream that
/// follows as a complete index.
struct HangUpCheck<R, F> {
    inner: R,
    abandoned: F,
}

impl<R: io::Read, F: Fn() -> bool> io::Read for HangUpCheck<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if (self.abandoned)() {
                return Err(consumer_gone());
            }
            match self.inner.read(buf) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

/// Decode `input` as `format`, handing the output to `emit` in full
/// [`CHUNK_SIZE`] chunks (the last one shorter). A truncated stream fails,
/// mostly as `UnexpectedEof` (for xz, a cut inside a following stream's
/// magic bytes is `InvalidData`). Gives up with `BrokenPipe` at the first
/// input refill after `abandoned` reports that the consumer is gone.
fn decode_stream(
    format: Format,
    input: impl io::Read,
    emit: impl FnMut(Bytes) -> io::Result<()>,
    abandoned: impl Fn() -> bool,
) -> io::Result<()> {
    // Buffered: `XzReader` parses headers, padding and the index a byte at a
    // time, and flate2's `bufread` decoder takes a `BufRead`.
    let input = io::BufReader::with_capacity(
        CHUNK_SIZE,
        HangUpCheck {
            inner: input,
            abandoned,
        },
    );
    match format {
        Format::Xz => pump(
            XzReader::new_mem_limit(
                input,
                /* allow_multiple_streams = */ true,
                xz_mem_limit_kb(),
            ),
            emit,
        )
        .map_err(name_mem_limit),
        Format::Gz => pump(GzDecoder::new(input), emit),
    }
}

/// Read `decoder` to its end in [`CHUNK_SIZE`] chunks.
fn pump(
    mut decoder: impl io::Read,
    mut emit: impl FnMut(Bytes) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        // Decoded in place into the buffer that becomes the chunk, so the
        // output is copied once, by the consumer.
        let mut chunk = vec![0u8; CHUNK_SIZE];
        let mut filled = 0;
        let outcome = loop {
            if filled == CHUNK_SIZE {
                break None;
            }
            match decoder.read(&mut chunk[filled..]) {
                Ok(0) => break Some(Ok(())),
                Ok(len) => filled += len,
                Err(err) => break Some(Err(err)),
            }
        };
        // Output decoded before an error still reaches the consumer, ahead
        // of the error.
        if filled > 0 {
            chunk.truncate(filled);
            emit(Bytes::from(chunk))?;
        }
        if let Some(outcome) = outcome {
            return outcome;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use tokio::io::AsyncReadExt as _;
    use tokio::sync::oneshot;

    /// An `emit` for [`decode_stream`] that appends every chunk to `out`.
    fn collect(out: &mut Vec<u8>) -> impl FnMut(Bytes) -> io::Result<()> + '_ {
        move |chunk| {
            out.extend_from_slice(&chunk);
            Ok(())
        }
    }

    /// `printf 'hello world\n' | xz -c --check=crc32` — 72 bytes.
    pub(crate) const HELLO_XZ: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x10,
        0x0c, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7b, 0xb0,
        0x54, 0x28, 0x01, 0x00, 0x0b, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c,
        0x64, 0x0a, 0x00, 0x2d, 0x3b, 0x08, 0xaf, 0x00, 0x01, 0x28, 0x0c, 0xaa, 0x57, 0x6d, 0x74,
        0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
    ];

    #[tokio::test]
    async fn decodes_hello_world() {
        let mut decoder = xz_decoder(Cursor::new(HELLO_XZ));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .await
            .expect("decode should succeed");
        assert_eq!(&out, b"hello world\n");
    }

    /// A valid stream header and block header whose LZMA2 property byte
    /// (0x1e) declares a 128 MiB dictionary, followed by nothing.
    const BIG_DICT_XZ: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21,
        0x01, 0x1e, 0x00, 0x00, 0x00, 0x9b, 0x07, 0x51, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    /// `printf 'hello world\n' | xz -9 -c --check=crc32`: property byte
    /// 0x1c, the 64 MiB dictionary at the cap.
    const HELLO_XZ_9: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x10,
        0x0c, 0x21, 0x01, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb2, 0x20,
        0x76, 0x3f, 0x01, 0x00, 0x0b, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c,
        0x64, 0x0a, 0x00, 0x2d, 0x3b, 0x08, 0xaf, 0x00, 0x01, 0x28, 0x0c, 0xaa, 0x57, 0x6d, 0x74,
        0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
    ];

    #[tokio::test]
    async fn dictionary_at_the_cap_still_decodes() {
        let mut decoder = xz_decoder(Cursor::new(HELLO_XZ_9));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .await
            .expect("a 64 MiB dictionary is within the cap");
        assert_eq!(&out, b"hello world\n");
    }

    #[tokio::test]
    async fn oversized_dictionary_is_refused_before_allocation() {
        let mut decoder = xz_decoder(Cursor::new(BIG_DICT_XZ));
        let mut out = Vec::new();
        let err = decoder
            .read_to_end(&mut out)
            .await
            .expect_err("a dictionary above the cap must be refused");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory, "{err}");
        assert!(
            err.to_string().contains("under the 64.1MiB decoder limit"),
            "the refusal must name the limit: {err}"
        );
        assert!(out.is_empty(), "nothing must be decoded");
    }

    #[test]
    fn an_os_out_of_memory_keeps_its_errno() {
        let err = name_mem_limit(io::Error::from_raw_os_error(nix::libc::ENOMEM));
        assert_eq!(err.raw_os_error(), Some(nix::libc::ENOMEM), "{err}");
    }

    #[tokio::test]
    async fn oversized_dictionary_after_output_is_still_refused() {
        let input = [HELLO_XZ, BIG_DICT_XZ].concat();
        let mut decoder = xz_decoder(Cursor::new(input));
        let mut out = Vec::new();
        let err = tokio::time::timeout(Duration::from_secs(10), decoder.read_to_end(&mut out))
            .await
            .expect("the refusal must end the decode")
            .expect_err("a dictionary above the cap must be refused after earlier output");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory, "{err}");
        assert_eq!(&out, b"hello world\n");
    }

    /// A stream header followed straight by an index (indicator 0x00, so
    /// zero blocks) whose record count claims 2^31 records, then nothing.
    /// `XzReader`'s index parser before lzma-rust2 0.22 reserved
    /// `count * 16` bytes (32 GiB) for it before comparing the count with the
    /// blocks it saw. The test pins the refusal only: on a host that
    /// overcommits, such a reservation would succeed unseen and the decode
    /// end the same way.
    const HOSTILE_INDEX_XZ: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x00, 0x80, 0x80,
        0x80, 0x80, 0x08,
    ];

    #[tokio::test]
    async fn hostile_index_record_count_is_refused() {
        let mut decoder = xz_decoder(Cursor::new(HOSTILE_INDEX_XZ));
        let mut out = Vec::new();
        let err = decoder
            .read_to_end(&mut out)
            .await
            .expect_err("an index claiming records for absent blocks must be refused");
        // `UnexpectedEof` from reading the records off the end of the input.
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{err}");
        assert!(out.is_empty(), "nothing must be decoded");
    }

    #[tokio::test]
    async fn truncated_input_surfaces_io_error() {
        // Cut the stream inside the LZMA2 payload (40) and before its index
        // and footer (48): the decoder must not report a clean EOF.
        for cut in [40, 48] {
            let mut decoder = xz_decoder(Cursor::new(&HELLO_XZ[..cut]));
            let mut out = Vec::new();
            let err = decoder
                .read_to_end(&mut out)
                .await
                .expect_err("a truncated xz stream must be an error");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut {cut}: {err}");
        }
    }

    #[tokio::test]
    async fn corrupt_input_surfaces_io_error() {
        // Offset 32 is inside the LZMA2-encoded payload.
        let mut bad = HELLO_XZ.to_vec();
        bad[32] ^= 0xFF;
        let mut decoder = xz_decoder(Cursor::new(bad));
        let mut out = Vec::new();
        let err = decoder
            .read_to_end(&mut out)
            .await
            .expect_err("corrupt xz must surface an io::Error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(out.is_empty(), "nothing must be decoded, got {out:?}");
    }

    #[tokio::test]
    async fn concatenated_streams_decode_back_to_back() {
        let both = [HELLO_XZ, HELLO_XZ].concat();
        let mut decoder = xz_decoder(Cursor::new(both));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .await
            .expect("two concatenated xz streams decode");
        assert_eq!(&out, b"hello world\nhello world\n");
    }

    async fn gunzip(input: Vec<u8>) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        gz_decoder(Cursor::new(input))
            .read_to_end(&mut out)
            .await
            .map(|_| out)
    }

    /// Serves the first 10 bytes of `inner` (a gzip header's fixed part),
    /// then returns `Interrupted` once, as a plain file read may under a
    /// signal, then serves the rest.
    struct InterruptedOnce<R> {
        inner: R,
        reads: usize,
    }

    impl<R: io::Read> io::Read for InterruptedOnce<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            match self.reads {
                1 => {
                    let len = buf.len().min(10);
                    self.inner.read(&mut buf[..len])
                }
                2 => Err(io::ErrorKind::Interrupted.into()),
                _ => self.inner.read(buf),
            }
        }
    }

    /// An interrupted input read is retried, never ends the decode: the
    /// consumer retries `Interrupted` itself (`limits::read_line_capped`)
    /// and would read the stream's end that follows as a complete index.
    #[tokio::test]
    async fn an_interrupted_input_read_is_retried() {
        let gz = crate::test_support::gzip(b"hello world\n");
        for (decoder, name) in [
            (
                gz_decoder(InterruptedOnce {
                    inner: Cursor::new(gz),
                    reads: 0,
                }),
                "gzip",
            ),
            (
                xz_decoder(InterruptedOnce {
                    inner: Cursor::new(HELLO_XZ),
                    reads: 0,
                }),
                "xz",
            ),
        ] {
            let mut decoder = decoder;
            let mut out = Vec::new();
            let result = decoder.read_to_end(&mut out).await;
            assert!(result.is_ok(), "{name}: {result:?}");
            assert_eq!(out, b"hello world\n", "{name}");
        }
    }

    #[tokio::test]
    async fn decodes_gzip() {
        let gz = crate::test_support::gzip(b"hello world\n");
        assert_eq!(gunzip(gz).await.expect("decodes"), b"hello world\n");
    }

    #[tokio::test]
    async fn gzip_decodes_the_first_member_only() {
        // What follows the first member, another member or junk, is
        // ignored, as the async-compression decoder did by default.
        let first = crate::test_support::gzip(b"first\n");
        for tail in [crate::test_support::gzip(b"second\n"), b"junk".to_vec()] {
            let out = gunzip([&first[..], &tail[..]].concat())
                .await
                .expect("decodes");
            assert_eq!(out, b"first\n");
        }
    }

    #[tokio::test]
    async fn truncated_gzip_is_an_error() {
        let payload: Vec<u8> = (0..64 * 1024_u32)
            .map(|i| u8::try_from(i % 251).expect("below 251"))
            .collect();
        let gz = crate::test_support::gzip(&payload);
        // Inside the deflate data, and inside the CRC/size trailer.
        for cut in [gz.len() / 2, gz.len() - 4] {
            let err = gunzip(gz[..cut].to_vec())
                .await
                .expect_err("a truncated gzip stream must be an error");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut {cut}: {err}");
        }
    }

    #[tokio::test]
    async fn corrupt_gzip_checksum_is_an_error() {
        let mut gz = crate::test_support::gzip(b"hello world\n");
        let crc = gz.len() - 8;
        gz[crc] ^= 0xFF;
        gunzip(gz)
            .await
            .expect_err("a CRC mismatch must be an error");
    }

    /// flate2's header checks, stricter than async-compression's: a
    /// reserved flag bit is refused, and so is a file name or comment of
    /// 64 KiB or more.
    #[tokio::test]
    async fn gzip_header_limits() {
        let plain = crate::test_support::gzip(b"hello world\n");
        // `plain` with `flag` set and a `len`-byte zero-terminated field
        // after the fixed 10-byte header.
        let with_field = |flag: u8, len: usize| {
            let mut gz = plain[..10].to_vec();
            gz[3] |= flag;
            gz.extend(std::iter::repeat_n(b'a', len));
            gz.push(0);
            gz.extend_from_slice(&plain[10..]);
            gz
        };
        for (name, flag) in [("FNAME", 0x08), ("FCOMMENT", 0x10)] {
            let out = gunzip(with_field(flag, 0xFFFF))
                .await
                .expect("a field below 64 KiB decodes");
            assert_eq!(out, b"hello world\n", "{name}");
            let err = gunzip(with_field(flag, 0x1_0000))
                .await
                .expect_err("a 64 KiB field must be refused");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name}: {err}");
        }
        let mut reserved = plain.clone();
        reserved[3] |= 0x20;
        let err = gunzip(reserved)
            .await
            .expect_err("a reserved flag bit must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    /// Several full chunks and a short last one reach the consumer whole and
    /// in order, through a reader smaller than a chunk.
    #[tokio::test]
    async fn a_multi_chunk_decode_arrives_in_order() {
        let payload: Vec<u8> = (0..u32::try_from(3 * CHUNK_SIZE + 1000).expect("fits u32"))
            .flat_map(u32::to_le_bytes)
            .collect();
        let mut decoder = gz_decoder(Cursor::new(crate::test_support::gzip(&payload)));
        let mut out = Vec::new();
        let mut buf = [0u8; 1000];
        loop {
            let read = decoder.read(&mut buf).await.expect("decodes");
            if read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read]);
        }
        assert!(out == payload, "{} of {} bytes", out.len(), payload.len());
    }

    /// A decoder whose task sent `chunks` and then ended its channel.
    fn decoder_of(chunks: Vec<Chunk>) -> DecoderStream {
        let (tx, rx) = mpsc::channel(chunks.len().max(1));
        for chunk in chunks {
            assert!(tx.try_send(chunk).is_ok(), "the channel has room");
        }
        StreamReader::new(DecodedChunks {
            rx,
            format: Format::Xz,
            ended: false,
        })
    }

    #[tokio::test]
    async fn a_decode_task_that_dies_is_not_a_clean_end() {
        // Output, then the channel closes without an `End`: what a panicked
        // decode task leaves behind.
        let mut decoder = decoder_of(vec![Chunk::Data(Bytes::from_static(b"partial"))]);
        let mut out = Vec::new();
        let err = decoder
            .read_to_end(&mut out)
            .await
            .expect_err("a missing end marker must be an error");
        assert_eq!(err.to_string(), "xz blocking task aborted");
        assert_eq!(out, b"partial");
    }

    /// CRC-32 (IEEE), bitwise: only the few header bytes of the synthetic
    /// streams below need it.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 0 {
                    crc >> 1
                } else {
                    (crc >> 1) ^ 0xEDB8_8320
                };
            }
        }
        !crc
    }

    fn push_vli(mut value: u64, out: &mut Vec<u8>) {
        while value >= 0x80 {
            out.push(u8::try_from(value & 0x7F).expect("masked to 7 bits") | 0x80);
            value >>= 7;
        }
        out.push(u8::try_from(value).expect("below 0x80"));
    }

    /// A complete, valid xz stream (no check) of `blocks` empty blocks, each
    /// declaring the LZMA2 dictionary of property byte `dict_prop`: a
    /// 12-byte block header, the one-byte LZMA2 end marker and three bytes of
    /// padding, then an index listing them and the footer.
    fn empty_blocks_xz(blocks: u64, dict_prop: u8) -> Vec<u8> {
        let flags = [0x00, 0x00];
        let mut out = vec![0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
        out.extend_from_slice(&flags);
        out.extend_from_slice(&crc32(&flags).to_le_bytes());
        let mut header = vec![0x02, 0x00, 0x21, 0x01, dict_prop, 0x00, 0x00, 0x00];
        header.extend_from_slice(&crc32(&header).to_le_bytes());
        for _ in 0..blocks {
            out.extend_from_slice(&header);
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }
        let mut index = vec![0x00];
        push_vli(blocks, &mut index);
        for _ in 0..blocks {
            // Unpadded size: 12-byte header + 1-byte LZMA2 end marker.
            push_vli(13, &mut index);
            push_vli(0, &mut index);
        }
        while index.len() % 4 != 0 {
            index.push(0x00);
        }
        index.extend_from_slice(&crc32(&index).to_le_bytes());
        let backward_size = u32::try_from(index.len() / 4 - 1).expect("small index");
        out.extend_from_slice(&index);
        let mut footer_body = backward_size.to_le_bytes().to_vec();
        footer_body.extend_from_slice(&flags);
        out.extend_from_slice(&crc32(&footer_body).to_le_bytes());
        out.extend_from_slice(&footer_body);
        out.extend_from_slice(b"YZ");
        out
    }

    /// Property byte of a 1 MiB LZMA2 dictionary.
    const DICT_1MIB: u8 = 0x10;

    #[test]
    fn empty_blocks_decode_to_nothing() {
        // The fixture itself is a valid stream: what stops the hang-up test
        // below is the hang-up, never a malformed input.
        let xz = empty_blocks_xz(3, DICT_1MIB);
        let mut out = Vec::new();
        decode_stream(
            Format::Xz,
            &mut Cursor::new(&xz[..]),
            collect(&mut out),
            || false,
        )
        .expect("three empty blocks form a valid stream");
        assert_eq!(out, [] as [u8; 0]);
    }

    /// An xz stream that does not end: a stream header, then empty blocks
    /// until `limit` bytes were served, then a read error. It decodes to
    /// nothing and reaches no footer, so only the hang-up check ends its
    /// decode early; the limit turns a broken check into a test failure
    /// within seconds instead of a decode thread spinning forever.
    struct EmptyBlocksUntil {
        /// A stream header followed by one empty block.
        pattern: Vec<u8>,
        pos: usize,
        limit: usize,
        /// Bytes handed out so far, readable after the decode dropped this.
        served: Arc<AtomicUsize>,
    }

    /// Length of the stream header in [`EmptyBlocksUntil::pattern`].
    const STREAM_HEADER_LEN: usize = 12;

    impl EmptyBlocksUntil {
        fn new(limit: usize, served: Arc<AtomicUsize>) -> Self {
            // Header, one 12-byte block header and its 4 bytes of LZMA2 end
            // marker and padding; the index and footer are cut off.
            let mut pattern = empty_blocks_xz(1, DICT_1MIB);
            pattern.truncate(STREAM_HEADER_LEN + 16);
            Self {
                pattern,
                pos: 0,
                limit,
                served,
            }
        }
    }

    impl io::Read for EmptyBlocksUntil {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.served.load(Ordering::Relaxed) >= self.limit {
                return Err(io::Error::other("test input limit reached"));
            }
            self.served.fetch_add(buf.len(), Ordering::Relaxed);
            for byte in buf.iter_mut() {
                *byte = self.pattern[self.pos];
                self.pos += 1;
                if self.pos == self.pattern.len() {
                    self.pos = STREAM_HEADER_LEN;
                }
            }
            Ok(buf.len())
        }
    }

    #[test]
    fn the_memory_limit_admits_exactly_the_dictionary_cap() {
        // Property byte 0x1c is a 64 MiB dictionary, the cap; 0x1d is the
        // next size LZMA2 can declare, 96 MiB.
        decode_stream(
            Format::Xz,
            Cursor::new(empty_blocks_xz(1, 0x1c)),
            collect(&mut Vec::new()),
            || false,
        )
        .expect("a dictionary at the cap must decode");
        let err = decode_stream(
            Format::Xz,
            Cursor::new(empty_blocks_xz(1, 0x1d)),
            collect(&mut Vec::new()),
            || false,
        )
        .expect_err("the next dictionary size must be refused");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory, "{err}");
    }

    #[test]
    fn abandoned_decode_stops_before_reading() {
        let mut input = Cursor::new(HELLO_XZ);
        let mut out = Vec::new();
        let err = decode_stream(Format::Xz, &mut input, collect(&mut out), || true)
            .expect_err("a decode nobody reads must stop");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{err}");
        assert_eq!(input.position(), 0);
        assert_eq!(out, [] as [u8; 0]);
    }

    /// Wraps an input and signals when the blocking decode drops it, which
    /// it does only on its way out.
    struct DropSignal<R> {
        inner: R,
        _dropped: oneshot::Sender<()>,
        first_read: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    }

    impl<R: io::Read> io::Read for DropSignal<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some((started, release)) = self.first_read.take() {
                let _started = started.send(());
                let _released = release.blocking_recv();
            }
            self.inner.read(buf)
        }
    }

    #[tokio::test]
    async fn dropping_the_decoder_stops_an_output_free_decode() {
        // The input does not end and the blocking decode never writes, so
        // without the hang-up check the decode runs until the input's limit.
        const LIMIT: usize = 16 * 1024 * 1024;
        let served = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let input = DropSignal {
            inner: EmptyBlocksUntil::new(LIMIT, Arc::clone(&served)),
            _dropped: tx,
            first_read: Some((started_tx, release_rx)),
        };
        let decoder = xz_decoder(input);
        tokio::time::timeout(Duration::from_secs(10), started_rx)
            .await
            .expect("blocking decoder starts")
            .expect("first read signalled");
        drop(decoder);
        release_tx.send(()).expect("blocking reader awaits release");
        let closed = tokio::time::timeout(Duration::from_secs(30), rx).await;
        assert!(
            matches!(closed, Ok(Err(_))),
            "the blocking decode must let go of its input"
        );
        // The hang-up is noticed at the first check after the one read the
        // decode was blocked in.
        let served = served.load(Ordering::Relaxed);
        assert!(
            served <= CHUNK_SIZE,
            "the decode must stop once the reader is dropped, read {served} bytes"
        );
    }
}
