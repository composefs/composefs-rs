//! Shared layer import logic for OCI container images.
//!
//! This module provides common functionality for importing OCI image layers
//! into a composefs repository, shared between the skopeo proxy path and
//! direct OCI layout import.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use anyhow::{Result, bail};
use async_compression::tokio::bufread::{GzipDecoder, ZstdDecoder};
use bytes::{Bytes, BytesMut};
use containers_image_proxy::oci_spec::image::MediaType;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use composefs::fsverity::FsVerityHashValue;
use composefs::repository::{ObjectStoreMethod, Repository};
use composefs::shared_internals::IO_BUF_CAPACITY;

use crate::skopeo::TAR_LAYER_CONTENT_TYPE;
use crate::tar::split_async;

/// Check if a media type represents a tar-based layer.
pub fn is_tar_media_type(media_type: &MediaType) -> bool {
    matches!(
        media_type,
        MediaType::ImageLayer
            | MediaType::ImageLayerGzip
            | MediaType::ImageLayerZstd
            | MediaType::ImageLayerNonDistributable
            | MediaType::ImageLayerNonDistributableGzip
            | MediaType::ImageLayerNonDistributableZstd
    )
}

/// Number of decompressed chunks, each at most [`IO_BUF_CAPACITY`] bytes, that may
/// wait for the importer. A few let both sides overlap at little cost in memory.
const DECOMPRESSED_CHUNKS: usize = 4;

/// Reads the output of a reader that runs on a blocking thread.
///
/// Dropping this stops the thread, even while it waits for input.
struct BackgroundReader {
    chunks: mpsc::Receiver<Bytes>,
    current: Bytes,
    /// Taken once its result has been returned.
    task: Option<JoinHandle<io::Result<()>>>,
}

impl BackgroundReader {
    fn spawn(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        let (tx, chunks) = mpsc::channel(DECOMPRESSED_CHUNKS);
        let runtime = Handle::current();
        let task = tokio::task::spawn_blocking(move || runtime.block_on(send_chunks(reader, tx)));
        Self {
            chunks,
            current: Bytes::new(),
            task: Some(task),
        }
    }
}

impl AsyncRead for BackgroundReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.current.is_empty() {
            if let Some(chunk) = ready!(self.chunks.poll_recv(cx)) {
                self.current = chunk;
                continue;
            }
            // The channel also closes when the task fails or panics, so only the
            // task's own result tells a complete stream from a truncated one.
            let Some(task) = self.task.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let result = ready!(Pin::new(task).poll(cx));
            self.task = None;
            // `other` keeps the message of a panic.
            return Poll::Ready(result.map_err(io::Error::other)?);
        }
        let n = buf.remaining().min(self.current.len());
        buf.put_slice(&self.current.split_to(n));
        Poll::Ready(Ok(()))
    }
}

/// Send everything `reader` yields to `tx`, until EOF or until the receiver is gone.
async fn send_chunks(
    mut reader: impl AsyncRead + Unpin,
    tx: mpsc::Sender<Bytes>,
) -> io::Result<()> {
    let mut buf = BytesMut::new();
    loop {
        buf.reserve(IO_BUF_CAPACITY);
        let n = tokio::select! {
            n = reader.read_buf(&mut buf) => n?,
            () = tx.closed() => return Ok(()),
        };
        if n == 0 || tx.send(buf.split().freeze()).await.is_err() {
            return Ok(());
        }
    }
}

/// Wrap an async reader with the appropriate decompressor for the media type.
///
/// Returns a boxed reader that decompresses the stream if needed.
/// The output is `AsyncRead` (not `AsyncBufRead`) because `split_async`
/// does its own buffering via `BytesMut`.
///
/// Decompression is CPU bound, so each compressed reader runs on a blocking thread,
/// which it holds until EOF, an error or the drop of the returned reader.
/// `reader` may need blocking threads itself, as a file or a pipe does, so Tokio's
/// limit on them must exceed the number of readers in use at once.
///
/// # Panics
///
/// Panics if a compressed media type is given outside a Tokio runtime.
pub fn decompress_async<R>(
    reader: R,
    media_type: &MediaType,
) -> Result<Box<dyn AsyncRead + Unpin + Send>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    // Each read of a skopeo pipe is a round trip to a blocking thread, which the
    // default 8 KiB buffer would make for every 8 KiB of the layer.
    let buf = BufReader::with_capacity(IO_BUF_CAPACITY, reader);
    let reader: Box<dyn AsyncRead + Unpin + Send> = match media_type {
        MediaType::ImageLayer | MediaType::ImageLayerNonDistributable => Box::new(buf),
        MediaType::ImageLayerGzip | MediaType::ImageLayerNonDistributableGzip => {
            let mut decoder = GzipDecoder::new(buf);
            // Gzip layers may concatenate multiple members; keep decoding past
            // the first member boundary instead of truncating there
            // (bootc-dev/bootc#2408).
            decoder.multiple_members(true);
            Box::new(BackgroundReader::spawn(decoder))
        }
        MediaType::ImageLayerZstd | MediaType::ImageLayerNonDistributableZstd => {
            let mut decoder = ZstdDecoder::new(buf);
            // zstd:chunked layers are multi-frame streams with interleaved
            // skippable frames (bootc-dev/bootc#2408); keep decoding past the
            // first frame boundary instead of truncating there. Decoding
            // multiple members requires async-compression >= 0.4.43, which
            // fixed a hang on a corrupt later frame
            // (Nullus157/async-compression#470).
            decoder.multiple_members(true);
            Box::new(BackgroundReader::spawn(decoder))
        }
        _ => bail!("Unsupported layer media type for decompression: {media_type}"),
    };
    Ok(reader)
}

/// Import a tar layer from an async reader into the repository.
///
/// The reader should already be decompressed (use `decompress_async` first).
/// Returns the fs-verity object ID and import stats of the imported splitstream.
pub async fn import_tar_async<ObjectID, R>(
    repo: Arc<Repository<ObjectID>>,
    reader: R,
) -> Result<(ObjectID, crate::ImportStats)>
where
    ObjectID: FsVerityHashValue,
    R: AsyncRead + Unpin + Send,
{
    split_async(reader, repo, TAR_LAYER_CONTENT_TYPE).await
}

/// Store raw bytes from an async reader as a repository object.
///
/// Streams the raw bytes into a repository object without creating a splitstream.
/// Use this for non-tar blobs (OCI artifacts) where the caller will create
/// the splitstream wrapper.
///
/// Returns (object_id, size, store_method) of the stored object.
pub async fn store_blob_async<ObjectID, R>(
    repo: &Repository<ObjectID>,
    mut reader: R,
) -> Result<(ObjectID, u64, ObjectStoreMethod)>
where
    ObjectID: FsVerityHashValue,
    R: AsyncRead + Unpin,
{
    let tmpfile = repo.create_object_tmpfile()?;
    let mut writer = tokio::fs::File::from(std::fs::File::from(tmpfile));
    let size = tokio::io::copy(&mut reader, &mut writer).await?;
    writer.flush().await?;
    let tmpfile = writer.into_std().await;
    let (object_id, method) = repo.finalize_object_tmpfile(tmpfile, size)?;
    Ok((object_id, size, method))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::{Cursor, Write as _};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::{self, ThreadId};
    use std::time::Duration;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tokio::runtime::Builder;
    use tokio::sync::oneshot;

    use super::*;

    /// Zstd skippable-frame magic numbers span 0x184D2A50..=0x184D2A5F (RFC 8878 §3.1.2).
    const ZSTD_SKIPPABLE_MAGIC: u32 = 0x184D2A50;

    /// Encode `data` as a standalone zstd frame.
    fn zstd_frame(data: &[u8]) -> Vec<u8> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 0).unwrap();
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Build a zstd skippable frame (magic + LE size + payload) wrapping `payload`.
    fn zstd_skippable_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC.to_le_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// Encode `data` as a standalone gzip member.
    fn gzip_member(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Run `compressed` through `decompress_async` for `media_type` and collect the output.
    async fn decompress_to_vec(media_type: MediaType, compressed: Vec<u8>) -> Vec<u8> {
        let mut reader = decompress_async(Cursor::new(compressed), &media_type).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn multi_member_streams_decode_fully() {
        // Skippable frames at the start, between real frames, and trailing
        // must not perturb the decoded output.
        let mut zstd_with_skippable = zstd_skippable_frame(b"leading skippable junk");
        zstd_with_skippable.extend(zstd_frame(b"first "));
        zstd_with_skippable.extend(zstd_skippable_frame(b"between-frame skippable junk"));
        zstd_with_skippable.extend(zstd_frame(b"second"));
        zstd_with_skippable.extend(zstd_skippable_frame(b"trailing skippable junk"));

        let cases: &[(&str, MediaType, Vec<u8>, &[u8])] = &[
            (
                "zstd multi-frame concatenation",
                MediaType::ImageLayerZstd,
                [
                    zstd_frame(b"first frame content, "),
                    zstd_frame(b"second frame content"),
                ]
                .concat(),
                b"first frame content, second frame content",
            ),
            (
                "zstd skippable frames at start, between, and trailing",
                MediaType::ImageLayerZstd,
                zstd_with_skippable,
                b"first second",
            ),
            (
                "gzip multi-member concatenation",
                MediaType::ImageLayerGzip,
                [
                    gzip_member(b"first member content, "),
                    gzip_member(b"second member content"),
                ]
                .concat(),
                b"first member content, second member content",
            ),
        ];

        for (name, media_type, compressed, expected) in cases {
            let out = decompress_to_vec(media_type.clone(), compressed.clone()).await;
            assert_eq!(out.as_slice(), *expected, "case: {name}");
        }
    }

    #[tokio::test]
    async fn corrupt_second_zstd_frame_errors_promptly() {
        // async-compression < 0.4.43 could loop forever on a corrupt later
        // frame with multiple_members enabled
        // (Nullus157/async-compression#470); the Cargo.toml floor plus this
        // test pin the fixed behavior.
        let mut compressed = zstd_frame(b"valid first frame");
        compressed.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // zstd magic...
        compressed.extend_from_slice(&[0xff; 32]); // ...then garbage

        let mut reader =
            decompress_async(Cursor::new(compressed), &MediaType::ImageLayerZstd).unwrap();
        let mut out = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            reader.read_to_end(&mut out),
        )
        .await
        .expect("decoding a corrupt frame must fail promptly, not hang");
        assert!(
            read.is_err(),
            "corrupt second frame must error, got {read:?}"
        );
    }

    /// A source that yields `data`, then ends, panics or stalls.
    struct TestSource {
        data: Cursor<Vec<u8>>,
        then: AtEnd,
        /// The threads that polled this source.
        threads: Arc<Mutex<HashSet<ThreadId>>>,
        /// The largest read asked of this source.
        largest_read: Arc<AtomicUsize>,
        /// Closes when this source is dropped.
        _alive: oneshot::Sender<()>,
    }

    #[derive(Clone, Copy)]
    enum AtEnd {
        Eof,
        Panic,
        Stall,
    }

    impl AsyncRead for TestSource {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.threads.lock().unwrap().insert(thread::current().id());
            self.largest_read
                .fetch_max(buf.remaining(), Ordering::Relaxed);
            if self.data.position() < self.data.get_ref().len() as u64 {
                return Pin::new(&mut self.data).poll_read(cx, buf);
            }
            match self.then {
                AtEnd::Eof => Poll::Ready(Ok(())),
                AtEnd::Panic => panic!("test panic in the source"),
                AtEnd::Stall => Poll::Pending,
            }
        }
    }

    /// Returns a source, the threads that poll it, and a receiver that closes on its drop.
    fn test_source(
        data: &[u8],
        then: AtEnd,
    ) -> (
        TestSource,
        Arc<Mutex<HashSet<ThreadId>>>,
        oneshot::Receiver<()>,
    ) {
        let threads = Arc::default();
        let (alive, dropped) = oneshot::channel();
        let source = TestSource {
            data: Cursor::new(data.to_vec()),
            then,
            threads: Arc::clone(&threads),
            largest_read: Arc::default(),
            _alive: alive,
        };
        (source, threads, dropped)
    }

    /// Run `test` on both kinds of runtime, failing instead of hanging.
    fn on_each_runtime<F: Future<Output = ()>>(test: impl Fn() -> F) {
        for mut builder in [Builder::new_current_thread(), Builder::new_multi_thread()] {
            let runtime = builder.enable_all().build().unwrap();
            let result = runtime
                .block_on(async { tokio::time::timeout(Duration::from_secs(30), test()).await });
            // Dropping the runtime would wait for a decoder that failed to stop.
            runtime.shutdown_background();
            result.expect("test timed out");
        }
    }

    /// Output larger than all buffers together, so that every hand-off is exercised.
    fn large_data() -> Vec<u8> {
        (0..IO_BUF_CAPACITY as u32 * 4)
            .flat_map(u32::to_le_bytes)
            .collect()
    }

    #[test]
    fn decompression_leaves_the_calling_thread() {
        let data = large_data();
        let cases = [
            (MediaType::ImageLayerGzip, gzip_member(&data)),
            (MediaType::ImageLayerZstd, zstd_frame(&data)),
        ];
        on_each_runtime(|| async {
            for (media_type, compressed) in &cases {
                let (source, threads, _) = test_source(compressed, AtEnd::Eof);
                let largest_read = Arc::clone(&source.largest_read);
                let mut reader = decompress_async(source, media_type).unwrap();
                let mut out = Vec::new();
                reader.read_to_end(&mut out).await.unwrap();
                assert!(out == data, "{media_type}: output differs");
                assert_eq!(reader.read(&mut [0; 1]).await.unwrap(), 0, "{media_type}");
                assert_eq!(
                    largest_read.load(Ordering::Relaxed),
                    IO_BUF_CAPACITY,
                    "{media_type}"
                );

                let threads = threads.lock().unwrap();
                assert_eq!(threads.len(), 1, "{media_type}");
                assert!(!threads.contains(&thread::current().id()), "{media_type}");
            }
        });
    }

    #[test]
    fn failed_decompression_is_not_eof() {
        let data = large_data();
        let gzip = gzip_member(&data);
        let zstd = zstd_frame(&data);
        let mut bad_crc = gzip.clone();
        let crc = bad_crc.len() - 8; // CRC32 and length, four bytes each, end a member
        bad_crc[crc] ^= 1;

        // The errors must be the decoder's own, as if it ran in place.
        let cases = [
            (
                "truncated gzip",
                MediaType::ImageLayerGzip,
                &gzip[..gzip.len() / 2],
            ),
            (
                "gzip without trailer",
                MediaType::ImageLayerGzip,
                &gzip[..gzip.len() - 8],
            ),
            (
                "gzip with a bad CRC",
                MediaType::ImageLayerGzip,
                &bad_crc[..],
            ),
            (
                "truncated zstd",
                MediaType::ImageLayerZstd,
                &zstd[..zstd.len() / 2],
            ),
        ];
        on_each_runtime(|| async {
            for (name, media_type, compressed) in &cases {
                let mut expected_out = Vec::new();
                let input = BufReader::new(*compressed);
                let expected = if *media_type == MediaType::ImageLayerGzip {
                    GzipDecoder::new(input).read_to_end(&mut expected_out).await
                } else {
                    ZstdDecoder::new(input).read_to_end(&mut expected_out).await
                }
                .unwrap_err();

                let (source, _, _) = test_source(compressed, AtEnd::Eof);
                let mut reader = decompress_async(source, media_type).unwrap();
                let mut out = Vec::new();
                let err = reader.read_to_end(&mut out).await.unwrap_err();
                assert_eq!(err.kind(), expected.kind(), "{name}");
                assert_eq!(err.to_string(), expected.to_string(), "{name}");
                assert!(
                    out == expected_out,
                    "{name}: output before the error differs"
                );
            }

            // The first member is complete, so only the panic says that data is missing.
            let (source, _, _) = test_source(&gzip, AtEnd::Panic);
            let mut reader = decompress_async(source, &MediaType::ImageLayerGzip).unwrap();
            let err = reader.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert!(
                err.to_string().contains("test panic in the source"),
                "{err}"
            );
        });
    }

    #[test]
    fn dropping_the_reader_stops_its_thread() {
        let data = large_data();
        let cases = [
            ("waiting for input", &[][..], 0),
            ("waiting for the importer", &data[..], DECOMPRESSED_CHUNKS),
        ];
        on_each_runtime(|| async {
            for (name, data, queued) in &cases {
                let (source, threads, dropped) = test_source(data, AtEnd::Stall);
                let reader = BackgroundReader::spawn(source);
                while threads.lock().unwrap().is_empty() || reader.chunks.len() < *queued {
                    tokio::task::yield_now().await;
                }
                drop(reader);
                dropped.await.expect_err(name);
            }
        });
    }
}
