// SPDX-License-Identifier: Apache-2.0

//! Bounded-memory, zero-`unsafe` streaming `tar` + `gzip` (`flate2`) + `zstd` (`ruzstd`) reader.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::MultiGzDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

/// Maximum Zstandard decompression window size allowed (defends against window-allocation bombs).
pub(crate) const MAX_ZSTD_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum size accepted for a single Zstandard skippable frame payload (`16 MiB`).
pub(crate) const MAX_ZSTD_SKIPPABLE_FRAME_BYTES: u32 = 16 * 1024 * 1024;
/// Maximum number of Zstandard skippable frames tolerated in a single stream.
pub(crate) const MAX_ZSTD_SKIPPABLE_FRAMES: usize = 1_024;
/// Minimum decompressed bytes read before enforcing the decompression ratio ceiling (`4 MiB`).
pub(crate) const RATIO_FLOOR_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum allowed `decompressed / compressed` ratio once [`RATIO_FLOOR_BYTES`] is exceeded.
pub(crate) const MAX_DECOMPRESSION_RATIO: u64 = 100;
/// Maximum number of `tar` entries accepted in a single archive or layer.
pub(crate) const MAX_TAR_ENTRIES: usize = 100_000;
/// Maximum total decompressed byte stream budget across all entries (`8 GiB`).
pub(crate) const MAX_TOTAL_STREAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

const MAX_LONGNAME_BYTES: usize = 4_096;
const MAX_PAX_BYTES: usize = 64 * 1024;
const DISCARD_BUF_BYTES: usize = 8_192;
const DRAIN_BUF_BYTES: usize = 64 * 1024;
const INITIAL_PAYLOAD_VEC_CAP: usize = 64 * 1024;

/// Shared cumulative byte budget across an outer container archive and all inner layers.
#[derive(Debug, Clone)]
pub(crate) struct StreamBudget {
    used: Arc<AtomicU64>,
    limit: u64,
}

impl StreamBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: Arc::new(AtomicU64::new(0)),
            limit,
        }
    }

    pub(crate) fn default_limit() -> Self {
        Self::new(MAX_TOTAL_STREAM_BYTES)
    }

    pub(crate) fn charge(&self, bytes: u64) -> Result<(), String> {
        if bytes == 0 {
            return if self.used.load(Ordering::Relaxed) > self.limit {
                Err(self.limit_error())
            } else {
                Ok(())
            };
        }
        let mut prev = self.used.load(Ordering::Relaxed);
        loop {
            let next = prev.saturating_add(bytes);
            match self
                .used
                .compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    if next > self.limit {
                        return Err(self.limit_error());
                    }
                    return Ok(());
                }
                Err(actual) => prev = actual,
            }
        }
    }

    fn limit_error(&self) -> String {
        if self.limit == MAX_TOTAL_STREAM_BYTES {
            "archive decompressed stream exceeded 8 GiB safety limit".to_string()
        } else {
            format!(
                "archive decompressed stream exceeded {} byte safety limit",
                self.limit
            )
        }
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }
}

pub(crate) struct PeekPrefixReader<R> {
    prefix: [u8; 4],
    len: usize,
    pos: usize,
    compressed_bytes: Arc<AtomicU64>,
    inner: R,
}

impl<R: Read> PeekPrefixReader<R> {
    fn from_reader(mut inner: R) -> Result<(Self, [u8; 4], usize), String> {
        let mut prefix = [0u8; 4];
        let len = read_up_to(&mut inner, &mut prefix)
            .map_err(|err| format!("failed probing archive compression header: {err}"))?;
        let compressed_bytes = Arc::new(AtomicU64::new(u64::try_from(len).unwrap_or(0)));
        let reader = Self {
            prefix,
            len,
            pos: 0,
            compressed_bytes,
            inner,
        };
        Ok((reader, prefix, len))
    }

    fn compressed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.compressed_bytes)
    }
}

impl<R: Read> Read for PeekPrefixReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let avail = self.len - self.pos;
            let n = avail.min(buf.len());
            if let (Some(dst), Some(src)) =
                (buf.get_mut(..n), self.prefix.get(self.pos..self.pos + n))
            {
                dst.copy_from_slice(src);
            }
            self.pos += n;
            return Ok(n);
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.compressed_bytes
                .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// Streaming multi-frame Zstandard decoder with bounded windows and skippable-frame limits.
pub(crate) struct MultiZstdDecoder<R: Read> {
    source: R,
    decoder: FrameDecoder,
    eof: bool,
    skippable_frames_seen: usize,
}

impl<R: Read> MultiZstdDecoder<R> {
    pub(crate) fn new(source: R, max_window_bytes: u64) -> Result<Self, String> {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(max_window_bytes);
        let mut this = Self {
            source,
            decoder,
            eof: false,
            skippable_frames_seen: 0,
        };
        let _has_frame = this
            .init_next_frame(true)
            .map_err(|err| format!("invalid zstd stream header: {err}"))?;
        Ok(this)
    }

    fn init_next_frame(&mut self, _is_first: bool) -> io::Result<bool> {
        loop {
            let mut first = [0u8; 1];
            let n = read_up_to(&mut self.source, &mut first)?;
            if n == 0 {
                self.eof = true;
                return Ok(false);
            }
            let mut chained = io::Cursor::new(first).chain(&mut self.source);
            match self.decoder.reset(&mut chained) {
                Ok(()) => return Ok(true),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    self.skippable_frames_seen += 1;
                    if self.skippable_frames_seen > MAX_ZSTD_SKIPPABLE_FRAMES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zstd stream exceeded maximum skippable frame count",
                        ));
                    }
                    if length > MAX_ZSTD_SKIPPABLE_FRAME_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zstd skippable frame exceeded 16 MiB safety limit",
                        ));
                    }
                    let mut remaining = u64::from(length);
                    let mut discard = [0u8; DISCARD_BUF_BYTES];
                    while remaining > 0 {
                        let step = usize::try_from(remaining)
                            .unwrap_or(DISCARD_BUF_BYTES)
                            .min(DISCARD_BUF_BYTES);
                        let Some(dst) = discard.get_mut(..step) else {
                            break;
                        };
                        let got = self.source.read(dst)?;
                        if got == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated zstd skippable frame payload",
                            ));
                        }
                        remaining =
                            remaining.saturating_sub(u64::try_from(got).unwrap_or(u64::MAX));
                    }
                }
                Err(err) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid zstd frame header: {err}"),
                    ));
                }
            }
        }
    }
}

impl<R: Read> Read for MultiZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        while self.decoder.can_collect() == 0 {
            if self.decoder.is_finished() {
                if !self.init_next_frame(false)? {
                    return Ok(0);
                }
            } else {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("zstd block decode error: {err}"),
                        )
                    })?;
            }
        }
        self.decoder.read(buf)
    }
}

enum DecompressedKind<R: Read> {
    Plain(PeekPrefixReader<R>),
    Gzip(Box<MultiGzDecoder<PeekPrefixReader<R>>>),
    Zstd(Box<MultiZstdDecoder<PeekPrefixReader<R>>>),
}

pub(crate) struct DecompressedStream<R: Read> {
    kind: DecompressedKind<R>,
    compressed_bytes: Arc<AtomicU64>,
    decompressed_bytes: u64,
    ratio_floor_bytes: u64,
    max_ratio: u64,
}

impl<R: Read> Read for DecompressedStream<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match &mut self.kind {
            DecompressedKind::Plain(r) => return r.read(buf),
            DecompressedKind::Gzip(r) => r.read(buf).map_err(|err| {
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::UnexpectedEof
                ) {
                    io::Error::new(err.kind(), format!("corrupt gzip stream: {err}"))
                } else {
                    err
                }
            })?,
            DecompressedKind::Zstd(r) => r.read(buf)?,
        };
        if n > 0 {
            self.decompressed_bytes = self
                .decompressed_bytes
                .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if self.decompressed_bytes > self.ratio_floor_bytes {
                let compressed = self.compressed_bytes.load(Ordering::Relaxed).max(1);
                if self.decompressed_bytes > compressed.saturating_mul(self.max_ratio) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompression ratio exceeded 100:1 safety limit (possible decompression bomb)",
                    ));
                }
            }
        }
        Ok(n)
    }
}

/// RFC 8878 §3.1.1 standard Zstandard frame magic number (little-endian `28 B5 2F FD`).
const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
/// RFC 8878 §3.1.2 lowest Zstandard skippable frame magic number (little-endian `50 2A 4D 18`).
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
/// RFC 8878 §3.1.2 highest Zstandard skippable frame magic number (little-endian `5F 2A 4D 18`).
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

fn is_zstd_magic(magic: [u8; 4]) -> bool {
    matches!(
        u32::from_le_bytes(magic),
        ZSTD_FRAME_MAGIC | ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX
    )
}

pub(crate) fn open_decompressed_stream<R: Read>(
    reader: R,
) -> Result<DecompressedStream<R>, String> {
    open_decompressed_stream_with_ratio_limits(reader, RATIO_FLOOR_BYTES, MAX_DECOMPRESSION_RATIO)
}

pub(crate) fn open_decompressed_stream_with_ratio_limits<R: Read>(
    reader: R,
    ratio_floor_bytes: u64,
    max_ratio: u64,
) -> Result<DecompressedStream<R>, String> {
    let (peek, magic, len) = PeekPrefixReader::from_reader(reader)?;
    let compressed_bytes = peek.compressed_counter();
    if len >= 2 && magic[0] == 0x1F && magic[1] == 0x8B {
        return Ok(DecompressedStream {
            kind: DecompressedKind::Gzip(Box::new(MultiGzDecoder::new(peek))),
            compressed_bytes,
            decompressed_bytes: 0,
            ratio_floor_bytes,
            max_ratio,
        });
    }
    if len == 4 && is_zstd_magic(magic) {
        let dec = MultiZstdDecoder::new(peek, MAX_ZSTD_WINDOW_BYTES)?;
        return Ok(DecompressedStream {
            kind: DecompressedKind::Zstd(Box::new(dec)),
            compressed_bytes,
            decompressed_bytes: 0,
            ratio_floor_bytes,
            max_ratio,
        });
    }
    Ok(DecompressedStream {
        kind: DecompressedKind::Plain(peek),
        compressed_bytes,
        decompressed_bytes: 0,
        ratio_floor_bytes,
        max_ratio,
    })
}

pub(crate) fn probe_uncompressed_tar(file: &mut std::fs::File) -> Result<bool, String> {
    let mut magic = [0u8; 4];
    let len = read_up_to(file, &mut magic)
        .map_err(|err| format!("failed probing archive compression header: {err}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|err| format!("failed rewinding archive stream: {err}"))?;
    let is_gzip = len >= 2 && magic[0] == 0x1F && magic[1] == 0x8B;
    let is_zstd = len == 4 && is_zstd_magic(magic);
    Ok(!is_gzip && !is_zstd)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TarEntryMeta {
    pub(crate) path: String,
    pub(crate) linkname: String,
    pub(crate) typeflag: u8,
    pub(crate) size: u64,
}

pub(crate) struct TarPayloadReader<'a, R: Read> {
    inner: &'a mut R,
    remaining: &'a mut u64,
    budget: &'a StreamBudget,
}

impl<R: Read> Read for TarPayloadReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if *self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_step = usize::try_from(*self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(slice) = buf.get_mut(..max_step) else {
            return Ok(0);
        };
        let n = self.inner.read(slice)?;
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        *self.remaining = self.remaining.saturating_sub(n_u64);
        self.budget
            .charge(n_u64)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(n)
    }
}

pub(crate) struct TarReader<R: Read> {
    reader: R,
    budget: StreamBudget,
    entries_seen: usize,
    entries_limit: usize,
    pending_remaining: u64,
    pending_pad: u64,
    eof: bool,
    global_pax: BTreeMap<String, String>,
    global_pax_bytes: usize,
    discard_buf: Vec<u8>,
}

impl<R: Read> TarReader<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self::with_budget(reader, StreamBudget::default_limit())
    }

    pub(crate) fn with_budget(reader: R, budget: StreamBudget) -> Self {
        Self {
            reader,
            budget,
            entries_seen: 0,
            entries_limit: MAX_TAR_ENTRIES,
            pending_remaining: 0,
            pending_pad: 0,
            eof: false,
            global_pax: BTreeMap::new(),
            global_pax_bytes: 0,
            discard_buf: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(reader: R, budget: StreamBudget, entries_limit: usize) -> Self {
        let mut this = Self::with_budget(reader, budget);
        this.entries_limit = entries_limit;
        this
    }

    pub(crate) fn budget(&self) -> StreamBudget {
        self.budget.clone()
    }

    fn charge_bytes(&self, n: u64) -> Result<(), String> {
        self.budget.charge(n)
    }

    fn drain_pending(&mut self) -> Result<(), String> {
        let mut to_skip = self.pending_remaining.saturating_add(self.pending_pad);
        self.pending_remaining = 0;
        self.pending_pad = 0;
        if to_skip == 0 {
            return Ok(());
        }
        if self.discard_buf.is_empty() {
            self.discard_buf.resize(DRAIN_BUF_BYTES, 0);
        }
        while to_skip > 0 {
            let chunk_len = usize::try_from(to_skip)
                .unwrap_or(DRAIN_BUF_BYTES)
                .min(DRAIN_BUF_BYTES);
            let Some(dst) = self.discard_buf.get_mut(..chunk_len) else {
                break;
            };
            let n = self
                .reader
                .read(dst)
                .map_err(|err| format!("failed draining tar entry payload: {err}"))?;
            if n == 0 {
                self.eof = true;
                break;
            }
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            to_skip = to_skip.saturating_sub(n_u64);
            self.charge_bytes(n_u64)?;
        }
        Ok(())
    }

    fn process_metadata_header(
        &mut self,
        typeflag: u8,
        size: u64,
        pad: u64,
        next_long_path: &mut Option<String>,
        next_long_link: &mut Option<String>,
        pax_overrides: &mut BTreeMap<String, String>,
    ) -> Result<bool, String> {
        let cap = if matches!(typeflag, b'L' | b'K') {
            MAX_LONGNAME_BYTES
        } else {
            MAX_PAX_BYTES
        };
        self.pending_remaining = size;
        self.pending_pad = pad;
        let data = self.read_current_to_vec(cap)?;
        self.drain_pending()?;

        let Some(bytes) = data else {
            if typeflag == b'g' {
                return Err("global PAX header exceeded 64 KiB safety limit".to_string());
            }
            return Ok(true);
        };

        if typeflag == b'L' {
            let txt = String::from_utf8_lossy(&bytes);
            *next_long_path = Some(txt.trim_end_matches('\0').to_string());
        } else if typeflag == b'K' {
            let txt = String::from_utf8_lossy(&bytes);
            *next_long_link = Some(txt.trim_end_matches('\0').to_string());
        } else if matches!(typeflag, b'x' | b'X') {
            parse_pax_records(&bytes, pax_overrides);
        } else if typeflag == b'g' {
            if self.global_pax_bytes.saturating_add(bytes.len()) > MAX_PAX_BYTES {
                return Err("global PAX header exceeded 64 KiB safety limit".to_string());
            }
            self.global_pax_bytes += bytes.len();
            parse_pax_records(&bytes, &mut self.global_pax);
        }
        Ok(false)
    }

    pub(crate) fn next_entry(&mut self) -> Result<Option<TarEntryMeta>, String> {
        self.drain_pending()?;
        if self.eof {
            return Ok(None);
        }

        let mut next_long_path: Option<String> = None;
        let mut next_long_link: Option<String> = None;
        let mut pax_overrides: BTreeMap<String, String> = BTreeMap::new();
        let mut skip_next_entry = false;

        loop {
            let mut hdr = [0u8; 512];
            let got = read_up_to(&mut self.reader, &mut hdr)
                .map_err(|err| format!("failed reading tar header: {err}"))?;
            if got == 0 {
                self.eof = true;
                return Ok(None);
            }
            self.charge_bytes(u64::try_from(got).unwrap_or(0))?;
            if got < 512 {
                if hdr.get(..got).is_some_and(|s| s.iter().all(|&b| b == 0)) {
                    self.eof = true;
                    return Ok(None);
                }
                return Err("truncated 512-byte tar header block".to_string());
            }

            if hdr.iter().all(|&b| b == 0) {
                self.eof = true;
                return Ok(None);
            }

            self.entries_seen += 1;
            if self.entries_seen > self.entries_limit {
                return Err(format!(
                    "tar archive exceeded {} entry limit",
                    self.entries_limit
                ));
            }

            validate_tar_checksum(&hdr)?;

            let typeflag = hdr.get(156).copied().unwrap_or(0);
            let mut size = parse_tar_size(hdr.get(124..136).unwrap_or(&[]))?;
            let pad = (512 - (size % 512)) % 512;

            if matches!(typeflag, b'L' | b'K' | b'x' | b'X' | b'g') {
                if self.process_metadata_header(
                    typeflag,
                    size,
                    pad,
                    &mut next_long_path,
                    &mut next_long_link,
                    &mut pax_overrides,
                )? {
                    skip_next_entry = true;
                }
                continue;
            }

            if let Some(pax_size) = pax_overrides
                .get("size")
                .or_else(|| self.global_pax.get("size"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                size = pax_size;
            }
            let effective_pad = (512 - (size % 512)) % 512;
            self.pending_remaining = size;
            self.pending_pad = effective_pad;

            if skip_next_entry {
                skip_next_entry = false;
                next_long_path = None;
                next_long_link = None;
                pax_overrides.clear();
                self.drain_pending()?;
                if self.eof {
                    return Ok(None);
                }
                continue;
            }

            let path = pax_overrides
                .remove("path")
                .or_else(|| next_long_path.take())
                .or_else(|| self.global_pax.get("path").cloned())
                .unwrap_or_else(|| parse_ustar_path(&hdr));
            let linkname = pax_overrides
                .remove("linkpath")
                .or_else(|| next_long_link.take())
                .or_else(|| self.global_pax.get("linkpath").cloned())
                .unwrap_or_else(|| parse_c_str(hdr.get(157..257).unwrap_or(&[])));

            return Ok(Some(TarEntryMeta {
                path,
                linkname,
                typeflag,
                size,
            }));
        }
    }

    pub(crate) fn read_current_to_vec(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        if self.pending_remaining > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
            return Ok(None);
        }
        let target_len = usize::try_from(self.pending_remaining)
            .map_err(|_| "tar entry size exceeds addressable memory".to_string())?;
        let mut out = Vec::with_capacity(target_len.min(INITIAL_PAYLOAD_VEC_CAP));
        let mut remaining = target_len;
        let mut buf = [0u8; DISCARD_BUF_BYTES];
        while remaining > 0 {
            let step = remaining.min(DISCARD_BUF_BYTES);
            let Some(dst) = buf.get_mut(..step) else {
                break;
            };
            let n = self
                .reader
                .read(dst)
                .map_err(|err| format!("failed reading tar payload: {err}"))?;
            if n == 0 {
                return Err("unexpected EOF inside tar entry payload".to_string());
            }
            if let Some(chunk) = buf.get(..n) {
                out.extend_from_slice(chunk);
            }
            remaining = remaining.saturating_sub(n);
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            self.pending_remaining = self.pending_remaining.saturating_sub(n_u64);
            self.charge_bytes(n_u64)?;
        }
        Ok(Some(out))
    }

    pub(crate) fn with_entry_reader<T, F>(&mut self, func: F) -> Result<T, String>
    where
        F: FnOnce(&mut TarPayloadReader<'_, R>) -> Result<T, String>,
    {
        let mut reader = TarPayloadReader {
            inner: &mut self.reader,
            remaining: &mut self.pending_remaining,
            budget: &self.budget,
        };
        func(&mut reader)
    }
}

impl<R: Read + Seek> TarReader<R> {
    pub(crate) fn current_payload_offset(&mut self) -> Result<u64, String> {
        self.reader
            .stream_position()
            .map_err(|err| format!("failed reading tar stream offset: {err}"))
    }

    pub(crate) fn peek_current_prefix(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        let start = self.current_payload_offset()?;
        let want = usize::try_from(self.pending_remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(dst) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let got = read_up_to(&mut self.reader, dst)
            .map_err(|err| format!("failed reading tar entry prefix: {err}"))?;
        self.reader
            .seek(SeekFrom::Start(start))
            .map_err(|err| format!("failed rewinding tar entry prefix: {err}"))?;
        Ok(got)
    }

    pub(crate) fn skip_current_by_seek(&mut self, file_len: u64) -> Result<(), String> {
        let start = self.current_payload_offset()?;
        let data_end = start
            .checked_add(self.pending_remaining)
            .ok_or_else(|| "tar entry offset overflow".to_string())?;
        if data_end > file_len {
            return Err("unexpected EOF inside tar entry payload".to_string());
        }
        let next_pos = data_end.saturating_add(self.pending_pad);
        self.pending_remaining = 0;
        self.pending_pad = 0;
        if next_pos <= file_len {
            self.reader
                .seek(SeekFrom::Start(next_pos))
                .map_err(|err| format!("failed seeking past tar entry: {err}"))?;
        } else {
            self.eof = true;
        }
        Ok(())
    }
}

pub(crate) fn is_tar_header_block(block: &[u8; 512]) -> bool {
    if block.iter().all(|&b| b == 0) {
        return false;
    }
    let name_first = block.first().copied().unwrap_or(0);
    if name_first == 0 {
        return false;
    }
    validate_tar_checksum(block).is_ok()
}

pub(crate) fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(dst) = buf.get_mut(filled..) else {
            break;
        };
        let n = reader.read(dst)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn validate_tar_checksum(hdr: &[u8; 512]) -> Result<(), String> {
    let stored = parse_tar_octal_u64(hdr.get(148..156).unwrap_or(&[]))
        .ok_or_else(|| "invalid tar header checksum field".to_string())?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &byte) in hdr.iter().enumerate() {
        let effective = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += u64::from(effective);
        signed_sum += i64::from(effective.cast_signed());
    }
    if stored == unsigned_sum || i64::try_from(stored).ok() == Some(signed_sum) {
        Ok(())
    } else {
        Err("tar header checksum mismatch".to_string())
    }
}

fn parse_tar_octal_u64(field: &[u8]) -> Option<u64> {
    let clean: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ' || b == 0)
        .take_while(|&b| b != 0 && b != b' ')
        .collect();
    if clean.is_empty() {
        return Some(0);
    }
    let s = std::str::from_utf8(&clean).ok()?;
    u64::from_str_radix(s, 8).ok()
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        if first & 0x40 != 0 {
            return Err("negative GNU base-256 tar entry size".to_string());
        }
        let mut acc = u128::from(first & 0x3F);
        for &b in field.get(1..).unwrap_or(&[]) {
            acc = (acc << 8) | u128::from(b);
        }
        return u64::try_from(acc).map_err(|_| "tar entry size overflows u64".to_string());
    }
    parse_tar_octal_u64(field).ok_or_else(|| "invalid octal tar entry size".to_string())
}

fn parse_c_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or(&[])).into_owned()
}

fn parse_ustar_path(hdr: &[u8; 512]) -> String {
    let name = parse_c_str(hdr.get(0..100).unwrap_or(&[]));
    if hdr.get(257..263) != Some(b"ustar\0") {
        return name;
    }
    let prefix = parse_c_str(hdr.get(345..500).unwrap_or(&[]));
    if prefix.is_empty() {
        name
    } else if name.is_empty() {
        prefix
    } else {
        format!("{prefix}/{name}")
    }
}

fn parse_pax_records(bytes: &[u8], out: &mut BTreeMap<String, String>) {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let Some(rest) = bytes.get(offset..) else {
            break;
        };
        let Some(sp_rel) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = std::str::from_utf8(rest.get(..sp_rel).unwrap_or(&[])).unwrap_or("");
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || offset.saturating_add(rec_len) > bytes.len() {
            break;
        }
        if rec_len > sp_rel + 1 {
            let body = rest
                .get(sp_rel + 1..rec_len)
                .unwrap_or(&[])
                .strip_suffix(b"\n")
                .unwrap_or_else(|| rest.get(sp_rel + 1..rec_len).unwrap_or(&[]));
            let txt = String::from_utf8_lossy(body);
            if let Some((k, v)) = txt.split_once('=') {
                out.insert(k.to_string(), v.to_string());
            }
        }
        offset += rec_len;
    }
}

/// Exercises the streaming `tar` + `gzip` + `zstd` header and payload parser on an untrusted
/// in-memory slice (bounded to 32 entries and 256 KiB total decompressed bytes for fuzzing).
#[doc(hidden)]
pub fn fuzz_tar_stream_bytes(bytes: &[u8]) -> Result<usize, String> {
    let stream = open_decompressed_stream(io::Cursor::new(bytes))?;
    let capped = stream.take(256 * 1024);
    let mut tar = TarReader::new(capped);
    let mut count = 0usize;
    while count < 32 {
        let Some(_meta) = tar.next_entry()? else {
            break;
        };
        let _ = tar.read_current_to_vec(16 * 1024)?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn write_octal(field: &mut [u8], val: u64) {
        let width = field.len().saturating_sub(1);
        let formatted = format!("{val:0width$o}");
        let bytes = formatted.as_bytes();
        let copy_len = bytes.len().min(width);
        if let (Some(dst), Some(src)) = (field.get_mut(..copy_len), bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(last) = field.get_mut(width) {
            *last = 0;
        }
    }

    fn finalize_tar_checksum(hdr: &mut [u8; 512], signed: bool) {
        if let Some(ck) = hdr.get_mut(148..156) {
            ck.copy_from_slice(b"        ");
        }
        let sum: i64 = if signed {
            hdr.iter().map(|&b| i64::from(b.cast_signed())).sum()
        } else {
            hdr.iter().map(|&b| i64::from(b)).sum()
        };
        let encoded = format!("{:06o}\0 ", sum.cast_unsigned());
        if let Some(ck) = hdr.get_mut(148..156) {
            ck.copy_from_slice(encoded.as_bytes());
        }
    }

    fn make_tar_header(
        name: &str,
        typeflag: u8,
        size: u64,
        linkname: &str,
        magic_ustar: bool,
        prefix: &str,
    ) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
            dst.copy_from_slice(src);
        }
        if let Some(mode) = hdr.get_mut(100..108) {
            write_octal(mode, 0o644);
        }
        if let Some(sz) = hdr.get_mut(124..136) {
            write_octal(sz, size);
        }
        if let Some(tf) = hdr.get_mut(156) {
            *tf = typeflag;
        }
        let lb = linkname.as_bytes();
        let llen = lb.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(157..157 + llen), lb.get(..llen)) {
            dst.copy_from_slice(src);
        }
        if magic_ustar {
            if let Some(m) = hdr.get_mut(257..263) {
                m.copy_from_slice(b"ustar\0");
            }
            if let Some(v) = hdr.get_mut(263..265) {
                v.copy_from_slice(b"00");
            }
            let pb = prefix.as_bytes();
            let plen = pb.len().min(155);
            if let (Some(dst), Some(src)) = (hdr.get_mut(345..345 + plen), pb.get(..plen)) {
                dst.copy_from_slice(src);
            }
        } else if let Some(m) = hdr.get_mut(257..265) {
            m.copy_from_slice(b"ustar  \0");
        }
        finalize_tar_checksum(&mut hdr, false);
        hdr
    }

    fn append_tar_entry(out: &mut Vec<u8>, hdr: &[u8; 512], payload: &[u8]) {
        out.extend_from_slice(hdr);
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }

    fn make_simple_tar(entries: &[(&str, u8, &[u8], &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, tf, data, link) in entries {
            let hdr = make_tar_header(name, *tf, data.len() as u64, link, true, "");
            append_tar_entry(&mut out, &hdr, data);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::fast());
        let _ = enc.write_all(data);
        let _ = enc.finish();
        out
    }

    fn zstd_skippable_frame(magic_low_nibble: u8, payload: &[u8]) -> Vec<u8> {
        let magic: u32 = 0x184D_2A50 | u32::from(magic_low_nibble & 0x0F);
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&(u32::try_from(payload.len()).unwrap_or(0)).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn fuzz_tar_stream_handles_empty_and_corrupt_inputs() {
        assert_eq!(fuzz_tar_stream_bytes(&[]), Ok(0));
        let corrupt = vec![0x1F, 0x8B, 0x08, 0xFF, 0x00, 0x01, 0x02];
        let _ = fuzz_tar_stream_bytes(&corrupt);
    }

    #[test]
    fn peek_prefix_reader_handles_empty_short_and_partial_reads() {
        let empty = PeekPrefixReader::from_reader(io::Cursor::new(Vec::<u8>::new()));
        assert!(empty.is_ok());
        if let Ok((mut r, magic, len)) = empty {
            assert_eq!(len, 0);
            assert_eq!(magic, [0; 4]);
            let mut buf = [0u8; 4];
            assert_eq!(r.read(&mut buf).ok(), Some(0));
        }

        let short = PeekPrefixReader::from_reader(io::Cursor::new(b"hi".to_vec()));
        assert!(short.is_ok());
        if let Ok((mut r, magic, len)) = short {
            assert_eq!(len, 2);
            assert_eq!(magic.get(..2), Some(b"hi".as_slice()));
            let counter = r.compressed_counter();
            assert_eq!(counter.load(Ordering::Relaxed), 2);
            let mut one = [0u8; 1];
            assert_eq!(r.read(&mut one).ok(), Some(1));
            assert_eq!(one, [b'h']);
            assert_eq!(r.read(&mut one).ok(), Some(1));
            assert_eq!(one, [b'i']);
            assert_eq!(r.read(&mut one).ok(), Some(0));
            assert_eq!(counter.load(Ordering::Relaxed), 2);
        }

        let long = PeekPrefixReader::from_reader(io::Cursor::new(b"abcdef".to_vec()));
        assert!(long.is_ok());
        if let Ok((mut r, _, len)) = long {
            assert_eq!(len, 4);
            let counter = r.compressed_counter();
            assert_eq!(counter.load(Ordering::Relaxed), 4);
            let mut all = Vec::new();
            let mut one = [0u8; 1];
            while let Ok(n) = r.read(&mut one) {
                if n == 0 {
                    break;
                }
                if let Some(chunk) = one.get(..n) {
                    all.extend_from_slice(chunk);
                }
            }
            assert_eq!(all, b"abcdef");
            assert_eq!(counter.load(Ordering::Relaxed), 6);
        }
    }

    fn read_bounded<R: Read>(reader: &mut R, cap: u64) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        reader.take(cap).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn open_decompressed_stream_supports_plain_and_multi_member_gzip() {
        let plain_tar = make_simple_tar(&[("a.txt", b'0', b"alpha", "")]);
        let plain_stream = open_decompressed_stream(io::Cursor::new(plain_tar.clone()));
        assert!(plain_stream.is_ok());
        if let Ok(mut s) = plain_stream {
            let got = read_bounded(&mut s, 64 * 1024);
            assert!(got.is_ok());
            assert_eq!(got.ok(), Some(plain_tar));
        }

        // Plain tar entries with 0x8B at byte 1 (`a\x8Bc.txt`) or 0x1F at byte 0 (`\x1Fabc.txt`)
        // must NOT be misclassified as Gzip (kills `magic[0] == 0x1F && magic[1] == 0x8B` mutants).
        for tricky_name in ["a\u{008b}c.txt", "\x1fabc.txt"] {
            let tricky_tar = make_simple_tar(&[(tricky_name, b'0', b"ok", "")]);
            let tricky_stream = open_decompressed_stream(io::Cursor::new(tricky_tar));
            assert!(tricky_stream.is_ok());
            if let Ok(s) = tricky_stream {
                let mut reader = TarReader::new(s);
                let entry = reader.next_entry().ok().flatten();
                assert!(entry.is_some());
                assert_eq!(
                    reader.read_current_to_vec(16).ok().flatten().as_deref(),
                    Some(b"ok".as_slice())
                );
            }
        }
        // Raw non-tar plain stream starting with `b"a\x8bc.txt"`
        let raw_second_byte_8b = b"a\x8bc.txt".to_vec();
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(raw_second_byte_8b.clone())) {
            let got = read_bounded(&mut s, 64 * 1024);
            assert!(got.is_ok());
            assert_eq!(got.ok(), Some(raw_second_byte_8b));
        }
        let raw_first_byte_1f = b"\x1fabc.txt".to_vec();
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(raw_first_byte_1f.clone())) {
            let got = read_bounded(&mut s, 64 * 1024);
            assert!(got.is_ok());
            assert_eq!(got.ok(), Some(raw_first_byte_1f));
        }

        let mut multi_gz = gzip_bytes(b"hello-");
        multi_gz.extend_from_slice(&gzip_bytes(b"world"));
        let gz_stream = open_decompressed_stream(io::Cursor::new(multi_gz));
        assert!(gz_stream.is_ok());
        if let Ok(mut s) = gz_stream {
            let got = read_bounded(&mut s, 64 * 1024);
            assert!(got.is_ok());
            assert_eq!(got.ok().as_deref(), Some(b"hello-world".as_slice()));
        }

        let bad_gz = vec![0x1F, 0x8B, 0x00, 0x00, 0xFF];
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(bad_gz)) {
            let mut buf = [0u8; 16];
            assert!(s.read(&mut buf).is_err());
        }
    }

    #[test]
    fn multi_zstd_decoder_reads_concatenated_frames_empty_frames_and_skippable_frames() {
        let tar1 = make_simple_tar(&[("one.txt", b'0', b"first-frame", "")]);
        let tar2 = make_simple_tar(&[("two.txt", b'0', b"second-frame", "")]);
        let frame1 = ruzstd::encoding::compress_to_vec(
            &tar1[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let empty_frame =
            ruzstd::encoding::compress_to_vec(&[][..], ruzstd::encoding::CompressionLevel::Fastest);
        let frame2 = ruzstd::encoding::compress_to_vec(
            &tar2[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );

        let mut combined = Vec::new();
        combined.extend_from_slice(&frame1);
        combined.extend_from_slice(&empty_frame);
        combined.extend_from_slice(&zstd_skippable_frame(3, b"seek-table-meta"));
        combined.extend_from_slice(&frame2);

        let stream_res = open_decompressed_stream(io::Cursor::new(combined));
        assert!(stream_res.is_ok());
        if let Ok(mut stream) = stream_res {
            let mut empty_buf = [];
            assert_eq!(stream.read(&mut empty_buf).ok(), Some(0));
            let out = read_bounded(&mut stream, 64 * 1024);
            assert!(out.is_ok());
            let mut expected = tar1.clone();
            expected.extend_from_slice(&tar2);
            assert_eq!(out.ok(), Some(expected));
        }

        // Direct MultiZstdDecoder on empty input -> clean 0-byte EOF
        let empty_dec =
            MultiZstdDecoder::new(io::Cursor::new(Vec::<u8>::new()), MAX_ZSTD_WINDOW_BYTES);
        assert!(empty_dec.is_ok());
        if let Ok(mut dec) = empty_dec {
            let mut buf = [0u8; 8];
            assert_eq!(dec.read(&mut buf).ok(), Some(0));
        }

        // Oversized skippable frame (> 16 MiB)
        let mut oversized_skip = frame1.clone();
        oversized_skip.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        oversized_skip.extend_from_slice(&(MAX_ZSTD_SKIPPABLE_FRAME_BYTES + 1).to_le_bytes());
        if let Ok(mut stream) = open_decompressed_stream(io::Cursor::new(oversized_skip)) {
            let err = read_bounded(&mut stream, 64 * 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert!(e.to_string().contains("16 MiB"));
            }
        }

        // Truncated skippable frame payload -> UnexpectedEof
        let mut trunc_skip = frame1.clone();
        trunc_skip.extend_from_slice(&0x184D_2A51u32.to_le_bytes());
        trunc_skip.extend_from_slice(&64u32.to_le_bytes());
        trunc_skip.extend_from_slice(b"short");
        if let Ok(mut stream) = open_decompressed_stream(io::Cursor::new(trunc_skip)) {
            let err = read_bounded(&mut stream, 64 * 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
            }
        }

        // Excessive skippable frame count (> MAX_ZSTD_SKIPPABLE_FRAMES)
        let mut too_many_skips = frame1.clone();
        let tiny_skip = zstd_skippable_frame(0, &[]);
        for _ in 0..=MAX_ZSTD_SKIPPABLE_FRAMES {
            too_many_skips.extend_from_slice(&tiny_skip);
        }
        if let Ok(mut stream) = open_decompressed_stream(io::Cursor::new(too_many_skips)) {
            let err = read_bounded(&mut stream, 64 * 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert!(e.to_string().contains("maximum skippable frame count"));
            }
        }

        // Trailing 2 garbage bytes after frame 1 must error (not silent EOF)
        let mut trailing_garbage = frame1;
        trailing_garbage.extend_from_slice(&[0xDE, 0xAD]);
        if let Ok(mut stream) = open_decompressed_stream(io::Cursor::new(trailing_garbage)) {
            assert!(read_bounded(&mut stream, 64 * 1024).is_err());
        }

        // Corrupt / truncated zstd header after magic
        let bad_zstd = vec![0x28, 0xB5, 0x2F, 0xFD];
        let bad_res = open_decompressed_stream(io::Cursor::new(bad_zstd));
        assert!(bad_res.is_err());
        if let Err(msg) = bad_res {
            assert!(msg.contains("invalid zstd stream header"));
        }
    }

    #[test]
    fn is_zstd_magic_matches_standard_and_all_rfc8878_skippable_frames() {
        assert!(is_zstd_magic([0x28, 0xB5, 0x2F, 0xFD]));
        for nibble in 0x0u8..=0xFu8 {
            let magic = (ZSTD_SKIPPABLE_MAGIC_MIN | u32::from(nibble)).to_le_bytes();
            assert!(is_zstd_magic(magic), "expected nibble {nibble:#x} to match");
        }
        let non_matches = [
            0x184D_2A4Fu32.to_le_bytes(),
            0x184D_2A60u32.to_le_bytes(),
            [0x50, 0x2B, 0x4D, 0x18],
            [0x50, 0x2A, 0x4E, 0x18],
            [0x50, 0x2A, 0x4D, 0x19],
        ];
        for magic in non_matches {
            assert!(!is_zstd_magic(magic), "expected {magic:02x?} not to match");
        }

        // Neighboring non-skippable magics remain plain streams and read back verbatim.
        for magic in [0x184D_2A4Fu32.to_le_bytes(), 0x184D_2A60u32.to_le_bytes()] {
            let mut plain = magic.to_vec();
            plain.extend_from_slice(b"-plain-payload");
            let stream_res = open_decompressed_stream(io::Cursor::new(plain.clone()));
            assert!(stream_res.is_ok());
            if let Ok(mut stream) = stream_res {
                assert!(matches!(stream.kind, DecompressedKind::Plain(_)));
                let got = read_bounded(&mut stream, 64 * 1024);
                assert!(got.is_ok());
                assert_eq!(got.ok(), Some(plain));
            }
        }
    }

    #[test]
    fn open_decompressed_stream_recognizes_leading_zstd_skippable_frames() {
        let tar = make_simple_tar(&[("chunked.txt", b'0', b"skippable-ok", "")]);
        let frame = ruzstd::encoding::compress_to_vec(
            &tar[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );

        let cases = [
            vec![zstd_skippable_frame(0x0, b"zstd:toc")],
            vec![zstd_skippable_frame(0xF, b"estargz")],
            vec![
                zstd_skippable_frame(0x0, b"first"),
                zstd_skippable_frame(0xF, b"second"),
            ],
        ];
        for prefixes in cases {
            let mut combined = Vec::new();
            for prefix in prefixes {
                combined.extend_from_slice(&prefix);
            }
            combined.extend_from_slice(&frame);
            let stream_res = open_decompressed_stream(io::Cursor::new(combined));
            assert!(stream_res.is_ok());
            if let Ok(stream) = stream_res {
                assert!(matches!(stream.kind, DecompressedKind::Zstd(_)));
                let mut reader = TarReader::new(stream);
                let entry = reader.next_entry().ok().flatten();
                assert_eq!(entry.as_ref().map(|e| e.path.as_str()), Some("chunked.txt"));
                assert_eq!(
                    reader.read_current_to_vec(64).ok().flatten().as_deref(),
                    Some(b"skippable-ok".as_slice())
                );
            }
        }

        // Skippable frame only followed by EOF -> valid empty Zstd stream.
        let only_skip = zstd_skippable_frame(0x0, b"empty-layer-meta");
        let empty_res = open_decompressed_stream(io::Cursor::new(only_skip));
        assert!(empty_res.is_ok());
        if let Ok(stream) = empty_res {
            assert!(matches!(stream.kind, DecompressedKind::Zstd(_)));
            let mut reader = TarReader::new(stream);
            assert_eq!(reader.next_entry().ok().flatten(), None);
        }

        // 4-byte truncated skippable magic -> invalid zstd stream header.
        let trunc_magic = ZSTD_SKIPPABLE_MAGIC_MIN.to_le_bytes().to_vec();
        let trunc_magic_res = open_decompressed_stream(io::Cursor::new(trunc_magic));
        assert!(trunc_magic_res.is_err());
        if let Err(msg) = trunc_magic_res {
            assert!(msg.contains("invalid zstd stream header"));
        }

        // Oversized leading skippable frame (> 16 MiB).
        let mut oversized = ZSTD_SKIPPABLE_MAGIC_MIN.to_le_bytes().to_vec();
        oversized.extend_from_slice(&(MAX_ZSTD_SKIPPABLE_FRAME_BYTES + 1).to_le_bytes());
        let oversized_res = open_decompressed_stream(io::Cursor::new(oversized));
        assert!(oversized_res.is_err());
        if let Err(msg) = oversized_res {
            assert!(msg.contains("16 MiB"));
        }

        // Truncated leading skippable payload.
        let mut trunc_payload = ZSTD_SKIPPABLE_MAGIC_MIN.to_le_bytes().to_vec();
        trunc_payload.extend_from_slice(&64u32.to_le_bytes());
        trunc_payload.extend_from_slice(b"short");
        let trunc_payload_res = open_decompressed_stream(io::Cursor::new(trunc_payload));
        assert!(trunc_payload_res.is_err());
        if let Err(msg) = trunc_payload_res {
            assert!(msg.contains("truncated zstd skippable frame payload"));
        }

        // Excessive leading skippable frames (> MAX_ZSTD_SKIPPABLE_FRAMES).
        let tiny_skip = zstd_skippable_frame(0x0, &[]);
        let mut too_many = Vec::with_capacity(tiny_skip.len() * (MAX_ZSTD_SKIPPABLE_FRAMES + 1));
        for _ in 0..=MAX_ZSTD_SKIPPABLE_FRAMES {
            too_many.extend_from_slice(&tiny_skip);
        }
        let too_many_res = open_decompressed_stream(io::Cursor::new(too_many));
        assert!(too_many_res.is_err());
        if let Err(msg) = too_many_res {
            assert!(msg.contains("maximum skippable frame count"));
        }
    }

    #[test]
    fn decompressed_stream_enforces_ratio_ceiling_after_4mib_floor() {
        // 2 MiB of zeros (> 1 MiB, below 4 MiB floor) -> allowed despite >1000:1 ratio
        let under_floor = vec![0u8; 2 * 1024 * 1024];
        let under_gz = gzip_bytes(&under_floor);
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(under_gz)) {
            let out = read_bounded(&mut s, 2 * 1024 * 1024 + 1024);
            assert!(out.is_ok());
            assert_eq!(out.ok().map(|b| b.len()), Some(under_floor.len()));
        }

        // 5 MiB of zeros (> 4 MiB floor and > 100:1 ratio) -> rejected for both gzip and zstd
        let bomb_raw = vec![0u8; 5 * 1024 * 1024];
        let bomb_gz = gzip_bytes(&bomb_raw);
        assert!(bomb_gz.len() < 40_000);
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(bomb_gz)) {
            let err = read_bounded(&mut s, 5 * 1024 * 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert!(e.to_string().contains("decompression ratio exceeded 100:1"));
            }
        }

        let bomb_zst = ruzstd::encoding::compress_to_vec(
            &bomb_raw[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert!(bomb_zst.len() < 40_000);
        if let Ok(mut s) = open_decompressed_stream(io::Cursor::new(bomb_zst)) {
            let err = read_bounded(&mut s, 5 * 1024 * 1024);
            assert!(err.is_err());
            if let Err(e) = err {
                assert!(e.to_string().contains("decompression ratio exceeded 100:1"));
            }
        }
    }

    #[test]
    fn tar_reader_shared_budget_and_entry_limit_enforce_caps() {
        // Direct StreamBudget::charge(0) boundary checks (used <= limit vs used > limit)
        let zero_check = StreamBudget::new(10);
        assert!(zero_check.charge(0).is_ok());
        assert!(zero_check.charge(10).is_ok());
        assert!(zero_check.charge(0).is_ok());
        assert!(zero_check.charge(1).is_err());
        assert!(zero_check.charge(0).is_err());

        let tar_a = make_simple_tar(&[("a.txt", b'0', &[b'a'; 600], "")]);
        let tar_b = make_simple_tar(&[("b.txt", b'0', &[b'b'; 600], "")]);
        let budget = StreamBudget::new(1_600);
        let mut reader_a = TarReader::with_budget(io::Cursor::new(tar_a), budget.clone());
        assert!(reader_a.next_entry().is_ok());
        assert!(reader_a.read_current_to_vec(1024).is_ok());
        let used_after_a = reader_a.budget().used();
        assert!(used_after_a > 0);

        let mut reader_b = TarReader::with_budget(io::Cursor::new(tar_b), budget);
        let res_b = reader_b.next_entry();
        assert!(res_b.is_err());
        if let Err(msg) = res_b {
            assert!(msg.contains("byte safety limit"));
        }

        // TarPayloadReader boundary behaviors
        let payload_tar = make_simple_tar(&[("p.bin", b'0', b"payload-data", "")]);
        let mut pr = TarReader::with_budget(io::Cursor::new(payload_tar), StreamBudget::new(520));
        assert!(pr.next_entry().is_ok());
        let read_res = pr.with_entry_reader(|r| {
            let mut empty = [];
            assert_eq!(r.read(&mut empty).ok(), Some(0));
            let mut four = [0u8; 4];
            assert_eq!(r.read(&mut four).ok(), Some(4));
            assert_eq!(&four, b"payl");
            // Next read pushes budget 512 + 4 + 8 = 524 > 520 -> error
            let mut rest = [0u8; 8];
            let err = r.read(&mut rest);
            assert!(err.is_err());
            Ok(())
        });
        assert!(read_res.is_ok());

        // TarReader::with_limits entry cap
        let two_entries = make_simple_tar(&[("1.txt", b'0', b"1", ""), ("2.txt", b'0', b"2", "")]);
        let mut capped = TarReader::with_limits(
            io::Cursor::new(two_entries),
            StreamBudget::default_limit(),
            1,
        );
        assert!(matches!(capped.next_entry(), Ok(Some(_))));
        let second = capped.next_entry();
        assert!(second.is_err());
        if let Err(msg) = second {
            assert!(msg.contains("exceeded 1 entry limit"));
        }

        // drain_pending hitting EOF mid-drain sets eof cleanly
        let mut trunc_payload = make_tar_header("trunc.txt", b'0', 2_048, "", true, "").to_vec();
        trunc_payload.extend_from_slice(b"only-ten!!");
        let mut tr = TarReader::new(io::Cursor::new(trunc_payload));
        assert!(matches!(tr.next_entry(), Ok(Some(_))));
        assert_eq!(tr.next_entry().ok(), Some(None));
    }

    #[test]
    fn tar_reader_parses_ustar_prefix_oldgnu_base256_and_checksum_variants() {
        let mut archive = Vec::new();
        // USTAR with prefix + name
        let h1 = make_tar_header("file.txt", b'0', 0, "", true, "dir/sub");
        append_tar_entry(&mut archive, &h1, b"");
        // USTAR with prefix and empty name
        let h2 = make_tar_header("", b'5', 0, "", true, "only-prefix");
        append_tar_entry(&mut archive, &h2, b"");
        // GNU oldgnu (`ustar  \0`) with octal atime in bytes 345..500 -> must NOT prepend to path
        let mut h3 = make_tar_header("oldgnu.txt", b'0', 3, "", false, "");
        if let Some(atime) = h3.get_mut(345..357) {
            write_octal(atime, 0o1_234_567);
        }
        finalize_tar_checksum(&mut h3, false);
        append_tar_entry(&mut archive, &h3, b"abc");
        // Base-256 positive size (0x80 followed by big-endian 5)
        let mut h4 = make_tar_header("base256.bin", b'0', 0, "", true, "");
        if let Some(sz) = h4.get_mut(124..136) {
            sz.fill(0);
            if let Some(first) = sz.get_mut(0) {
                *first = 0x80;
            }
            if let Some(last) = sz.get_mut(11) {
                *last = 5;
            }
        }
        finalize_tar_checksum(&mut h4, false);
        append_tar_entry(&mut archive, &h4, b"hello");
        // Signed checksum with high-bit bytes in filename
        let mut h5 = make_tar_header("signed", b'0', 0, "", true, "");
        if let Some(b) = h5.get_mut(6) {
            *b = 0xFF;
        }
        finalize_tar_checksum(&mut h5, true);
        append_tar_entry(&mut archive, &h5, b"");
        archive.resize(archive.len() + 1024, 0);

        let mut reader = TarReader::new(io::Cursor::new(archive));
        assert_eq!(
            reader.next_entry().ok().flatten().map(|m| m.path),
            Some("dir/sub/file.txt".to_string())
        );
        assert_eq!(
            reader.next_entry().ok().flatten().map(|m| m.path),
            Some("only-prefix".to_string())
        );
        assert_eq!(
            reader.next_entry().ok().flatten().map(|m| m.path),
            Some("oldgnu.txt".to_string())
        );
        assert_eq!(reader.next_entry().ok().flatten().map(|m| m.size), Some(5));
        assert_eq!(
            reader.read_current_to_vec(16).ok().flatten().as_deref(),
            Some(b"hello".as_slice())
        );
        assert!(matches!(reader.next_entry(), Ok(Some(_))));
        assert_eq!(reader.next_entry().ok(), Some(None));
    }

    #[test]
    fn tar_reader_rejects_invalid_base256_octal_checksum_and_truncated_headers() {
        // Negative base-256 size (`0xC0`) rejected
        let mut neg_b256 = make_tar_header("neg", b'0', 0, "", true, "");
        if let Some(first) = neg_b256.get_mut(124) {
            *first = 0xC0;
        }
        finalize_tar_checksum(&mut neg_b256, false);
        assert!(
            TarReader::new(io::Cursor::new(neg_b256.to_vec()))
                .next_entry()
                .is_err()
        );

        // Overflowing base-256 size rejected
        let mut ov_b256 = make_tar_header("ov", b'0', 0, "", true, "");
        if let Some(sz) = ov_b256.get_mut(124..136) {
            sz.fill(0xFF);
            if let Some(first) = sz.get_mut(0) {
                *first = 0x8F;
            }
        }
        finalize_tar_checksum(&mut ov_b256, false);
        assert!(
            TarReader::new(io::Cursor::new(ov_b256.to_vec()))
                .next_entry()
                .is_err()
        );

        // Invalid octal size rejected
        let mut bad_octal = make_tar_header("badsize", b'0', 0, "", true, "");
        if let Some(sz) = bad_octal.get_mut(124..136) {
            sz.copy_from_slice(b"99999999999\0");
        }
        finalize_tar_checksum(&mut bad_octal, false);
        assert!(
            TarReader::new(io::Cursor::new(bad_octal.to_vec()))
                .next_entry()
                .is_err()
        );

        // Bad checksum & invalid octal checksum
        let mut bad_ck = make_tar_header("badck", b'0', 0, "", true, "");
        if let Some(b) = bad_ck.get_mut(0) {
            *b = b'Z';
        }
        assert!(!is_tar_header_block(&bad_ck));
        assert!(
            TarReader::new(io::Cursor::new(bad_ck.to_vec()))
                .next_entry()
                .is_err()
        );

        let mut invalid_ck = make_tar_header("invck", b'0', 0, "", true, "");
        if let Some(ck) = invalid_ck.get_mut(148..156) {
            ck.copy_from_slice(b"999999\0 ");
        }
        assert!(
            TarReader::new(io::Cursor::new(invalid_ck.to_vec()))
                .next_entry()
                .is_err()
        );

        // Truncated < 512 zero block -> Ok(None); non-zero < 512 -> Err
        assert_eq!(
            TarReader::new(io::Cursor::new(vec![0u8; 100]))
                .next_entry()
                .ok(),
            Some(None)
        );
        assert!(
            TarReader::new(io::Cursor::new(vec![1u8; 100]))
                .next_entry()
                .is_err()
        );

        // is_tar_header_block checks
        assert!(!is_tar_header_block(&[0u8; 512]));
        let mut nul_name = make_tar_header("x", b'0', 0, "", true, "");
        if let Some(first) = nul_name.get_mut(0) {
            *first = 0;
        }
        finalize_tar_checksum(&mut nul_name, false);
        assert!(!is_tar_header_block(&nul_name));
        let valid_hdr = make_tar_header("valid.txt", b'0', 0, "", true, "");
        assert!(is_tar_header_block(&valid_hdr));
    }

    fn pax_rec(key: &str, val: &str) -> Vec<u8> {
        let body = format!("{key}={val}\n");
        let mut total = body.len() + 2;
        loop {
            let line = format!("{total} {body}");
            if line.len() == total {
                return line.into_bytes();
            }
            total = line.len();
        }
    }

    #[test]
    fn tar_reader_handles_gnu_long_and_pax_headers_and_skips_oversized_metadata() {
        let long_path = "a/".repeat(70) + "deep_file.txt";
        let long_link = "b/".repeat(70) + "deep_target.txt";
        let mut pax_x_rec = Vec::new();
        pax_x_rec.extend_from_slice(&pax_rec("path", "pax/override.txt"));
        pax_x_rec.extend_from_slice(&pax_rec("linkpath", "pax/link.txt"));
        pax_x_rec.extend_from_slice(&pax_rec("size", "4"));
        let pax_cap_x_rec = pax_rec("path", "pax/upper_x.txt");
        let mut global_pax_rec = Vec::new();
        global_pax_rec.extend_from_slice(&pax_rec("path", "global/def.txt"));
        global_pax_rec.extend_from_slice(&pax_rec("linkpath", "global/lnk.txt"));
        global_pax_rec.extend_from_slice(&pax_rec("size", "2"));

        let mut archive = Vec::new();
        // 1. GNU L + K
        let hdr_l = make_tar_header("././@LongLink", b'L', long_path.len() as u64, "", false, "");
        append_tar_entry(&mut archive, &hdr_l, long_path.as_bytes());
        let hdr_k = make_tar_header("././@LongLink", b'K', long_link.len() as u64, "", false, "");
        append_tar_entry(&mut archive, &hdr_k, long_link.as_bytes());
        let hdr_f1 = make_tar_header("truncated_name", b'2', 0, "truncated_link", true, "");
        append_tar_entry(&mut archive, &hdr_f1, b"");

        // 2. Oversized L and oversized K (> MAX_LONGNAME_BYTES) -> following entries skipped cleanly
        let huge_name = vec![b'x'; MAX_LONGNAME_BYTES + 10];
        let hdr_big_l =
            make_tar_header("././@LongLink", b'L', huge_name.len() as u64, "", false, "");
        append_tar_entry(&mut archive, &hdr_big_l, &huge_name);
        let hdr_skipped1 = make_tar_header("should_skip_1.txt", b'0', 3, "", true, "");
        append_tar_entry(&mut archive, &hdr_skipped1, b"no1");

        let huge_link = vec![b'y'; MAX_LONGNAME_BYTES + 10];
        let hdr_big_k =
            make_tar_header("././@LongLink", b'K', huge_link.len() as u64, "", false, "");
        append_tar_entry(&mut archive, &hdr_big_k, &huge_link);
        let hdr_skipped_k = make_tar_header("should_skip_k.txt", b'2', 0, "short_link", true, "");
        append_tar_entry(&mut archive, &hdr_skipped_k, b"");

        // 3. Oversized x (> MAX_PAX_BYTES) -> following entry must be skipped cleanly
        let huge_pax = vec![b'a'; MAX_PAX_BYTES + 16];
        let hdr_big_x = make_tar_header("PaxHeader", b'x', huge_pax.len() as u64, "", true, "");
        append_tar_entry(&mut archive, &hdr_big_x, &huge_pax);
        let hdr_skipped2 = make_tar_header("should_skip_2.txt", b'0', 3, "", true, "");
        append_tar_entry(&mut archive, &hdr_skipped2, b"no2");

        // 4. Global PAX 'g' + entry inheriting 'g' + entry overriding with 'x' + entry inheriting 'g' again + 'X'
        let hdr_g = make_tar_header("GlobalPax", b'g', global_pax_rec.len() as u64, "", true, "");
        append_tar_entry(&mut archive, &hdr_g, &global_pax_rec);
        let hdr_g_child1 = make_tar_header("ignored1", b'0', 0, "", true, "");
        append_tar_entry(&mut archive, &hdr_g_child1, b"g1");
        let hdr_x = make_tar_header("PaxHeader", b'x', pax_x_rec.len() as u64, "", true, "");
        append_tar_entry(&mut archive, &hdr_x, &pax_x_rec);
        let hdr_x_child = make_tar_header("ignored2", b'0', 0, "", true, "");
        append_tar_entry(&mut archive, &hdr_x_child, b"x123");
        let hdr_g_child2 = make_tar_header("ignored3", b'0', 0, "", true, "");
        append_tar_entry(&mut archive, &hdr_g_child2, b"g2");
        let hdr_cap_x = make_tar_header("PaxX", b'X', pax_cap_x_rec.len() as u64, "", true, "");
        append_tar_entry(&mut archive, &hdr_cap_x, &pax_cap_x_rec);
        let hdr_cap_x_child = make_tar_header("ignored4", b'0', 0, "", true, "");
        append_tar_entry(&mut archive, &hdr_cap_x_child, b"g3");
        archive.resize(archive.len() + 1024, 0);

        let mut reader = TarReader::new(io::Cursor::new(archive));
        let m1 = reader.next_entry().ok().flatten();
        assert_eq!(
            m1.as_ref().map(|m| m.path.as_str()),
            Some(long_path.as_str())
        );
        assert_eq!(
            m1.as_ref().map(|m| m.linkname.as_str()),
            Some(long_link.as_str())
        );

        // Skipped entries never appear; next entry is g_child1
        let m2 = reader.next_entry().ok().flatten();
        assert_eq!(m2.as_ref().map(|m| m.path.as_str()), Some("global/def.txt"));
        assert_eq!(
            m2.as_ref().map(|m| m.linkname.as_str()),
            Some("global/lnk.txt")
        );
        assert_eq!(m2.as_ref().map(|m| m.size), Some(2));
        assert_eq!(
            reader.read_current_to_vec(16).ok().flatten().as_deref(),
            Some(b"g1".as_slice())
        );

        let m3 = reader.next_entry().ok().flatten();
        assert_eq!(
            m3.as_ref().map(|m| m.path.as_str()),
            Some("pax/override.txt")
        );
        assert_eq!(
            m3.as_ref().map(|m| m.linkname.as_str()),
            Some("pax/link.txt")
        );
        assert_eq!(m3.as_ref().map(|m| m.size), Some(4));
        assert_eq!(
            reader.read_current_to_vec(16).ok().flatten().as_deref(),
            Some(b"x123".as_slice())
        );

        // g still active without x clobbering it
        let m4 = reader.next_entry().ok().flatten();
        assert_eq!(m4.as_ref().map(|m| m.path.as_str()), Some("global/def.txt"));
        assert_eq!(m4.as_ref().map(|m| m.size), Some(2));

        let m5 = reader.next_entry().ok().flatten();
        assert_eq!(
            m5.as_ref().map(|m| m.path.as_str()),
            Some("pax/upper_x.txt")
        );
        assert_eq!(reader.next_entry().ok(), Some(None));
    }

    #[test]
    fn tar_reader_rejects_oversized_global_pax_and_malformed_pax_records() {
        // Oversized global PAX 'g' returns Err
        let mut big_g_archive = Vec::new();
        let big_g = vec![b'z'; MAX_PAX_BYTES + 1];
        let hdr_big_g = make_tar_header("GlobalPax", b'g', big_g.len() as u64, "", true, "");
        append_tar_entry(&mut big_g_archive, &hdr_big_g, &big_g);
        let big_g_res = TarReader::new(io::Cursor::new(big_g_archive)).next_entry();
        assert!(big_g_res.is_err());

        // Cumulative global PAX 'g' > MAX_PAX_BYTES returns Err
        let half_g = vec![b' '; MAX_PAX_BYTES / 2 + 10];
        let mut cum_g_archive = Vec::new();
        let h_g1 = make_tar_header("G1", b'g', half_g.len() as u64, "", true, "");
        append_tar_entry(&mut cum_g_archive, &h_g1, &half_g);
        let h_g2 = make_tar_header("G2", b'g', half_g.len() as u64, "", true, "");
        append_tar_entry(&mut cum_g_archive, &h_g2, &half_g);
        assert!(
            TarReader::new(io::Cursor::new(cum_g_archive))
                .next_entry()
                .is_err()
        );

        // parse_pax_records edge cases
        let mut parsed = BTreeMap::new();
        parse_pax_records(b"", &mut parsed);
        parse_pax_records(b"no_space", &mut parsed);
        parse_pax_records(b"abc key=val\n", &mut parsed);
        parse_pax_records(b"0 key=val\n", &mut parsed);
        parse_pax_records(b"999 key=val\n", &mut parsed);
        parse_pax_records(b"9 noeq\n", &mut parsed);
        assert!(parsed.is_empty());
    }

    #[test]
    fn read_current_to_vec_rejects_oversize_and_reads_incrementally_without_upfront_alloc() {
        // Claims 16 MiB payload with only 10 bytes before EOF -> clean Err without 16 MiB alloc
        let mut archive =
            make_tar_header("huge_trunc.bin", b'0', 16 * 1024 * 1024, "", true, "").to_vec();
        archive.extend_from_slice(b"0123456789");
        let mut reader = TarReader::new(io::Cursor::new(archive));
        assert!(matches!(reader.next_entry(), Ok(Some(_))));
        let res = reader.read_current_to_vec(32 * 1024 * 1024);
        assert!(res.is_err());
        if let Err(msg) = res {
            assert!(msg.contains("unexpected EOF inside tar entry payload"));
        }

        // Entry exceeding max_bytes -> returns Ok(None) and next_entry() drains cleanly
        let over_tar = make_simple_tar(&[
            ("big.txt", b'0', &[b'A'; 1_024], ""),
            ("next.txt", b'0', b"ok", ""),
        ]);
        let mut r2 = TarReader::new(io::Cursor::new(over_tar));
        assert!(matches!(r2.next_entry(), Ok(Some(_))));
        assert_eq!(r2.read_current_to_vec(512).ok(), Some(None));
        let next = r2.next_entry().ok().flatten();
        assert_eq!(next.as_ref().map(|m| m.path.as_str()), Some("next.txt"));
        assert_eq!(
            r2.read_current_to_vec(64).ok().flatten().as_deref(),
            Some(b"ok".as_slice())
        );
    }

    #[test]
    fn probe_uncompressed_tar_and_seekable_outer_reader_handle_edges() {
        assert_eq!(DRAIN_BUF_BYTES, 64 * 1024);
        let tar_bytes = make_simple_tar(&[
            ("a.bin", b'0', &[b'X'; 700], ""),
            ("meta.json", b'0', b"{\"ok\":true}", ""),
        ]);
        let tmp = tempfile::NamedTempFile::new();
        assert!(tmp.is_ok());
        let Ok(mut tf) = tmp else {
            return;
        };
        assert!(tf.write_all(&tar_bytes).is_ok());
        assert!(tf.seek(SeekFrom::Start(0)).is_ok());
        assert_eq!(probe_uncompressed_tar(tf.as_file_mut()).ok(), Some(true));

        let file_len = u64::try_from(tar_bytes.len()).unwrap_or(0);
        let mut sr = TarReader::with_budget(tf.as_file_mut(), StreamBudget::default_limit());
        let first = sr.next_entry().ok().flatten();
        assert_eq!(first.as_ref().map(|e| e.path.as_str()), Some("a.bin"));
        if first.is_some() {
            assert_eq!(sr.current_payload_offset().ok(), Some(512));
            let mut pfx = [0u8; 4];
            assert_eq!(sr.peek_current_prefix(&mut pfx).ok(), Some(4));
            assert_eq!(&pfx, b"XXXX");
            assert!(sr.skip_current_by_seek(file_len).is_ok());
        }
        let second = sr.next_entry().ok().flatten();
        assert_eq!(second.as_ref().map(|e| e.path.as_str()), Some("meta.json"));
        if second.is_some() {
            assert_eq!(sr.read_current_to_vec(4).ok(), Some(None));
            let body = sr.read_current_to_vec(64);
            assert_eq!(
                body.ok().flatten().as_deref(),
                Some(b"{\"ok\":true}".as_slice())
            );
        }
        assert!(matches!(sr.next_entry(), Ok(None)));

        // Gzip & Zstd magics detected as compressed; partial 0x1F header stays plain.
        let gz_tmp = tempfile::NamedTempFile::new();
        assert!(gz_tmp.is_ok());
        if let Ok(mut gf) = gz_tmp {
            assert!(gf.write_all(&[0x1F, 0x8B, 0x08, 0x00]).is_ok());
            assert!(gf.seek(SeekFrom::Start(0)).is_ok());
            assert_eq!(probe_uncompressed_tar(gf.as_file_mut()).ok(), Some(false));
        }
        let partial_tmp = tempfile::NamedTempFile::new();
        assert!(partial_tmp.is_ok());
        if let Ok(mut pf) = partial_tmp {
            assert!(pf.write_all(&[0x1F, 0x00, 0x00, 0x00]).is_ok());
            assert!(pf.seek(SeekFrom::Start(0)).is_ok());
            assert_eq!(probe_uncompressed_tar(pf.as_file_mut()).ok(), Some(true));
        }
        let zst_tmp = tempfile::NamedTempFile::new();
        assert!(zst_tmp.is_ok());
        if let Ok(mut zf) = zst_tmp {
            assert!(
                zf.write_all(&ZSTD_SKIPPABLE_MAGIC_MIN.to_le_bytes())
                    .is_ok()
            );
            assert!(zf.seek(SeekFrom::Start(0)).is_ok());
            assert_eq!(probe_uncompressed_tar(zf.as_file_mut()).ok(), Some(false));
        }

        // Truncated payload returns Err on skip_current_by_seek.
        let mut trunc = make_tar_header("t.bin", b'0', 1024, "", true, "").to_vec();
        trunc.extend_from_slice(b"short");
        let t_tmp = tempfile::NamedTempFile::new();
        assert!(t_tmp.is_ok());
        if let Ok(mut trf) = t_tmp {
            assert!(trf.write_all(&trunc).is_ok());
            assert!(trf.seek(SeekFrom::Start(0)).is_ok());
            let tlen = u64::try_from(trunc.len()).unwrap_or(0);
            let mut tr = TarReader::with_budget(trf.as_file_mut(), StreamBudget::default_limit());
            assert!(matches!(tr.next_entry(), Ok(Some(_))));
            assert!(tr.skip_current_by_seek(tlen).is_err());
        }

        // Unpadded valid entry at exact EOF sets eof cleanly without error.
        let mut unpadded = make_tar_header("u.bin", b'0', 5, "", true, "").to_vec();
        unpadded.extend_from_slice(b"hello");
        let u_tmp = tempfile::NamedTempFile::new();
        assert!(u_tmp.is_ok());
        if let Ok(mut uf) = u_tmp {
            assert!(uf.write_all(&unpadded).is_ok());
            assert!(uf.seek(SeekFrom::Start(0)).is_ok());
            let ulen = u64::try_from(unpadded.len()).unwrap_or(0);
            let mut ur = TarReader::with_budget(uf.as_file_mut(), StreamBudget::default_limit());
            assert!(matches!(ur.next_entry(), Ok(Some(_))));
            assert!(ur.skip_current_by_seek(ulen).is_ok());
            assert!(matches!(ur.next_entry(), Ok(None)));
        }
    }
}
