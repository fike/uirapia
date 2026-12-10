// SPDX-License-Identifier: Apache-2.0

//! Bounded-memory, zero-`unsafe` streaming `tar` + `gzip` (`flate2`) + `zstd` (`ruzstd`) reader.

use std::collections::BTreeMap;
use std::io::{self, Read};

use flate2::read::MultiGzDecoder;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};

/// Maximum Zstandard decompression window size allowed (defends against window-allocation bombs).
pub(crate) const MAX_ZSTD_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum number of `tar` entries accepted in a single archive or layer.
pub(crate) const MAX_TAR_ENTRIES: usize = 100_000;
/// Maximum total decompressed byte stream budget across all entries (`8 GiB`).
pub(crate) const MAX_TOTAL_STREAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

const MAX_LONGNAME_BYTES: usize = 4_096;
const MAX_PAX_BYTES: usize = 64 * 1024;
const DISCARD_BUF_BYTES: usize = 8_192;

pub(crate) struct PeekPrefixReader<R> {
    prefix: [u8; 4],
    len: usize,
    pos: usize,
    inner: R,
}

impl<R: Read> PeekPrefixReader<R> {
    fn from_reader(mut inner: R) -> Result<(Self, [u8; 4], usize), String> {
        let mut prefix = [0u8; 4];
        let len = read_up_to(&mut inner, &mut prefix)
            .map_err(|err| format!("failed probing archive compression header: {err}"))?;
        let reader = Self {
            prefix,
            len,
            pos: 0,
            inner,
        };
        Ok((reader, prefix, len))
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
        self.inner.read(buf)
    }
}

pub(crate) enum DecompressedStream<R: Read> {
    Plain(PeekPrefixReader<R>),
    Gzip(Box<MultiGzDecoder<PeekPrefixReader<R>>>),
    Zstd(Box<StreamingDecoder<PeekPrefixReader<R>, FrameDecoder>>),
}

impl<R: Read> Read for DecompressedStream<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
            Self::Zstd(r) => r.read(buf),
        }
    }
}

pub(crate) fn open_decompressed_stream<R: Read>(
    reader: R,
) -> Result<DecompressedStream<R>, String> {
    let (peek, magic, len) = PeekPrefixReader::from_reader(reader)?;
    if len >= 2 && magic[0] == 0x1F && magic[1] == 0x8B {
        return Ok(DecompressedStream::Gzip(Box::new(MultiGzDecoder::new(
            peek,
        ))));
    }
    if len == 4 && magic == [0x28, 0xB5, 0x2F, 0xFD] {
        let dec = StreamingDecoder::new_with_max_window_size(peek, MAX_ZSTD_WINDOW_BYTES)
            .map_err(|err| format!("invalid zstd stream header: {err}"))?;
        return Ok(DecompressedStream::Zstd(Box::new(dec)));
    }
    Ok(DecompressedStream::Plain(peek))
}

#[derive(Debug, Clone)]
pub(crate) struct TarEntryMeta {
    pub(crate) path: String,
    pub(crate) linkname: String,
    pub(crate) typeflag: u8,
    pub(crate) size: u64,
}

pub(crate) struct TarPayloadReader<'a, R: Read> {
    inner: &'a mut R,
    remaining: &'a mut u64,
    total_budget_used: &'a mut u64,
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
        *self.total_budget_used = self.total_budget_used.saturating_add(n_u64);
        if *self.total_budget_used > MAX_TOTAL_STREAM_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive decompressed stream exceeded 8 GiB safety limit",
            ));
        }
        Ok(n)
    }
}

pub(crate) struct TarReader<R: Read> {
    reader: R,
    total_bytes: u64,
    entries_seen: usize,
    pending_remaining: u64,
    pending_pad: u64,
    eof: bool,
}

impl<R: Read> TarReader<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            total_bytes: 0,
            entries_seen: 0,
            pending_remaining: 0,
            pending_pad: 0,
            eof: false,
        }
    }

    fn charge_bytes(&mut self, n: u64) -> Result<(), String> {
        self.total_bytes = self.total_bytes.saturating_add(n);
        if self.total_bytes > MAX_TOTAL_STREAM_BYTES {
            return Err("archive stream exceeded 8 GiB safety limit".to_string());
        }
        Ok(())
    }

    fn drain_pending(&mut self) -> Result<(), String> {
        let mut to_skip = self.pending_remaining.saturating_add(self.pending_pad);
        self.pending_remaining = 0;
        self.pending_pad = 0;
        let mut discard = [0u8; DISCARD_BUF_BYTES];
        while to_skip > 0 {
            let chunk_len = usize::try_from(to_skip)
                .unwrap_or(DISCARD_BUF_BYTES)
                .min(DISCARD_BUF_BYTES);
            let Some(dst) = discard.get_mut(..chunk_len) else {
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

    pub(crate) fn next_entry(&mut self) -> Result<Option<TarEntryMeta>, String> {
        self.drain_pending()?;
        if self.eof {
            return Ok(None);
        }

        let mut next_long_path: Option<String> = None;
        let mut next_long_link: Option<String> = None;
        let mut pax_overrides: BTreeMap<String, String> = BTreeMap::new();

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
            if self.entries_seen > MAX_TAR_ENTRIES {
                return Err(format!(
                    "tar archive exceeded {MAX_TAR_ENTRIES} entry limit"
                ));
            }

            validate_tar_checksum(&hdr)?;

            let typeflag = hdr.get(156).copied().unwrap_or(0);
            let mut size = parse_tar_size(hdr.get(124..136).unwrap_or(&[]))?;
            let pad = (512 - (size % 512)) % 512;

            if matches!(typeflag, b'L' | b'K' | b'x' | b'X' | b'g') {
                let cap = if matches!(typeflag, b'L' | b'K') {
                    MAX_LONGNAME_BYTES
                } else {
                    MAX_PAX_BYTES
                };
                self.pending_remaining = size;
                self.pending_pad = pad;
                let data = self.read_current_to_vec(cap)?;
                self.drain_pending()?;

                if let Some(bytes) = data {
                    if typeflag == b'L' {
                        let txt = String::from_utf8_lossy(&bytes);
                        next_long_path = Some(txt.trim_end_matches('\0').to_string());
                    } else if typeflag == b'K' {
                        let txt = String::from_utf8_lossy(&bytes);
                        next_long_link = Some(txt.trim_end_matches('\0').to_string());
                    } else if matches!(typeflag, b'x' | b'X') {
                        parse_pax_records(&bytes, &mut pax_overrides);
                    }
                }
                continue;
            }

            if let Some(pax_size) = pax_overrides
                .get("size")
                .and_then(|s| s.parse::<u64>().ok())
            {
                size = pax_size;
            }
            let effective_pad = (512 - (size % 512)) % 512;
            self.pending_remaining = size;
            self.pending_pad = effective_pad;

            let path = pax_overrides
                .remove("path")
                .or_else(|| next_long_path.take())
                .unwrap_or_else(|| parse_ustar_path(&hdr));
            let linkname = pax_overrides
                .remove("linkpath")
                .or_else(|| next_long_link.take())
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
        let target_len = usize::try_from(self.pending_remaining).unwrap_or(0);
        let mut out = vec![0u8; target_len];
        let mut offset = 0usize;
        while offset < target_len {
            let Some(dst) = out.get_mut(offset..) else {
                break;
            };
            let n = self
                .reader
                .read(dst)
                .map_err(|err| format!("failed reading tar payload: {err}"))?;
            if n == 0 {
                return Err("unexpected EOF inside tar entry payload".to_string());
            }
            offset += n;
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
            total_budget_used: &mut self.total_bytes,
        };
        func(&mut reader)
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

    #[test]
    fn fuzz_tar_stream_handles_empty_and_corrupt_inputs() {
        assert_eq!(fuzz_tar_stream_bytes(&[]), Ok(0));
        let corrupt = vec![0x1F, 0x8B, 0x08, 0xFF, 0x00, 0x01, 0x02];
        let _ = fuzz_tar_stream_bytes(&corrupt);
    }
}
