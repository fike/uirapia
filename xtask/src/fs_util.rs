// SPDX-License-Identifier: Apache-2.0

//! Shared filesystem and pure-Rust FIPS 180-4 `SHA-256` helpers for `xtask` (`#450`).
//! Keeps `xtask` strictly zero-dependency (`std`-only) without shelling out to `sha256sum`/`shasum`.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

pub(crate) fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed reading {}: {err}", path.display()))
}

pub(crate) fn collect_files_with_ext(
    dir: &Path,
    target_ext: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        if path.is_dir() {
            collect_files_with_ext(&path, target_ext, out)?;
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(target_ext))
        {
            out.push(path);
        }
    }
    Ok(())
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const fn new() -> Self {
        Self {
            h: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress_block(hash: &mut [u32; 8], block: &[u8; 64]) {
        let mut schedule = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            let word = u32::from_be_bytes([
                block.get(off).copied().unwrap_or(0),
                block.get(off + 1).copied().unwrap_or(0),
                block.get(off + 2).copied().unwrap_or(0),
                block.get(off + 3).copied().unwrap_or(0),
            ]);
            if let Some(slot) = schedule.get_mut(i) {
                *slot = word;
            }
        }
        for i in 16..64 {
            let w15 = schedule.get(i - 15).copied().unwrap_or(0);
            let w2 = schedule.get(i - 2).copied().unwrap_or(0);
            let sig0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let sig1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let val = schedule
                .get(i - 16)
                .copied()
                .unwrap_or(0)
                .wrapping_add(sig0)
                .wrapping_add(schedule.get(i - 7).copied().unwrap_or(0))
                .wrapping_add(sig1);
            if let Some(slot) = schedule.get_mut(i) {
                *slot = val;
            }
        }

        let [
            mut va,
            mut vb,
            mut vc,
            mut vd,
            mut ve,
            mut vf,
            mut vg,
            mut vh,
        ] = *hash;
        for (i, &round_k) in SHA256_K.iter().enumerate() {
            let sum1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
            let ch = (ve & vf) ^ ((!ve) & vg);
            let temp1 = vh
                .wrapping_add(sum1)
                .wrapping_add(ch)
                .wrapping_add(round_k)
                .wrapping_add(schedule.get(i).copied().unwrap_or(0));
            let sum0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
            let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
            let temp2 = sum0.wrapping_add(maj);

            vh = vg;
            vg = vf;
            vf = ve;
            ve = vd.wrapping_add(temp1);
            vd = vc;
            vc = vb;
            vb = va;
            va = temp1.wrapping_add(temp2);
        }

        hash[0] = hash[0].wrapping_add(va);
        hash[1] = hash[1].wrapping_add(vb);
        hash[2] = hash[2].wrapping_add(vc);
        hash[3] = hash[3].wrapping_add(vd);
        hash[4] = hash[4].wrapping_add(ve);
        hash[5] = hash[5].wrapping_add(vf);
        hash[6] = hash[6].wrapping_add(vg);
        hash[7] = hash[7].wrapping_add(vh);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = input.len().min(need);
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                input.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            input = input.get(take..).unwrap_or(&[]);
            if self.buf_len == 64 {
                Self::compress_block(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }

        while let Some(chunk) = input.get(..64) {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            Self::compress_block(&mut self.h, &block);
            input = input.get(64..).unwrap_or(&[]);
        }

        if !input.is_empty() {
            if let Some(dst) = self.buf.get_mut(..input.len()) {
                dst.copy_from_slice(input);
            }
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        if let Some(slot) = self.buf.get_mut(self.buf_len) {
            *slot = 0x80;
        }
        self.buf_len += 1;

        if self.buf_len > 56 {
            if let Some(rest) = self.buf.get_mut(self.buf_len..64) {
                rest.fill(0);
            }
            Self::compress_block(&mut self.h, &self.buf);
            self.buf.fill(0);
        } else if let Some(rest) = self.buf.get_mut(self.buf_len..56) {
            rest.fill(0);
        }

        if let Some(len_dst) = self.buf.get_mut(56..64) {
            len_dst.copy_from_slice(&bit_len.to_be_bytes());
        }
        Self::compress_block(&mut self.h, &self.buf);

        let mut digest = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            let bytes = word.to_be_bytes();
            if let Some(dst) = digest.get_mut(i * 4..i * 4 + 4) {
                dst.copy_from_slice(&bytes);
            }
        }
        digest
    }
}

#[cfg(test)]
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state = Sha256State::new();
    state.update(data);
    state.finalize()
}

#[cfg(test)]
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    digest_to_hex(&sha256_bytes(data))
}

pub(crate) fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|err| format!("failed opening {}: {err}", path.display()))?;
    let mut state = Sha256State::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read_n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        if read_n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..read_n) {
            state.update(chunk);
        }
    }
    Ok(digest_to_hex(&state.finalize()))
}

fn digest_to_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{collect_files_with_ext, read_text, sha256_file_hex, sha256_hex};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_file_hex_streams_across_buffer_boundaries_and_fs_helpers_work() -> Result<(), String>
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("uirapia-fsutil-{}-{nanos}", std::process::id()));
        fs::create_dir_all(dir.join("nested")).map_err(|e| e.to_string())?;
        let _cleanup = Cleanup(dir.clone());

        let payload = vec![b'a'; 70_000];
        let big = dir.join("big.bin");
        fs::write(&big, &payload).map_err(|e| e.to_string())?;
        assert_eq!(sha256_file_hex(&big)?, sha256_hex(&payload));
        assert!(sha256_file_hex(&dir.join("missing.bin")).is_err());

        // Exercise the padding spill branch (buf_len > 56).
        let spill = vec![b'x'; 60];
        assert_eq!(sha256_hex(&spill).len(), 64);

        let a = dir.join("a.HTML");
        let b = dir.join("nested/b.html");
        let c = dir.join("nested/c.txt");
        fs::write(&a, "hi").map_err(|e| e.to_string())?;
        fs::write(&b, "yo").map_err(|e| e.to_string())?;
        fs::write(&c, "no").map_err(|e| e.to_string())?;
        assert_eq!(read_text(&a)?, "hi");
        assert!(read_text(&dir.join("nope")).is_err());

        let mut found = Vec::new();
        collect_files_with_ext(&dir, "html", &mut found)?;
        found.sort();
        assert_eq!(found, vec![a, b]);
        Ok(())
    }
}
