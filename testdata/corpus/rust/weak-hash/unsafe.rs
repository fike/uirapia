// SPDX-License-Identifier: Apache-2.0
use md5::Md5;
use ring::digest::SHA1_FOR_LEGACY_USE_ONLY;

pub fn bad_hashes(data: &[u8]) {
    let _ = md5::compute(data);
    let _ = Md5::digest(data);
    let _ = sha1::Sha1::new();
    let _ = &SHA1_FOR_LEGACY_USE_ONLY;
}
