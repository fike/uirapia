// SPDX-License-Identifier: Apache-2.0
use sha2::{Digest, Sha256};

pub fn safe_hash(data: &[u8]) {
    let _ = Sha256::digest(data);
}

#[cfg(test)]
mod tests {
    #[test]
    fn legacy_test_hash_is_ignored() {
        let _ = md5::compute(b"fixture");
        let _ = &ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
    }
}
