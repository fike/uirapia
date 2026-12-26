// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency `OmniBOR` (`gitoid:blob:sha256`) and raw `SHA-256` artifact digests.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::fingerprint::sha256_to_hex;

/// Canonical `OmniBOR` prefix for `SHA-256` Git blob object identifiers.
pub const OMNIBOR_GITOID_SHA256_PREFIX: &str = "gitoid:blob:sha256:";

/// Length in bytes of a canonical `gitoid:blob:sha256:<64-hex>` URI string.
const OMNIBOR_GITOID_SHA256_LEN: usize = OMNIBOR_GITOID_SHA256_PREFIX.len() + 64;

/// Paired lowercase hex `SHA-256` digest and `OmniBOR` `gitoid:blob:sha256` URI for one artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ArtifactDigests {
    pub sha256: String,
    pub omnibor_gitoid: String,
}

impl ArtifactDigests {
    /// Constructs an [`ArtifactDigests`] pair from precomputed `sha256` and `omnibor_gitoid`.
    #[must_use]
    pub const fn new(sha256: String, omnibor_gitoid: String) -> Self {
        Self {
            sha256,
            omnibor_gitoid,
        }
    }
}

/// Single-pass streaming hasher computing both raw `SHA-256` and `OmniBOR` `gitoid:blob:sha256`.
///
/// The `OmniBOR` `gitoid:blob:sha256` header (`"blob <expected_len>\0"`) is seeded up front, and
/// [`Self::finish`] fails closed when the total streamed byte count diverges from `expected_len`.
///
/// # Examples
///
/// ```
/// use uirapia_core::{StreamingArtifactHasher, compute_artifact_digests_bytes};
///
/// let data = b"hello omnibor";
/// let mut hasher = StreamingArtifactHasher::new(data.len() as u64);
/// hasher.update(&data[..5]);
/// hasher.update(&data[5..]);
/// let streamed = hasher.finish().unwrap();
/// assert_eq!(streamed, compute_artifact_digests_bytes(data));
/// ```
#[derive(Debug, Clone)]
pub struct StreamingArtifactHasher {
    expected_len: u64,
    bytes_hashed: u64,
    raw: Sha256,
    gitoid: Sha256,
}

impl StreamingArtifactHasher {
    /// Creates a streaming hasher expecting exactly `expected_len` payload bytes.
    #[must_use]
    pub fn new(expected_len: u64) -> Self {
        let mut gitoid = Sha256::new();
        let header = format!("blob {expected_len}\0");
        gitoid.update(header.as_bytes());
        Self {
            expected_len,
            bytes_hashed: 0,
            raw: Sha256::new(),
            gitoid,
        }
    }

    /// Feeds the next payload chunk into both `SHA-256` and `gitoid:blob:sha256` hashers.
    pub fn update(&mut self, chunk: &[u8]) {
        self.raw.update(chunk);
        self.gitoid.update(chunk);
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        self.bytes_hashed = self.bytes_hashed.saturating_add(chunk_len);
    }

    /// Returns the total number of payload bytes fed so far.
    #[must_use]
    pub const fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    /// Finalizes both digests, failing closed if the hashed length differs from `expected_len`.
    pub fn finish(self) -> Result<ArtifactDigests, CoreError> {
        if self.bytes_hashed != self.expected_len {
            return Err(CoreError::InvalidInput(format!(
                "artifact length mismatch while computing gitoid: expected {} byte(s), hashed {}",
                self.expected_len, self.bytes_hashed
            )));
        }
        let sha256 = sha256_to_hex(self.raw.finalize());
        let gitoid_hex = sha256_to_hex(self.gitoid.finalize());
        Ok(ArtifactDigests::new(
            sha256,
            format!("{OMNIBOR_GITOID_SHA256_PREFIX}{gitoid_hex}"),
        ))
    }
}

/// Computes paired raw `SHA-256` and `OmniBOR` `gitoid:blob:sha256` digests for an in-memory buffer.
///
/// # Examples
///
/// ```
/// use uirapia_core::compute_artifact_digests_bytes;
///
/// let empty = compute_artifact_digests_bytes(b"");
/// assert_eq!(
///     empty.sha256,
///     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
/// );
/// assert_eq!(
///     empty.omnibor_gitoid,
///     "gitoid:blob:sha256:473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
/// );
/// ```
#[must_use]
pub fn compute_artifact_digests_bytes(bytes: &[u8]) -> ArtifactDigests {
    let expected_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let mut hasher = StreamingArtifactHasher::new(expected_len);
    hasher.update(bytes);
    let sha256 = sha256_to_hex(hasher.raw.finalize());
    let gitoid_hex = sha256_to_hex(hasher.gitoid.finalize());
    ArtifactDigests::new(
        sha256,
        format!("{OMNIBOR_GITOID_SHA256_PREFIX}{gitoid_hex}"),
    )
}

/// Computes the lowercase 64-character hex `SHA-256` digest of `bytes`.
///
/// # Examples
///
/// ```
/// use uirapia_core::compute_sha256_hex_bytes;
///
/// assert_eq!(
///     compute_sha256_hex_bytes(b""),
///     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
/// );
/// ```
#[must_use]
pub fn compute_sha256_hex_bytes(bytes: &[u8]) -> String {
    sha256_to_hex(Sha256::digest(bytes))
}

/// Computes the canonical `OmniBOR` `gitoid:blob:sha256:<64-hex>` identifier of `bytes`.
///
/// # Examples
///
/// ```
/// use uirapia_core::compute_omnibor_gitoid_bytes;
///
/// assert_eq!(
///     compute_omnibor_gitoid_bytes(b""),
///     "gitoid:blob:sha256:473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
/// );
/// ```
#[must_use]
pub fn compute_omnibor_gitoid_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    let header = format!("blob {}\0", bytes.len());
    hasher.update(header.as_bytes());
    hasher.update(bytes);
    format!(
        "{OMNIBOR_GITOID_SHA256_PREFIX}{}",
        sha256_to_hex(hasher.finalize())
    )
}

/// Returns `true` when `raw` is a strictly formatted lowercase `gitoid:blob:sha256:<64-hex>` URI.
///
/// # Examples
///
/// ```
/// use uirapia_core::is_valid_omnibor_gitoid;
///
/// assert!(is_valid_omnibor_gitoid(
///     "gitoid:blob:sha256:473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
/// ));
/// assert!(!is_valid_omnibor_gitoid("gitoid:blob:sha1:0000"));
/// ```
#[must_use]
pub fn is_valid_omnibor_gitoid(raw: &str) -> bool {
    if raw.len() != OMNIBOR_GITOID_SHA256_LEN {
        return false;
    }
    let Some(hex) = raw.strip_prefix(OMNIBOR_GITOID_SHA256_PREFIX) else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_blob_matches_canonical_sha256_and_git_sha256_vectors() {
        let digests = compute_artifact_digests_bytes(b"");
        assert_eq!(
            digests.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digests.omnibor_gitoid,
            "gitoid:blob:sha256:473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
        );
        assert_eq!(compute_sha256_hex_bytes(b""), digests.sha256);
        assert_eq!(compute_omnibor_gitoid_bytes(b""), digests.omnibor_gitoid);
        assert!(is_valid_omnibor_gitoid(&digests.omnibor_gitoid));
    }

    #[test]
    fn streaming_hasher_matches_one_shot_and_rejects_length_mismatch() {
        let payload = b"blob-content-with-multiple-chunks-0123456789";
        let expected = compute_artifact_digests_bytes(payload);
        assert_eq!(compute_sha256_hex_bytes(payload), expected.sha256);
        assert_eq!(
            compute_omnibor_gitoid_bytes(payload),
            expected.omnibor_gitoid
        );

        let mut streamed = StreamingArtifactHasher::new(payload.len() as u64);
        assert_eq!(streamed.bytes_hashed(), 0);
        for chunk in payload.chunks(7) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.bytes_hashed(), payload.len() as u64);
        assert_eq!(streamed.finish().ok(), Some(expected));

        let mut short = StreamingArtifactHasher::new(10);
        short.update(b"12345");
        assert!(short.finish().is_err());

        let mut long = StreamingArtifactHasher::new(4);
        long.update(b"12345");
        assert!(long.finish().is_err());
    }

    #[test]
    fn is_valid_omnibor_gitoid_enforces_strict_lowercase_prefix_and_length() {
        let valid = format!(
            "{OMNIBOR_GITOID_SHA256_PREFIX}{}",
            "0123456789abcdef".repeat(4)
        );
        assert!(is_valid_omnibor_gitoid(&valid));

        let upper = format!(
            "{OMNIBOR_GITOID_SHA256_PREFIX}{}",
            "0123456789ABCDEF".repeat(4)
        );
        assert!(!is_valid_omnibor_gitoid(&upper));

        let short = format!("{OMNIBOR_GITOID_SHA256_PREFIX}{}", "a".repeat(63));
        assert!(!is_valid_omnibor_gitoid(&short));

        let long = format!("{OMNIBOR_GITOID_SHA256_PREFIX}{}", "a".repeat(65));
        assert!(!is_valid_omnibor_gitoid(&long));

        let wrong_prefix = format!("gitoid:blob:sha1:{}", "a".repeat(64));
        assert!(!is_valid_omnibor_gitoid(&wrong_prefix));

        let wrong_obj = format!("gitoid:tree:sha256:{}", "a".repeat(64));
        assert!(!is_valid_omnibor_gitoid(&wrong_obj));

        let bad_char = format!("{OMNIBOR_GITOID_SHA256_PREFIX}{}g", "a".repeat(63));
        assert!(!is_valid_omnibor_gitoid(&bad_char));

        let ctrl_char = format!("{OMNIBOR_GITOID_SHA256_PREFIX}{}\n", "a".repeat(63));
        assert!(!is_valid_omnibor_gitoid(&ctrl_char));
    }
}
