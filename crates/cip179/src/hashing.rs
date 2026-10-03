//! BLAKE2b digests used by CIP-179 and the Cardano ledger.

use blake2::digest::consts::{U28, U32};
use blake2::{Blake2b, Digest};

/// BLAKE2b-256: CIP-179 `content_anchor` hashes (CIP-100 anchors use the same function).
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::<U32>::new();
    h.update(data);
    h.finalize().into()
}

/// BLAKE2b-224: Cardano key and script hashes.
pub fn blake2b_224(data: &[u8]) -> [u8; 28] {
    let mut h = Blake2b::<U28>::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference values computed independently with Python's `hashlib.blake2b(digest_size=N)`.
    #[test]
    fn known_answers() {
        assert_eq!(
            hex::encode(blake2b_256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            hex::encode(blake2b_224(b"")),
            "836cc68931c2e4e3e838602eca1902591d216837bafddfe6f0c8cb07"
        );
    }
}
