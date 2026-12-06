//! XOF from a hash with a fixed output length, in counter mode.

use digest::{Digest, ExtendableOutput, Output, Update, XofReader};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// XOF from the hash `H`, with the output of `DigestXof` in ark-vrf.
///
/// For `seed = H(input)`, the output is the blocks `H(seed || counter)`. The
/// counter starts at 0 and has 8 little-endian bytes.
#[derive(Clone, Default)]
pub struct DigestXof<H>(H);

impl<H: Digest> Update for DigestXof<H> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
}

impl<H: Digest> ExtendableOutput for DigestXof<H> {
    type Reader = DigestXofReader<H>;

    fn finalize_xof(self) -> Self::Reader {
        DigestXofReader {
            seed: self.0.finalize(),
            counter: 0,
            block: Output::<H>::default(),
            used: <H as Digest>::output_size(),
        }
    }
}

/// Reader of a [`DigestXof`]. It erases the seed and the last block on drop.
pub struct DigestXofReader<H: Digest> {
    seed: Output<H>,
    counter: u64,
    block: Output<H>,
    /// Number of bytes of `block` that the reads have used.
    used: usize,
}

impl<H: Digest> XofReader for DigestXofReader<H> {
    fn read(&mut self, mut buffer: &mut [u8]) {
        while !buffer.is_empty() {
            if self.used == self.block.len() {
                self.block = H::new()
                    .chain_update(&self.seed)
                    .chain_update(self.counter.to_le_bytes())
                    .finalize();
                self.counter += 1;
                self.used = 0;
            }
            let len = buffer.len().min(self.block.len() - self.used);
            let (piece, rest) = buffer.split_at_mut(len);
            piece.copy_from_slice(&self.block[self.used..][..len]);
            self.used += len;
            buffer = rest;
        }
    }
}

impl<H: Digest> Zeroize for DigestXofReader<H> {
    fn zeroize(&mut self) {
        self.seed.as_mut_slice().zeroize();
        self.block.as_mut_slice().zeroize();
    }
}

impl<H: Digest> Drop for DigestXofReader<H> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<H: Digest> ZeroizeOnDrop for DigestXofReader<H> {}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha512;

    fn absorbed(input: &[u8]) -> DigestXof<Sha512> {
        let mut xof = DigestXof::default();
        xof.update(input);
        xof
    }

    /// A scheme reads a challenge and then scalars from one reader, so a read
    /// must continue where the last read stopped, also inside a hash block.
    #[test]
    fn reads_in_pieces_continue_the_output() {
        let mut whole = [0; 300];
        absorbed(b"input").finalize_xof_into(&mut whole);

        let mut reader = absorbed(b"input").finalize_xof();
        let mut pieces = [0; 300];
        let mut unread = &mut pieces[..];
        for len in [1, 63, 64, 65, 0, 107] {
            let (piece, rest) = unread.split_at_mut(len);
            reader.read(piece);
            unread = rest;
        }
        assert!(unread.is_empty());
        assert_eq!(pieces, whole);
    }

    /// The seed gives all the output again, the nonce of a proof included.
    /// Thus the reader must not leave it in memory.
    #[test]
    fn reader_erases_seed_and_block() {
        let mut reader = absorbed(b"input").finalize_xof();
        reader.read(&mut [0; 1]);
        assert!(reader.seed.iter().any(|byte| *byte != 0));
        assert!(reader.block.iter().any(|byte| *byte != 0));

        reader.zeroize();
        assert!(reader.seed.iter().all(|byte| *byte == 0));
        assert!(reader.block.iter().all(|byte| *byte == 0));
    }
}
