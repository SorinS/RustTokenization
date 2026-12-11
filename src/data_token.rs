use sha2::digest::generic_array::GenericArray;
use sha2::{Digest, Sha256};

use crate::{Error, Tokenizer};

const ROUNDS: usize = 31;
const BLOCK_SIZE: usize = 128;

/// Default 128-symbol alphabet, identical to Java `DataTokenProcessor.ALPHABET`
/// (the extended Latin symbols are single Latin-1 bytes 0xA1-0xC2).
pub const DEFAULT_ALPHABET: &[u8] = &[
    // Digits
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9',
    // Uppercase letters
    b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J',
    b'K', b'L', b'M', b'N', b'O', b'P', b'Q', b'R', b'S', b'T',
    b'U', b'V', b'W', b'X', b'Y', b'Z',
    // Lowercase letters
    b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j',
    b'k', b'l', b'm', b'n', b'o', b'p', b'q', b'r', b's', b't',
    b'u', b'v', b'w', b'x', b'y', b'z',
    // Special characters
    b'{', b'|', b'}', b'~', b' ', b'!', b'"', b'#', b'$', b'%',
    b'&', b'\'', b'(', b')', b'*', b'+', b',', b'-', b'.', b'/',
    b':', b';', b'<', b'=', b'>', b'?', b'@', b'[', b'\\', b']',
    b'^', b'_', b'`',
    // Extended Latin characters (0xA1-0xC2 with 0xC7 in place of 0xA7, and no 0xAD)
    0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xC7, 0xA8, 0xA9, 0xAA,
    0xAB, 0xAC, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5,
    0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
    0xC0, 0xC1, 0xC2,
];

/// Compression table: `COMPRESSION_BOX[index(b)]` for every hash byte `b`,
/// where `COMPRESSION_BOX[i] = (31 * i + 15) % 64`.
const COMPRESSION: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        let row = ((x >> 5) << 1) ^ (x & 1);
        let col = (x >> 1) & 0xf;
        let idx = row * 16 + col;
        table[x] = ((31 * idx + 15) % 64) as u8;
        x += 1;
    }
    table
};

/// 31-round Feistel cipher for format-preserving tokenization.
///
/// Deterministic and length-preserving. Bytes not in the alphabet are encoded
/// as symbol 0, exactly like the Java/Go implementations (so they do not
/// survive a round trip).
pub struct DataTokenProcessor {
    char_to_index: [u8; 256],
    alphabet: Vec<u8>,
    // HMAC-SHA-512 with each round key, after its key block: the SHA-512
    // state once the ipad (inner) and opad (outer) block is compressed.
    // Computed once, so a round costs two compressions instead of four.
    inner: [[u64; 8]; ROUNDS],
    outer: [[u64; 8]; ROUNDS],
}

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    sha2::compress512(state, std::slice::from_ref(GenericArray::from_slice(block)));
}

impl DataTokenProcessor {
    pub fn new(key: &[u8]) -> Self {
        Self::with_alphabet(key, DEFAULT_ALPHABET)
    }

    /// Custom alphabet (one Latin-1 byte per symbol, at most 256 symbols).
    pub fn with_alphabet(key: &[u8], alphabet: &[u8]) -> Self {
        assert!(!alphabet.is_empty() && alphabet.len() <= 256, "alphabet must have 1-256 symbols");
        let mut char_to_index = [0u8; 256];
        for (i, &c) in alphabet.iter().enumerate() {
            char_to_index[c as usize] = i as u8;
        }

        // K[0] = SHA256(key), K[i] = SHA256(K[i-1])
        let mut round_keys = [[0u8; 32]; ROUNDS];
        round_keys[0] = Sha256::digest(key).into();
        for i in 1..ROUNDS {
            round_keys[i] = Sha256::digest(round_keys[i - 1]).into();
        }

        let mut inner = [SHA512_IV; ROUNDS];
        let mut outer = [SHA512_IV; ROUNDS];
        for r in 0..ROUNDS {
            let mut ipad = [0x36u8; 128];
            let mut opad = [0x5cu8; 128];
            for (i, &b) in round_keys[r].iter().enumerate() {
                ipad[i] ^= b;
                opad[i] ^= b;
            }
            compress(&mut inner[r], &ipad);
            compress(&mut outer[r], &opad);
        }

        Self { char_to_index, alphabet: alphabet.to_vec(), inner, outer }
    }

    /// HMAC-SHA-512(round key r, right || metadata) from the precomputed key
    /// states: the message (at most 72 bytes) and its padding fit one block,
    /// and so does the inner digest with its padding.
    fn round_hmac(&self, r: usize, right: &[u8], metadata: &[u8; 8]) -> [u8; 64] {
        let mut block = [0u8; 128];
        block[..right.len()].copy_from_slice(right);
        block[right.len()..right.len() + 8].copy_from_slice(metadata);
        block[right.len() + 8] = 0x80;
        block[120..].copy_from_slice(&(((128 + right.len() + 8) * 8) as u64).to_be_bytes());
        let mut st = self.inner[r];
        compress(&mut st, &block);

        let mut block = [0u8; 128];
        for (i, w) in st.iter().enumerate() {
            block[8 * i..8 * i + 8].copy_from_slice(&w.to_be_bytes());
        }
        block[64] = 0x80;
        block[120..].copy_from_slice(&(((128 + 64) * 8) as u64).to_be_bytes());
        let mut h = self.outer[r];
        compress(&mut h, &block);

        let mut out = [0u8; 64];
        for (i, w) in h.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn process(&self, data: &[u8], tokenize: bool) -> Vec<u8> {
        let len = data.len();
        let total_blocks = len.div_ceil(BLOCK_SIZE);
        let mut result = Vec::with_capacity(len);

        for start in (0..len).step_by(BLOCK_SIZE) {
            let block = &data[start..(start + BLOCK_SIZE).min(len)];
            let msg_block = if start < len - (len % BLOCK_SIZE) {
                len / BLOCK_SIZE - start / BLOCK_SIZE
            } else {
                0
            };
            self.transform(block, total_blocks as u32, msg_block as u32, tokenize, &mut result);
        }
        result
    }

    fn transform(&self, block: &[u8], total_blocks: u32, msg_block: u32, tokenize: bool, out: &mut Vec<u8>) {
        let size = self.alphabet.len() as u16;
        // A block is at most 128 symbols, so each half fits in 64 bytes (and in the hash).
        let half = block.len().div_ceil(2);
        let (mut a, mut b, mut n) = ([0u8; 64], [0u8; 64], [0u8; 64]);
        for (i, &c) in block.iter().enumerate() {
            if i < half { a[i] = self.char_to_index[c as usize]; } else { b[i - half] = self.char_to_index[c as usize]; }
        }
        let (mut left, mut right, mut new_data) = (&mut a, &mut b, &mut n);
        let (mut left_len, mut right_len) = (half, block.len() - half);

        let mut metadata = [0u8; 8];
        metadata[..4].copy_from_slice(&total_blocks.to_be_bytes());
        metadata[4..].copy_from_slice(&msg_block.to_be_bytes());

        for round in 0..ROUNDS {
            let r = if tokenize { round } else { ROUNDS - 1 - round };
            let hash = self.round_hmac(r, &right[..right_len], &metadata);

            for i in 0..left_len {
                let hv = COMPRESSION[hash[i] as usize] as u16 % size;
                let l = left[i] as u16;
                let v = if tokenize { l + hv } else { l + size - hv };
                new_data[i] = (if v >= size { v - size } else { v }) as u8;
            }

            if round == ROUNDS - 1 {
                std::mem::swap(&mut left, &mut new_data);
            } else {
                // left <- right, right <- new_data, and the old left is the next scratch
                std::mem::swap(&mut left, &mut right);
                std::mem::swap(&mut right, &mut new_data);
                std::mem::swap(&mut left_len, &mut right_len);
            }
        }

        out.extend(left[..left_len].iter().chain(right[..right_len].iter()).map(|&v| self.alphabet[v as usize]));
    }
}

impl Tokenizer for DataTokenProcessor {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.process(data, true))
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.process(data, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_has_128_unique_symbols() {
        let mut seen = [false; 256];
        for &c in DEFAULT_ALPHABET {
            assert!(!seen[c as usize]);
            seen[c as usize] = true;
        }
        assert_eq!(DEFAULT_ALPHABET.len(), 128);
    }

    #[test]
    fn round_trip_across_block_boundaries() {
        let p = DataTokenProcessor::new(b"0123456789abcdef");
        for n in [0, 1, 2, 3, 63, 64, 127, 128, 129, 255, 256, 257, 1000] {
            let input: Vec<u8> = (0..n).map(|i| DEFAULT_ALPHABET[(i * 7) % 128]).collect();
            let token = p.tokenize(&input).unwrap();
            assert_eq!(token.len(), input.len());
            assert_eq!(p.detokenize(&token).unwrap(), input, "length {n}");
        }
    }
}
