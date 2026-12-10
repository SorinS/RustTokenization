use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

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
    round_keys: [[u8; 32]; ROUNDS],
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

        Self { char_to_index, alphabet: alphabet.to_vec(), round_keys }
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
        let encoded: Vec<u8> = block.iter().map(|&c| self.char_to_index[c as usize]).collect();
        let half = encoded.len().div_ceil(2);
        let mut left = encoded[..half].to_vec();
        let mut right = encoded[half..].to_vec();

        let mut metadata = [0u8; 8];
        metadata[..4].copy_from_slice(&total_blocks.to_be_bytes());
        metadata[4..].copy_from_slice(&msg_block.to_be_bytes());

        for round in 0..ROUNDS {
            let key = if tokenize { &self.round_keys[round] } else { &self.round_keys[ROUNDS - 1 - round] };
            let mut mac = <Hmac<Sha512>>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(&right);
            mac.update(&metadata);
            let hash = mac.finalize().into_bytes();

            // A block is at most 128 symbols, so each half fits in the 64-byte hash.
            let new_data: Vec<u8> = left
                .iter()
                .zip(hash.iter())
                .map(|(&l, &h)| {
                    let hv = COMPRESSION[h as usize] as u16 % size;
                    let l = l as u16;
                    (if tokenize { (l + hv) % size } else { (l + size - hv) % size }) as u8
                })
                .collect();

            if round == ROUNDS - 1 {
                left = new_data;
            } else {
                left = std::mem::replace(&mut right, new_data);
            }
        }

        out.extend(left.iter().chain(right.iter()).map(|&v| self.alphabet[v as usize]));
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
