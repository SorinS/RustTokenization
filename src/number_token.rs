use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{Error, Tokenizer};

const ROUNDS: usize = 3;

/// Emulation of `java.util.Random` (48-bit LCG), needed so the S-box shuffles
/// match Java's `Collections.shuffle(list, new Random(seed))`.
struct JavaRandom {
    seed: i64,
}

impl JavaRandom {
    const MULTIPLIER: i64 = 0x5DEECE66D;
    const ADDEND: i64 = 0xB;
    const MASK: i64 = (1 << 48) - 1;

    fn new(seed: i64) -> Self {
        Self { seed: (seed ^ Self::MULTIPLIER) & Self::MASK }
    }

    fn next(&mut self, bits: u32) -> i32 {
        self.seed = (self.seed.wrapping_mul(Self::MULTIPLIER).wrapping_add(Self::ADDEND)) & Self::MASK;
        (self.seed >> (48 - bits)) as i32
    }

    fn next_int(&mut self, bound: i32) -> i32 {
        if bound & (bound - 1) == 0 {
            return ((bound as i64 * self.next(31) as i64) >> 31) as i32;
        }
        loop {
            let bits = self.next(31);
            let val = bits % bound;
            if bits.wrapping_sub(val).wrapping_add(bound - 1) >= 0 {
                return val;
            }
        }
    }
}

/// Shuffle `0..size` keyed by HMAC-SHA256(key, tweak); returns (forward, inverse).
fn mix_sbox(size: usize, key: &[u8], tweak: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(tweak);
    let seed_bytes = mac.finalize().into_bytes();
    let seed = i64::from_be_bytes(seed_bytes[..8].try_into().unwrap());

    let mut shuffled: Vec<u8> = (0..size as u8).collect();
    let mut rng = JavaRandom::new(seed);
    for i in (2..=size).rev() {
        let j = rng.next_int(i as i32) as usize;
        shuffled.swap(i - 1, j);
    }

    let mut inverse = vec![0u8; size];
    for (i, &v) in shuffled.iter().enumerate() {
        inverse[v as usize] = i as u8;
    }
    (shuffled, inverse)
}

/// Format-preserving tokenizer for digit strings.
///
/// Digits are paired into values 00-99 and passed through three rounds of keyed
/// S-boxes; an odd leading digit goes through a separate 10-entry S-box.
pub struct NumberTokenProcessor {
    tokenize_left: Vec<Vec<u8>>,
    tokenize_right: Vec<Vec<u8>>,
    detokenize_left: Vec<Vec<u8>>,
    detokenize_right: Vec<Vec<u8>>,
    single_tokenize: Vec<u8>,
    single_detokenize: Vec<u8>,
}

impl NumberTokenProcessor {
    pub fn new(key: &[u8]) -> Self {
        let (single_tokenize, single_detokenize) = mix_sbox(10, key, b"single");
        let mut p = Self {
            tokenize_left: Vec::new(),
            tokenize_right: Vec::new(),
            detokenize_left: Vec::new(),
            detokenize_right: Vec::new(),
            single_tokenize,
            single_detokenize,
        };
        for i in 0..ROUNDS {
            let (fwd, inv) = mix_sbox(100, key, format!("tweek_left{i}").as_bytes());
            p.tokenize_left.push(fwd);
            p.detokenize_left.push(inv);
            let (fwd, inv) = mix_sbox(100, key, format!("tweek_right{i}").as_bytes());
            p.tokenize_right.push(fwd);
            p.detokenize_right.push(inv);
        }
        p.detokenize_left.reverse();
        p.detokenize_right.reverse();
        p
    }

    fn process(&self, data: &[u8], tokenize: bool) -> Result<Vec<u8>, Error> {
        if let Some(&b) = data.iter().find(|b| !b.is_ascii_digit()) {
            return Err(Error::NotADigit(b));
        }
        let digits: Vec<u8> = data.iter().map(|b| b - b'0').collect();

        // An odd-length number holds its first digit aside.
        let (hold, pairs) = if digits.len() % 2 != 0 {
            (Some(digits[0]), &digits[1..])
        } else {
            (None, &digits[..])
        };
        let encoded: Vec<u8> = pairs.chunks(2).map(|p| p[0] * 10 + p[1]).collect();

        let half = encoded.len().div_ceil(2);
        let mut left = encoded[..half].to_vec();
        let mut right = encoded[half..].to_vec();

        let (left_boxes, right_boxes, single) = if tokenize {
            (&self.tokenize_left, &self.tokenize_right, &self.single_tokenize)
        } else {
            (&self.detokenize_left, &self.detokenize_right, &self.single_detokenize)
        };

        for round in 0..ROUNDS {
            let new_right_side: Vec<u8> = right.iter().map(|&v| right_boxes[round][v as usize]).collect();
            let new_left_side: Vec<u8> = left.iter().map(|&v| left_boxes[round][v as usize]).collect();
            if round != ROUNDS - 1 {
                left = new_right_side;
                right = new_left_side;
            } else {
                left = new_left_side;
                right = new_right_side;
            }
        }

        let mut out = Vec::with_capacity(data.len());
        if let Some(h) = hold {
            out.push(b'0' + single[h as usize]);
        }
        for v in left.iter().chain(right.iter()) {
            out.push(b'0' + v / 10);
            out.push(b'0' + v % 10);
        }
        Ok(out)
    }
}

impl Tokenizer for NumberTokenProcessor {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.process(data, true)
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.process(data, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_random_matches_known_sequence() {
        // Values produced by java.util.Random on JDK.
        let mut r = JavaRandom::new(42);
        let got: Vec<i32> = (0..5).map(|_| r.next_int(100)).collect();
        assert_eq!(got, vec![30, 63, 48, 84, 70]);
        // Power-of-two bound and negative seed.
        let mut r = JavaRandom::new(-7);
        let got: Vec<i32> = (0..3).map(|_| r.next_int(64)).collect();
        assert_eq!(got, vec![17, 57, 43]);
    }

    #[test]
    fn round_trip() {
        let p = NumberTokenProcessor::new(b"0123456789abcdef");
        for s in ["", "5", "12", "123", "1234", "4111111111111111", "41111111111111112"] {
            let t = p.tokenize(s.as_bytes()).unwrap();
            assert_eq!(t.len(), s.len());
            assert_eq!(p.detokenize(&t).unwrap(), s.as_bytes());
        }
    }

    #[test]
    fn rejects_non_digits() {
        let p = NumberTokenProcessor::new(b"k");
        assert_eq!(p.tokenize(b"12a4"), Err(Error::NotADigit(b'a')));
    }
}
