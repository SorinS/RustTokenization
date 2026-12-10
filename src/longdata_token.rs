use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{Error, Tokenizer, aes128_key};

const BLOCK: usize = 16;

/// Deterministic AES-128-CBC tokenizer for long data (zero IV, PKCS7, Base64).
/// Uses the first 16 bytes of the key.
pub struct LongDataTokenProcessor {
    cipher: Aes128,
}

impl LongDataTokenProcessor {
    pub fn new(key: &[u8]) -> Self {
        Self { cipher: Aes128::new(&aes128_key(key).into()) }
    }
}

impl Tokenizer for LongDataTokenProcessor {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let pad = BLOCK - data.len() % BLOCK;
        let mut buf = data.to_vec();
        buf.resize(data.len() + pad, pad as u8);

        let mut prev = [0u8; BLOCK];
        for chunk in buf.chunks_exact_mut(BLOCK) {
            for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                *b ^= p;
            }
            self.cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
            prev.copy_from_slice(chunk);
        }
        Ok(STANDARD.encode(buf).into_bytes())
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf = STANDARD.decode(data).map_err(|_| Error::InvalidBase64)?;
        if buf.is_empty() || buf.len() % BLOCK != 0 {
            return Err(Error::InvalidLength);
        }

        let mut prev = [0u8; BLOCK];
        for chunk in buf.chunks_exact_mut(BLOCK) {
            let mut ct = [0u8; BLOCK];
            ct.copy_from_slice(chunk);
            self.cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
            for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                *b ^= p;
            }
            prev = ct;
        }

        let pad = *buf.last().unwrap() as usize;
        if pad == 0 || pad > BLOCK || buf[buf.len() - pad..].iter().any(|&b| b as usize != pad) {
            return Err(Error::InvalidPadding);
        }
        buf.truncate(buf.len() - pad);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_padding_lengths() {
        let p = LongDataTokenProcessor::new(b"0123456789abcdef");
        for n in 0..50 {
            let input: Vec<u8> = (0..n as u8).collect();
            let t = p.tokenize(&input).unwrap();
            assert_eq!(p.detokenize(&t).unwrap(), input);
        }
    }
}
