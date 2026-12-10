use aes::Aes128;
use base64::{Engine, engine::general_purpose::STANDARD};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{Error, Tokenizer, aes128_key};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

const IV_SIZE: usize = 16;

/// Non-deterministic AES-128-CTR tokenizer with a random IV.
///
/// Per-token data key: `DEK = AES-128-CTR(mk, iv)(HMAC-SHA256(mk, iv))[..16]`,
/// where `mk` is the first 16 bytes of the key. Token = Base64(IV || ciphertext).
pub struct EncryptTokenProcessor {
    master_key: [u8; 16],
}

impl EncryptTokenProcessor {
    pub fn new(key: &[u8]) -> Self {
        Self { master_key: aes128_key(key) }
    }

    fn derive_dek(&self, iv: &[u8; IV_SIZE]) -> [u8; 16] {
        let mut mac = <Hmac<Sha256>>::new_from_slice(&self.master_key).expect("HMAC accepts any key length");
        mac.update(iv);
        let mut dek_input: [u8; 32] = mac.finalize().into_bytes().into();
        Aes128Ctr::new(&self.master_key.into(), iv.into()).apply_keystream(&mut dek_input);
        dek_input[..16].try_into().unwrap()
    }
}

impl Tokenizer for EncryptTokenProcessor {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut iv = [0u8; IV_SIZE];
        getrandom::getrandom(&mut iv).expect("OS random number generator unavailable");
        let dek = self.derive_dek(&iv);

        let mut out = Vec::with_capacity(IV_SIZE + data.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(data);
        Aes128Ctr::new(&dek.into(), &iv.into()).apply_keystream(&mut out[IV_SIZE..]);
        Ok(STANDARD.encode(out).into_bytes())
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let token = STANDARD.decode(data).map_err(|_| Error::InvalidBase64)?;
        if token.len() < IV_SIZE {
            return Err(Error::InvalidLength);
        }
        let iv: [u8; IV_SIZE] = token[..IV_SIZE].try_into().unwrap();
        let dek = self.derive_dek(&iv);

        let mut plain = token[IV_SIZE..].to_vec();
        Aes128Ctr::new(&dek.into(), &iv.into()).apply_keystream(&mut plain);
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_randomized() {
        let p = EncryptTokenProcessor::new(b"0123456789abcdef0123456789abcdef");
        let input = b"This is a very very long comment field.... and more than 32 bytes";
        let t1 = p.tokenize(input).unwrap();
        let t2 = p.tokenize(input).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(p.detokenize(&t1).unwrap(), input);
        assert_eq!(p.detokenize(&t2).unwrap(), input);
    }
}
