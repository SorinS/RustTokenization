//! RustTokenization - format-preserving tokenization.
//!
//! Port of the Java JTokenisation library (`~/Dev/Java/JTokenisation1`).
//! Tokens are byte-for-byte compatible with the Java and Go implementations
//! for the same key, so data tokenized by one can be detokenized by another.
//!
//! All tokenizers operate on bytes. Text is treated as ISO-8859-1 (Latin-1),
//! matching how the Java CLI reads and writes files: one character is one byte.

mod data_token;
mod encrypt_token;
mod filter;
mod longdata_token;
mod number_token;
mod offset;
pub mod policy;

pub use data_token::{DEFAULT_ALPHABET, DataTokenProcessor};
pub use encrypt_token::EncryptTokenProcessor;
pub use filter::{Filter, FilteredTokenizer};
pub use longdata_token::LongDataTokenProcessor;
pub use number_token::NumberTokenProcessor;
pub use offset::OffsetTokenizer;
pub use policy::{Policy, PolicyLoader};

use std::fmt;

/// Errors returned by tokenizers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Number tokenizer was given a non-digit character.
    NotADigit(u8),
    /// Token is not valid Base64.
    InvalidBase64,
    /// Ciphertext length is not a multiple of the AES block size, or too short.
    InvalidLength,
    /// PKCS7 padding is malformed.
    InvalidPadding,
    /// Policy is missing, malformed or does not permit the operation.
    Policy(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotADigit(b) => write!(f, "not a digit: 0x{b:02x}"),
            Error::InvalidBase64 => write!(f, "invalid base64"),
            Error::InvalidLength => write!(f, "invalid ciphertext length"),
            Error::InvalidPadding => write!(f, "invalid PKCS7 padding"),
            Error::Policy(msg) => write!(f, "policy error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

/// Common interface for all tokenization processors.
pub trait Tokenizer: Send + Sync {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error>;
    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error>;
}

impl<T: Tokenizer + ?Sized> Tokenizer for Box<T> {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).tokenize(data)
    }
    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).detokenize(data)
    }
}

/// Decode a hex string (case-insensitive) into bytes.
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Convert a Unicode string to Latin-1 bytes (chars above U+00FF become `?`),
/// mirroring Java's ISO-8859-1 encoding of a `String`.
pub fn to_latin1(s: &str) -> Vec<u8> {
    s.chars().map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' }).collect()
}

/// First 16 bytes of the key, zero-padded if shorter (Java `Arrays.copyOf(key, 16)`).
pub(crate) fn aes128_key(key: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 16];
    let n = key.len().min(16);
    k[..n].copy_from_slice(&key[..n]);
    k
}
