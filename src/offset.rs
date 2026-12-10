use crate::{Error, Tokenizer};

/// Keeps `left_offset` leading and `right_offset` trailing bytes in clear and
/// tokenizes only the middle. Input no longer than both offsets combined is
/// returned unchanged.
pub struct OffsetTokenizer {
    delegate: Box<dyn Tokenizer>,
    left_offset: usize,
    right_offset: usize,
}

impl OffsetTokenizer {
    pub fn new(delegate: Box<dyn Tokenizer>, left_offset: usize, right_offset: usize) -> Self {
        Self { delegate, left_offset, right_offset }
    }

    fn process(&self, data: &[u8], tokenize: bool) -> Result<Vec<u8>, Error> {
        if self.left_offset + self.right_offset >= data.len() {
            return Ok(data.to_vec());
        }
        let end = data.len() - self.right_offset;
        let middle = &data[self.left_offset..end];
        let transformed = if tokenize { self.delegate.tokenize(middle)? } else { self.delegate.detokenize(middle)? };

        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&data[..self.left_offset]);
        out.extend_from_slice(&transformed);
        out.extend_from_slice(&data[end..]);
        Ok(out)
    }
}

impl Tokenizer for OffsetTokenizer {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.process(data, true)
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.process(data, false)
    }
}
