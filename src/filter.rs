use crate::{Error, Tokenizer};

/// Selective tokenization: only bytes in the approved alphabet are passed to
/// the tokenizer; all other bytes stay in their original positions.
pub struct Filter {
    approved: [bool; 256],
}

impl Filter {
    pub fn new(approved_alphabet: &[u8]) -> Self {
        let mut approved = [false; 256];
        for &c in approved_alphabet {
            approved[c as usize] = true;
        }
        Self { approved }
    }

    pub fn process(&self, input: &[u8], tokenizer: &dyn Tokenizer, tokenize: bool) -> Result<Vec<u8>, Error> {
        let selected: Vec<u8> = input.iter().copied().filter(|&c| self.approved[c as usize]).collect();
        let transformed = if tokenize { tokenizer.tokenize(&selected)? } else { tokenizer.detokenize(&selected)? };

        // Like Java/Go: if the transform returns fewer bytes, the leftover
        // approved positions are dropped.
        let mut next = transformed.into_iter();
        Ok(input
            .iter()
            .filter_map(|&c| if self.approved[c as usize] { next.next() } else { Some(c) })
            .collect())
    }
}

/// Wraps a tokenizer so that only approved bytes are transformed.
pub struct FilteredTokenizer {
    delegate: Box<dyn Tokenizer>,
    filter: Filter,
}

impl FilteredTokenizer {
    pub fn new(delegate: Box<dyn Tokenizer>, filter: Filter) -> Self {
        Self { delegate, filter }
    }
}

impl Tokenizer for FilteredTokenizer {
    fn tokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.filter.process(data, self.delegate.as_ref(), true)
    }

    fn detokenize(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.filter.process(data, self.delegate.as_ref(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NumberTokenProcessor;

    #[test]
    fn keeps_separators_in_place() {
        let t = FilteredTokenizer::new(Box::new(NumberTokenProcessor::new(b"k")), Filter::new(b"0123456789"));
        let token = t.tokenize(b"555-123-4567").unwrap();
        assert_eq!(token[3], b'-');
        assert_eq!(token[7], b'-');
        assert_eq!(t.detokenize(&token).unwrap(), b"555-123-4567");
    }
}
