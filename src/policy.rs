//! Policy files, compatible with the Java/Go policy JSON formats.
//!
//! New single-policy format:
//! ```json
//! { "name": "ssn", "key_value": "<hex key>", "symbol_table": "0123456789",
//!   "left_offset": 0, "right_offset": 4, "is_active": true,
//!   "parameters": { "enabled": true, "function": "number",
//!                   "allowed_operations": ["tokenize", "detokenize"] } }
//! ```
//! Legacy format: `{ "policies": [ { "name", "type", "filterAlphabet" } ] }`.

use std::collections::HashSet;

use serde::Deserialize;

use crate::{
    DataTokenProcessor, EncryptTokenProcessor, Error, Filter, FilteredTokenizer, LongDataTokenProcessor,
    NumberTokenProcessor, OffsetTokenizer, Tokenizer, hex_decode, to_latin1,
};

#[derive(Debug, Clone)]
pub struct Policy {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// "data", "number", "longdata" or "encrypt".
    pub function: String,
    pub enabled: bool,
    pub is_active: bool,
    pub left_offset: usize,
    pub right_offset: usize,
    /// Hex-encoded key.
    pub key_value: String,
    /// Custom alphabet; also used as the filter alphabet.
    pub symbol_table: String,
    pub allowed_operations: HashSet<String>,
    pub validation_failure: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            description: String::new(),
            function: String::new(),
            enabled: true,
            is_active: true,
            left_offset: 0,
            right_offset: 0,
            key_value: String::new(),
            symbol_table: String::new(),
            allowed_operations: HashSet::new(),
            validation_failure: "Fail Request".into(),
        }
    }
}

impl Policy {
    pub fn function(&self) -> String {
        if self.function.is_empty() { "data".into() } else { self.function.to_lowercase() }
    }

    pub fn is_operation_allowed(&self, op: &str) -> bool {
        self.allowed_operations.is_empty() || self.allowed_operations.contains(&op.to_lowercase())
    }

    pub fn key_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.key_value.is_empty() {
            return Err(Error::Policy(format!(
                "policy '{}' has no embedded key (key_value field is required)",
                self.name
            )));
        }
        hex_decode(&self.key_value).ok_or_else(|| Error::Policy("key_value is not valid hex".into()))
    }

    /// Build the tokenizer chain: base tokenizer -> filter (if symbol table) -> offsets.
    pub fn create_tokenizer(&self) -> Result<Box<dyn Tokenizer>, Error> {
        let key = self.key_bytes()?;
        // Java treats the symbol table as chars written as ISO-8859-1 bytes.
        let symbols = to_latin1(&self.symbol_table);
        let has_symbols = !symbols.is_empty();

        let mut tokenizer: Box<dyn Tokenizer> = match self.function().as_str() {
            "data" if has_symbols => Box::new(DataTokenProcessor::with_alphabet(&key, &symbols)),
            "data" => Box::new(DataTokenProcessor::new(&key)),
            "number" => Box::new(NumberTokenProcessor::new(&key)),
            "longdata" => Box::new(LongDataTokenProcessor::new(&key)),
            "encrypt" => Box::new(EncryptTokenProcessor::new(&key)),
            other => return Err(Error::Policy(format!("unknown tokenizer function: {other}"))),
        };
        if has_symbols {
            tokenizer = Box::new(FilteredTokenizer::new(tokenizer, Filter::new(&symbols)));
        }
        if self.left_offset > 0 || self.right_offset > 0 {
            tokenizer = Box::new(OffsetTokenizer::new(tokenizer, self.left_offset, self.right_offset));
        }
        Ok(tokenizer)
    }
}

#[derive(Deserialize)]
struct NewFormat {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    is_active: Option<bool>,
    #[serde(default)]
    left_offset: usize,
    #[serde(default)]
    right_offset: usize,
    #[serde(default)]
    key_value: String,
    #[serde(default)]
    symbol_table: String,
    #[serde(default)]
    validation_failure: String,
    parameters: Option<Parameters>,
}

#[derive(Deserialize)]
struct Parameters {
    enabled: Option<bool>,
    #[serde(default)]
    function: String,
    #[serde(default)]
    allowed_operations: Vec<String>,
}

#[derive(Deserialize)]
struct LegacyFormat {
    policies: Vec<LegacyPolicy>,
}

#[derive(Deserialize)]
struct LegacyPolicy {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default, rename = "filterAlphabet")]
    filter_alphabet: String,
}

pub struct PolicyLoader;

impl PolicyLoader {
    pub fn load_file(path: &str) -> Result<Vec<Policy>, Error> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::Policy(format!("{path}: {e}")))?;
        Self::parse(&text)
    }

    /// Parse either format (legacy is detected by a `"policies"` key, as in Java/Go).
    pub fn parse(json: &str) -> Result<Vec<Policy>, Error> {
        let err = |e: serde_json::Error| Error::Policy(format!("invalid policy JSON: {e}"));
        if json.contains("\"policies\"") {
            let raw: LegacyFormat = serde_json::from_str(json).map_err(err)?;
            return Ok(raw
                .policies
                .into_iter()
                .map(|p| Policy {
                    name: p.name,
                    function: p.kind.to_lowercase(),
                    symbol_table: p.filter_alphabet,
                    ..Policy::default()
                })
                .collect());
        }

        let raw: NewFormat = serde_json::from_str(json).map_err(err)?;
        let mut policy = Policy {
            id: raw.id,
            name: raw.name,
            description: raw.description,
            is_active: raw.is_active.unwrap_or(true),
            left_offset: raw.left_offset,
            right_offset: raw.right_offset,
            key_value: raw.key_value,
            symbol_table: raw.symbol_table,
            ..Policy::default()
        };
        if !raw.validation_failure.is_empty() {
            policy.validation_failure = raw.validation_failure;
        }
        if let Some(params) = raw.parameters {
            policy.enabled = params.enabled.unwrap_or(true);
            policy.function = params.function;
            policy.allowed_operations = params.allowed_operations.iter().map(|o| o.to_lowercase()).collect();
        }
        Ok(vec![policy])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_new_format_and_builds_chain() {
        let json = r#"{ "name": "ssn", "key_value": "0123456789abcdeffedcba9876543210",
            "symbol_table": "0123456789", "right_offset": 4,
            "parameters": { "function": "number", "allowed_operations": ["Tokenize"] } }"#;
        let p = PolicyLoader::parse(json).unwrap().remove(0);
        assert!(p.is_operation_allowed("tokenize"));
        assert!(!p.is_operation_allowed("detokenize"));
        let t = p.create_tokenizer().unwrap();
        let token = t.tokenize(b"123-45-6789").unwrap();
        assert!(token.ends_with(b"6789"));
        assert_eq!(token[3], b'-');
        assert_eq!(t.detokenize(&token).unwrap(), b"123-45-6789");
    }

    #[test]
    fn parses_legacy_format() {
        let json = r#"{ "policies": [ { "name": "cc", "type": "NUMBER" }, { "name": "w", "type": "DATA", "filterAlphabet": "abc" } ] }"#;
        let ps = PolicyLoader::parse(json).unwrap();
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].function(), "number");
        assert_eq!(ps[1].symbol_table, "abc");
    }
}
