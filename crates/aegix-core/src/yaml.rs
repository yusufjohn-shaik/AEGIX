// Copyright 2026 Aegix Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Bounded YAML deserialization for untrusted documents.
//!
//! `serde_norway` enforces a nesting depth limit but has no budget for alias
//! expansion: a small document with one large anchor and many aliases can
//! allocate gigabytes while it is deserialized. Every engine that turns YAML
//! into a generic value must go through this module instead of calling
//! `serde_norway::from_str` directly.
//!
//! The visitor below builds `serde_json::Value` while charging every scalar,
//! sequence, and mapping node against a thread-local budget. Alias expansions
//! are replayed through the same visitor by `serde_norway`, so the expanded
//! node count - not the source text size - is what gets bounded.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::cell::Cell;
use std::fmt;

/// Maximum number of expanded YAML nodes accepted from one document stream.
///
/// Two million nodes is far beyond any legitimate OpenAPI, Kubernetes, cloud,
/// or workflow document Aegix is expected to scan, while keeping the worst-case
/// allocation for a rejected alias bomb bounded to roughly one hundred MB.
pub const MAX_YAML_NODES: u64 = 2_000_000;

/// Maximum total string bytes materialized across one expanded YAML stream.
///
/// Bounds "billion laughs" payloads built from a small number of aliases that
/// each reference a large anchored scalar.
pub const MAX_YAML_ALLOCATED_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of documents accepted from one stream by [`ensure_within_budget`].
pub const MAX_YAML_DOCUMENTS: usize = 10_000;

/// Error produced by the bounded YAML helpers.
#[derive(Debug, thiserror::Error)]
pub enum YamlError {
    /// The document is not valid YAML.
    #[error("YAML parse error: {0}")]
    Parse(#[from] serde_norway::Error),

    /// Alias expansion (or plain document size) exceeded the node budget.
    #[error(
        "YAML document expands past the {limit}-node safety budget (possible alias bomb); refusing to parse"
    )]
    BudgetExceeded { limit: u64 },

    /// Expanded scalar/key bytes exceeded the byte allocation budget.
    #[error(
        "YAML document expands past the {limit}-byte safety budget (possible alias bomb); refusing to parse"
    )]
    ByteBudgetExceeded { limit: u64 },

    /// A YAML stream carried more documents than the caller allows.
    #[error("YAML stream contains more than {limit} documents")]
    TooManyDocuments { limit: usize },
}

thread_local! {
    static REMAINING_NODES: Cell<u64> = const { Cell::new(MAX_YAML_NODES) };
    static REMAINING_BYTES: Cell<u64> = const { Cell::new(MAX_YAML_ALLOCATED_BYTES) };
    static BUDGET_EXHAUSTED: Cell<bool> = const { Cell::new(false) };
    static BYTE_BUDGET_EXHAUSTED: Cell<bool> = const { Cell::new(false) };
}

fn reset_budget() {
    REMAINING_NODES.with(|remaining| remaining.set(MAX_YAML_NODES));
    REMAINING_BYTES.with(|remaining| remaining.set(MAX_YAML_ALLOCATED_BYTES));
    BUDGET_EXHAUSTED.with(|exhausted| exhausted.set(false));
    BYTE_BUDGET_EXHAUSTED.with(|exhausted| exhausted.set(false));
}

fn charge<E: de::Error>() -> Result<(), E> {
    let remaining = REMAINING_NODES.with(Cell::get);
    if remaining == 0 {
        BUDGET_EXHAUSTED.with(|exhausted| exhausted.set(true));
        return Err(E::custom("YAML node budget exceeded"));
    }
    REMAINING_NODES.with(|slot| slot.set(remaining - 1));
    Ok(())
}

fn charge_bytes<E: de::Error>(bytes: u64) -> Result<(), E> {
    let remaining = REMAINING_BYTES.with(Cell::get);
    if bytes > remaining {
        BYTE_BUDGET_EXHAUSTED.with(|exhausted| exhausted.set(true));
        return Err(E::custom("YAML byte budget exceeded"));
    }
    REMAINING_BYTES.with(|slot| slot.set(remaining - bytes));
    Ok(())
}

fn classify(error: serde_norway::Error) -> YamlError {
    if BYTE_BUDGET_EXHAUSTED.with(Cell::get) {
        YamlError::ByteBudgetExceeded {
            limit: MAX_YAML_ALLOCATED_BYTES,
        }
    } else if BUDGET_EXHAUSTED.with(Cell::get) {
        YamlError::BudgetExceeded {
            limit: MAX_YAML_NODES,
        }
    } else {
        YamlError::Parse(error)
    }
}

struct BoundedValue(Value);

impl<'de> Deserialize<'de> for BoundedValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BoundedVisitor)
    }
}

struct BoundedVisitor;

impl<'de> Visitor<'de> for BoundedVisitor {
    type Value = BoundedValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML value representable as JSON")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        charge()?;
        Ok(BoundedValue(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        charge()?;
        Ok(BoundedValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        charge()?;
        Ok(BoundedValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        charge()?;
        let number = Number::from_f64(value)
            .ok_or_else(|| E::custom("invalid YAML number (NaN or infinity)"))?;
        Ok(BoundedValue(Value::Number(number)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        charge()?;
        charge_bytes(value.len() as u64)?;
        Ok(BoundedValue(Value::String(value.to_string())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        charge()?;
        charge_bytes(value.len() as u64)?;
        Ok(BoundedValue(Value::String(value)))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        charge()?;
        Ok(BoundedValue(Value::Null))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        charge()?;
        Ok(BoundedValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        BoundedValue::deserialize(deserializer)
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        BoundedValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        charge()?;
        let hint = sequence.size_hint().unwrap_or(0).min(1024);
        let mut values = Vec::with_capacity(hint);
        while let Some(element) = sequence.next_element::<BoundedValue>()? {
            values.push(element.0);
        }
        Ok(BoundedValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        charge()?;
        let mut object = Map::new();
        while let Some(key) = mapping.next_key::<BoundedValue>()? {
            let key_str = match key.0 {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => "null".to_string(),
                _ => {
                    return Err(de::Error::custom("YAML mapping keys must be scalar values"));
                }
            };
            let value = mapping.next_value::<BoundedValue>()?;
            object.insert(key_str, value.0);
        }
        Ok(BoundedValue(Value::Object(object)))
    }
}

/// Parse one YAML document into a JSON value with an alias-expansion budget.
pub fn parse_value_bounded(content: &str) -> Result<Value, YamlError> {
    reset_budget();
    match serde_norway::from_str::<BoundedValue>(content) {
        Ok(value) => Ok(value.0),
        Err(error) => Err(classify(error)),
    }
}

/// Parse a multi-document YAML stream with an alias-expansion budget.
pub fn parse_documents_bounded(
    content: &str,
    max_documents: usize,
) -> Result<Vec<Value>, YamlError> {
    reset_budget();
    let mut documents = Vec::new();
    for (index, document) in serde_norway::Deserializer::from_str(content).enumerate() {
        if index >= max_documents {
            return Err(YamlError::TooManyDocuments {
                limit: max_documents,
            });
        }
        match BoundedValue::deserialize(document) {
            Ok(value) => documents.push(value.0),
            Err(error) => return Err(classify(error)),
        }
    }
    Ok(documents)
}

/// Reject alias bombs in content that is still deserialized by a typed schema.
///
/// Typed workflow structs contain `serde_json::Value` fields, so aliases can
/// expand during their deserialization even though the top level is typed.
/// When a stream may contain aliases, every budget/document/parse error fails
/// closed so an early syntax error cannot let a later alias bomb reach the
/// typed deserializer.
pub fn ensure_within_budget(content: &str) -> Result<(), YamlError> {
    if !may_contain_aliases(content) {
        return Ok(());
    }
    parse_documents_bounded(content, MAX_YAML_DOCUMENTS).map(|_| ())
}

/// Cheap pre-check for YAML anchor (`&name`) and alias (`*name`) tokens.
///
/// In YAML 1.2 anchor/alias names may start with any non-whitespace,
/// non-flow-indicator character (including `.`, `/`, and non-ASCII bytes).
fn may_contain_aliases(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut saw_anchor = false;
    let mut saw_alias = false;
    let mut index = 0;
    while index + 1 < bytes.len() {
        let byte = bytes[index];
        let next = bytes[index + 1];
        if (byte == b'&' || byte == b'*')
            && !next.is_ascii_whitespace()
            && !matches!(next, b',' | b'[' | b']' | b'{' | b'}')
        {
            if byte == b'&' {
                saw_anchor = true;
            } else {
                saw_alias = true;
            }
            if saw_anchor && saw_alias {
                return true;
            }
        }
        index += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alias_bomb(anchor_len: usize, alias_count: usize) -> String {
        let anchor = format!("[{}]", vec!["\"x\""; anchor_len].join(","));
        let aliases = format!("[{}]", vec!["*a"; alias_count].join(","));
        format!("a: &a {anchor}\nb: {aliases}\n")
    }

    #[test]
    fn parses_normal_documents() {
        let value = parse_value_bounded("name: aegix\ncount: 3\nitems:\n  - a\n").expect("parse");
        assert_eq!(value["name"], "aegix");
        assert_eq!(value["count"], 3);
        assert_eq!(value["items"][0], "a");
    }

    #[test]
    fn rejects_alias_expansion_bomb() {
        let bomb = alias_bomb(2_000, 2_000);
        let error = parse_value_bounded(&bomb).expect_err("bomb must be rejected");
        assert!(matches!(error, YamlError::BudgetExceeded { .. }));
    }

    #[test]
    fn reserves_budget_for_chained_aliases() {
        // The initial anchor is large enough that 12 doublings cross the node
        // budget, while the number of alias jumps stays below the event-based
        // repetition limit enforced inside `serde_norway`.
        let seed = vec!["\"x\""; 1_000].join(",");
        let mut document = format!("a0: &a0 [{seed}]\n");
        for level in 1..=12 {
            document.push_str(&format!(
                "a{level}: &a{level} [*a{previous}, *a{previous}]\n",
                level = level,
                previous = level - 1
            ));
        }
        let error = parse_value_bounded(&document).expect_err("chained aliases must be rejected");
        assert!(matches!(error, YamlError::BudgetExceeded { .. }));
    }

    #[test]
    fn deep_alias_chains_are_rejected_even_by_the_parser() {
        // A very deep doubling chain exceeds `serde_norway`'s repetition limit
        // before it can exhaust memory. Either rejection mode is acceptable;
        // the security property is that the document never parses.
        let mut document = String::from("a0: &a0 [\"x\", \"x\"]\n");
        for level in 1..=23 {
            document.push_str(&format!(
                "a{level}: &a{level} [*a{previous}, *a{previous}]\n",
                level = level,
                previous = level - 1
            ));
        }
        let error = parse_value_bounded(&document).expect_err("chained aliases must be rejected");
        assert!(
            matches!(
                error,
                YamlError::BudgetExceeded { .. } | YamlError::Parse(_)
            ),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn typed_guard_rejects_bombs_but_accepts_plain_yaml() {
        assert!(
            ensure_within_budget("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n").is_ok()
        );

        let bomb = alias_bomb(2_000, 2_000);
        let error = ensure_within_budget(&bomb).expect_err("bomb must be rejected");
        assert!(matches!(error, YamlError::BudgetExceeded { .. }));
    }

    #[test]
    fn parses_multi_document_streams() {
        let documents =
            parse_documents_bounded("kind: A\n---\nkind: B\n", 10).expect("parse documents");
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0]["kind"], "A");
        assert_eq!(documents[1]["kind"], "B");
    }

    #[test]
    fn enforces_document_ceiling() {
        let error = parse_documents_bounded("a: 1\n---\nb: 2\n", 1).expect_err("must reject");
        assert!(matches!(error, YamlError::TooManyDocuments { limit: 1 }));
    }

    #[test]
    fn rejects_large_scalar_alias_byte_bomb() {
        // Few nodes (~200), huge expanded string bytes (>64 MiB).
        let big = "A".repeat(400_000);
        let aliases = vec!["*s"; 200].join(",");
        let bomb = format!("s: &s \"{big}\"\narr: [{aliases}]\n");
        let error = parse_value_bounded(&bomb).expect_err("byte bomb must be rejected");
        assert!(matches!(error, YamlError::ByteBudgetExceeded { .. }));
    }

    #[test]
    fn detects_non_alnum_anchors_and_fails_closed_on_parse_error_with_aliases() {
        assert!(may_contain_aliases("a: &.foo\nb: *.foo\n"));
        assert!(ensure_within_budget("a: &.foo [1, 2]\nb: [unclosed, *.foo").is_err());
    }
}
