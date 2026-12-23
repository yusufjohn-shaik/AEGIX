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

//! Inline comment suppression directives for false positive management.
//!
//! Developers can suppress specific security alerts by placing comments either on the exact line
//! of the finding or on the immediately preceding line:
//!
//! ```ignore
//! // aegix:ignore CG-SQLI-001
//! let query = format!("SELECT * FROM users WHERE id = {}", sanitized_id);
//! ```
//!
//! Or inline:
//! ```ignore
//! let query = format!("SELECT * FROM users WHERE id = {}", sanitized_id); // aegix:ignore CG-SQLI-001
//! ```
//!
//! Supported comment syntax:
//! - `// aegix:ignore <RULE_ID> [reason]` (Rust, Go, C/C++, Java, JS/TS)
//! - `# aegix:ignore <RULE_ID> [reason]` (Python, Bash, YAML, Ruby)
//! - `/* aegix:ignore <RULE_ID> */` (CSS, C block comments)
//! - `<!-- aegix:ignore <RULE_ID> -->` (HTML, XML)
//!
//! Directives are recognized only inside real comments. Text that merely looks
//! like a directive inside a string literal, template literal, URL, or block
//! comment marker is ignored. A directive must name at least one rule; bare
//! `aegix:ignore` is rejected rather than suppressing every finding.

use std::collections::{HashMap, HashSet};

const DIRECTIVE: &str = "aegix:ignore";

/// Maps file line numbers (1-based) to the set of suppressed rule IDs (or `*` for all rules).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionMap {
    line_suppressions: HashMap<usize, HashSet<String>>,
}

impl SuppressionMap {
    /// Parse all inline suppression directives from the complete string content of a source file.
    pub fn parse(content: &str) -> Self {
        let mut map: HashMap<usize, HashSet<String>> = HashMap::new();
        let mut lexer = LexerState::default();

        for (idx, line) in content.lines().enumerate() {
            let line_num = idx + 1; // 1-based line number
            for (comment, is_standalone) in scan_comments(line, &mut lexer) {
                if let Some(rules) = parse_directive(&comment) {
                    // Standalone comment lines apply to both the comment line and
                    // the immediately following line. Trailing inline comments apply
                    // only to their own line so they cannot accidentally suppress
                    // an unrelated statement on the next line.
                    let target_lines: &[usize] = if is_standalone {
                        &[line_num, line_num + 1]
                    } else {
                        &[line_num]
                    };
                    for &target_line in target_lines {
                        let entry = map.entry(target_line).or_default();
                        for rule in &rules {
                            entry.insert(rule.to_ascii_uppercase());
                        }
                    }
                }
            }
        }

        Self {
            line_suppressions: map,
        }
    }

    /// Check if a rule is suppressed on the given 1-based line number.
    pub fn is_suppressed(&self, line: usize, rule_id: &str) -> bool {
        if let Some(rules) = self.line_suppressions.get(&line) {
            if rules.contains("*") || rules.contains("ALL") {
                return true;
            }
            if rules.contains(&rule_id.to_ascii_uppercase()) {
                return true;
            }
        }
        false
    }

    /// Returns the total number of lines that have active suppressions.
    pub fn active_suppressed_lines(&self) -> usize {
        self.line_suppressions.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteKind {
    Single,
    Double,
    Backtick,
    TripleSingle,
    TripleDouble,
}

impl QuoteKind {
    fn closing(self) -> &'static str {
        match self {
            Self::Single => "'",
            Self::Double => "\"",
            Self::Backtick => "`",
            Self::TripleSingle => "'''",
            Self::TripleDouble => "\"\"\"",
        }
    }

    fn survives_line_end(self) -> bool {
        matches!(
            self,
            Self::Backtick | Self::TripleSingle | Self::TripleDouble
        )
    }
}

#[derive(Debug, Default)]
struct LexerState {
    block_end: Option<&'static str>,
    quote: Option<QuoteKind>,
}

/// Extracts `(comment_text, is_standalone)` tuples from a single line while
/// tracking multi-line block comments and strings.
fn scan_comments(line: &str, state: &mut LexerState) -> Vec<(String, bool)> {
    let mut comments = Vec::new();
    let mut idx = 0;

    while idx < line.len() {
        if let Some(end) = state.block_end {
            let standalone = line[..idx].trim().is_empty();
            if let Some(offset) = line[idx..].find(end) {
                let content = &line[idx..idx + offset];
                if !content.is_empty() {
                    comments.push((content.to_string(), standalone));
                }
                idx += offset + end.len();
                state.block_end = None;
            } else {
                comments.push((line[idx..].to_string(), standalone));
                break;
            }
            continue;
        }

        if let Some(quote) = state.quote {
            match find_closing_quote(line, idx, quote) {
                Some(next) => {
                    idx = next;
                    state.quote = None;
                }
                None => {
                    if !quote.survives_line_end() {
                        state.quote = None;
                    }
                    break;
                }
            }
            continue;
        }

        let rest = &line[idx..];
        if rest.starts_with("//") && !is_url_slashes(line, idx) {
            let standalone = line[..idx].trim().is_empty();
            comments.push((rest[2..].to_string(), standalone));
            break;
        }
        if rest.starts_with("/*") {
            let block_standalone = line[..idx].trim().is_empty();
            state.block_end = Some("*/");
            idx += 2;
            if let Some(offset) = line[idx..].find("*/") {
                let content = &line[idx..idx + offset];
                if !content.is_empty() {
                    comments.push((content.to_string(), block_standalone));
                }
                idx += offset + 2;
                state.block_end = None;
            } else {
                comments.push((line[idx..].to_string(), block_standalone));
                break;
            }
            continue;
        }
        if rest.starts_with("<!--") {
            let block_standalone = line[..idx].trim().is_empty();
            state.block_end = Some("-->");
            idx += 4;
            if let Some(offset) = line[idx..].find("-->") {
                let content = &line[idx..idx + offset];
                if !content.is_empty() {
                    comments.push((content.to_string(), block_standalone));
                }
                idx += offset + 3;
                state.block_end = None;
            } else {
                comments.push((line[idx..].to_string(), block_standalone));
                break;
            }
            continue;
        }
        if rest.starts_with('#') && is_hash_comment_start(line, idx) {
            let standalone = line[..idx].trim().is_empty();
            comments.push((rest[1..].to_string(), standalone));
            break;
        }

        if rest.starts_with("'''") {
            state.quote = Some(QuoteKind::TripleSingle);
            idx += 3;
            continue;
        }
        if rest.starts_with("\"\"\"") {
            state.quote = Some(QuoteKind::TripleDouble);
            idx += 3;
            continue;
        }
        if rest.starts_with('"') {
            state.quote = Some(QuoteKind::Double);
            idx += 1;
            continue;
        }
        if rest.starts_with('\'') {
            state.quote = Some(QuoteKind::Single);
            idx += 1;
            continue;
        }
        if rest.starts_with('`') {
            state.quote = Some(QuoteKind::Backtick);
            idx += 1;
            continue;
        }

        let ch = rest.chars().next().expect("non-empty remainder");
        idx += ch.len_utf8();
    }

    comments
}

/// Returns the byte offset immediately after the closing quote, or `None` if
/// the quote does not close on this line.
fn find_closing_quote(line: &str, start: usize, quote: QuoteKind) -> Option<usize> {
    let closing = quote.closing();
    let mut idx = start;

    while idx < line.len() {
        if line[idx..].starts_with('\\') {
            idx += 1;
            if idx < line.len() {
                let ch = line[idx..].chars().next()?;
                idx += ch.len_utf8();
            }
            continue;
        }
        if line[idx..].starts_with(closing) {
            return Some(idx + closing.len());
        }
        let ch = line[idx..].chars().next()?;
        idx += ch.len_utf8();
    }
    None
}

/// `//` in an unquoted URL scheme (`https://...`) is not a comment.
fn is_url_slashes(line: &str, idx: usize) -> bool {
    idx > 0 && line[..idx].ends_with(':')
}

/// A `#` only starts a comment at line start or after whitespace. This avoids
/// treating URL fragments and Rust attributes (`#[...]`) as comments.
fn is_hash_comment_start(line: &str, idx: usize) -> bool {
    let next = line[idx..].chars().nth(1);
    if next.is_some_and(|c| c == '[' || c == '!') {
        return false;
    }
    line[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace())
}

/// Parse a suppression directive anchored at the start of a comment.
///
/// Returns `None` for prose mentioning `aegix:ignore` mid-sentence or for a
/// bare directive with no rule identifiers. Suppressing every rule must be
/// explicit and unambiguous: `aegix:ignore ALL` or `aegix:ignore *` as the
/// sole rule token (never picked up from trailing explanation text).
fn parse_directive(comment: &str) -> Option<Vec<String>> {
    // Allow doc-comment prefixes like `///` or `/**` while anchoring the
    // directive at the start of the comment body.
    let anchored = comment
        .trim_start()
        .trim_start_matches(['/', '*'])
        .trim_start();
    let lower = anchored.to_ascii_lowercase();
    if !lower.starts_with(DIRECTIVE) {
        return None;
    }
    let after = &anchored[DIRECTIVE.len()..];
    if let Some(first) = after.chars().next() {
        if !(first == ':' || first == '=' || first.is_whitespace()) {
            return None;
        }
    }

    // Strip leading colons or equals, e.g. aegix:ignore: CG-SQLI-001 or aegix:ignore=CG-SQLI-001
    let trimmed = after.trim_start_matches(|c: char| c == ':' || c == '=' || c.is_whitespace());

    // Strip trailing comment terminators like */ or -->
    let cleaned = trimmed
        .trim_end()
        .trim_end_matches("*/")
        .trim_end_matches("-->")
        .trim();

    if cleaned.is_empty() {
        return None;
    }

    // Isolate rules from explicit reason separators.
    let lower_cleaned = cleaned.to_ascii_lowercase();
    let rules_part = [
        cleaned.find("--"),
        cleaned.find("//"),
        cleaned.find('#'),
        lower_cleaned.find("reason:"),
        lower_cleaned.find("because:"),
    ]
    .into_iter()
    .flatten()
    .min()
    .map_or(cleaned, |idx| &cleaned[..idx]);

    let mut rules = Vec::new();
    let mut expect_more_after_sep = false;

    for raw_piece in rules_part.split_whitespace() {
        let has_trailing_sep = raw_piece.ends_with(',') || raw_piece.ends_with(';');
        for token in raw_piece
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if is_wildcard_token(token) {
                // Wildcard suppression is valid only as the sole directive token
                // so prose like "CG-SQLI-001 all cases reviewed" cannot silence all rules.
                if rules.is_empty() {
                    let next_non_empty = rules_part
                        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
                        .filter(|t| !t.is_empty())
                        .count();
                    if next_non_empty == 1 {
                        return Some(vec![token.to_string()]);
                    }
                }
                return if rules.is_empty() { None } else { Some(rules) };
            }

            if is_rule_id_token(token) {
                rules.push(token.to_string());
                expect_more_after_sep = has_trailing_sep;
            } else if expect_more_after_sep || rules.is_empty() {
                return if rules.is_empty() { None } else { Some(rules) };
            } else {
                // First non-rule word after valid rule ID(s) begins reason prose.
                return Some(rules);
            }
        }
    }

    if rules.is_empty() {
        None
    } else {
        Some(rules)
    }
}

fn is_wildcard_token(token: &str) -> bool {
    token == "*" || token.eq_ignore_ascii_case("ALL")
}

fn is_rule_id_token(token: &str) -> bool {
    if token.is_empty()
        || !token
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    let valid_chars = token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    // Require a rule-like separator or digit so ordinary English prose words
    // ("cases", "for", "verified") are never misread as rule identifiers.
    let looks_like_id = token
        .chars()
        .any(|c| c.is_ascii_digit() || matches!(c, '-' | '_'));
    valid_chars && looks_like_id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preceding_line_suppression() {
        let code = r#"
// aegix:ignore CG-SQLI-001
let query = format!("SELECT * FROM users WHERE id = {}", id);
"#;
        let map = SuppressionMap::parse(code);
        // Line 2 has comment, line 3 has query
        assert!(map.is_suppressed(2, "CG-SQLI-001"));
        assert!(map.is_suppressed(3, "CG-SQLI-001"));
        assert!(!map.is_suppressed(3, "CG-CMDI-001"));
        assert!(!map.is_suppressed(4, "CG-SQLI-001"));
    }

    #[test]
    fn test_same_line_inline_suppression() {
        let code = r#"let query = format!("SELECT * FROM users WHERE id = {}", id); // aegix:ignore CG-SQLI-001"#;
        let map = SuppressionMap::parse(code);
        assert!(map.is_suppressed(1, "CG-SQLI-001"));
        assert!(!map.is_suppressed(1, "CG-CMDI-001"));
    }

    #[test]
    fn test_multiple_rules_and_reason() {
        let code = r#"# aegix:ignore CG-SQLI-001, CG-CMDI-001 -- Approved by security team"#;
        let map = SuppressionMap::parse(code);
        assert!(map.is_suppressed(1, "CG-SQLI-001"));
        assert!(map.is_suppressed(1, "CG-CMDI-001"));
        assert!(!map.is_suppressed(1, "CG-PATH-001"));
    }

    #[test]
    fn test_explicit_ignore_all() {
        let code = r#"// aegix:ignore ALL"#;
        let map = SuppressionMap::parse(code);
        assert!(map.is_suppressed(1, "CG-SQLI-001"));
        assert!(map.is_suppressed(1, "ANY-RULE"));

        let star = SuppressionMap::parse("// aegix:ignore *");
        assert!(star.is_suppressed(1, "CG-SQLI-001"));
    }

    #[test]
    fn test_bare_ignore_is_rejected() {
        let code = r#"// aegix:ignore -- reviewed"#;
        let map = SuppressionMap::parse(code);
        assert!(!map.is_suppressed(1, "CG-SQLI-001"));
        assert!(!map.is_suppressed(2, "CG-SQLI-001"));
    }

    #[test]
    fn test_directive_inside_string_is_ignored() {
        let cases = [
            r#"let note = "// aegix:ignore CG-SQLI-001";"#,
            r#"let note = '// aegix:ignore CG-SQLI-001';"#,
            r#"let note = `// aegix:ignore CG-SQLI-001`;"#,
            r#"let url = "https://example.com/#aegix:ignore CG-SQLI-001";"#,
            r#"const note = "<!-- aegix:ignore CG-SQLI-001 -->";"#,
        ];
        for code in cases {
            let map = SuppressionMap::parse(code);
            assert!(
                !map.is_suppressed(1, "CG-SQLI-001"),
                "string content must not suppress: {code}"
            );
        }
    }

    #[test]
    fn test_template_literal_spanning_lines_is_not_a_comment() {
        let code = "const text = `\n// aegix:ignore CG-SQLI-001\n`;\nconst query = id;\n";
        let map = SuppressionMap::parse(code);
        assert!(!map.is_suppressed(2, "CG-SQLI-001"));
        assert!(!map.is_suppressed(3, "CG-SQLI-001"));
        assert!(!map.is_suppressed(4, "CG-SQLI-001"));
    }

    #[test]
    fn test_block_comment_directive() {
        let code = r#"/* aegix:ignore CG-CRYP-001 */"#;
        let map = SuppressionMap::parse(code);
        assert!(map.is_suppressed(1, "CG-CRYP-001"));

        let html = SuppressionMap::parse("<!-- aegix:ignore CG-XSS-001 -->");
        assert!(html.is_suppressed(1, "CG-XSS-001"));
    }

    #[test]
    fn test_brace_text_inside_string_is_not_suppression() {
        let code = r#"let sig = "{ // aegix:ignore CG-SQLI-001 }";"#;
        let map = SuppressionMap::parse(code);
        assert!(!map.is_suppressed(1, "CG-SQLI-001"));
    }

    #[test]
    fn test_inline_comment_does_not_suppress_next_line() {
        let code = "danger(); // aegix:ignore CG-SQLI-001\nother_danger();\n";
        let map = SuppressionMap::parse(code);
        assert!(map.is_suppressed(1, "CG-SQLI-001"));
        assert!(!map.is_suppressed(2, "CG-SQLI-001"));
    }

    #[test]
    fn test_prose_mention_and_prose_all_do_not_bypass_rules() {
        let mention = SuppressionMap::parse("// do not use aegix:ignore CG-SQLI-001");
        assert!(!mention.is_suppressed(1, "CG-SQLI-001"));

        let prose_all =
            SuppressionMap::parse("// aegix:ignore CG-SQLI-001 all cases manually verified");
        assert!(prose_all.is_suppressed(1, "CG-SQLI-001"));
        assert!(!prose_all.is_suppressed(1, "CG-CMDI-001"));

        let wildcard_with_prose = SuppressionMap::parse("// aegix:ignore all tests reviewed");
        assert!(!wildcard_with_prose.is_suppressed(1, "CG-SQLI-001"));
    }
}
