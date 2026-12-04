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

//! Sanitization for untrusted text rendered to terminals or Markdown.
//!
//! Rule IDs, file paths, messages, banners, and remediation text can originate
//! from scanned repositories, remote services, or imported SARIF. If printed
//! verbatim they can inject ANSI escape sequences, terminal control codes,
//! bidirectional overrides, zero-width characters, forged report lines, or
//! Markdown table/code-span breaks into a terminal or an AI agent's context.

/// Maximum number of characters retained by [`sanitize_terminal`] callers that
/// do not pass an explicit bound.
pub const DEFAULT_TERMINAL_CHARS: usize = 2000;

fn is_unsafe_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Sanitize untrusted text before writing it to a terminal.
///
/// Control characters, ANSI escapes, line breaks, bidi overrides, and
/// zero-width formatting characters become spaces. The result is truncated to
/// `max_chars` characters and ends with `…` when truncated.
pub fn sanitize_terminal(value: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars.saturating_mul(4)));
    for (idx, ch) in value.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        if ch.is_control() || is_unsafe_format_char(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Sanitize untrusted text for a Markdown table cell or inline code span.
///
/// Backslashes and pipes are escaped for table syntax, backticks are replaced
/// so a value cannot terminate an inline code span, control characters become
/// spaces, and the result is capped at `max_chars`.
pub fn sanitize_markdown_cell(value: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars.saturating_mul(4)));
    for (idx, ch) in value.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push('\''),
            c if c.is_control() || is_unsafe_format_char(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_strips_ansi_and_control_sequences() {
        let dirty = "safe\u{1b}[31m red\u{1b}[0m\nFAKE FINDING\u{202e}";
        let clean = sanitize_terminal(dirty, 200);
        assert!(!clean.contains('\u{1b}'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{202e}'));
        assert!(clean.contains("safe"));
        assert!(clean.contains("FAKE FINDING"));
    }

    #[test]
    fn terminal_truncates_by_characters_not_bytes() {
        let clean = sanitize_terminal("ééééé", 3);
        assert_eq!(clean, "ééé…");
    }

    #[test]
    fn markdown_cell_cannot_break_table_or_code_span() {
        let clean = sanitize_markdown_cell("a | b ` c\nd", 100);
        assert_eq!(clean, "a \\| b ' c d");
    }

    #[test]
    fn markdown_cell_escapes_backslashes() {
        let clean = sanitize_markdown_cell("\\|", 100);
        assert_eq!(clean, "\\\\\\|");
    }
}
