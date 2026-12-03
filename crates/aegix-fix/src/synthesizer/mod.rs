pub mod command;
pub mod path;
pub mod secret;
pub mod sql;

use crate::error::FixError;
use crate::models::{ParsedSourceFile, SurgicalPatch, TaintFlowPath, TaintSinkKind};
use crate::traits::PatchSynthesizer;

pub(super) const TAINT_SENTINEL: &str = "__AEGIX_TAINT_ARG__";

#[derive(Clone, Copy)]
pub(super) enum PlaceholderStyle {
    Braces,
    DollarBraces,
}

/// Reads a single- or double-quoted literal from the start of `input` and
/// returns its unescaped contents plus the remaining text.
pub(super) fn read_quoted_literal(input: &str) -> Option<(String, &str)> {
    let mut chars = input.char_indices();
    let (_, quote) = chars.next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }

    let mut value = String::new();
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            value.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some((value, &input[idx + ch.len_utf8()..]));
        } else {
            value.push(ch);
        }
    }
    None
}

/// Reads a JavaScript template literal from the start of `input`.
pub(super) fn read_backtick_template(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('`')?;
    let mut value = String::new();
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            value.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '`' {
            return Some((value, &rest[idx + ch.len_utf8()..]));
        } else {
            value.push(ch);
        }
    }
    None
}

/// Splits an argument list on top-level commas, respecting nested delimiters
/// and string/template literals.
pub(super) fn split_top_level_commas(input: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                parts.push(input[start..idx].trim());
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }

    if quote.is_some() || depth != 0 {
        return None;
    }
    parts.push(input[start..].trim());
    Some(parts)
}

/// Returns the text inside the first `func(...)` call on `line`, handling
/// nested parentheses and quoted strings.
pub(super) fn extract_paren_content<'a>(line: &'a str, func: &str) -> Option<&'a str> {
    let idx = line.find(func)?;
    let open_offset = line[idx + func.len()..].find('(')?;
    let start = idx + func.len() + open_offset + 1;
    let mut depth = 1usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (offset, ch) in line[start..].char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&line[start..start + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Replaces a single tainted interpolation with a sentinel argument.
pub(super) fn normalize_placeholder_template(
    template: &str,
    source_identifier: &str,
    style: PlaceholderStyle,
) -> Option<String> {
    let prefix = match style {
        PlaceholderStyle::Braces => "{",
        PlaceholderStyle::DollarBraces => "${",
    };

    let mut normalized = String::new();
    let mut index = 0usize;
    let mut replacements = 0usize;

    while index < template.len() {
        let rest = &template[index..];
        if rest.starts_with(prefix) {
            let inner_start = index + prefix.len();
            let close_offset = template[inner_start..].find('}')?;
            let inner = template[inner_start..inner_start + close_offset].trim();
            if inner != source_identifier {
                return None;
            }
            normalized.push_str(TAINT_SENTINEL);
            replacements += 1;
            index = inner_start + close_offset + 1;
        } else {
            let ch = rest.chars().next()?;
            normalized.push(ch);
            index += ch.len_utf8();
        }
    }

    (replacements == 1).then_some(normalized)
}

/// Returns the byte index of the closing parenthesis matching `open`.
pub(super) fn find_matching_paren(input: &str, open: usize) -> Option<usize> {
    if input.as_bytes().get(open) != Some(&b'(') {
        return None;
    }

    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (offset, ch) in input[open..].char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Replaces a call expression inside its surrounding statement while keeping
/// prefixes such as `result = ` or `return ` and suffixes such as `;`.
pub(super) fn replace_call_in_line(
    line: &str,
    callee: &str,
    replacement_call: &str,
) -> Option<String> {
    let mut search_start = 0usize;
    while let Some(relative) = line[search_start..].find(callee) {
        let start = search_start + relative;
        let after = &line[start + callee.len()..];
        if let Some(open_offset) = after.find('(') {
            if after[..open_offset].trim().is_empty() {
                let open = start + callee.len() + open_offset;
                if let Some(close) = find_matching_paren(line, open) {
                    return Some(format!(
                        "{}{}{}",
                        &line[..start],
                        replacement_call,
                        &line[close + 1..]
                    ));
                }
            }
        }
        search_start = start + callee.len();
    }
    None
}

pub(crate) fn quote_string(input: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in input.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            ch if ch.is_control() => quoted.push_str(&format!("\\x{:02x}", ch as u32)),
            ch => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

#[derive(Debug, Default, Clone)]
pub struct DefaultPatchSynthesizer;

impl DefaultPatchSynthesizer {
    pub fn new() -> Self {
        Self
    }
}

impl PatchSynthesizer for DefaultPatchSynthesizer {
    fn synthesize(
        &self,
        taint: &TaintFlowPath,
        ast: &ParsedSourceFile,
    ) -> Result<Option<SurgicalPatch>, FixError> {
        // If taint is already sanitized, no patch needed
        if taint.is_sanitized {
            return Ok(None);
        }

        match taint.sink_kind {
            TaintSinkKind::SqlExecution => sql::synthesize_sql_patch(taint, ast),
            TaintSinkKind::CommandExecution => command::synthesize_command_patch(taint, ast),
            TaintSinkKind::PathTraversal => path::synthesize_path_patch(taint, ast),
            TaintSinkKind::HardcodedSecret => secret::synthesize_secret_patch(taint, ast),
        }
    }
}
