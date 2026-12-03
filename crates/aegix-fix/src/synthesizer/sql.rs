use super::{
    find_matching_paren, normalize_placeholder_template, quote_string, read_backtick_template,
    read_quoted_literal, replace_call_in_line, PlaceholderStyle, TAINT_SENTINEL,
};
use crate::error::FixError;
use crate::models::{
    ParsedSourceFile, PatchCategory, SourceLanguage, SurgicalPatch, TaintFlowPath,
};

/// Splits a SQL concatenation on top-level `+` operators.
fn split_top_level_plus(input: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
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
            '+' if depth == 0 => {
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

/// Converts exactly one taint sentinel into the driver placeholder, removing
/// SQL string quotes that only existed to wrap the interpolated value.
fn sentinel_to_placeholder(template: &str, placeholder: &str) -> Option<String> {
    if template.matches(TAINT_SENTINEL).count() != 1 {
        return None;
    }

    let index = template.find(TAINT_SENTINEL)?;
    let after_index = index + TAINT_SENTINEL.len();
    let before_char = template[..index].chars().next_back();
    let after_char = template[after_index..].chars().next();
    let quoted_before = before_char == Some('\'');
    let quoted_after = after_char == Some('\'');

    if quoted_before != quoted_after {
        return None;
    }

    let (replace_start, replace_end) = if quoted_before {
        (index.checked_sub(1)?, after_index + 1)
    } else {
        (index, after_index)
    };

    let mut static_parts = String::with_capacity(template.len());
    static_parts.push_str(&template[..replace_start]);
    static_parts.push_str(&template[replace_end..]);
    if static_parts.contains(placeholder) {
        // Do not add a second placeholder to a query that already has one.
        return None;
    }

    let mut result = String::with_capacity(template.len());
    result.push_str(&template[..replace_start]);
    result.push_str(placeholder);
    result.push_str(&template[replace_end..]);
    Some(result)
}

fn normalize_sql_template(
    expression: &str,
    source_identifier: &str,
    placeholder: &str,
) -> Option<String> {
    let expression = expression.trim();

    if let Some(rest) = expression.strip_prefix('f') {
        let (literal, remainder) = read_quoted_literal(rest)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        let normalized =
            normalize_placeholder_template(&literal, source_identifier, PlaceholderStyle::Braces)?;
        return sentinel_to_placeholder(&normalized, placeholder);
    }

    if expression.starts_with('`') {
        let (literal, remainder) = read_backtick_template(expression)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        let normalized = normalize_placeholder_template(
            &literal,
            source_identifier,
            PlaceholderStyle::DollarBraces,
        )?;
        return sentinel_to_placeholder(&normalized, placeholder);
    }

    if !expression.contains('+') {
        return None;
    }

    let parts = split_top_level_plus(expression)?;
    let mut template = String::new();
    let mut tainted_occurrences = 0usize;
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        let normalized_source = part
            .strip_prefix('(')
            .and_then(|value| value.strip_suffix(')'))
            .unwrap_or(part)
            .trim();
        if normalized_source == source_identifier {
            template.push_str(TAINT_SENTINEL);
            tainted_occurrences += 1;
            continue;
        }
        let (literal, remainder) = read_quoted_literal(part)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        template.push_str(&literal);
    }

    if tainted_occurrences != 1 {
        return None;
    }
    sentinel_to_placeholder(&template, placeholder)
}

fn extract_query_template(
    line: &str,
    source_identifier: &str,
    placeholder: &str,
) -> Option<(String, String)> {
    let mut search_start = 0usize;
    while let Some(relative) = line[search_start..].find('(') {
        let open = search_start + relative;
        let mut callee_start = open;
        for (idx, ch) in line[..open].char_indices().rev() {
            if ch.is_alphanumeric() || ch == '_' || ch == '.' || ch == '$' {
                callee_start = idx;
            } else {
                break;
            }
        }
        let callee = line[callee_start..open].trim();
        if !callee.is_empty() && !callee.starts_with('.') {
            if let Some(close) = find_matching_paren(line, open) {
                let expression = &line[open + 1..close];
                if let Some(query) =
                    normalize_sql_template(expression, source_identifier, placeholder)
                {
                    if !query.contains(&format!("{{{source_identifier}}}"))
                        && !query.contains(&format!("${{{source_identifier}}}"))
                        && query.contains(placeholder)
                    {
                        return Some((callee.to_string(), query));
                    }
                }
            }
        }
        search_start = open + 1;
    }
    None
}

pub fn synthesize_sql_patch(
    taint: &TaintFlowPath,
    ast: &ParsedSourceFile,
) -> Result<Option<SurgicalPatch>, FixError> {
    let line_idx = taint.sink_line.saturating_sub(1);
    if line_idx >= ast.lines.len() {
        return Ok(None);
    }

    let original_line = &ast.lines[line_idx];
    let placeholder = determine_sql_placeholder(ast);

    let (callee, query_template) =
        match extract_query_template(original_line, &taint.source_identifier, &placeholder) {
            Some(template) => template,
            None => return Ok(None),
        };

    let query_literal = quote_string(&query_template);
    let new_call = match ast.language {
        SourceLanguage::Python => {
            format!("{callee}({query_literal}, ({},))", taint.source_identifier)
        }
        SourceLanguage::JavaScript | SourceLanguage::TypeScript => {
            format!("{callee}({query_literal}, [{}])", taint.source_identifier)
        }
        SourceLanguage::Go => {
            format!("{callee}({query_literal}, {})", taint.source_identifier)
        }
        SourceLanguage::Rust => {
            format!(
                "{callee}({query_literal}).bind({})",
                taint.source_identifier
            )
        }
    };

    let replacement_line = match replace_call_in_line(original_line, &callee, &new_call) {
        Some(line) => line,
        None => return Ok(None),
    };

    Ok(Some(SurgicalPatch {
        id: format!("patch-sql-{}", taint.sink_line),
        rule_id: "CG-SQLI-001".to_string(),
        category: PatchCategory::SqlParameterization,
        file_path: ast.file_path.clone(),
        target_line_start: taint.sink_line,
        target_line_end: taint.sink_line,
        original_content: original_line.clone(),
        replacement_content: replacement_line,
        // Parameterization uses the already-imported driver; no new module is
        // required, and inventing one can select the wrong placeholder dialect.
        required_imports: Vec::new(),
        function_name: ast
            .function_at_line(taint.sink_line)
            .map(|function| function.name.clone()),
        source_identifier: Some(taint.source_identifier.clone()),
        explanation:
            "Parameterize SQL query using the active driver's placeholders and bound values"
                .to_string(),
        confidence: 0.95,
    }))
}

fn determine_sql_placeholder(ast: &ParsedSourceFile) -> String {
    for import in &ast.imports {
        let module = import.module.to_ascii_lowercase();
        if module.contains("sqlite") {
            return "?".to_string();
        }
        if module.contains("mysql") || module.contains("pymysql") {
            return "?".to_string();
        }
        if module.contains("psycopg") || module.contains("asyncpg") {
            return "%s".to_string();
        }
        if module.contains("sqlx") || module.contains("postgres") || module.contains("pq") {
            return "$1".to_string();
        }
        if module.contains("database/sql") {
            return "?".to_string();
        }
        if module == "pg" || module.contains("node-postgres") {
            return "$1".to_string();
        }
    }

    match ast.language {
        SourceLanguage::Python => "%s".to_string(),
        SourceLanguage::JavaScript | SourceLanguage::TypeScript | SourceLanguage::Go => {
            "?".to_string()
        }
        SourceLanguage::Rust => "$1".to_string(),
    }
}
