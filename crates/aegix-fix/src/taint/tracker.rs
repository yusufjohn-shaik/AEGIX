use crate::error::FixError;
use crate::models::{
    AstCallSite, AstFunction, ParsedSourceFile, SanitizerKind, SourceLanguage, TaintFlowPath,
    TaintSinkKind, TaintSourceKind,
};
use crate::taint::rules::{
    check_sanitizer, identify_taint_source, COMMAND_INJECTION_RULE, PATH_TRAVERSAL_RULE,
    SQL_INJECTION_RULE,
};
use crate::traits::TaintAnalyzer;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default, Clone)]
pub struct DefaultTaintAnalyzer;

impl DefaultTaintAnalyzer {
    pub fn new() -> Self {
        Self
    }
}

impl TaintAnalyzer for DefaultTaintAnalyzer {
    fn analyze(&self, ast: &ParsedSourceFile) -> Result<Vec<TaintFlowPath>, FixError> {
        let mut flows = Vec::new();

        // 1. Analyze function scopes
        for func in &ast.functions {
            let fn_flows = analyze_function(func, ast.language);
            flows.extend(fn_flows);
        }

        // 2. Analyze global calls
        for call in &ast.global_calls {
            if let Some(flow) = analyze_standalone_call(call, ast.language) {
                flows.push(flow);
            }
        }

        // 3. Scan for Hardcoded Secrets
        let secret_flows = scan_hardcoded_secrets(ast);
        flows.extend(secret_flows);

        Ok(flows)
    }
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

/// Returns `true` when `ident` appears in `haystack` as a standalone
/// identifier token rather than as a substring of another word (for example,
/// `id` matches `query + id`, but not `valid` or `width`).
fn contains_ident(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let mut search_from = 0;
    while let Some(rel_idx) = haystack[search_from..].find(ident) {
        let start = search_from + rel_idx;
        let end = start + ident.len();
        let left_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !is_ident_char(ch));
        let right_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|ch| !is_ident_char(ch));
        if left_ok && right_ok {
            return true;
        }
        search_from = end;
    }
    false
}

fn analyze_function(func: &AstFunction, lang: SourceLanguage) -> Vec<TaintFlowPath> {
    let mut flows = Vec::new();
    let mut tainted_vars: HashMap<String, (TaintSourceKind, usize, Vec<String>)> = HashMap::new();
    let mut sanitized_vars: HashSet<(String, TaintSinkKind)> = HashSet::new();

    // Check function parameters
    for param in &func.parameters {
        let p_lower = param.to_ascii_lowercase();
        if p_lower.contains("user")
            || p_lower.contains("query")
            || p_lower.contains("param")
            || p_lower.contains("req")
            || p_lower.contains("input")
            || p_lower.contains("id")
            || p_lower.contains("path")
            || p_lower.contains("file")
            || p_lower.contains("cmd")
            || p_lower.contains("command")
            || p_lower.contains("target")
            || p_lower.contains("host")
            || p_lower.contains("script")
        {
            tainted_vars.insert(
                param.clone(),
                (
                    TaintSourceKind::HttpQueryParam,
                    func.start_line,
                    vec![param.clone()],
                ),
            );
        }
    }

    // Trace assignments
    for assign in &func.assignments {
        // If RHS is a direct taint source
        if let Some((source_kind, src_id)) = identify_taint_source(&assign.expression) {
            tainted_vars.insert(
                assign.variable.clone(),
                (source_kind, assign.line, vec![src_id]),
            );
            continue;
        }

        // Check if RHS derives from an existing tainted variable using identifier boundaries.
        // Track sanitization per sink kind so quoting for one sink does not silence another.
        let snapshot = tainted_vars.clone();
        for (t_var, (src_kind, src_line, props)) in &snapshot {
            if contains_ident(&assign.expression, t_var) {
                let mut new_props = props.clone();
                new_props.push(format!("{} = {}", assign.variable, assign.expression));
                tainted_vars.insert(assign.variable.clone(), (*src_kind, *src_line, new_props));

                for sink_kind in [
                    TaintSinkKind::SqlExecution,
                    TaintSinkKind::CommandExecution,
                    TaintSinkKind::PathTraversal,
                ] {
                    if check_sanitizer(&assign.expression, sink_kind).is_some()
                        || sanitized_vars.contains(&(t_var.clone(), sink_kind))
                    {
                        sanitized_vars.insert((assign.variable.clone(), sink_kind));
                    }
                }
            }
        }
    }

    // Evaluate calls
    for call in &func.calls {
        if let Some(flow) = evaluate_call(call, &tainted_vars, &sanitized_vars, lang) {
            flows.push(flow);
        }
    }

    flows
}

fn evaluate_call(
    call: &AstCallSite,
    tainted_vars: &HashMap<String, (TaintSourceKind, usize, Vec<String>)>,
    sanitized_vars: &HashSet<(String, TaintSinkKind)>,
    _lang: SourceLanguage,
) -> Option<TaintFlowPath> {
    // 1. SQL Injection check
    if SQL_INJECTION_RULE
        .sink_indicators
        .iter()
        .any(|sink| call.callee.contains(sink))
    {
        if let Some(first_arg) = call.raw_args.first() {
            // Is it an interpolated string or concatenation?
            let is_interpolated = first_arg.starts_with("f\"")
                || first_arg.starts_with("f'")
                || first_arg.contains('+')
                || first_arg.contains('`')
                || first_arg.contains("Sprintf(")
                || first_arg.contains("format!(");

            for (t_var, (src_kind, src_line, props)) in tainted_vars {
                if contains_ident(first_arg, t_var)
                    && !sanitized_vars.contains(&(t_var.clone(), TaintSinkKind::SqlExecution))
                {
                    let is_sanitized = call.raw_args.len() > 1
                        || check_sanitizer(first_arg, TaintSinkKind::SqlExecution).is_some();
                    return Some(TaintFlowPath {
                        source_kind: *src_kind,
                        source_identifier: t_var.clone(),
                        source_line: *src_line,
                        propagators: props.clone(),
                        sink_kind: TaintSinkKind::SqlExecution,
                        sink_call: call.callee.clone(),
                        sink_line: call.line,
                        is_sanitized,
                        sanitizer_kind: if is_sanitized {
                            Some(SanitizerKind::ParameterizedQuery)
                        } else {
                            None
                        },
                    });
                }
            }

            if is_interpolated && call.raw_args.len() == 1 {
                return Some(TaintFlowPath {
                    source_kind: TaintSourceKind::HttpQueryParam,
                    source_identifier: first_arg.clone(),
                    source_line: call.line,
                    propagators: vec![],
                    sink_kind: TaintSinkKind::SqlExecution,
                    sink_call: call.callee.clone(),
                    sink_line: call.line,
                    is_sanitized: false,
                    sanitizer_kind: None,
                });
            }
        }
    }

    // 2. Command Injection check
    if COMMAND_INJECTION_RULE
        .sink_indicators
        .iter()
        .any(|sink| call.callee.contains(sink))
    {
        let has_shell_true = call
            .raw_args
            .iter()
            .any(|arg| arg.contains("shell=True") || arg.contains("shell = True"));
        let is_direct_exec = call.callee.contains("exec")
            || call.callee.contains("system")
            || call.callee.contains("Command");

        for arg in &call.raw_args {
            for (t_var, (src_kind, src_line, props)) in tainted_vars {
                if contains_ident(arg, t_var)
                    && !sanitized_vars.contains(&(t_var.clone(), TaintSinkKind::CommandExecution))
                    && (has_shell_true || is_direct_exec)
                {
                    let is_sanitized =
                        check_sanitizer(arg, TaintSinkKind::CommandExecution).is_some();
                    return Some(TaintFlowPath {
                        source_kind: *src_kind,
                        source_identifier: t_var.clone(),
                        source_line: *src_line,
                        propagators: props.clone(),
                        sink_kind: TaintSinkKind::CommandExecution,
                        sink_call: call.callee.clone(),
                        sink_line: call.line,
                        is_sanitized,
                        sanitizer_kind: if is_sanitized {
                            Some(SanitizerKind::ShellQuoteOrArgArray)
                        } else {
                            None
                        },
                    });
                }
            }
        }

        if let Some(first_arg) = call.raw_args.first() {
            if has_shell_true
                || (is_direct_exec
                    && (first_arg.contains('+')
                        || first_arg.contains("f\"")
                        || first_arg.contains('`')))
            {
                return Some(TaintFlowPath {
                    source_kind: TaintSourceKind::CliArgument,
                    source_identifier: first_arg.clone(),
                    source_line: call.line,
                    propagators: vec![],
                    sink_kind: TaintSinkKind::CommandExecution,
                    sink_call: call.callee.clone(),
                    sink_line: call.line,
                    is_sanitized: false,
                    sanitizer_kind: None,
                });
            }
        }
    }

    // 3. Path Traversal check
    if PATH_TRAVERSAL_RULE
        .sink_indicators
        .iter()
        .any(|sink| call.callee.contains(sink))
    {
        if let Some(first_arg) = call.raw_args.first() {
            for (t_var, (src_kind, src_line, props)) in tainted_vars {
                if contains_ident(first_arg, t_var)
                    && !sanitized_vars.contains(&(t_var.clone(), TaintSinkKind::PathTraversal))
                {
                    let is_sanitized =
                        check_sanitizer(first_arg, TaintSinkKind::PathTraversal).is_some();
                    return Some(TaintFlowPath {
                        source_kind: *src_kind,
                        source_identifier: t_var.clone(),
                        source_line: *src_line,
                        propagators: props.clone(),
                        sink_kind: TaintSinkKind::PathTraversal,
                        sink_call: call.callee.clone(),
                        sink_line: call.line,
                        is_sanitized,
                        sanitizer_kind: if is_sanitized {
                            Some(SanitizerKind::PathContainmentGuard)
                        } else {
                            None
                        },
                    });
                }
            }
        }
    }

    None
}

fn analyze_standalone_call(call: &AstCallSite, lang: SourceLanguage) -> Option<TaintFlowPath> {
    let empty_map = HashMap::new();
    let empty_set = HashSet::new();
    evaluate_call(call, &empty_map, &empty_set, lang)
}

fn is_secret_assignment_name(lhs: &str) -> bool {
    let mut name = lhs.trim();
    for prefix in [
        "pub const ",
        "export const ",
        "const ",
        "let mut ",
        "let ",
        "var ",
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            name = rest.trim();
        }
    }
    let name = name.split(':').next().unwrap_or(name).trim();
    let lower = name.to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains(' ')
        || [
            "_label",
            "_name",
            "_header",
            "_url",
            "_path",
            "_file",
            "_env",
            "_ttl",
            "_timeout",
            "_format",
            "_pattern",
            "_hint",
            "_msg",
            "_message",
            "_placeholder",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return false;
    }
    [
        "api_key",
        "apikey",
        "secret_key",
        "private_key",
        "access_key",
        "auth_token",
        "access_token",
        "client_secret",
        "password",
        "passwd",
        "_key",
        "_secret",
        "_token",
    ]
    .iter()
    .any(|suffix| lower == *suffix || lower.ends_with(suffix))
}

fn is_plausible_secret_literal(inner: &str) -> bool {
    if inner.len() < 12 || inner.chars().any(char::is_whitespace) {
        return false;
    }
    if inner.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let lower = inner.to_ascii_lowercase();
    if lower.starts_with("${")
        || lower.starts_with("{{")
        || lower.starts_with('<')
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("example")
        || lower.contains("replace_me")
        || lower.contains("your_")
    {
        return false;
    }
    // Require basic character diversity to skip repeated dummy strings like "xxxxxxxxxxxx".
    let unique: HashSet<char> = inner.chars().collect();
    unique.len() >= 5
}

fn scan_hardcoded_secrets(ast: &ParsedSourceFile) -> Vec<TaintFlowPath> {
    let mut flows = Vec::new();

    for (idx, line) in ast.lines.iter().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();

        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        if rhs.starts_with('=') || !is_secret_assignment_name(lhs) {
            continue;
        }
        let val = rhs.trim().trim_end_matches(';').trim();
        let inner = if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            &val[1..val.len() - 1]
        } else {
            continue;
        };
        if is_plausible_secret_literal(inner)
            && !val.contains("environ")
            && !val.contains("getenv")
            && !val.contains("process.env")
            && !val.contains("std::env::var")
        {
            flows.push(TaintFlowPath {
                source_kind: TaintSourceKind::EnvironmentVariable,
                source_identifier: lhs.trim().to_string(),
                source_line: line_num,
                propagators: vec![],
                sink_kind: TaintSinkKind::HardcodedSecret,
                sink_call: format!("{} = {}", lhs.trim(), val),
                sink_line: line_num,
                is_sanitized: false,
                sanitizer_kind: None,
            });
        }
    }

    flows
}
