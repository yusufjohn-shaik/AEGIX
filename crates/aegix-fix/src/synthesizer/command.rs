use super::{
    extract_paren_content, find_matching_paren, normalize_placeholder_template, quote_string,
    read_backtick_template, read_quoted_literal, replace_call_in_line, split_top_level_commas,
    PlaceholderStyle, TAINT_SENTINEL,
};
use crate::error::FixError;
use crate::models::{
    ParsedSourceFile, PatchCategory, SourceLanguage, SurgicalPatch, TaintFlowPath,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum CommandArg {
    Literal(String),
    Tainted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandSpec {
    callee: String,
    program: String,
    args: Vec<CommandArg>,
    extra_args: Vec<String>,
    suffix: String,
}

fn is_shell_program(program: &str) -> bool {
    let name = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "fish"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
    )
}

fn split_shell_words(input: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in input.chars() {
        if let Some(q) = quote {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            in_word = true;
            continue;
        }

        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                in_word = true;
            }
            '\\' => {
                escaped = true;
                in_word = true;
            }
            ch if ch.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            ch => {
                current.push(ch);
                in_word = true;
            }
        }
    }

    if escaped || quote.is_some() {
        return None;
    }
    if in_word {
        words.push(current);
    }
    Some(words)
}

fn validate_spec(
    callee: String,
    program: String,
    args: Vec<CommandArg>,
    extra_args: Vec<String>,
    suffix: String,
) -> Option<CommandSpec> {
    if program.is_empty()
        || program == TAINT_SENTINEL
        || program.contains(TAINT_SENTINEL)
        || is_shell_program(&program)
    {
        return None;
    }
    if !args.iter().any(|arg| matches!(arg, CommandArg::Tainted)) {
        return None;
    }
    if extra_args
        .iter()
        .any(|arg| arg.to_ascii_lowercase().contains("shell"))
    {
        return None;
    }
    Some(CommandSpec {
        callee,
        program,
        args,
        extra_args,
        suffix,
    })
}

fn spec_from_template(callee: &str, template: &str) -> Option<CommandSpec> {
    let words = split_shell_words(template)?;
    let (program, arg_words) = words.split_first()?;
    let mut args = Vec::new();
    for word in arg_words {
        if word == TAINT_SENTINEL {
            args.push(CommandArg::Tainted);
        } else if word.contains(TAINT_SENTINEL) {
            return None;
        } else {
            args.push(CommandArg::Literal(word.clone()));
        }
    }
    validate_spec(
        callee.to_string(),
        program.clone(),
        args,
        Vec::new(),
        String::new(),
    )
}

fn parse_command_expression(
    callee: &str,
    expression: &str,
    source_identifier: &str,
    extra_args: Vec<String>,
) -> Option<CommandSpec> {
    let expression = expression.trim();

    let normalized = if let Some(rest) = expression.strip_prefix('f') {
        let (literal, remainder) = read_quoted_literal(rest)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        normalize_placeholder_template(&literal, source_identifier, PlaceholderStyle::Braces)?
    } else if expression.starts_with('`') {
        let (literal, remainder) = read_backtick_template(expression)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        normalize_placeholder_template(&literal, source_identifier, PlaceholderStyle::DollarBraces)?
    } else if expression.starts_with('"') || expression.starts_with('\'') {
        let (literal, remainder) = read_quoted_literal(expression)?;
        let remainder = remainder.trim();
        let concatenated = remainder.strip_prefix('+')?.trim();
        if concatenated != source_identifier && concatenated != format!("({source_identifier})") {
            return None;
        }
        format!("{} {}", literal.trim_end(), TAINT_SENTINEL)
    } else {
        return None;
    };

    let mut spec = spec_from_template(callee, &normalized)?;
    spec.extra_args = extra_args;
    Some(spec)
}

fn parse_python_argv_list(
    callee: &str,
    expression: &str,
    source_identifier: &str,
    extra_args: Vec<String>,
) -> Option<CommandSpec> {
    let inner = expression
        .trim()
        .strip_prefix('[')?
        .strip_suffix(']')?
        .trim();
    let parts = split_top_level_commas(inner)?;
    let mut iter = parts.iter();

    let program = {
        let part = iter.next()?.trim();
        if part.is_empty() {
            return None;
        }
        let (literal, remainder) = read_quoted_literal(part)?;
        if !remainder.trim().is_empty() {
            return None;
        }
        literal
    };

    let mut args = Vec::new();
    for part in iter {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part == source_identifier {
            args.push(CommandArg::Tainted);
        } else if let Some((literal, remainder)) = read_quoted_literal(part) {
            if !remainder.trim().is_empty() {
                return None;
            }
            args.push(CommandArg::Literal(literal));
        } else {
            return None;
        }
    }

    validate_spec(callee.to_string(), program, args, extra_args, String::new())
}

fn python_extra_args(parts: &[&str]) -> Option<Vec<String>> {
    let mut extras = Vec::new();
    for part in parts.iter().skip(1) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower.starts_with("shell") {
            if lower == "shell=true" || lower == "shell=false" {
                continue;
            }
            return None;
        }
        extras.push(part.to_string());
    }
    Some(extras)
}

fn parse_python_call(line: &str, source_identifier: &str) -> Option<CommandSpec> {
    let line = line.trim();

    if line.contains("os.system") {
        let expression = extract_paren_content(line, "os.system")?;
        let parts = split_top_level_commas(expression)?;
        if parts.len() != 1 {
            return None;
        }
        return parse_command_expression("os.system", parts[0], source_identifier, Vec::new());
    }

    for function in [
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
    ] {
        if !line.contains(function) {
            continue;
        }
        let expression = extract_paren_content(line, function)?;
        let parts = split_top_level_commas(expression)?;
        let first = parts.first()?.trim();
        let extras = python_extra_args(&parts)?;
        if first.starts_with('[') {
            return parse_python_argv_list(function, first, source_identifier, extras);
        }
        return parse_command_expression(function, first, source_identifier, extras);
    }

    None
}

fn parse_javascript_call(line: &str, source_identifier: &str) -> Option<CommandSpec> {
    let line = line.trim();
    if line.contains("execFile(") {
        return None;
    }

    let function = if line.contains("child_process.exec(") {
        "child_process.exec"
    } else if line.contains("execSync(") {
        "execSync"
    } else if line.contains("exec(") {
        "exec"
    } else {
        return None;
    };

    let expression = extract_paren_content(line, function)?;
    let parts = split_top_level_commas(expression)?;
    let first = parts.first()?.trim();
    let mut extras = Vec::new();
    for part in parts.iter().skip(1) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        // execFile accepts an options object; a shell option would defeat the
        // rewrite, so refuse rather than silently preserving it.
        if part.to_ascii_lowercase().contains("shell") {
            return None;
        }
        extras.push(part.to_string());
    }

    parse_command_expression(function, first, source_identifier, extras)
}

fn parse_go_arg(argument: &str, source_identifier: &str) -> Option<CommandArg> {
    let argument = argument.trim();
    if argument == source_identifier {
        return Some(CommandArg::Tainted);
    }
    let (literal, remainder) = read_quoted_literal(argument)?;
    if !remainder.trim().is_empty() {
        return None;
    }
    Some(CommandArg::Literal(literal))
}

fn parse_go_call(line: &str, source_identifier: &str) -> Option<CommandSpec> {
    let content = extract_paren_content(line, "exec.Command")?;
    let parts = split_top_level_commas(content)?;
    if parts.len() < 2 {
        return None;
    }

    let first = parts[0].trim();
    let second = parts[1].trim();
    if let (Some((program, rest)), Some((flag, flag_rest))) =
        (read_quoted_literal(first), read_quoted_literal(second))
    {
        if rest.trim().is_empty()
            && flag_rest.trim().is_empty()
            && is_shell_program(&program)
            && flag == "-c"
        {
            // The intended binary is inside a dynamic script string. Only a
            // fully static program with one tainted token can be rewritten.
            return parse_command_expression(
                "exec.Command",
                parts.get(2)?.trim(),
                source_identifier,
                Vec::new(),
            );
        }
    }

    let (program, remainder) = read_quoted_literal(first)?;
    if !remainder.trim().is_empty() {
        return None;
    }

    let mut args = Vec::new();
    for part in &parts[1..] {
        args.push(parse_go_arg(part, source_identifier)?);
    }
    validate_spec(
        "exec.Command".to_string(),
        program,
        args,
        Vec::new(),
        String::new(),
    )
}

fn parse_rust_call(line: &str, source_identifier: &str) -> Option<CommandSpec> {
    let line = line.trim();
    let prefix = if line.starts_with("std::process::Command::new") {
        "std::process::Command::new"
    } else if line.starts_with("Command::new") {
        "Command::new"
    } else {
        return None;
    };

    let program_open = prefix.len() + line[prefix.len()..].find('(')?;
    let program_close = find_matching_paren(line, program_open)?;
    let (program, remainder) = read_quoted_literal(line[program_open + 1..program_close].trim())?;
    if !remainder.trim().is_empty() {
        return None;
    }

    // Walk the builder chain strictly left to right. Any method other than
    // `.arg()` that appears before another `.arg()` would be dropped by the
    // rewrite, so refuse instead of silently changing behavior.
    let mut args = Vec::new();
    let mut cursor = program_close + 1;
    loop {
        let rest = line[cursor..].trim_start();
        if !rest.starts_with(".arg(") {
            break;
        }
        let method_start = cursor + line[cursor..].find(".arg(")?;
        let argument_open = method_start + ".arg".len();
        let argument_end = find_matching_paren(line, argument_open)?;
        let expression = line[argument_open + 1..argument_end].trim();
        if expression == source_identifier {
            args.push(CommandArg::Tainted);
        } else if let Some((literal, remainder)) = read_quoted_literal(expression) {
            if !remainder.trim().is_empty() {
                return None;
            }
            args.push(CommandArg::Literal(literal));
        } else {
            return None;
        }
        cursor = argument_end + 1;
    }

    let suffix = line[cursor..].to_string();
    if suffix.contains(".arg(") {
        return None;
    }

    validate_spec(
        "Command::new".to_string(),
        program,
        args,
        Vec::new(),
        suffix,
    )
}

fn parse_command_call(
    line: &str,
    source_identifier: &str,
    language: SourceLanguage,
) -> Option<CommandSpec> {
    match language {
        SourceLanguage::Python => parse_python_call(line, source_identifier),
        SourceLanguage::JavaScript | SourceLanguage::TypeScript => {
            parse_javascript_call(line, source_identifier)
        }
        SourceLanguage::Go => parse_go_call(line, source_identifier),
        SourceLanguage::Rust => parse_rust_call(line, source_identifier),
    }
}

fn render_args(args: &[CommandArg], source_identifier: &str) -> String {
    args.iter()
        .map(|arg| match arg {
            CommandArg::Literal(value) => quote_string(value),
            CommandArg::Tainted => source_identifier.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn python_subprocess_binding(ast: &ParsedSourceFile) -> (String, bool) {
    for import in &ast.imports {
        if import.module != "subprocess" {
            continue;
        }
        if let Some(alias) = &import.alias {
            return (alias.clone(), false);
        }
        if import.items.iter().any(|item| item == "subprocess") {
            return ("subprocess".to_string(), false);
        }
    }
    ("subprocess".to_string(), true)
}

fn javascript_binding(ast: &ParsedSourceFile) -> Option<String> {
    for line in &ast.lines {
        let line = line.trim();

        if line.starts_with("import ") && line.contains("child_process") {
            if let Some(rest) = line.strip_prefix("import * as ") {
                if let Some(name) = rest.split_whitespace().next() {
                    if !name.is_empty() && name != "{" && name != "*" {
                        return Some(name.to_string());
                    }
                }
            }
            if let Some(rest) = line.strip_prefix("import ") {
                if let Some(name) = rest.split_whitespace().next() {
                    if !name.is_empty() && name != "{" && name != "*" {
                        return Some(name.to_string());
                    }
                }
            }
        }

        let is_child_process = (line.contains("require('child_process')")
            || line.contains("require(\"child_process\")"))
            && (line.starts_with("const ") || line.starts_with("let ") || line.starts_with("var "));

        if !is_child_process {
            continue;
        }

        if let Some((lhs, _)) = line.split_once('=') {
            let lhs = lhs
                .trim()
                .trim_start_matches("const ")
                .trim_start_matches("let ")
                .trim_start_matches("var ")
                .trim();
            if !lhs.is_empty() && !lhs.contains('{') && !lhs.contains('*') {
                return Some(lhs.to_string());
            }
        }
    }
    None
}

fn go_exec_binding(ast: &ParsedSourceFile) -> Option<(String, bool)> {
    for import in &ast.imports {
        if import.module != "os/exec" {
            continue;
        }
        return match import.alias.as_deref() {
            Some("_") | Some(".") => None,
            Some(alias) => Some((alias.to_string(), false)),
            None => Some(("exec".to_string(), false)),
        };
    }
    Some(("exec".to_string(), true))
}

fn render_python_call(spec: &CommandSpec, taint: &TaintFlowPath, binding: &str) -> String {
    let argv = std::iter::once(quote_string(&spec.program))
        .chain(
            spec.args
                .iter()
                .map(|arg| match arg {
                    CommandArg::Literal(value) => quote_string(value),
                    CommandArg::Tainted => taint.source_identifier.clone(),
                })
                .collect::<Vec<_>>(),
        )
        .collect::<Vec<_>>()
        .join(", ");
    let method = if spec.callee == "os.system" {
        "run"
    } else {
        spec.callee.rsplit('.').next().unwrap_or("run")
    };
    let mut call = format!("{binding}.{method}([{argv}], shell=False");
    for extra in &spec.extra_args {
        call.push_str(", ");
        call.push_str(extra);
    }
    call.push(')');
    call
}

fn render_javascript_call(spec: &CommandSpec, taint: &TaintFlowPath, binding: &str) -> String {
    let argv = render_args(&spec.args, &taint.source_identifier);
    let mut call = format!(
        "{binding}.execFile({}, [{argv}]",
        quote_string(&spec.program)
    );
    for extra in &spec.extra_args {
        call.push_str(", ");
        call.push_str(extra);
    }
    call.push(')');
    call
}

fn render_go_call(spec: &CommandSpec, taint: &TaintFlowPath, binding: &str) -> String {
    let argv = render_args(&spec.args, &taint.source_identifier);
    if argv.is_empty() {
        format!("{binding}.Command({})", quote_string(&spec.program))
    } else {
        format!("{binding}.Command({}, {argv})", quote_string(&spec.program))
    }
}

pub fn synthesize_command_patch(
    taint: &TaintFlowPath,
    ast: &ParsedSourceFile,
) -> Result<Option<SurgicalPatch>, FixError> {
    let line_idx = taint.sink_line.saturating_sub(1);
    if line_idx >= ast.lines.len() {
        return Ok(None);
    }

    let original_line = &ast.lines[line_idx];
    let spec = match parse_command_call(original_line, &taint.source_identifier, ast.language) {
        Some(spec) => spec,
        None => return Ok(None),
    };

    let (new_call, explanation, required_imports) = match ast.language {
        SourceLanguage::Python => {
            let (binding, needs_import) = python_subprocess_binding(ast);
            let call = render_python_call(&spec, taint, &binding);
            let imports = if needs_import {
                vec!["subprocess".to_string()]
            } else {
                Vec::new()
            };
            (
                call,
                "Replace shell string execution with an explicit argv array and shell=False"
                    .to_string(),
                imports,
            )
        }
        SourceLanguage::JavaScript | SourceLanguage::TypeScript => {
            let binding = javascript_binding(ast);
            let needs_import = binding.is_none();
            let call =
                render_javascript_call(&spec, taint, binding.as_deref().unwrap_or("child_process"));
            let imports = if needs_import {
                vec!["child_process".to_string()]
            } else {
                Vec::new()
            };
            (
                call,
                "Replace child_process.exec with execFile and an explicit argv array".to_string(),
                imports,
            )
        }
        SourceLanguage::Go => {
            let (binding, needs_import) = match go_exec_binding(ast) {
                Some(binding) => binding,
                None => return Ok(None),
            };
            let call = render_go_call(&spec, taint, &binding);
            let imports = if needs_import {
                vec!["os/exec".to_string()]
            } else {
                Vec::new()
            };
            (
                call,
                "Replace shell invocation with exec.Command and an explicit argv array".to_string(),
                imports,
            )
        }
        SourceLanguage::Rust => {
            let indent = original_line.len() - original_line.trim_start().len();
            let indent_str = " ".repeat(indent);
            let mut replacement = format!(
                "{indent_str}std::process::Command::new({})",
                quote_string(&spec.program)
            );
            for arg in &spec.args {
                let value = match arg {
                    CommandArg::Literal(value) => quote_string(value),
                    CommandArg::Tainted => taint.source_identifier.clone(),
                };
                replacement.push_str(&format!("\n{indent_str}.arg({value})"));
            }
            replacement.push_str(&spec.suffix);
            (
                replacement,
                "Execute a statically known binary with an explicit argv array".to_string(),
                Vec::new(),
            )
        }
    };

    let replacement_line = if ast.language == SourceLanguage::Rust {
        new_call
    } else {
        match replace_call_in_line(original_line, &spec.callee, &new_call) {
            Some(line) => line,
            None => return Ok(None),
        }
    };

    Ok(Some(SurgicalPatch {
        id: format!("patch-cmd-{}", taint.sink_line),
        rule_id: "CG-CMDI-001".to_string(),
        category: PatchCategory::CommandArgvArray,
        file_path: ast.file_path.clone(),
        target_line_start: taint.sink_line,
        target_line_end: taint.sink_line,
        original_content: original_line.clone(),
        replacement_content: replacement_line,
        required_imports,
        function_name: ast
            .function_at_line(taint.sink_line)
            .map(|function| function.name.clone()),
        source_identifier: Some(taint.source_identifier.clone()),
        explanation,
        confidence: 0.95,
    }))
}
