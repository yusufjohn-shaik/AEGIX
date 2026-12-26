use crate::error::IacError;
use crate::models::{
    IacDocument, IacFormat, IacResource, K8sManifest, TerraformLocal, TerraformResource,
    TerraformVariable,
};
use std::collections::HashMap;
use std::path::Path;

pub const MAX_IAC_FILE_SIZE: usize = 10 * 1024 * 1024; // 10 MB ceiling
pub const MAX_DOCUMENTS_PER_FILE: usize = 500; // Document stream ceiling
const MAX_HCL_BLOCK_DEPTH: usize = 64; // Nested HCL block recursion ceiling

pub struct IacParser;

/// Tracks HCL lexical state so braces inside strings, comments, and heredocs
/// never change block depth. A crafted `description = "}"` otherwise closes a
/// resource early and can hide every attribute that follows it.
#[derive(Debug, Default)]
struct HclScanState {
    in_block_comment: bool,
    heredoc: Option<String>,
}

impl HclScanState {
    /// Returns the net brace delta for one line, ignoring non-structural braces.
    fn brace_delta(&mut self, line: &str) -> i64 {
        if let Some(terminator) = self.heredoc.clone() {
            if line.trim() == terminator {
                self.heredoc = None;
            }
            return 0;
        }

        let mut delta: i64 = 0;
        let mut chars = line.char_indices().peekable();
        let mut in_string = false;

        while let Some((idx, ch)) = chars.next() {
            if self.in_block_comment {
                if ch == '*' && line[idx + 1..].starts_with('/') {
                    self.in_block_comment = false;
                    chars.next();
                }
                continue;
            }

            if in_string {
                match ch {
                    '\\' => {
                        chars.next();
                    }
                    '"' => in_string = false,
                    _ => {}
                }
                continue;
            }

            match ch {
                '"' => in_string = true,
                '#' => break,
                '/' => {
                    if line[idx + 1..].starts_with('/') {
                        break;
                    }
                    if line[idx + 1..].starts_with('*') {
                        self.in_block_comment = true;
                        chars.next();
                    }
                }
                '<' => {
                    if line[idx + 1..].starts_with('<') {
                        let rest = &line[idx + 2..];
                        let rest = rest.strip_prefix('-').unwrap_or(rest);
                        let marker: String = rest
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !marker.is_empty() {
                            self.heredoc = Some(marker);
                            break;
                        }
                    }
                }
                '{' => delta += 1,
                '}' => delta -= 1,
                _ => {}
            }
        }

        delta
    }
}

impl IacParser {
    pub fn parse_file(path: &Path) -> Result<Vec<IacDocument>, IacError> {
        let content = aegix_core::read_to_string_bounded(path, MAX_IAC_FILE_SIZE as u64)?;
        Self::parse_str(&content, path)
    }

    pub fn parse_str(content: &str, path_hint: &Path) -> Result<Vec<IacDocument>, IacError> {
        let format = Self::detect_format(content, path_hint)?;
        match format {
            IacFormat::KubernetesYaml => Self::parse_k8s_yaml(content, path_hint),
            IacFormat::KubernetesJson => Self::parse_k8s_json(content, path_hint),
            IacFormat::TerraformHcl => Self::parse_terraform_hcl(content, path_hint),
            IacFormat::TerraformJson | IacFormat::TerraformPlanJson => {
                Self::parse_terraform_json(content, path_hint, format)
            }
        }
    }

    pub fn detect_format(content: &str, path_hint: &Path) -> Result<IacFormat, IacError> {
        let path_str = path_hint.to_string_lossy();
        if path_str.ends_with(".tf.json") {
            return Ok(IacFormat::TerraformJson);
        }

        let ext = path_hint
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if ext == "tf" {
            return Ok(IacFormat::TerraformHcl);
        }

        if ext == "json" {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
                if val.get("apiVersion").is_some() && val.get("kind").is_some() {
                    return Ok(IacFormat::KubernetesJson);
                }
                if val.get("format_version").is_some() || val.get("planned_values").is_some() {
                    return Ok(IacFormat::TerraformPlanJson);
                }
                if val.get("resource").is_some() || val.get("variable").is_some() {
                    return Ok(IacFormat::TerraformJson);
                }
            }
            return Err(IacError::UnrecognizedFormat(
                path_hint.display().to_string(),
            ));
        }

        if ext == "yaml" || ext == "yml" {
            return Ok(IacFormat::KubernetesYaml);
        }

        // Fallback content heuristics
        if content.contains("apiVersion:") && content.contains("kind:") {
            return Ok(IacFormat::KubernetesYaml);
        }
        if content.contains("resource \"")
            || content.contains("variable \"")
            || content.contains("locals {")
        {
            return Ok(IacFormat::TerraformHcl);
        }

        Err(IacError::UnrecognizedFormat(
            path_hint.display().to_string(),
        ))
    }

    /// Stream-deserializes multi-document YAML manifests safely.
    fn parse_k8s_yaml(content: &str, path_hint: &Path) -> Result<Vec<IacDocument>, IacError> {
        let mut docs = Vec::new();
        let path_str = path_hint.display().to_string();

        let values =
            match aegix_core::yaml::parse_documents_bounded(content, MAX_DOCUMENTS_PER_FILE) {
                Ok(values) => values,
                Err(aegix_core::yaml::YamlError::TooManyDocuments { limit }) => {
                    return Err(IacError::DocumentCountExceeded {
                        count: limit + 1,
                        max_allowed: MAX_DOCUMENTS_PER_FILE,
                    })
                }
                Err(
                    error @ (aegix_core::yaml::YamlError::BudgetExceeded { .. }
                    | aegix_core::yaml::YamlError::ByteBudgetExceeded { .. }),
                ) => return Err(IacError::YamlBudgetExceeded(error.to_string())),
                Err(aegix_core::yaml::YamlError::Parse(cause)) => {
                    // Gracefully skip unrendered Helm Go-template documents
                    if content.contains("{{") && content.contains("}}") {
                        tracing::debug!(
                            "Skipping unrendered Helm template document in {}",
                            path_str
                        );
                        return Ok(docs);
                    }
                    return Err(IacError::YamlParse(cause));
                }
            };

        let doc_count = values.len();
        for (idx, val) in values.into_iter().enumerate() {
            if val.is_null() {
                continue;
            }

            let json_str = serde_json::to_string(&val).map_err(IacError::JsonParse)?;
            let looks_like_k8s = val.get("apiVersion").is_some() || val.get("kind").is_some();
            match serde_json::from_str::<K8sManifest>(&json_str) {
                Ok(manifest) => {
                    if !manifest.kind.is_empty() {
                        // Avoid cloning the entire multi-document file for every document (O(N^2) blowup).
                        let doc_raw = if doc_count == 1 {
                            content.to_string()
                        } else {
                            json_str
                        };
                        docs.push(IacDocument {
                            document_index: idx,
                            format: IacFormat::KubernetesYaml,
                            file_path: path_str.clone(),
                            resources: vec![IacResource::Kubernetes(Box::new(manifest))],
                            raw_content: doc_raw,
                        });
                    }
                }
                Err(err) if looks_like_k8s => return Err(IacError::JsonParse(err)),
                Err(_) => {}
            }
        }

        Ok(docs)
    }

    fn parse_k8s_json(content: &str, path_hint: &Path) -> Result<Vec<IacDocument>, IacError> {
        let manifest: K8sManifest = serde_json::from_str(content)?;
        Ok(vec![IacDocument {
            document_index: 0,
            format: IacFormat::KubernetesJson,
            file_path: path_hint.display().to_string(),
            resources: vec![IacResource::Kubernetes(Box::new(manifest))],
            raw_content: content.to_string(),
        }])
    }

    /// Structural pure-Rust HCL Block and Attribute Parser.
    pub fn parse_terraform_hcl(
        content: &str,
        path_hint: &Path,
    ) -> Result<Vec<IacDocument>, IacError> {
        let mut resources = Vec::new();
        let mut variables = Vec::new();
        let mut locals = Vec::new();

        let lines: Vec<&str> = content.lines().collect();
        let mut line_idx = 0;

        while line_idx < lines.len() {
            let line = lines[line_idx].trim();

            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                line_idx += 1;
                continue;
            }

            // 1. Match resource blocks: resource "type" "name" {
            if line.starts_with("resource ") && line.ends_with('{') {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let r_type = parts[1].trim_matches('"').to_string();
                    let r_name = parts[2].trim_matches('"').to_string();
                    let start_line = line_idx + 1;

                    let (block_content, end_line) = Self::extract_braced_block(&lines, line_idx);
                    let properties = Self::parse_hcl_attributes(&block_content);

                    resources.push(IacResource::Terraform(Box::new(TerraformResource {
                        resource_type: r_type,
                        resource_name: r_name,
                        properties,
                        line_start: start_line,
                        line_end: end_line,
                    })));

                    line_idx = end_line;
                    continue;
                }
            }

            // 2. Match variable blocks: variable "name" {
            if line.starts_with("variable ") && line.ends_with('{') {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let v_name = parts[1].trim_matches('"').to_string();
                    let start_line = line_idx + 1;
                    let (block_content, end_line) = Self::extract_braced_block(&lines, line_idx);
                    let props = Self::parse_hcl_attributes(&block_content);

                    variables.push(IacResource::TerraformVariable(TerraformVariable {
                        name: v_name,
                        default_value: props.get("default").cloned(),
                        description: props
                            .get("description")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        sensitive: props.get("sensitive").and_then(|v| v.as_bool()),
                        line: start_line,
                    }));

                    line_idx = end_line;
                    continue;
                }
            }

            // 3. Match locals block: locals {
            if line.starts_with("locals") && line.ends_with('{') {
                let start_line = line_idx + 1;
                let (block_content, end_line) = Self::extract_braced_block(&lines, line_idx);
                let props = Self::parse_hcl_attributes(&block_content);

                for (k, v) in props {
                    locals.push(IacResource::TerraformLocal(TerraformLocal {
                        name: k,
                        value: v,
                        line: start_line,
                    }));
                }

                line_idx = end_line;
                continue;
            }

            line_idx += 1;
        }

        let mut all_resources = resources;
        all_resources.extend(variables);
        all_resources.extend(locals);

        Ok(vec![IacDocument {
            document_index: 0,
            format: IacFormat::TerraformHcl,
            file_path: path_hint.display().to_string(),
            resources: all_resources,
            raw_content: content.to_string(),
        }])
    }

    /// Extracts lines inside an open brace `{` until matching closing brace `}`.
    fn extract_braced_block(lines: &[&str], start_line_idx: usize) -> (Vec<String>, usize) {
        let mut state = HclScanState::default();
        let mut depth: i64 = 0;
        let mut block_lines = Vec::new();
        let mut curr = start_line_idx;

        while curr < lines.len() {
            let line = lines[curr];
            depth += state.brace_delta(line);

            if curr > start_line_idx {
                block_lines.push(line.to_string());
            }

            if depth <= 0 && curr >= start_line_idx {
                return (block_lines, curr + 1);
            }
            curr += 1;
        }

        (block_lines, curr)
    }

    /// Structural key-value and nested block extractor for HCL definitions.
    fn parse_hcl_attributes(lines: &[String]) -> HashMap<String, serde_json::Value> {
        Self::parse_hcl_attributes_at_depth(lines, 0)
    }

    /// Bounded nested-block parser.
    ///
    /// Nested bodies are borrowed slices of the original line buffer rather
    /// than copied vectors, so a deeply nested document costs O(lines) time
    /// per level and never allocates a second copy of the remaining input.
    /// Recursion stops at [`MAX_HCL_BLOCK_DEPTH`]; deeper attributes are
    /// represented as an empty object instead of exhausting the stack.
    fn parse_hcl_attributes_at_depth(
        lines: &[String],
        depth: usize,
    ) -> HashMap<String, serde_json::Value> {
        let mut map = HashMap::new();
        let mut idx = 0;

        while idx < lines.len() {
            let trimmed = lines[idx].trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                idx += 1;
                continue;
            }

            // Check for nested block: e.g. ingress { ... } or rule { ... }
            if trimmed.ends_with('{') && !trimmed.contains('=') {
                let block_name = trimmed.trim_end_matches('{').trim().to_string();
                let body_start = idx + 1;
                let mut block_depth: i64 = 1;
                let mut state = HclScanState::default();
                idx = body_start;

                while idx < lines.len() && block_depth > 0 {
                    block_depth += state.brace_delta(lines[idx].as_str());
                    idx += 1;
                }

                let body_end = if block_depth <= 0 { idx - 1 } else { idx };
                let nested_attrs = if depth < MAX_HCL_BLOCK_DEPTH {
                    Self::parse_hcl_attributes_at_depth(&lines[body_start..body_end], depth + 1)
                } else {
                    HashMap::new()
                };
                let nested_json = serde_json::Value::Object(nested_attrs.into_iter().collect());

                // If block already exists (e.g. multiple ingress blocks), convert to array
                if let Some(existing) = map.remove(&block_name) {
                    match existing {
                        serde_json::Value::Array(mut arr) => {
                            arr.push(nested_json);
                            map.insert(block_name, serde_json::Value::Array(arr));
                        }
                        other => {
                            map.insert(
                                block_name,
                                serde_json::Value::Array(vec![other, nested_json]),
                            );
                        }
                    }
                } else {
                    map.insert(block_name, nested_json);
                }
                continue;
            }

            // Key-value attribute: key = value (strip inline comments & collect multiline arrays)
            if let Some((key, val_str)) = trimmed.split_once('=') {
                let k = key.trim().to_string();
                let mut combined = Self::strip_hcl_inline_comment(val_str).trim().to_string();
                if combined.starts_with('[') && !combined.ends_with(']') {
                    while idx + 1 < lines.len() {
                        idx += 1;
                        let cont = Self::strip_hcl_inline_comment(&lines[idx]).trim();
                        if cont.is_empty() {
                            continue;
                        }
                        combined.push(' ');
                        combined.push_str(cont);
                        if cont.ends_with(']') {
                            break;
                        }
                    }
                }
                let v_clean = combined.trim().trim_matches('"');

                if v_clean == "true" {
                    map.insert(k, serde_json::Value::Bool(true));
                } else if v_clean == "false" {
                    map.insert(k, serde_json::Value::Bool(false));
                } else if let Ok(num) = v_clean.parse::<i64>() {
                    map.insert(k, serde_json::Value::Number(num.into()));
                } else if v_clean.starts_with('[') && v_clean.ends_with(']') {
                    let items: Vec<serde_json::Value> = v_clean[1..v_clean.len() - 1]
                        .split(',')
                        .map(|s| serde_json::Value::String(s.trim().trim_matches('"').to_string()))
                        .filter(|v| !v.as_str().unwrap_or("").is_empty())
                        .collect();
                    map.insert(k, serde_json::Value::Array(items));
                } else {
                    map.insert(k, serde_json::Value::String(v_clean.to_string()));
                }
            }
            idx += 1;
        }

        map
    }

    fn parse_terraform_json(
        content: &str,
        path_hint: &Path,
        format: IacFormat,
    ) -> Result<Vec<IacDocument>, IacError> {
        let val: serde_json::Value = serde_json::from_str(content)?;
        let mut resources = Vec::new();

        // Standard Terraform JSON syntax: { "resource": { "type": { "name": { ... } } } }
        if let Some(res_map) = val.get("resource").and_then(|r| r.as_object()) {
            for (r_type, names_val) in res_map {
                if let Some(names_map) = names_val.as_object() {
                    for (r_name, props_val) in names_map {
                        let props = props_val
                            .as_object()
                            .map(|m| m.clone().into_iter().collect())
                            .unwrap_or_default();
                        resources.push(IacResource::Terraform(Box::new(TerraformResource {
                            resource_type: r_type.clone(),
                            resource_name: r_name.clone(),
                            properties: props,
                            line_start: 1,
                            line_end: 1,
                        })));
                    }
                }
            }
        }

        // Terraform Plan JSON syntax: resource_changes (including replacements ["delete", "create"])
        // or fallback to planned_values.root_module.resources.
        if let Some(res_changes) = val.get("resource_changes").and_then(|r| r.as_array()) {
            for rc in res_changes {
                let actions = rc
                    .get("change")
                    .and_then(|c| c.get("actions"))
                    .and_then(|a| a.as_array());
                let is_pure_delete = actions
                    .map(|arr| !arr.is_empty() && arr.iter().all(|v| v.as_str() == Some("delete")))
                    .unwrap_or(false);
                if is_pure_delete {
                    continue;
                }

                let r_type = rc.get("type").and_then(|t| t.as_str()).unwrap_or("unknown");
                let r_name = rc.get("name").and_then(|n| n.as_str()).unwrap_or("unknown");
                let after_props = rc
                    .get("change")
                    .and_then(|c| c.get("after"))
                    .and_then(|a| a.as_object())
                    .map(|m| m.clone().into_iter().collect())
                    .unwrap_or_default();

                resources.push(IacResource::Terraform(Box::new(TerraformResource {
                    resource_type: r_type.to_string(),
                    resource_name: r_name.to_string(),
                    properties: after_props,
                    line_start: 1,
                    line_end: 1,
                })));
            }
        } else if let Some(planned_res) = val
            .pointer("/planned_values/root_module/resources")
            .and_then(|r| r.as_array())
        {
            for pr in planned_res {
                let r_type = pr.get("type").and_then(|t| t.as_str()).unwrap_or("unknown");
                let r_name = pr.get("name").and_then(|n| n.as_str()).unwrap_or("unknown");
                let values_props = pr
                    .get("values")
                    .and_then(|v| v.as_object())
                    .map(|m| m.clone().into_iter().collect())
                    .unwrap_or_default();
                resources.push(IacResource::Terraform(Box::new(TerraformResource {
                    resource_type: r_type.to_string(),
                    resource_name: r_name.to_string(),
                    properties: values_props,
                    line_start: 1,
                    line_end: 1,
                })));
            }
        }

        Ok(vec![IacDocument {
            document_index: 0,
            format,
            file_path: path_hint.display().to_string(),
            resources,
            raw_content: content.to_string(),
        }])
    }

    /// Strip trailing `#` or `//` inline comments outside quoted HCL strings.
    fn strip_hcl_inline_comment(s: &str) -> &str {
        let bytes = s.as_bytes();
        let mut in_quote = false;
        let mut escaped = false;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quote = false;
                }
            } else if b == b'"' {
                in_quote = true;
            } else if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
                return &s[..i];
            }
            i += 1;
        }
        s
    }

    /// Scans raw text to match token key and calculate 1-based line and column.
    pub fn calculate_line_hint(content: &str, token: &str) -> (usize, usize) {
        for (i, line) in content.lines().enumerate() {
            if let Some(col) = line.find(token) {
                return (i + 1, col + 1);
            }
        }
        (1, 1)
    }
}

#[cfg(test)]
mod p1_hcl_state_tests {
    use super::HclScanState;

    #[test]
    fn braces_in_strings_and_comments_are_ignored() {
        let mut state = HclScanState::default();
        assert_eq!(
            state.brace_delta(r#"description = "closing } and opening {""#),
            0
        );
        assert_eq!(state.brace_delta("# comment with }"), 0);
        assert_eq!(state.brace_delta("// comment with {"), 0);
        assert_eq!(state.brace_delta("/* block comment {"), 0);
        assert_eq!(state.brace_delta("still inside the comment }"), 0);
        assert_eq!(state.brace_delta("*/"), 0);
        assert_eq!(state.brace_delta(r#"resource "aws_s3_bucket" "b" {"#), 1);
        assert_eq!(state.brace_delta("}"), -1);
    }

    #[test]
    fn heredoc_braces_are_ignored_until_terminator() {
        let mut state = HclScanState::default();
        assert_eq!(state.brace_delta("policy = <<-EOF"), 0);
        assert_eq!(state.brace_delta(r#"  { "Statement": [] }"#), 0);
        assert_eq!(state.brace_delta("EOF"), 0);
        assert_eq!(state.brace_delta("}"), -1);
    }

    #[test]
    fn deeply_nested_hcl_blocks_are_bounded() {
        let mut content = String::from("resource \"null_resource\" \"x\" {\n");
        for _ in 0..10_000 {
            content.push_str("a {\n");
        }
        content.push_str(&"}\n".repeat(10_000));
        content.push_str("}\n");

        let docs = crate::parser::IacParser::parse_terraform_hcl(
            &content,
            std::path::Path::new("deep.tf"),
        )
        .expect("deep HCL should parse without exhausting memory");

        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].resources.len(), 1);
    }

    #[test]
    fn nested_hcl_blocks_keep_their_attributes() {
        let content = r#"
resource "aws_security_group" "sg" {
  ingress {
    from_port = 22
    to_port = 22
  }
}
"#;
        let docs =
            crate::parser::IacParser::parse_terraform_hcl(content, std::path::Path::new("sg.tf"))
                .expect("nested HCL should parse");

        let crate::models::IacResource::Terraform(resource) = &docs[0].resources[0] else {
            panic!("expected a Terraform resource");
        };
        assert!(resource.properties.contains_key("ingress"));
    }

    #[test]
    fn escaped_quotes_do_not_end_string_state() {
        let mut state = HclScanState::default();
        assert_eq!(
            state.brace_delta(r#"description = "a \"quoted\" } value""#),
            0
        );
        assert_eq!(state.brace_delta("}"), -1);
    }
}
