//! Specification ingestion, format normalization, and cycle-safe reference resolution.

use crate::error::ApiError;
use crate::models::{
    ApiSpec, Operation, ParamLocation, Parameter, RequestBody, Response, SchemaNode,
    SecurityScheme, SpecVersion,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SPEC_SIZE_BYTES: u64 = 10 * 1024 * 1024; // 10 MB
const MAX_REF_DEPTH: usize = 32;

/// Read a specification file with strict type and size bounds.
///
/// Only regular files are accepted, symlinks are refused via `O_NOFOLLOW`, and
/// reads are capped at `MAX_SPEC_SIZE_BYTES` so device files, FIFOs, and
/// unbounded streams cannot hang or exhaust the process.
fn read_bounded_spec(path: &Path) -> Result<String, ApiError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ApiError::InvalidSpec(format!(
            "Specification path '{}' is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_SPEC_SIZE_BYTES {
        return Err(ApiError::InvalidSpec(format!(
            "Specification file size exceeds maximum limit of 10 MB: {} bytes",
            metadata.len()
        )));
    }

    let content = aegix_core::read_to_string_bounded(path, MAX_SPEC_SIZE_BYTES)?;
    Ok(content)
}

/// Escape a single RFC 6901 JSON Pointer reference token (`~` before `/`).
pub(crate) fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Parse an OpenAPI 3.0, 3.1, or Swagger 2.0 specification from a file path.
pub fn parse_spec_file(path: impl AsRef<Path>) -> Result<ApiSpec, ApiError> {
    let path = path.as_ref();
    let content = read_bounded_spec(path)?;

    // `Path::parent()` returns `Some("")` for a bare filename such as `spec.yaml`.
    // Resolve that (and any other non-canonical parent) against the current
    // directory so external $ref containment always has a real base directory.
    let spec_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => std::env::current_dir()?,
    };
    let spec_dir = spec_dir.canonicalize().map_err(|e| {
        ApiError::InvalidSpec(format!(
            "Cannot resolve specification directory '{}': {e}",
            spec_dir.display()
        ))
    })?;

    parse_spec_str(&content, Some(&spec_dir))
}

/// Parse an OpenAPI 3.0, 3.1, or Swagger 2.0 specification from a string slice.
pub fn parse_spec_str(content: &str, spec_dir: Option<&Path>) -> Result<ApiSpec, ApiError> {
    let root: Value = if let Ok(val) = serde_json::from_str::<Value>(content) {
        val
    } else {
        aegix_core::yaml::parse_value_bounded(content).map_err(|error| match error {
            aegix_core::yaml::YamlError::Parse(cause) => ApiError::YamlParse(cause),
            other => ApiError::YamlBudgetExceeded(other.to_string()),
        })?
    };

    let version = detect_version(&root)?;
    let title = root
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(|t| t.as_str())
        .unwrap_or("Untitled API")
        .to_string();

    let spec_version = root
        .get("info")
        .and_then(|i| i.get("version"))
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0")
        .to_string();

    let servers = extract_servers(&root, version);
    let security_definitions = extract_security_definitions(&root, version);
    let global_security = extract_security_requirements(root.get("security"));

    let mut parser_ctx = ParserContext {
        root: &root,
        root_dir: spec_dir.map(|p| p.to_path_buf()),
        total_nodes: 0,
        schema_cache: HashMap::new(),
    };

    let operations = extract_operations(&mut parser_ctx, version, &global_security)?;

    Ok(ApiSpec {
        version,
        title,
        spec_version,
        servers,
        operations,
        security_definitions,
    })
}

fn detect_version(root: &Value) -> Result<SpecVersion, ApiError> {
    if let Some(swagger) = root.get("swagger").and_then(|s| s.as_str()) {
        if swagger.starts_with("2.") {
            return Ok(SpecVersion::Swagger2);
        }
    }

    if let Some(openapi) = root.get("openapi").and_then(|o| o.as_str()) {
        if openapi.starts_with("3.0") {
            return Ok(SpecVersion::OpenApi30);
        } else if openapi.starts_with("3.1") {
            return Ok(SpecVersion::OpenApi31);
        }
    }

    Err(ApiError::UnsupportedVersion(
        "Missing or unsupported 'openapi' (3.0/3.1) or 'swagger' (2.0) version field".to_string(),
    ))
}

fn extract_servers(root: &Value, version: SpecVersion) -> Vec<String> {
    let mut servers = Vec::new();

    match version {
        SpecVersion::OpenApi30 | SpecVersion::OpenApi31 => {
            if let Some(servers_arr) = root.get("servers").and_then(|s| s.as_array()) {
                for s in servers_arr {
                    if let Some(url) = s.get("url").and_then(|u| u.as_str()) {
                        servers.push(url.to_string());
                    }
                }
            }
        }
        SpecVersion::Swagger2 => {
            let host = root.get("host").and_then(|h| h.as_str()).unwrap_or("");
            let base_path = root.get("basePath").and_then(|b| b.as_str()).unwrap_or("");
            let schemes = root
                .get("schemes")
                .and_then(|s| s.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_else(|| vec!["https".to_string()]);

            if !host.is_empty() {
                for scheme in schemes {
                    servers.push(format!("{}://{}{}", scheme, host, base_path));
                }
            }
        }
    }

    servers
}

fn extract_security_definitions(
    root: &Value,
    version: SpecVersion,
) -> HashMap<String, SecurityScheme> {
    let mut map = HashMap::new();

    let defs = match version {
        SpecVersion::OpenApi30 | SpecVersion::OpenApi31 => root
            .get("components")
            .and_then(|c| c.get("securitySchemes")),
        SpecVersion::Swagger2 => root.get("securityDefinitions"),
    };

    if let Some(defs_map) = defs.and_then(|d| d.as_object()) {
        for (name, val) in defs_map {
            let scheme_type = val
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("unknown")
                .to_string();
            let sec_name = val
                .get("name")
                .and_then(|n| n.as_str())
                .map(|s| s.to_string());
            let location = val
                .get("in")
                .and_then(|i| i.as_str())
                .map(|s| s.to_string());
            let scheme = val
                .get("scheme")
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());

            map.insert(
                name.clone(),
                SecurityScheme {
                    scheme_type,
                    name: sec_name,
                    location,
                    scheme,
                },
            );
        }
    }

    map
}

fn extract_security_requirements(val: Option<&Value>) -> Vec<HashMap<String, Vec<String>>> {
    let mut res = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let mut req = HashMap::new();
                for (k, v) in obj {
                    let scopes = v
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|s| s.as_str().map(|str_val| str_val.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    req.insert(k.clone(), scopes);
                }
                res.push(req);
            }
        }
    }
    res
}

struct ParserContext<'a> {
    root: &'a Value,
    /// Canonical base directory of the root specification (confines all local `$ref` reads).
    root_dir: Option<PathBuf>,
    total_nodes: usize,
    /// Cache keyed by `(canonical_doc_id, json_pointer_fragment)` so cross-file
    /// `#/definitions/...` pointers never collide across documents.
    schema_cache: HashMap<(String, String), Box<SchemaNode>>,
}

fn extract_operations(
    ctx: &mut ParserContext,
    version: SpecVersion,
    global_security: &[HashMap<String, Vec<String>>],
) -> Result<Vec<Operation>, ApiError> {
    let mut operations = Vec::new();

    let paths_obj = match ctx.root.get("paths").and_then(|p| p.as_object()) {
        Some(p) => p,
        None => return Ok(operations),
    };

    for (path_str, path_val) in paths_obj {
        let is_admin = is_admin_path(path_str);
        let is_public = is_public_path(path_str);

        // Path-level parameters
        let path_params = parse_parameters(ctx, path_val.get("parameters"), version)?;

        for method in &["get", "post", "put", "delete", "patch", "head", "options"] {
            if let Some(op_val) = path_val.get(*method) {
                let operation_id = op_val
                    .get("operationId")
                    .and_then(|o| o.as_str())
                    .map(|s| s.to_string());
                let summary = op_val
                    .get("summary")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());

                // Operation parameters
                let mut op_params = parse_parameters(ctx, op_val.get("parameters"), version)?;

                // Combine path params with op params (op params override path params by name+location)
                let mut combined_params = path_params.clone();
                for p in op_params.drain(..) {
                    if let Some(idx) = combined_params
                        .iter()
                        .position(|cp| cp.name == p.name && cp.location == p.location)
                    {
                        combined_params[idx] = p;
                    } else {
                        combined_params.push(p);
                    }
                }

                // Request body
                let request_body = match version {
                    SpecVersion::OpenApi30 | SpecVersion::OpenApi31 => {
                        parse_openapi_request_body(ctx, op_val.get("requestBody"))?
                    }
                    SpecVersion::Swagger2 => {
                        // In Swagger 2.0, body parameters have in: "body"
                        parse_swagger_body_parameter(ctx, op_val.get("parameters"))?
                    }
                };

                // Responses
                let responses = parse_responses(ctx, op_val.get("responses"), version)?;

                // Security: if op has explicit security field, use it (even if empty `[]`), else inherit global
                let security = if op_val.get("security").is_some() {
                    extract_security_requirements(op_val.get("security"))
                } else {
                    global_security.to_vec()
                };

                operations.push(Operation {
                    method: method.to_uppercase(),
                    path: path_str.clone(),
                    operation_id,
                    summary,
                    parameters: combined_params,
                    request_body,
                    responses,
                    security,
                    is_admin_route: is_admin,
                    is_public_exempt: is_public,
                });
            }
        }
    }

    Ok(operations)
}

fn is_admin_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/admin")
        || lower.starts_with("/internal")
        || lower.starts_with("/mgmt")
        || lower.starts_with("/api/admin")
        || lower.starts_with("/api/internal")
}

fn is_public_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/health")
        || lower.starts_with("/metrics")
        || lower.starts_with("/docs")
        || lower.starts_with("/swagger")
        || lower.starts_with("/login")
        || lower.starts_with("/auth/login")
        || lower.starts_with("/.well-known")
}

fn parse_root_schema(ctx: &mut ParserContext, val: &Value) -> Result<SchemaNode, ApiError> {
    let root = ctx.root;
    let root_dir = ctx.root_dir.clone();
    let mut call_stack = HashSet::new();
    parse_schema_node(ctx, "", root, root_dir.as_deref(), val, 0, &mut call_stack)
}

fn parse_parameters(
    ctx: &mut ParserContext,
    val: Option<&Value>,
    _version: SpecVersion,
) -> Result<Vec<Parameter>, ApiError> {
    let mut params = Vec::new();
    let arr = match val.and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return Ok(params),
    };

    for item in arr {
        let name = match item.get("name").and_then(|n| n.as_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        let location = match item.get("in").and_then(|i| i.as_str()) {
            Some("path") => ParamLocation::Path,
            Some("query") => ParamLocation::Query,
            Some("header") => ParamLocation::Header,
            Some("cookie") => ParamLocation::Cookie,
            Some("body") => ParamLocation::Body,
            _ => continue,
        };

        let required = item
            .get("required")
            .and_then(|r| r.as_bool())
            .unwrap_or(location == ParamLocation::Path);

        // Schema resolution: in OpenAPI 3.x schema is under param.schema.
        // In Swagger 2.0 query/path params have schema fields at param level.
        let schema_val = item.get("schema").unwrap_or(item);
        let schema_node = parse_root_schema(ctx, schema_val)?;

        params.push(Parameter {
            name,
            location,
            required,
            schema: Some(Box::new(schema_node)),
        });
    }

    Ok(params)
}

fn parse_openapi_request_body(
    ctx: &mut ParserContext,
    val: Option<&Value>,
) -> Result<Option<RequestBody>, ApiError> {
    let body_val = match val {
        Some(v) => v,
        None => return Ok(None),
    };

    let required = body_val
        .get("required")
        .and_then(|r| r.as_bool())
        .unwrap_or(false);

    let mut content_types = HashMap::new();
    if let Some(content_obj) = body_val.get("content").and_then(|c| c.as_object()) {
        for (mime, media_type) in content_obj {
            if let Some(schema_val) = media_type.get("schema") {
                let schema_node = parse_root_schema(ctx, schema_val)?;
                content_types.insert(mime.clone(), Box::new(schema_node));
            }
        }
    }

    Ok(Some(RequestBody {
        required,
        content_types,
    }))
}

fn parse_swagger_body_parameter(
    ctx: &mut ParserContext,
    val: Option<&Value>,
) -> Result<Option<RequestBody>, ApiError> {
    let arr = match val.and_then(|v| v.as_array()) {
        Some(a) => a,
        None => return Ok(None),
    };

    for item in arr {
        if item.get("in").and_then(|i| i.as_str()) == Some("body") {
            let required = item
                .get("required")
                .and_then(|r| r.as_bool())
                .unwrap_or(false);

            let mut content_types = HashMap::new();
            if let Some(schema_val) = item.get("schema") {
                let schema_node = parse_root_schema(ctx, schema_val)?;
                content_types.insert("application/json".to_string(), Box::new(schema_node));
            }

            return Ok(Some(RequestBody {
                required,
                content_types,
            }));
        }
    }

    Ok(None)
}

fn parse_responses(
    ctx: &mut ParserContext,
    val: Option<&Value>,
    version: SpecVersion,
) -> Result<HashMap<String, Response>, ApiError> {
    let mut map = HashMap::new();
    let resp_obj = match val.and_then(|v| v.as_object()) {
        Some(o) => o,
        None => return Ok(map),
    };

    for (code, resp_val) in resp_obj {
        let description = resp_val
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();

        let mut content_types = HashMap::new();

        match version {
            SpecVersion::OpenApi30 | SpecVersion::OpenApi31 => {
                if let Some(content) = resp_val.get("content").and_then(|c| c.as_object()) {
                    for (mime, media) in content {
                        if let Some(schema_val) = media.get("schema") {
                            let node = parse_root_schema(ctx, schema_val)?;
                            content_types.insert(mime.clone(), Box::new(node));
                        }
                    }
                }
            }
            SpecVersion::Swagger2 => {
                if let Some(schema_val) = resp_val.get("schema") {
                    let node = parse_root_schema(ctx, schema_val)?;
                    content_types.insert("application/json".to_string(), Box::new(node));
                }
            }
        }

        map.insert(
            code.clone(),
            Response {
                description,
                content_types,
            },
        );
    }

    Ok(map)
}

fn parse_schema_node(
    ctx: &mut ParserContext,
    doc_id: &str,
    doc_root: &Value,
    doc_dir: Option<&Path>,
    val: &Value,
    depth: usize,
    call_stack: &mut HashSet<(String, String)>,
) -> Result<SchemaNode, ApiError> {
    if depth > MAX_REF_DEPTH {
        return Err(ApiError::RecursionLimitExceeded(depth));
    }

    ctx.total_nodes += 1;
    if ctx.total_nodes > 50_000 {
        return Err(ApiError::InvalidSpec(
            "Specification schema node budget exceeded (50,000 nodes)".to_string(),
        ));
    }

    // Check $ref (supporting cross-file document scoping and OpenAPI 3.1 siblings).
    if let Some(ref_str) = val.get("$ref").and_then(|r| r.as_str()) {
        // Security check: reject network URIs to prevent SSRF
        if ref_str.starts_with("http://")
            || ref_str.starts_with("https://")
            || ref_str.starts_with("ftp://")
        {
            return Err(ApiError::ExternalNetworkRefForbidden(ref_str.to_string()));
        }

        let (file_part, fragment) = match ref_str.split_once('#') {
            Some((f, frag)) => (f, frag),
            None => (ref_str, ""),
        };

        let (target_doc_id, target_root_owned, target_dir_owned) = if file_part.is_empty() {
            (doc_id.to_string(), None, doc_dir.map(|p| p.to_path_buf()))
        } else {
            let base_dir = doc_dir.ok_or_else(|| {
                ApiError::InvalidSpec(format!(
                    "Cannot resolve relative external reference without spec directory: {ref_str}"
                ))
            })?;
            let root_boundary = ctx.root_dir.as_deref().unwrap_or(base_dir);
            let (loaded_id, loaded_root, loaded_dir) =
                load_local_ref_document(base_dir, root_boundary, file_part, ref_str)?;
            (loaded_id, Some(loaded_root), Some(loaded_dir))
        };

        let cache_key = (target_doc_id.clone(), fragment.to_string());

        // Branch cycle tracking scoped by (document, pointer).
        let mut base_node = if call_stack.contains(&cache_key) {
            SchemaNode {
                ref_path: Some(ref_str.to_string()),
                ..Default::default()
            }
        } else if let Some(cached) = ctx.schema_cache.get(&cache_key) {
            (**cached).clone()
        } else {
            let active_root = target_root_owned.as_ref().unwrap_or(doc_root);
            let resolved_val = resolve_json_pointer(active_root, fragment).ok_or_else(|| {
                ApiError::InvalidSpec(format!("Unresolvable internal $ref pointer: {ref_str}"))
            })?;
            call_stack.insert(cache_key.clone());
            let mut parsed = parse_schema_node(
                ctx,
                &target_doc_id,
                active_root,
                target_dir_owned.as_deref(),
                &resolved_val,
                depth + 1,
                call_stack,
            )?;
            call_stack.remove(&cache_key);
            parsed.ref_path = Some(ref_str.to_string());
            ctx.schema_cache.insert(cache_key, Box::new(parsed.clone()));
            parsed
        };

        // OpenAPI 3.1 / JSON Schema 2020-12: merge sibling keywords onto a fresh clone.
        let has_siblings = val
            .as_object()
            .is_some_and(|obj| obj.keys().any(|k| k != "$ref"));
        if has_siblings {
            let sibling_node =
                parse_schema_fields(ctx, doc_id, doc_root, doc_dir, val, depth + 1, call_stack)?;
            merge_schema_siblings(&mut base_node, sibling_node);
        }

        return Ok(base_node);
    }

    parse_schema_fields(ctx, doc_id, doc_root, doc_dir, val, depth, call_stack)
}

fn merge_schema_siblings(base: &mut SchemaNode, sibling: SchemaNode) {
    if sibling.schema_type.is_some() {
        base.schema_type = sibling.schema_type;
    }
    if sibling.format.is_some() {
        base.format = sibling.format;
    }
    if sibling.read_only {
        base.read_only = true;
    }
    if sibling.write_only {
        base.write_only = true;
    }
    if sibling.minimum.is_some() {
        base.minimum = sibling.minimum;
    }
    if sibling.maximum.is_some() {
        base.maximum = sibling.maximum;
    }
    if sibling.min_length.is_some() {
        base.min_length = sibling.min_length;
    }
    if sibling.max_length.is_some() {
        base.max_length = sibling.max_length;
    }
    if sibling.pattern.is_some() {
        base.pattern = sibling.pattern;
    }
    if sibling.items.is_some() {
        base.items = sibling.items;
    }
    for req in sibling.required {
        if !base.required.contains(&req) {
            base.required.push(req);
        }
    }
    for (k, v) in sibling.properties {
        base.properties.insert(k, v);
    }
}

fn parse_schema_fields(
    ctx: &mut ParserContext,
    doc_id: &str,
    doc_root: &Value,
    doc_dir: Option<&Path>,
    val: &Value,
    depth: usize,
    call_stack: &mut HashSet<(String, String)>,
) -> Result<SchemaNode, ApiError> {
    let schema_type = val.get("type").and_then(|t| {
        if let Some(s) = t.as_str() {
            Some(s.to_string())
        } else if let Some(arr) = t.as_array() {
            // OpenAPI 3.1 type union (e.g. ["string", "null"])
            arr.iter().find_map(|v| v.as_str()).map(|s| s.to_string())
        } else {
            None
        }
    });

    let format = val
        .get("format")
        .and_then(|f| f.as_str())
        .map(|s| s.to_string());
    let read_only = val
        .get("readOnly")
        .and_then(|r| r.as_bool())
        .unwrap_or(false);
    let write_only = val
        .get("writeOnly")
        .and_then(|w| w.as_bool())
        .unwrap_or(false);
    let minimum = val.get("minimum").and_then(|m| m.as_f64());
    let maximum = val.get("maximum").and_then(|m| m.as_f64());
    let min_length = val
        .get("minLength")
        .and_then(|m| m.as_u64())
        .map(|u| u as usize);
    let max_length = val
        .get("maxLength")
        .and_then(|m| m.as_u64())
        .map(|u| u as usize);
    let pattern = val
        .get("pattern")
        .and_then(|p| p.as_str())
        .map(|s| s.to_string());

    let required = val
        .get("required")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    let mut properties = HashMap::new();
    if let Some(props_obj) = val.get("properties").and_then(|p| p.as_object()) {
        for (prop_name, prop_val) in props_obj {
            let child = parse_schema_node(
                ctx,
                doc_id,
                doc_root,
                doc_dir,
                prop_val,
                depth + 1,
                call_stack,
            )?;
            properties.insert(prop_name.clone(), Box::new(child));
        }
    }

    let items = if let Some(items_val) = val.get("items") {
        let child = parse_schema_node(
            ctx,
            doc_id,
            doc_root,
            doc_dir,
            items_val,
            depth + 1,
            call_stack,
        )?;
        Some(Box::new(child))
    } else {
        None
    };

    Ok(SchemaNode {
        schema_type,
        format,
        properties,
        items,
        required,
        read_only,
        write_only,
        minimum,
        maximum,
        min_length,
        max_length,
        pattern,
        ref_path: None,
    })
}

/// Resolve an RFC 6901 JSON Pointer by splitting on `/` before unescaping `~1` then `~0`.
fn resolve_json_pointer(root: &Value, pointer: &str) -> Option<Value> {
    if pointer.is_empty() {
        return Some(root.clone());
    }
    let rest = pointer.strip_prefix('/')?;
    let mut curr = root;
    for raw_seg in rest.split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        match curr {
            Value::Object(map) => curr = map.get(&seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                curr = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(curr.clone())
}

fn load_local_ref_document(
    base_dir: &Path,
    root_boundary: &Path,
    file_path_str: &str,
    ref_str: &str,
) -> Result<(String, Value, PathBuf), ApiError> {
    let target_path = base_dir.join(file_path_str);
    let canonical_boundary = root_boundary.canonicalize().map_err(|e| {
        ApiError::InvalidRefPath(format!(
            "Cannot resolve specification directory '{}' for local $ref: {e}",
            root_boundary.display()
        ))
    })?;
    let canonical_target = target_path
        .canonicalize()
        .map_err(|_| ApiError::InvalidRefPath(format!("File does not exist: {ref_str}")))?;

    if !canonical_target.starts_with(&canonical_boundary) {
        return Err(ApiError::InvalidRefPath(format!(
            "Local $ref path escapes specification directory: {ref_str}"
        )));
    }

    let file_content = read_bounded_spec(&canonical_target)?;
    let file_root: Value = if let Ok(val) = serde_json::from_str::<Value>(&file_content) {
        val
    } else {
        aegix_core::yaml::parse_value_bounded(&file_content).map_err(|error| match error {
            aegix_core::yaml::YamlError::Parse(cause) => ApiError::YamlParse(cause),
            other => ApiError::YamlBudgetExceeded(other.to_string()),
        })?
    };

    let target_dir = canonical_target
        .parent()
        .unwrap_or(&canonical_boundary)
        .to_path_buf();
    let doc_id = canonical_target.to_string_lossy().into_owned();
    Ok((doc_id, file_root, target_dir))
}
