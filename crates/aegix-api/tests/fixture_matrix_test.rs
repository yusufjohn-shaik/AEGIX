//! Fixture matrix and bypass regression tests for `aegix-api`.

use aegix_api::linter::DefaultApiLinter;
use aegix_api::parser::{parse_spec_file, parse_spec_str};
use aegix_api::traits::ApiLinter;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn fixture_spec() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join("vulnerable-api")
        .join("openapi.yaml")
}

#[test]
fn api_fixture_matrix_triggers_expected_rules() {
    let spec = parse_spec_file(fixture_spec()).expect("parse openapi fixture");
    let findings = DefaultApiLinter::new().lint(&spec, "openapi.yaml");
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        "CG-API-001",
        "CG-API-002",
        "CG-API-003",
        "CG-API-004",
        "CG-API-005",
        "CG-API-006",
        "CG-API-007",
    ] {
        assert!(
            rules.contains(expected),
            "missing rule {expected} in {rules:?}"
        );
    }
}

#[test]
fn api_security_empty_object_and_localhost_evil_are_flagged() {
    let spec_yaml = r#"
openapi: "3.1.0"
info:
  title: Auth Bypass Spec
  version: "1.0"
servers:
  - url: "http://localhost.evil.com/v1"
security:
  - bearerAuth: []
paths:
  /admin/users/{id}:
    get:
      security:
        - bearerAuth: []
        - {}
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: ok
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
"#;
    let spec = parse_spec_str(spec_yaml, None).expect("parse spec");
    let findings = DefaultApiLinter::new().lint(&spec, "auth.yaml");
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("CG-API-001"));
    assert!(rules.contains("CG-API-002"));
    assert!(rules.contains("CG-API-003"));
    assert!(rules.contains("CG-API-007"));

    // Verify RFC 6901 pointer escaping (`~` -> `~0`, `/` -> `~1`, never `~01`).
    let f = findings.iter().find(|f| f.rule_id == "CG-API-001").unwrap();
    assert!(
        !f.json_pointer.contains("~01"),
        "JSON Pointer must not double-escape slashes: {}",
        f.json_pointer
    );
}

#[test]
fn api_rfc6901_cross_file_ref_and_31_siblings() {
    let dir = std::env::temp_dir().join(format!("aegix_api_ref_fix_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    fs::write(
        dir.join("common.json"),
        r##"{
          "components": {
            "schemas": {
              "a/b~c": {
                "type": "object",
                "properties": {
                  "role": { "$ref": "#/components/schemas/Role" }
                }
              },
              "Role": { "type": "string" }
            }
          }
        }"##,
    )
    .unwrap();

    let root_spec = dir.join("root.json");
    fs::write(
        &root_spec,
        r##"{
          "openapi": "3.1.0",
          "info": { "title": "Ref Test", "version": "1.0" },
          "paths": {
            "/users": {
              "post": {
                "requestBody": {
                  "content": {
                    "application/json": {
                      "schema": {
                        "$ref": "common.json#/components/schemas/a~1b~0c",
                        "properties": {
                          "password": { "type": "string", "readOnly": true }
                        }
                      }
                    }
                  }
                },
                "responses": { "200": { "description": "ok" } }
              }
            }
          },
          "components": {
            "schemas": {
              "Role": { "type": "integer" }
            }
          }
        }"##,
    )
    .unwrap();

    let parsed = parse_spec_file(&root_spec).expect("parse cross-file spec");
    let body = parsed.operations[0]
        .request_body
        .as_ref()
        .unwrap()
        .content_types
        .get("application/json")
        .unwrap();
    // Role must resolve against common.json (string), NOT root.json (integer).
    assert_eq!(
        body.properties.get("role").unwrap().schema_type.as_deref(),
        Some("string")
    );
    // OpenAPI 3.1 sibling property `password` must be preserved.
    assert!(body.properties.contains_key("password"));
    assert!(body.properties.get("password").unwrap().read_only);

    let _ = fs::remove_dir_all(&dir);
}
