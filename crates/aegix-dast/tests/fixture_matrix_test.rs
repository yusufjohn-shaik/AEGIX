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

//! Paired known-bad/known-good response fixtures for DAST header rules.

use aegix_dast::checks::check_security_headers;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn matrix_dir(side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rule-matrix/dast/headers")
        .join(side)
}

fn header_fixture(path: &Path) -> (bool, HeaderMap) {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    let value: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("invalid JSON in {}: {err}", path.display()));

    let is_https = value["https"].as_bool().unwrap_or(false);
    let mut headers = HeaderMap::new();
    let map = value["headers"]
        .as_object()
        .unwrap_or_else(|| panic!("missing headers object in {}", path.display()));
    for (name, val) in map {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .unwrap_or_else(|err| panic!("invalid header name {name}: {err}"));
        let header_value = HeaderValue::from_str(
            val.as_str()
                .unwrap_or_else(|| panic!("header {name} must be a string")),
        )
        .unwrap_or_else(|err| panic!("invalid header value for {name}: {err}"));
        headers.insert(header_name, header_value);
    }
    (is_https, headers)
}

fn finding_ids(path: &Path) -> BTreeSet<String> {
    let (is_https, headers) = header_fixture(path);
    check_security_headers(&headers, is_https, "/")
        .into_iter()
        .map(|finding| finding.id)
        .collect()
}

#[test]
fn dast_header_known_bad_fixtures_trigger_exactly_their_rule() {
    let cases = [
        ("hsts-missing.json", "CG-DAST-HDR-HSTS"),
        ("hsts-invalid.json", "CG-DAST-HDR-HSTS"),
        ("csp-missing.json", "CG-DAST-HDR-CSP"),
        ("csp-unsafe.json", "CG-DAST-HDR-CSP-UNSAFE"),
        ("xframe-missing.json", "CG-DAST-HDR-XFRAME"),
        ("xframe-permissive.json", "CG-DAST-HDR-XFRAME"),
        ("nosniff-missing.json", "CG-DAST-HDR-NOSNIFF"),
        ("nosniff-invalid.json", "CG-DAST-HDR-NOSNIFF"),
        ("cors-wildcard-credentials.json", "CG-DAST-HDR-CORS"),
        ("banner-server.json", "CG-DAST-HDR-BANNER"),
        ("banner-powered-by.json", "CG-DAST-HDR-BANNER"),
    ];

    for (file, expected) in cases {
        let path = matrix_dir("known-bad").join(file);
        let ids = finding_ids(&path);
        assert_eq!(
            ids,
            BTreeSet::from([expected.to_string()]),
            "{} must trigger only {expected}, got {ids:?}",
            path.display()
        );
    }
}

#[test]
fn dast_header_known_good_fixture_produces_no_findings() {
    let path = matrix_dir("known-good").join("secure-headers.json");
    let ids = finding_ids(&path);
    assert!(
        ids.is_empty(),
        "known-good headers produced findings {ids:?}"
    );
}
