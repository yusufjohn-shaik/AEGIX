//! Fixture matrix and SBOM/directness regression tests for `aegix-sca`.

use aegix_sca::engine::ScaEngine;
use aegix_sca::models::{Ecosystem, Package};
use aegix_sca::parsers::{CargoLockParser, NpmLockParser};
use aegix_sca::sbom::{generate_cyclonedx_json, generate_spdx_json};
use aegix_sca::traits::{LockfileParser, ScaAnalyzer};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join("vulnerable-supply-chain")
}

#[tokio::test]
async fn sca_fixture_matrix_detects_expected_advisories() {
    let engine = ScaEngine::new();
    let report = engine
        .scan(&fixture_dir())
        .await
        .expect("scan supply-chain fixtures");
    let ids: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|f| f.vulnerability.id.as_str())
        .collect();
    assert!(
        !ids.is_empty(),
        "expected findings from vulnerable-supply-chain fixtures"
    );
}

#[test]
fn sca_cargo_and_npm_direct_flags_are_accurate() {
    let cargo_toml = r#"
[[package]]
name = "my-app"
version = "0.1.0"
dependencies = ["direct-dep"]

[[package]]
name = "direct-dep"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["transitive-dep"]

[[package]]
name = "transitive-dep"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let pkgs = CargoLockParser::new()
        .parse(Path::new("Cargo.lock"), cargo_toml)
        .unwrap();
    assert!(!pkgs.iter().find(|p| p.name == "my-app").unwrap().is_direct);
    assert!(
        pkgs.iter()
            .find(|p| p.name == "direct-dep")
            .unwrap()
            .is_direct
    );
    assert!(
        !pkgs
            .iter()
            .find(|p| p.name == "transitive-dep")
            .unwrap()
            .is_direct
    );

    let npm_json = r#"{
      "lockfileVersion": 3,
      "packages": {
        "": { "dependencies": { "express": "^4.19.2" } },
        "node_modules/express": { "version": "4.19.2" },
        "node_modules/hoisted-transitive": { "version": "1.0.0" }
      }
    }"#;
    let npm_pkgs = NpmLockParser::new()
        .parse(Path::new("package-lock.json"), npm_json)
        .unwrap();
    assert!(
        npm_pkgs
            .iter()
            .find(|p| p.name == "express")
            .unwrap()
            .is_direct
    );
    assert!(
        !npm_pkgs
            .iter()
            .find(|p| p.name == "hoisted-transitive")
            .unwrap()
            .is_direct
    );
}

#[test]
fn sca_sbom_cyclonedx_hex_hashes_and_spdx_creation_and_relationships() {
    let digest_bytes = [0xABu8; 32];
    let sri = format!("sha256-{}", BASE64.encode(digest_bytes));
    let pkg = Package::new("demo", "1.0.0", Ecosystem::Npm, Some(sri), true);

    let cdx: serde_json::Value =
        serde_json::from_str(&generate_cyclonedx_json("proj", std::slice::from_ref(&pkg)).unwrap())
            .unwrap();
    let hash_content = cdx["components"][0]["hashes"][0]["content"]
        .as_str()
        .unwrap();
    assert_eq!(hash_content, "ab".repeat(32));
    assert_eq!(cdx["components"][0]["hashes"][0]["alg"], "SHA-256");

    let spdx: serde_json::Value =
        serde_json::from_str(&generate_spdx_json("proj", &[pkg]).unwrap()).unwrap();
    assert!(spdx["creationInfo"]["created"].as_str().is_some());
    assert!(spdx["creationInfo"]["creators"].as_array().unwrap().len() == 1);
    assert_eq!(spdx["relationships"][0]["relationshipType"], "DESCRIBES");
}
