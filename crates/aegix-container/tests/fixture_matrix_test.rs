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

//! Paired known-bad/known-good fixtures for every built-in Dockerfile rule.

use aegix_container::DockerfileLinter;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn matrix_dir(side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rule-matrix/container")
        .join(side)
}

fn lint_file(path: &Path) -> BTreeSet<String> {
    let content = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    DockerfileLinter::new()
        .lint(&content)
        .unwrap_or_else(|err| panic!("lint failed for {}: {err}", path.display()))
        .into_iter()
        .map(|finding| finding.rule_id)
        .collect()
}

#[test]
fn container_known_bad_fixtures_trigger_exactly_their_rule() {
    let cases = [
        ("root-user.Dockerfile", "CG-CONT-001"),
        ("untagged-base.Dockerfile", "CG-CONT-002"),
        ("curl-pipe.Dockerfile", "CG-CONT-003"),
        ("hardcoded-secret.Dockerfile", "CG-CONT-004"),
        ("missing-healthcheck.Dockerfile", "CG-CONT-005"),
        ("sudo.Dockerfile", "CG-CONT-006"),
        ("add-not-copy.Dockerfile", "CG-CONT-007"),
        ("apt-without-clean.Dockerfile", "CG-CONT-008"),
    ];

    for (file, expected) in cases {
        let path = matrix_dir("known-bad").join(file);
        let ids = lint_file(&path);
        assert_eq!(
            ids,
            BTreeSet::from([expected.to_string()]),
            "{} must trigger only {expected}, got {ids:?}",
            path.display()
        );
    }
}

#[test]
fn container_known_good_fixture_produces_no_findings() {
    let path = matrix_dir("known-good").join("Dockerfile");
    let ids = lint_file(&path);
    assert!(
        ids.is_empty(),
        "known-good Dockerfile produced findings {ids:?}"
    );
}
