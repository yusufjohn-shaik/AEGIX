use crate::models::{normalize_package_name, Ecosystem, Package, Vulnerability};
use semver::{Version, VersionReq};

#[derive(Debug, Clone)]
pub struct VulnerabilityDatabase {
    advisories: Vec<Vulnerability>,
}

impl VulnerabilityDatabase {
    pub fn new(advisories: Vec<Vulnerability>) -> Self {
        Self { advisories }
    }

    /// Returns a slice of all advisories loaded in this database.
    pub fn advisories(&self) -> &[Vulnerability] {
        &self.advisories
    }

    /// Build a database from already-validated advisories (for example a
    /// signed content bundle decoded by [`crate::bundle::parse_advisory_bundle`]).
    pub fn from_advisories(advisories: Vec<Vulnerability>) -> Self {
        Self { advisories }
    }

    /// Initializes the embedded catalog of known high-severity open-source vulnerabilities.
    ///
    /// Every identifier, CVE mapping, affected range, and fixed version below is
    /// verified against upstream RustSec / GitHub Advisory Database / NVD entries.
    pub fn embedded() -> Self {
        let advisories = vec![
            // 1. Cargo: chrono (GHSA-cqpr-pcm7-m3jc; no standalone CVE assigned)
            Vulnerability {
                id: "RUSTSEC-2020-0159".to_string(),
                cve: None,
                package_name: "chrono".to_string(),
                ecosystem: Ecosystem::Cargo,
                affected_range: "< 0.4.20".to_string(),
                fixed_version: Some("0.4.20".to_string()),
                summary: "Potential segfault in localtime_r invocations".to_string(),
                details: "On Unix-like platforms, chrono calls localtime_r while another thread may mutate environment variables (such as TZ), which can dereference a dangling pointer and segfault.".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.5,
                epss: 0.12,
            },
            // 2. Cargo: tokio
            Vulnerability {
                id: "RUSTSEC-2021-0124".to_string(),
                cve: Some("CVE-2021-45710".to_string()),
                package_name: "tokio".to_string(),
                ecosystem: Ecosystem::Cargo,
                affected_range: ">= 0.1.14, < 1.8.4 || >= 1.9.0, < 1.13.1".to_string(),
                fixed_version: Some("1.13.1".to_string()),
                summary: "Data race in tokio::sync::oneshot after Receiver::close".to_string(),
                details: "Concurrent send/recv after calling Receiver::close() on a tokio::sync::oneshot channel can cause a data race and memory corruption. Patched in 1.8.4 (for <= 1.8.x) and 1.13.1 (for >= 1.9.0).".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.0,
                epss: 0.08,
            },
            // 3. Cargo: crossbeam-channel (also aliased to CVE-2020-35904)
            Vulnerability {
                id: "RUSTSEC-2020-0052".to_string(),
                cve: Some("CVE-2020-15254".to_string()),
                package_name: "crossbeam-channel".to_string(),
                ecosystem: Ecosystem::Cargo,
                affected_range: ">= 0.4.3, < 0.4.4".to_string(),
                fixed_version: Some("0.4.4".to_string()),
                summary: "Undefined behavior in bounded channel destructor".to_string(),
                details: "crossbeam-channel 0.4.3 assumed Vec::from_iter allocates an exact capacity equal to the element count, causing unsound deallocation in the bounded channel destructor.".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.5,
                epss: 0.05,
            },
            // 4. npm: lodash (zipObjectDeep prototype pollution)
            Vulnerability {
                id: "GHSA-p6mc-m468-83gw".to_string(),
                cve: Some("CVE-2020-8203".to_string()),
                package_name: "lodash".to_string(),
                ecosystem: Ecosystem::Npm,
                affected_range: "< 4.17.19".to_string(),
                fixed_version: Some("4.17.19".to_string()),
                summary: "Prototype Pollution in lodash via zipObjectDeep".to_string(),
                details: "Prototype pollution in lodash allows unprivileged attackers to modify Object.prototype properties via _.zipObjectDeep and related functions.".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.4,
                epss: 0.72,
            },
            // 5. npm: lodash (template command injection)
            Vulnerability {
                id: "GHSA-35jh-r3h4-6jhm".to_string(),
                cve: Some("CVE-2021-23337".to_string()),
                package_name: "lodash".to_string(),
                ecosystem: Ecosystem::Npm,
                affected_range: "< 4.17.21".to_string(),
                fixed_version: Some("4.17.21".to_string()),
                summary: "Command injection in lodash via _.template".to_string(),
                details: "Insufficient validation of template options in lodash before 4.17.21 allows arbitrary code execution through Function() compilation.".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.2,
                epss: 0.65,
            },
            // 6. npm: minimist
            Vulnerability {
                id: "GHSA-xvch-5gv4-984h".to_string(),
                cve: Some("CVE-2021-44906".to_string()),
                package_name: "minimist".to_string(),
                ecosystem: Ecosystem::Npm,
                affected_range: "< 0.2.4 || >= 1.0.0, < 1.2.6".to_string(),
                fixed_version: Some("1.2.6".to_string()),
                summary: "Prototype Pollution in minimist argument parsing".to_string(),
                details: "Minimist is vulnerable to Prototype Pollution via __proto__ argument keys. Patched in 0.2.4 (0.x branch) and 1.2.6 (1.x branch).".to_string(),
                severity: "CRITICAL".to_string(),
                cvss: 9.8,
                epss: 0.85,
            },
            // 7. npm: express
            Vulnerability {
                id: "GHSA-rv95-896h-c2vc".to_string(),
                cve: Some("CVE-2024-29041".to_string()),
                package_name: "express".to_string(),
                ecosystem: Ecosystem::Npm,
                affected_range: "< 4.19.2".to_string(),
                fixed_version: Some("4.19.2".to_string()),
                summary: "Open Redirect in express res.location() and res.redirect()".to_string(),
                details: "Malformed URLs passed to res.location() or res.redirect() in express before 4.19.2 can bypass allow-lists and cause open redirects.".to_string(),
                severity: "MEDIUM".to_string(),
                cvss: 6.1,
                epss: 0.15,
            },
            // 8. PyPI: requests
            Vulnerability {
                id: "GHSA-j8r2-6x86-q33q".to_string(),
                cve: Some("CVE-2023-32681".to_string()),
                package_name: "requests".to_string(),
                ecosystem: Ecosystem::PyPi,
                affected_range: "< 2.31.0".to_string(),
                fixed_version: Some("2.31.0".to_string()),
                summary: "Proxy-Authorization header leak across redirects".to_string(),
                details: "Requests forwards the Proxy-Authorization header when redirected to a different host, exposing proxy credentials.".to_string(),
                severity: "MEDIUM".to_string(),
                cvss: 6.1,
                epss: 0.15,
            },
            // 9. PyPI: urllib3
            Vulnerability {
                id: "GHSA-g4mx-q9vg-27p4".to_string(),
                cve: Some("CVE-2023-45803".to_string()),
                package_name: "urllib3".to_string(),
                ecosystem: Ecosystem::PyPi,
                affected_range: "< 1.26.18 || >= 2.0.0, < 2.0.7".to_string(),
                fixed_version: Some("2.0.7".to_string()),
                summary: "Request body not stripped on cross-origin redirects".to_string(),
                details: "urllib3 does not remove the request body when following a 301/302/303 redirect that changes the HTTP method. Patched in 1.26.18 (1.26.x branch) and 2.0.7 (2.0.x branch).".to_string(),
                severity: "MEDIUM".to_string(),
                cvss: 4.2,
                epss: 0.08,
            },
            // 10. PyPI: Flask
            Vulnerability {
                id: "GHSA-m2qf-hxjv-5gpq".to_string(),
                cve: Some("CVE-2023-30861".to_string()),
                package_name: "flask".to_string(),
                ecosystem: Ecosystem::PyPi,
                affected_range: "< 2.2.5 || >= 2.3.0, < 2.3.2".to_string(),
                fixed_version: Some("2.3.2".to_string()),
                summary: "Session cookie cached by proxies across requests".to_string(),
                details: "Flask may omit the Vary: Cookie header when session.permanent is True, allowing a shared proxy cache to serve one user's session cookie to another. Patched in 2.2.5 (2.2.x branch) and 2.3.2 (2.3.x branch).".to_string(),
                severity: "HIGH".to_string(),
                cvss: 7.5,
                epss: 0.12,
            },
        ];

        Self { advisories }
    }

    /// Evaluates if a given package version matches known security advisories.
    pub fn find_vulnerabilities(&self, package: &Package) -> Vec<Vulnerability> {
        let pkg_semver = parse_package_version(package.ecosystem, &package.version);
        let target_name = normalize_package_name(package.ecosystem, &package.name);

        let mut matches = Vec::new();

        for advisory in &self.advisories {
            if advisory.ecosystem == package.ecosystem
                && normalize_package_name(advisory.ecosystem, &advisory.package_name) == target_name
                && advisory_matches(
                    &advisory.affected_range,
                    &package.version,
                    pkg_semver.as_ref(),
                )
            {
                matches.push(advisory.clone());
            }
        }

        matches
    }
}

fn parse_package_version(ecosystem: Ecosystem, raw: &str) -> Option<Version> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if let Ok(v) = Version::parse(trimmed) {
        return Some(v);
    }
    if ecosystem == Ecosystem::PyPi {
        return normalize_pep440_to_semver(trimmed).and_then(|s| Version::parse(&s).ok());
    }
    None
}

/// Converts common PEP 440 version forms (`2.30`, `1.2.3a1`, `1.2.3rc1`,
/// `1.2.3.dev0`, `1.2.3.post1`) into a comparable SemVer string.
fn normalize_pep440_to_semver(raw: &str) -> Option<String> {
    let (core_and_pre, post_build) = match raw.find(".post") {
        Some(idx) => {
            let suffix = &raw[idx + 5..];
            if suffix.is_empty() || !suffix.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (&raw[..idx], Some(format!("post{suffix}")))
        }
        None => (raw, None),
    };

    let (base, pre) = if let Some(idx) = core_and_pre.find(".dev") {
        let num = &core_and_pre[idx + 4..];
        if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        (&core_and_pre[..idx], Some(format!("dev.{num}")))
    } else if let Some(idx) = core_and_pre.find("rc") {
        let num = &core_and_pre[idx + 2..];
        if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        (&core_and_pre[..idx], Some(format!("rc.{num}")))
    } else if let Some(idx) = core_and_pre.find(['a', 'b']) {
        let marker = core_and_pre.as_bytes()[idx];
        let label = if marker == b'a' { "alpha" } else { "beta" };
        let num = &core_and_pre[idx + 1..];
        if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        (&core_and_pre[..idx], Some(format!("{label}.{num}")))
    } else {
        (core_and_pre, None)
    };

    let base = base.trim_end_matches('.');
    let parts: Vec<&str> = base.split('.').collect();
    if parts.is_empty()
        || parts.len() > 3
        || !parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }

    let major = parts[0];
    let minor = parts.get(1).copied().unwrap_or("0");
    let patch = parts.get(2).copied().unwrap_or("0");

    let mut out = format!("{major}.{minor}.{patch}");
    if let Some(pre) = pre {
        out.push('-');
        out.push_str(&pre);
    }
    if let Some(build) = post_build {
        out.push('+');
        out.push_str(&build);
    }
    Some(out)
}

/// Evaluates `||`-separated version range branches, using explicit SemVer
/// ordering for comparator clauses so pre-release versions (e.g. `0.4.20-alpha.1`)
/// compare accurately against `< 0.4.20`.
fn matches_affected_range(range: &str, version: &Version) -> bool {
    range
        .split("||")
        .map(str::trim)
        .filter(|branch| !branch.is_empty())
        .any(|branch| matches_range_branch(branch, version))
}

fn matches_range_branch(branch: &str, version: &Version) -> bool {
    let clauses: Vec<&str> = branch
        .split(',')
        .map(str::trim)
        .filter(|clause| !clause.is_empty())
        .collect();
    if clauses.is_empty() {
        return false;
    }

    let mut all_comparators = true;
    let mut matched = true;
    for clause in &clauses {
        if let Some((op, rhs)) = parse_comparator(clause) {
            let ok = match op {
                ">=" => version >= &rhs,
                "<=" => version <= &rhs,
                ">" => version > &rhs,
                "<" => version < &rhs,
                "=" | "==" => version == &rhs,
                _ => false,
            };
            if !ok {
                matched = false;
                break;
            }
        } else {
            all_comparators = false;
            break;
        }
    }

    if all_comparators {
        return matched;
    }

    VersionReq::parse(branch)
        .map(|req| req.matches(version))
        .unwrap_or(false)
}

fn parse_comparator(clause: &str) -> Option<(&'static str, Version)> {
    for op in [">=", "<=", "==", ">", "<", "="] {
        if let Some(rest) = clause.strip_prefix(op) {
            let rhs = Version::parse(rest.trim().trim_start_matches(['v', 'V'])).ok()?;
            return Some((op, rhs));
        }
    }
    None
}

fn advisory_matches(range: &str, package_version: &str, pkg_semver: Option<&Version>) -> bool {
    if let Some(version) = pkg_semver {
        if matches_affected_range(range, version) {
            return true;
        }
    }
    // Live OSV entries are cached per exact coordinate and carry an `=version`
    // range. Allow exact string matching too so non-semver versions (for
    // example Go pseudo-versions) still match their own live advisories.
    let Some(exact) = range.strip_prefix('=') else {
        return false;
    };
    let exact = exact.trim();
    let candidate = package_version.trim();
    exact == candidate || exact.trim_start_matches('v') == candidate.trim_start_matches('v')
}
