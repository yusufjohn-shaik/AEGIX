//! Package definition and metadata generators (Homebrew, Debian, RPM, and OCI Dockerfile).

#![deny(unsafe_code)]

use crate::models::PackageMetadata;
use crate::traits::PackageGenerator;

/// Generator producing package manifests and distribution container definitions.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPackageGenerator;

impl PackageGenerator for DefaultPackageGenerator {
    fn generate_homebrew(&self, meta: &PackageMetadata) -> String {
        format!(
            r##"class Aegix < Formula
  desc "{desc}"
  homepage "{homepage}"
  version "{version}"
  license "{license}"

  url "{url}"
  sha256 "{sha256}"

  def install
    bin.install "aegix"
  end

  test do
    assert_match "aegix #{{version}}", shell_output("#{{bin}}/aegix --version")
  end
end
"##,
            desc = meta.description,
            homepage = meta.homepage,
            version = meta.version,
            license = meta.license,
            url = meta.archive_url,
            sha256 = meta.archive_sha256
        )
    }

    fn generate_debian_control(&self, meta: &PackageMetadata) -> String {
        format!(
            r#"Package: {name}
Version: {version}
Section: utils
Priority: optional
Architecture: {arch}
Maintainer: {maintainer}
Description: {desc}
 Homepage: {homepage}
"#,
            name = meta.name,
            version = meta.version,
            arch = meta.target_triple.debian_arch(),
            maintainer = meta.maintainer,
            desc = meta.description,
            homepage = meta.homepage
        )
    }

    fn generate_rpm_spec(&self, meta: &PackageMetadata) -> String {
        format!(
            r#"Name:           {name}
Version:        {version}
Release:        1%{{?dist}}
Summary:        {desc}
License:        {license}
URL:            {homepage}

%description
{desc}

%install
mkdir -p %{{buildroot}}%{{_bindir}}
install -m 0755 aegix %{{buildroot}}%{{_bindir}}/aegix

%files
%{{_bindir}}/aegix
"#,
            name = meta.name,
            version = meta.version,
            desc = meta.description,
            license = meta.license,
            homepage = meta.homepage
        )
    }

    fn generate_hardened_dockerfile(&self, binary_name: &str) -> String {
        format!(
            r#"# 100% Minimal Distroless / Scratch Hardened Container Definition
FROM scratch
USER 10001:10001
COPY {binary_name} /usr/local/bin/{binary_name}
ENTRYPOINT ["/usr/local/bin/{binary_name}"]
"#,
            binary_name = binary_name
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TargetTriple;

    fn sample_metadata() -> PackageMetadata {
        PackageMetadata {
            name: "aegix".to_string(),
            version: "0.9.0".to_string(),
            description: "Local-First Static, Supply-Chain & Scope-Gated Security Scanner"
                .to_string(),
            homepage: "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
            license: "Apache-2.0".to_string(),
            maintainer: "Shaik Yusuf John <yusufjohn252007@gmail.com>".to_string(),
            target_triple: TargetTriple::X86_64UnknownLinuxMusl,
            archive_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            archive_url:
                "https://github.com/yusufjohn-shaik/AEGIX/releases/download/v0.9.0/aegix-v0.9.0-x86_64-musl.tar.gz"
                    .to_string(),
        }
    }

    #[test]
    fn test_generate_homebrew_formula() {
        let meta = sample_metadata();
        let gen = DefaultPackageGenerator;
        let brew = gen.generate_homebrew(&meta);
        assert!(brew.contains("class Aegix < Formula"));
        assert!(brew.contains(r#"version "0.9.0""#));
        assert!(brew.contains(
            r#"sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855""#
        ));
        assert!(brew.contains(r#"bin.install "aegix""#));
    }

    #[test]
    fn test_generate_debian_control() {
        let meta = sample_metadata();
        let gen = DefaultPackageGenerator;
        let deb = gen.generate_debian_control(&meta);
        assert!(deb.contains("Package: aegix"));
        assert!(deb.contains("Version: 0.9.0"));
        assert!(deb.contains("Architecture: amd64"));
        assert!(deb.contains("Maintainer: Shaik Yusuf John"));
    }

    #[test]
    fn test_generate_rpm_spec() {
        let meta = sample_metadata();
        let gen = DefaultPackageGenerator;
        let rpm = gen.generate_rpm_spec(&meta);
        assert!(rpm.contains("Name:           aegix"));
        assert!(rpm.contains("Version:        0.9.0"));
        assert!(rpm.contains("install -m 0755 aegix"));
        assert!(rpm.contains("%{_bindir}/aegix"));
    }

    #[test]
    fn test_generate_hardened_dockerfile() {
        let gen = DefaultPackageGenerator;
        let dockerfile = gen.generate_hardened_dockerfile("aegix");
        assert!(dockerfile.contains("FROM scratch"));
        assert!(dockerfile.contains("USER 10001:10001"));
        assert!(dockerfile.contains("COPY aegix /usr/local/bin/aegix"));
        assert!(dockerfile.contains(r#"ENTRYPOINT ["/usr/local/bin/aegix"]"#));
    }
}
