use crate::error::ScaError;
use crate::models::Package;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom<'a> {
    bom_format: &'static str,
    spec_version: &'static str,
    version: u32,
    metadata: CycloneDxMetadata<'a>,
    components: Vec<CycloneDxComponent<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxMetadata<'a> {
    timestamp: String,
    tools: Vec<CycloneDxTool>,
    component: CycloneDxRootComponent<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxTool {
    vendor: &'static str,
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxRootComponent<'a> {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxComponent<'a> {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: &'a str,
    version: &'a str,
    purl: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hashes: Vec<CycloneDxHash>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxHash {
    alg: &'static str,
    content: String,
}

fn format_cyclonedx_hash(raw: &str) -> Option<CycloneDxHash> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("sha512-") {
        let bytes = BASE64.decode(b64.trim()).ok()?;
        if bytes.len() == 64 {
            return Some(CycloneDxHash {
                alg: "SHA-512",
                content: aegix_core::hex_lower(bytes),
            });
        }
        return None;
    }
    if let Some(b64) = trimmed.strip_prefix("sha256-") {
        let bytes = BASE64.decode(b64.trim()).ok()?;
        if bytes.len() == 32 {
            return Some(CycloneDxHash {
                alg: "SHA-256",
                content: aegix_core::hex_lower(bytes),
            });
        }
        return None;
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(CycloneDxHash {
            alg: "SHA-256",
            content: trimmed.to_ascii_lowercase(),
        });
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(CycloneDxHash {
            alg: "SHA-512",
            content: trimmed.to_ascii_lowercase(),
        });
    }
    None
}

pub fn generate_cyclonedx_json(
    project_name: &str,
    packages: &[Package],
) -> Result<String, ScaError> {
    let mut components = Vec::with_capacity(packages.len());

    for pkg in packages {
        let mut hashes = Vec::new();
        if let Some(chk) = &pkg.checksum {
            if let Some(h) = format_cyclonedx_hash(chk) {
                hashes.push(h);
            }
        }

        components.push(CycloneDxComponent {
            component_type: "library",
            name: &pkg.name,
            version: &pkg.version,
            purl: &pkg.purl,
            hashes,
        });
    }

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: "1.5",
        version: 1,
        metadata: CycloneDxMetadata {
            timestamp: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            tools: vec![CycloneDxTool {
                vendor: "Aegix",
                name: "aegix-sca",
                version: env!("CARGO_PKG_VERSION"),
            }],
            component: CycloneDxRootComponent {
                component_type: "application",
                name: project_name,
            },
        },
        components,
    };

    serde_json::to_string_pretty(&bom).map_err(ScaError::from)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpdxCreationInfo {
    created: String,
    creators: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpdxRelationship {
    spdx_element_id: &'static str,
    relationship_type: &'static str,
    related_spdx_element: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpdxDocument<'a> {
    spdx_version: &'static str,
    data_license: &'static str,
    #[serde(rename = "SPDXID")]
    spdx_id: &'static str,
    name: &'a str,
    document_namespace: String,
    creation_info: SpdxCreationInfo,
    packages: Vec<SpdxPackage<'a>>,
    relationships: Vec<SpdxRelationship>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpdxPackage<'a> {
    #[serde(rename = "SPDXID")]
    spdx_id: String,
    name: &'a str,
    version_info: &'a str,
    download_location: &'static str,
    files_analyzed: bool,
    external_refs: Vec<SpdxExternalRef<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SpdxExternalRef<'a> {
    reference_category: &'static str,
    reference_type: &'static str,
    reference_locator: &'a str,
}

pub fn generate_spdx_json(project_name: &str, packages: &[Package]) -> Result<String, ScaError> {
    let mut spdx_packages = Vec::with_capacity(packages.len());
    let mut relationships = Vec::with_capacity(packages.len());

    for (idx, pkg) in packages.iter().enumerate() {
        let clean_name = pkg.name.replace('@', "").replace('/', "-");
        let spdx_id = format!("SPDXRef-Package-{}-{}", clean_name, idx);
        relationships.push(SpdxRelationship {
            spdx_element_id: "SPDXRef-DOCUMENT",
            relationship_type: "DESCRIBES",
            related_spdx_element: spdx_id.clone(),
        });

        spdx_packages.push(SpdxPackage {
            spdx_id,
            name: &pkg.name,
            version_info: &pkg.version,
            download_location: "NOASSERTION",
            files_analyzed: false,
            external_refs: vec![SpdxExternalRef {
                reference_category: "PACKAGE-MANAGER",
                reference_type: "purl",
                reference_locator: &pkg.purl,
            }],
        });
    }

    let doc = SpdxDocument {
        spdx_version: "SPDX-2.3",
        data_license: "CC0-1.0",
        spdx_id: "SPDXRef-DOCUMENT",
        name: project_name,
        document_namespace: format!("https://aegix.dev/spdx/{}", project_name),
        creation_info: SpdxCreationInfo {
            created: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            creators: vec![format!("Tool: aegix-sca-{}", env!("CARGO_PKG_VERSION"))],
        },
        packages: spdx_packages,
        relationships,
    };

    serde_json::to_string_pretty(&doc).map_err(ScaError::from)
}
