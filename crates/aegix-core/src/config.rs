use crate::error::ConfigError;
use figment::providers::{Env, Format, Serialized};
use figment::Figment;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Figment provider backed by the maintained `serde_norway` parser.
///
/// Figment's built-in YAML provider still depends on the deprecated
/// `serde_yaml` 0.9 crate. This adapter keeps the same alias and nesting
/// behavior while removing the deprecated dependency from the tree.
struct YamlNg;

impl Format for YamlNg {
    type Error = serde_norway::Error;

    const NAME: &'static str = "YAML";

    fn from_str<T: DeserializeOwned>(string: &str) -> Result<T, Self::Error> {
        serde_norway::from_str(string)
    }
}

/// Master configuration struct for Aegix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AegixConfig {
    #[serde(default)]
    pub general: GeneralConfig,

    #[serde(default)]
    pub process: ProcessConfig,

    #[serde(default)]
    pub reporting: ReportingConfig,
}

/// General settings (directories, logging).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub workspace_dir: PathBuf,
    pub log_level: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            workspace_dir: PathBuf::from("."),
            log_level: "info".to_string(),
        }
    }
}

/// Settings for subprocess management and timeouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessConfig {
    pub timeout_seconds: u64,
    pub max_output_bytes: usize,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        Self {
            // Preserve the most generous historical tool timeout (Schemathesis)
            // so a missing `process` section cannot shorten existing scans.
            timeout_seconds: 120,
            max_output_bytes: 10 * 1024 * 1024, // 10 MB default bounded buffer
        }
    }
}

/// Settings for output generation and SARIF formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingConfig {
    pub sarif_enabled: bool,
    pub output_file: Option<PathBuf>,
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            sarif_enabled: true,
            output_file: None,
        }
    }
}

impl AegixConfig {
    /// Load configuration strictly from a given file path.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Err(ConfigError::FileNotFound(path.to_path_buf()));
        }

        Figment::from(Serialized::defaults(AegixConfig::default()))
            .merge(YamlNg::file(path))
            .extract()
            .map_err(|e| ConfigError::ParseError(e.to_string()))
    }

    /// Load layered configuration: Defaults -> File (if found) -> AEGIX_* Environment variables.
    pub fn load_layered(optional_path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut figment = Figment::from(Serialized::defaults(AegixConfig::default()));

        if let Some(path) = optional_path {
            if path.exists() {
                figment = figment.merge(YamlNg::file(path));
            } else {
                return Err(ConfigError::FileNotFound(path.to_path_buf()));
            }
        } else {
            let default_path = Path::new("aegix.yaml");
            if default_path.exists() {
                figment = figment.merge(YamlNg::file(default_path));
            }
        }

        figment
            .merge(Env::prefixed("AEGIX_").split("__"))
            .extract()
            .map_err(|e| ConfigError::ParseError(e.to_string()))
    }
}
