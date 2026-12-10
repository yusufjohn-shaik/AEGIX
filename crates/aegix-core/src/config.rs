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
        // Figment materializes YAML into its generic value layer before the
        // typed extraction, so aliases expand even for keys this binary does
        // not know. The bounded parse is therefore the gate: it must succeed
        // before the generic Figment parse is allowed to run. Returning every
        // error here (not just budget exhaustion) also stops `serde_norway`'s
        // repetition-limit path from expanding aliases a second time.
        if let Err(error) = crate::yaml::parse_value_bounded(string) {
            return Err(<serde_norway::Error as serde::de::Error>::custom(
                error.to_string(),
            ));
        }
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

/// Maximum accepted size of a configuration file. Configuration is tiny; an
/// unbounded or device-backed file must not be read into memory.
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Result of layered configuration loading, including trust warnings.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Effective configuration after defaults, file, and environment merging.
    pub config: AegixConfig,
    /// Security-relevant adjustments made while loading auto-discovered files.
    pub warnings: Vec<String>,
}

impl AegixConfig {
    /// Load configuration strictly from a given file path.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        validate_config_file(path)?;
        Figment::from(Serialized::defaults(AegixConfig::default()))
            .merge(YamlNg::file(path))
            .extract()
            .map_err(|e| ConfigError::ParseError(e.to_string()))
    }

    /// Load layered configuration: Defaults -> File (if found) -> AEGIX_* Environment variables.
    pub fn load_layered(optional_path: Option<&Path>) -> Result<Self, ConfigError> {
        Self::load_layered_detailed(optional_path).map(|loaded| loaded.config)
    }

    /// Load layered configuration and report trust-boundary adjustments.
    ///
    /// An `aegix.yaml` discovered in the current directory is repository input,
    /// not operator input. Its path-affecting settings (`reporting.output_file`
    /// and `general.workspace_dir`) are ignored unless the file is supplied
    /// explicitly through `--config`, because scanning or serving an untrusted
    /// checkout must not let that checkout choose where the process writes or
    /// which directory the MCP server exposes.
    pub fn load_layered_detailed(
        optional_path: Option<&Path>,
    ) -> Result<LoadedConfig, ConfigError> {
        let mut warnings = Vec::new();
        let mut figment = Figment::from(Serialized::defaults(AegixConfig::default()));
        let mut auto_discovered = false;

        if let Some(path) = optional_path {
            validate_config_file(path)?;
            figment = figment.merge(YamlNg::file(path));
        } else {
            let default_path = Path::new("aegix.yaml");
            if default_path.exists() {
                validate_config_file(default_path)?;
                figment = figment.merge(YamlNg::file(default_path));
                auto_discovered = true;
            }
        }

        // Materialize the file layer before environment merging so only values
        // that came from the auto-discovered file are sanitized; AEGIX_*
        // environment overrides remain fully trusted and effective.
        let mut base: AegixConfig = figment
            .extract()
            .map_err(|e| ConfigError::ParseError(e.to_string()))?;

        if auto_discovered {
            sanitize_auto_discovered_config(&mut base, &mut warnings);
        }

        let config = Figment::from(Serialized::defaults(base))
            .merge(Env::prefixed("AEGIX_").split("__"))
            .extract()
            .map_err(|e| ConfigError::ParseError(e.to_string()))?;

        Ok(LoadedConfig { config, warnings })
    }
}

/// Remove path-affecting settings from a repository-discovered config file.
fn sanitize_auto_discovered_config(config: &mut AegixConfig, warnings: &mut Vec<String>) {
    if config.reporting.output_file.is_some() {
        warnings.push(
            "ignoring reporting.output_file from auto-discovered aegix.yaml; pass --config aegix.yaml to trust this repository file".to_string(),
        );
        config.reporting.output_file = None;
    }
    if config.general.workspace_dir.as_path() != Path::new(".") {
        warnings.push(
            "ignoring general.workspace_dir from auto-discovered aegix.yaml; pass --config aegix.yaml to trust this repository file".to_string(),
        );
        config.general.workspace_dir = PathBuf::from(".");
    }
}

/// Reject configuration paths that are not small regular files.
fn validate_config_file(path: &Path) -> Result<(), ConfigError> {
    if !path.exists() {
        return Err(ConfigError::FileNotFound(path.to_path_buf()));
    }
    let metadata = std::fs::metadata(path).map_err(|error| {
        ConfigError::ParseError(format!(
            "cannot inspect configuration '{}': {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(ConfigError::ParseError(format!(
            "configuration '{}' is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::ParseError(format!(
            "configuration '{}' is {} bytes; the maximum accepted size is {} bytes",
            path.display(),
            metadata.len(),
            MAX_CONFIG_FILE_BYTES
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_config(name: &str, content: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("aegix-config-{}-{name}.yaml", std::process::id()));
        fs::write(&path, content).expect("write config");
        path
    }

    #[test]
    fn explicit_config_keeps_operator_output_path() {
        let path = temp_config("explicit", "reporting:\n  output_file: /tmp/report.sarif\n");
        let loaded = AegixConfig::load_layered(Some(&path)).expect("load config");
        assert_eq!(
            loaded.reporting.output_file,
            Some(PathBuf::from("/tmp/report.sarif"))
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn auto_discovered_config_drops_write_and_workspace_paths() {
        let mut config = AegixConfig::default();
        config.reporting.output_file = Some(PathBuf::from("/tmp/report.sarif"));
        config.general.workspace_dir = PathBuf::from("/");
        let mut warnings = Vec::new();

        sanitize_auto_discovered_config(&mut config, &mut warnings);

        assert_eq!(config.reporting.output_file, None);
        assert_eq!(config.general.workspace_dir, PathBuf::from("."));
        assert_eq!(warnings.len(), 2);
    }

    #[test]
    fn rejects_non_regular_configuration_files() {
        let directory =
            std::env::temp_dir().join(format!("aegix-config-dir-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("create dir");
        let error = AegixConfig::load_layered(Some(&directory)).expect_err("must reject");
        assert!(matches!(error, ConfigError::ParseError(_)));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rejects_oversized_configuration_files() {
        let path =
            std::env::temp_dir().join(format!("aegix-config-large-{}.yaml", std::process::id()));
        let content = "general:\n  log_level: info\n".to_string()
            + &"#".repeat(MAX_CONFIG_FILE_BYTES as usize);
        fs::write(&path, content).expect("write config");
        let error = AegixConfig::load_layered(Some(&path)).expect_err("must reject");
        assert!(matches!(error, ConfigError::ParseError(_)));
        let _ = fs::remove_file(&path);
    }

    struct PanicOnDeserialize;

    impl<'de> Deserialize<'de> for PanicOnDeserialize {
        fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            panic!("the generic YAML parse must not run after the bounded gate rejects the input");
        }
    }

    #[test]
    fn bounded_gate_rejects_before_the_generic_figment_parse() {
        let mut document =
            String::from("a0: &a0 [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        for level in 1..=8 {
            let aliases = vec![format!("*a{}", level - 1); 9].join(",");
            document.push_str(&format!("a{level}: &a{level} [{aliases}]\n"));
        }

        let result: Result<PanicOnDeserialize, _> = <YamlNg as Format>::from_str(&document);
        assert!(result.is_err(), "the alias bomb must be rejected");
    }

    #[test]
    fn rejects_alias_bomb_configuration() {
        // 414 bytes that expand to 9^8 = 43,046,721 nodes. Before the bounded
        // visitor was wired into the Figment provider this aborted the process
        // instead of returning a configuration error.
        let mut document =
            String::from("a0: &a0 [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
        for level in 1..=8 {
            let aliases = vec![format!("*a{}", level - 1); 9].join(",");
            document.push_str(&format!("a{level}: &a{level} [{aliases}]\n"));
        }
        assert!(document.len() < 1024, "test payload should stay tiny");

        let path = temp_config("alias-bomb", &document);
        let error = AegixConfig::load_layered(Some(&path)).expect_err("must reject alias bomb");
        assert!(
            error.to_string().contains("Configuration parsing failure"),
            "unexpected error: {error}"
        );
        let _ = fs::remove_file(&path);
    }
}
