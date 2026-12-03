#![deny(unsafe_code)]

pub mod baseline;
pub mod config;
pub mod error;
pub mod ocsf;
pub mod sarif;
pub mod suppression;

pub use baseline::{AegixBaseline, BaselineFindingEntry};
pub use config::AegixConfig;
pub use error::{AegixError, ConfigError, ProcessError};
pub use ocsf::{
    OcsfFindingInfo, OcsfProduct, OcsfSeverity, OcsfVulnerability, OcsfVulnerabilityFinding,
};
pub use sarif::{
    ArtifactChange, ArtifactLocation, CodeFlow, Confidence, Driver, Fix, Location, Message,
    PhysicalLocation, Region, Replacement, ReportingDescriptor, Run, SarifLevel, SarifLog,
    SarifResult, ThreadFlow, ThreadFlowLocation, Tool,
};
pub use suppression::SuppressionMap;
