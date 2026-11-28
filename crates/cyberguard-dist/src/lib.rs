//! Distribution, multi-architecture packaging, cryptographic verification,
//! and atomic self-update engine for the Aegix platform.

#![deny(unsafe_code)]

pub mod error;
pub mod manifest;
pub mod models;
pub mod traits;

pub use error::DistError;
pub use manifest::DefaultManifestEngine;
pub use models::{
    PackageMetadata, ReleaseAsset, ReleaseManifest, TargetTriple, UpdatePlan, UpdateResult,
};
pub use traits::{
    ArchivePackager, ManifestBuilder, PackageGenerator, ReleaseVerifier, UpdateManager,
};
