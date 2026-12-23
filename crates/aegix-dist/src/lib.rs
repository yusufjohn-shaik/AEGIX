//! Distribution, multi-architecture packaging, cryptographic verification,
//! and atomic self-update engine for the Aegix platform.

#![deny(unsafe_code)]

pub mod archive;
pub mod error;
pub mod manifest;
pub mod models;
pub mod package;
pub mod traits;
pub mod update;

pub use archive::DeterministicTarGzPackager;
pub use error::DistError;
pub use manifest::DefaultManifestEngine;
pub use models::{
    ManifestSignature, PackageMetadata, ReleaseAsset, ReleaseManifest, TargetTriple, UpdatePlan,
    UpdateResult,
};
pub use package::DefaultPackageGenerator;
pub use traits::{
    ArchivePackager, ManifestBuilder, PackageGenerator, ReleaseVerifier, UpdateManager,
};
pub use update::AtomicUpdateEngine;
