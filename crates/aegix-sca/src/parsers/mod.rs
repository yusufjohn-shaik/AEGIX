pub mod cargo;
pub mod npm;
pub mod requirements;

pub use cargo::CargoLockParser;
pub use npm::NpmLockParser;
pub use requirements::RequirementsTxtParser;
