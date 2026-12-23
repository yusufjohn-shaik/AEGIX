#![deny(unsafe_code)]

pub mod options;
pub mod output;
pub mod supervisor;

pub use options::ProcessOptions;
pub use output::{ProcessOutput, RawProcessOutput};
pub use supervisor::{execute_process, execute_process_raw};
