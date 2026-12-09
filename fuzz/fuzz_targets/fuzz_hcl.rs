#![no_main]

use aegix_iac::parser::IacParser;
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        // The path hint forces the Terraform HCL branch, so JSON detection
        // cannot mask parser defects.
        let _ = IacParser::parse_str(content, Path::new("main.tf"));
    }
});
