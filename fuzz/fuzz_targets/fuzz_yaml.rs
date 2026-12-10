#![no_main]

use aegix_api::parser::parse_spec_str;
use aegix_cloud::parser::CloudParser;
use aegix_iac::parser::IacParser;
use aegix_pipeline::parser::PipelineParser;
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        // Every engine that deserializes untrusted YAML must survive arbitrary
        // input, including alias bombs, without unbounded allocation.
        let _ = parse_spec_str(content, None);
        let _ = CloudParser::parse_str(content, Path::new("fuzz.yaml"));
        let _ = IacParser::parse_str(content, Path::new("fuzz.yaml"));
        let _ = PipelineParser::parse_str(content, Path::new(".github/workflows/fuzz.yml"));
    }
});
