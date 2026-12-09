#![no_main]

use aegix_api::parser::parse_spec_str;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        let _ = parse_spec_str(content, None);
    }
});
