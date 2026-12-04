#![no_main]

use aegix_sca::parsers::NpmLockParser;
use aegix_sca::LockfileParser;
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        let _ = NpmLockParser::new().parse(Path::new("package-lock.json"), content);
    }
});
