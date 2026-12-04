#![no_main]

use aegix_sca::parsers::CargoLockParser;
use aegix_sca::LockfileParser;
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        let _ = CargoLockParser::new().parse(Path::new("Cargo.lock"), content);
    }
});
