#![no_main]

use aegix_container::DockerfileLinter;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = std::str::from_utf8(data) {
        let _ = DockerfileLinter::new().lint(content);
    }
});
