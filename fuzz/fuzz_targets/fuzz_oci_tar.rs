#![no_main]

use aegix_container::oci::OciInspector;
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let _ = OciInspector::new().inspect_tar_stream(Cursor::new(data));
});
