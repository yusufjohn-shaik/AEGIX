#![no_main]

use aegix_mobile::parser::MobileParser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Exercise both the binary/XML plist discriminator and the entitlement
    // entry point, which share the depth pre-scan.
    let _ = MobileParser::parse_ios_plist(data, "Info.plist");
    let _ = MobileParser::parse_ios_entitlements(data, "app.entitlements");
});
