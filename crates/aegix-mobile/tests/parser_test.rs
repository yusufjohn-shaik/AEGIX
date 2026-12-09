use aegix_mobile::parser::MobileParser;

#[test]
fn test_parse_android_manifest_xml() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.testapp">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <application
        android:name=".MainApplication"
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service
            android:name=".ExportedService"
            android:exported="true" />
    </application>
</manifest>"#;

    let manifest =
        MobileParser::parse_android_manifest_xml(xml, "AndroidManifest.xml").expect("parse xml");
    assert_eq!(
        manifest.package_name.as_deref(),
        Some("com.example.testapp")
    );
    assert_eq!(manifest.min_sdk_version, Some(24));
    assert_eq!(manifest.target_sdk_version, Some(33));
    assert_eq!(manifest.permissions.len(), 2);
    assert_eq!(manifest.application.debuggable, Some(true));
    assert_eq!(manifest.application.allow_backup, Some(true));
    assert_eq!(manifest.application.uses_cleartext_traffic, Some(true));
    assert_eq!(manifest.application.components.len(), 2);

    let main_act = manifest
        .application
        .components
        .iter()
        .find(|c| c.name == ".MainActivity")
        .unwrap();
    assert_eq!(main_act.exported, Some(true));
    assert!(main_act.intent_filters[0].is_main_launcher());
}

#[test]
fn test_parse_android_network_config() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">insecure.example.com</domain>
        <domain includeSubdomains="false">legacy.example.com</domain>
    </domain-config>
</network-security-config>"#;

    let cfg =
        MobileParser::parse_android_network_config(xml, "res/xml/network_security_config.xml")
            .expect("parse net config");
    assert_eq!(cfg.base_config_cleartext_permitted, Some(false));
    assert_eq!(cfg.domain_configs.len(), 1);
    assert_eq!(
        cfg.domain_configs[0].cleartext_traffic_permitted,
        Some(true)
    );
    assert_eq!(cfg.domain_configs[0].domains.len(), 2);
}

#[test]
fn test_parse_ios_plist_xml() {
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.iosapp</string>
    <key>CFBundleName</key>
    <string>TestIOS</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
        <key>NSExceptionDomains</key>
        <dict>
            <key>api.example.com</key>
            <dict>
                <key>NSExceptionAllowsInsecureHTTPLoads</key>
                <true/>
                <key>NSIncludesSubdomains</key>
                <true/>
            </dict>
        </dict>
    </dict>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>test-scheme</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>customscheme</string>
            </array>
        </dict>
    </array>
    <key>NSCameraUsageDescription</key>
    <string>Required to scan bar codes for inventory tracking.</string>
</dict>
</plist>"#;

    let plist =
        MobileParser::parse_ios_plist(plist_xml.as_bytes(), "Info.plist").expect("parse plist");
    assert_eq!(
        plist.bundle_identifier.as_deref(),
        Some("com.example.iosapp")
    );
    assert_eq!(plist.bundle_name.as_deref(), Some("TestIOS"));

    let ats = plist.app_transport_security.unwrap();
    assert_eq!(ats.allows_arbitrary_loads, Some(true));
    assert!(ats.exception_domains.contains_key("api.example.com"));

    assert_eq!(plist.url_types.len(), 1);
    assert_eq!(plist.url_types[0].schemes, vec!["customscheme".to_string()]);

    assert_eq!(
        plist
            .privacy_usage_descriptions
            .get("NSCameraUsageDescription")
            .map(|s| s.as_str()),
        Some("Required to scan bar codes for inventory tracking.")
    );
}

#[test]
fn test_parse_ios_entitlements() {
    let ent_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>get-task-allow</key>
    <true/>
    <key>keychain-access-groups</key>
    <array>
        <string>$(AppIdentifierPrefix)com.example.shared</string>
    </array>
</dict>
</plist>"#;

    let ent = MobileParser::parse_ios_entitlements(ent_xml.as_bytes(), "app.entitlements")
        .expect("parse entitlements");
    assert_eq!(ent.get_task_allow, Some(true));
    assert_eq!(ent.keychain_access_groups.len(), 1);
}

#[test]
fn test_streaming_zip_extraction() {
    // Construct a synthetic ZIP archive in memory
    // Local file 1: AndroidManifest.xml (stored)
    // Local file 2: classes.dex (stored, skipped)
    let manifest_content = b"<manifest package=\"com.test\"/>";
    let dex_content = b"DEX_BYTECODE_DUMMY_DATA";

    let mut zip_bytes = Vec::new();

    // File 1 header
    zip_bytes.extend_from_slice(b"PK\x03\x04");
    zip_bytes.extend_from_slice(&[20, 0]); // version
    zip_bytes.extend_from_slice(&[0, 0]); // flags
    zip_bytes.extend_from_slice(&[0, 0]); // compression = stored
    zip_bytes.extend_from_slice(&[0, 0, 0, 0]); // time, date
    zip_bytes.extend_from_slice(&[0, 0, 0, 0]); // crc
    zip_bytes.extend_from_slice(&(manifest_content.len() as u32).to_le_bytes()); // compressed size
    zip_bytes.extend_from_slice(&(manifest_content.len() as u32).to_le_bytes()); // uncompressed size
    let name1 = b"AndroidManifest.xml";
    zip_bytes.extend_from_slice(&(name1.len() as u16).to_le_bytes()); // name len
    zip_bytes.extend_from_slice(&[0, 0]); // extra len
    zip_bytes.extend_from_slice(name1);
    zip_bytes.extend_from_slice(manifest_content);

    // File 2 header (classes.dex)
    zip_bytes.extend_from_slice(b"PK\x03\x04");
    zip_bytes.extend_from_slice(&[20, 0]);
    zip_bytes.extend_from_slice(&[0, 0]);
    zip_bytes.extend_from_slice(&[0, 0]); // stored
    zip_bytes.extend_from_slice(&[0, 0, 0, 0]);
    zip_bytes.extend_from_slice(&[0, 0, 0, 0]);
    zip_bytes.extend_from_slice(&(dex_content.len() as u32).to_le_bytes());
    zip_bytes.extend_from_slice(&(dex_content.len() as u32).to_le_bytes());
    let name2 = b"classes.dex";
    zip_bytes.extend_from_slice(&(name2.len() as u16).to_le_bytes());
    zip_bytes.extend_from_slice(&[0, 0]);
    zip_bytes.extend_from_slice(name2);
    zip_bytes.extend_from_slice(dex_content);

    let mut cursor = std::io::Cursor::new(zip_bytes);
    let extracted =
        MobileParser::extract_targeted_zip_entries(&mut cursor, &["androidmanifest.xml"])
            .expect("extract zip");

    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].0, "AndroidManifest.xml");
    assert_eq!(extracted[0].1, manifest_content);
}

fn zip_header(
    name: &[u8],
    compression_method: u16,
    compressed_size: u32,
    uncompressed_size: u32,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"PK\x03\x04");
    bytes.extend_from_slice(&20u16.to_le_bytes()); // version
    bytes.extend_from_slice(&[0, 0]); // flags
    bytes.extend_from_slice(&compression_method.to_le_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0]); // time, date
    bytes.extend_from_slice(&[0, 0, 0, 0]); // crc
    bytes.extend_from_slice(&compressed_size.to_le_bytes());
    bytes.extend_from_slice(&uncompressed_size.to_le_bytes());
    bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&[0, 0]); // extra len
    bytes.extend_from_slice(name);
    bytes
}

#[test]
fn test_zip_entry_compressed_size_is_bounded_before_allocation() {
    // A 40-byte header declaring a 4 GiB compressed payload must be rejected
    // before `vec![0u8; compressed_size]` is ever allocated.
    let mut zip_bytes = zip_header(b"AndroidManifest.xml", 8, u32::MAX, 128);
    zip_bytes.extend_from_slice(b"not-reached");

    let mut cursor = std::io::Cursor::new(zip_bytes);
    let err = MobileParser::extract_targeted_zip_entries(&mut cursor, &["androidmanifest.xml"])
        .expect_err("oversized compressed size must be rejected");
    let message = err.to_string();
    assert!(
        message.contains("compressed size"),
        "unexpected error: {message}"
    );
}

#[test]
fn test_zip_entry_count_is_bounded() {
    // 10,001 minimal headers: no names, no payloads. The parser must refuse
    // the archive instead of looping over an unbounded entry count.
    let mut zip_bytes = Vec::new();
    for _ in 0..10_001 {
        zip_bytes.extend_from_slice(&zip_header(b"", 0, 0, 0));
    }

    let mut cursor = std::io::Cursor::new(zip_bytes);
    let err = MobileParser::extract_targeted_zip_entries(&mut cursor, &["androidmanifest.xml"])
        .expect_err("entry count over the cap must be rejected");
    assert!(
        err.to_string().contains("more than"),
        "unexpected error: {err}"
    );
}

fn axml_with_string_pool(string_count: u32, chunk_size: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x0008_0003u32.to_le_bytes()); // AXML magic
    bytes.extend_from_slice(&(8 + chunk_size).to_le_bytes()); // file size
    bytes.extend_from_slice(&0x0001u16.to_le_bytes()); // string pool
    bytes.extend_from_slice(&28u16.to_le_bytes()); // header size
    bytes.extend_from_slice(&chunk_size.to_le_bytes());
    bytes.extend_from_slice(&string_count.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes()); // style count
    bytes.extend_from_slice(&0u32.to_le_bytes()); // flags (UTF-16)
    bytes.extend_from_slice(&28u32.to_le_bytes()); // strings start
    bytes.extend_from_slice(&0u32.to_le_bytes()); // styles start
    while bytes.len() < 8 + chunk_size as usize {
        bytes.push(0);
    }
    bytes
}

#[test]
fn test_axml_string_count_is_bounded_by_chunk() {
    // 0xFFFFFFFF strings in a 36-byte chunk previously requested ~32 GiB.
    let bytes = axml_with_string_pool(u32::MAX, 36);
    let manifest = MobileParser::parse_android_manifest_axml(&bytes, "AndroidManifest.xml")
        .expect("declared string count must be clamped to the chunk");
    assert!(manifest.package_name.is_none());
}

#[test]
fn test_axml_resource_map_short_chunk_is_rejected() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x0008_0003u32.to_le_bytes()); // AXML magic
    bytes.extend_from_slice(&20u32.to_le_bytes()); // file size
    bytes.extend_from_slice(&0x0180u16.to_le_bytes()); // resource map
    bytes.extend_from_slice(&8u16.to_le_bytes()); // header size
    bytes.extend_from_slice(&4u32.to_le_bytes()); // chunk size < 8
    bytes.extend_from_slice(&[0, 0, 0, 0]); // padding to keep the chunk in bounds
    let err = MobileParser::parse_android_manifest_axml(&bytes, "AndroidManifest.xml")
        .expect_err("chunk_size < 8 must not underflow");
    assert!(
        err.to_string().contains("invalid size"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_deeply_nested_xml_plist_is_rejected() {
    let mut xml = String::from("<plist version=\"1.0\"><dict><key>k</key>");
    for _ in 0..1_000 {
        xml.push_str("<array>");
    }
    xml.push_str("<string>x</string>");
    for _ in 0..1_000 {
        xml.push_str("</array>");
    }
    xml.push_str("</dict></plist>");

    let err = MobileParser::parse_ios_plist(xml.as_bytes(), "Info.plist")
        .expect_err("deeply nested XML must be rejected");
    assert!(
        err.to_string().contains("nesting depth"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_deeply_nested_entitlements_are_rejected() {
    let mut xml = String::from("<plist version=\"1.0\"><dict><key>k</key>");
    for _ in 0..1_000 {
        xml.push_str("<dict>");
    }
    xml.push_str("<key>inner</key><true/>");
    for _ in 0..1_000 {
        xml.push_str("</dict>");
    }
    xml.push_str("</dict></plist>");

    let err = MobileParser::parse_ios_entitlements(xml.as_bytes(), "app.entitlements")
        .expect_err("deeply nested entitlements must be rejected");
    assert!(
        err.to_string().contains("nesting depth"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_plist_comment_tags_do_not_count_toward_depth() {
    let mut xml = String::from("<plist version=\"1.0\"><dict><!-- ");
    for _ in 0..1_000 {
        xml.push_str("<array>");
    }
    xml.push_str(" --><key>k</key><string>v</string></dict></plist>");

    let plist = MobileParser::parse_ios_plist(xml.as_bytes(), "Info.plist")
        .expect("tags inside comments must not trip the depth guard");
    assert!(plist.raw_keys.contains_key("k"));
}
