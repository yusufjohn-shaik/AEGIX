//! Fixture matrix and binary-parser regression tests for `aegix-mobile`.

use aegix_mobile::android::DefaultAndroidAuditor;
use aegix_mobile::engine::MobileEngine;
use aegix_mobile::ios::DefaultIosAuditor;
use aegix_mobile::parser::MobileParser;
use aegix_mobile::traits::{AndroidAuditor, IosAuditor, MobileScanner};
use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join("vulnerable-mobile")
}

#[tokio::test]
async fn mobile_fixture_matrix_matches_expected_outcomes() {
    let engine = MobileEngine::new(false);

    let safe_android = engine
        .scan_file(&fixture_dir().join("android-safe-manifest.xml"))
        .await
        .expect("scan safe android");
    assert!(
        safe_android.findings.is_empty(),
        "unexpected safe android findings: {:?}",
        safe_android.findings
    );

    let vuln_android = engine
        .scan_file(&fixture_dir().join("android-vulnerable-manifest.xml"))
        .await
        .expect("scan vuln android");
    let rules: BTreeSet<&str> = vuln_android
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in ["CG-MOB-001", "CG-MOB-002", "CG-MOB-003", "CG-MOB-004"] {
        assert!(rules.contains(expected), "missing {expected} in {rules:?}");
    }

    let safe_ios = engine
        .scan_file(&fixture_dir().join("ios-safe-info.plist"))
        .await
        .expect("scan safe ios");
    assert!(safe_ios.findings.is_empty());

    let vuln_ios = engine
        .scan_file(&fixture_dir().join("ios-vulnerable-info.plist"))
        .await
        .expect("scan vuln ios");
    let ios_rules: BTreeSet<&str> = vuln_ios
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(ios_rules.contains("CG-MOB-006"));
}

#[test]
fn mobile_zip_central_directory_handles_bit3_data_descriptor() {
    // Build a minimal ZIP where Local File Header has compressed_size = 0 (bit 3 set)
    // and the true size lives in the Central Directory.
    let name = b"AndroidManifest.xml";
    let payload = b"<manifest package=\"com.example\"/>";

    let mut zip = Vec::new();
    // Local file header (offset 0)
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
    zip.extend_from_slice(&0x0008u16.to_le_bytes()); // bit 3: data descriptor
    zip.extend_from_slice(&0u16.to_le_bytes()); // method: store
    zip.extend_from_slice(&[0u8; 4]); // time/date
    zip.extend_from_slice(&0u32.to_le_bytes()); // crc32 (deferred)
    zip.extend_from_slice(&0u32.to_le_bytes()); // compressed size (deferred!)
    zip.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size (deferred!)
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(name);
    zip.extend_from_slice(payload);
    // Optional data descriptor (16 bytes)
    zip.extend_from_slice(b"PK\x07\x08");
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());

    let cd_offset = zip.len() as u32;
    // Central directory entry
    zip.extend_from_slice(b"PK\x01\x02");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0x0008u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&[0u8; 4]);
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk
    zip.extend_from_slice(&0u16.to_le_bytes()); // int attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // ext attr
    zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    zip.extend_from_slice(name);
    let cd_size = (zip.len() as u32) - cd_offset;

    // EOCD
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let entries =
        MobileParser::extract_targeted_zip_entries(&mut Cursor::new(zip), &["androidmanifest.xml"])
            .expect("extract via central directory");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1, payload);
}

#[test]
fn mobile_pkcs8_private_key_and_axml_utf8_and_activity_alias() {
    let xml = r#"
<manifest package="com.example.app">
  <uses-sdk android:targetSdkVersion="30"/>
  <application android:allowBackup="false">
    <!-- -----BEGIN PRIVATE KEY----- -->
    <activity-alias android:name=".ExportedAlias" android:exported="true" android:targetActivity=".Main"/>
  </application>
</manifest>
"#;
    let docs = MobileParser::parse_reader(
        &mut Cursor::new(xml.as_bytes()),
        Path::new("AndroidManifest.xml"),
    )
    .unwrap();
    let manifest = docs[0].android_manifest.as_ref().unwrap();
    let findings = DefaultAndroidAuditor::new(true)
        .audit_manifest(manifest, "AndroidManifest.xml", &docs[0].raw_content)
        .unwrap();
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains("CG-MOB-004"),
        "activity-alias must be audited"
    );
    assert!(
        rules.contains("CG-MOB-010"),
        "PKCS#8 private key must be detected"
    );

    // Verify iOS PKCS#8 + exception_minimum_tls_version TLSv1.0
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>NSAppTransportSecurity</key><dict>
    <key>NSExceptionDomains</key><dict>
      <key>legacy.example.com</key><dict>
        <key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string>
      </dict>
    </dict>
  </dict>
  <key>DebugKey</key><string>-----BEGIN PRIVATE KEY-----</string>
</dict></plist>"#;
    let plist_docs = MobileParser::parse_reader(
        &mut Cursor::new(plist_xml.as_bytes()),
        Path::new("Info.plist"),
    )
    .unwrap();
    let plist = plist_docs[0].ios_plist.as_ref().unwrap();
    let ios_findings = DefaultIosAuditor::new(true)
        .audit_plist(plist, "Info.plist", &plist_docs[0].raw_content)
        .unwrap();
    let ios_rules: BTreeSet<&str> = ios_findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ios_rules.contains("CG-MOB-006"));
    assert!(ios_rules.contains("CG-MOB-010"));
}

#[test]
fn mobile_axml_utf8_string_pool_reads_double_length_prefix() {
    // Build a minimal AXML binary containing a UTF-8 ResStringPool chunk with
    // double length prefixes (utf16_len, utf8_byte_len) for "manifest" and "package".
    fn push_utf8_entry(data: &mut Vec<u8>, s: &str) {
        let utf16_len = s.encode_utf16().count() as u8;
        let utf8_bytes = s.as_bytes();
        data.push(utf16_len);
        data.push(utf8_bytes.len() as u8);
        data.extend_from_slice(utf8_bytes);
        data.push(0); // null terminator
    }

    let strings = ["manifest", "package", "com.example.axml"];
    let mut str_data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(str_data.len() as u32);
        push_utf8_entry(&mut str_data, s);
    }
    while str_data.len() % 4 != 0 {
        str_data.push(0);
    }

    let header_size = 28u16;
    let offsets_size = (offsets.len() * 4) as u32;
    let strings_start = header_size as u32 + offsets_size;
    let pool_size = strings_start + str_data.len() as u32;

    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    pool.extend_from_slice(&header_size.to_le_bytes());
    pool.extend_from_slice(&pool_size.to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
    pool.extend_from_slice(&strings_start.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        pool.extend_from_slice(&off.to_le_bytes());
    }
    pool.extend_from_slice(&str_data);

    // RES_XML_START_ELEMENT for <manifest package="com.example.axml">
    let mut elem = Vec::new();
    elem.extend_from_slice(&0x0102u16.to_le_bytes());
    elem.extend_from_slice(&16u16.to_le_bytes()); // headerSize
    elem.extend_from_slice(&(36u32 + 20u32).to_le_bytes()); // chunkSize
    elem.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
    elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    elem.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"
    elem.extend_from_slice(&20u16.to_le_bytes()); // attrStart
    elem.extend_from_slice(&20u16.to_le_bytes()); // attrSize
    elem.extend_from_slice(&1u16.to_le_bytes()); // attrCount
    elem.extend_from_slice(&0u16.to_le_bytes()); // idIndex
    elem.extend_from_slice(&0u16.to_le_bytes()); // classIndex
    elem.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
                                                 // Attribute: ns=-1, name=1 ("package"), rawValue=2, typedValue(size=8, res0=0, type=3 string, data=2)
    elem.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    elem.extend_from_slice(&1u32.to_le_bytes());
    elem.extend_from_slice(&2u32.to_le_bytes());
    elem.extend_from_slice(&8u16.to_le_bytes());
    elem.push(0);
    elem.push(0x03); // TYPE_STRING
    elem.extend_from_slice(&2u32.to_le_bytes());

    let mut axml = Vec::new();
    let total_size = 8u32 + pool.len() as u32 + elem.len() as u32;
    axml.extend_from_slice(&[0x03, 0x00, 0x08, 0x00]);
    axml.extend_from_slice(&total_size.to_le_bytes());
    axml.extend_from_slice(&pool);
    axml.extend_from_slice(&elem);

    let manifest = MobileParser::parse_android_manifest_axml(&axml, "AndroidManifest.xml")
        .expect("parse axml");
    assert_eq!(manifest.package_name.as_deref(), Some("com.example.axml"));
}
