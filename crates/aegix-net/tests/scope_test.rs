use aegix_net::cidr::{is_bogon_or_metadata, is_hard_block_bogon, Cidr};
use aegix_net::error::NetError;
use aegix_net::models::SecurityScope;
use aegix_net::scope::{generate_scope_hmac, verify_scope_hmac, ScopeAuthorization, ScopeGate};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn test_ipv4_cidr_matching() {
    let cidr = Cidr::parse("192.168.1.0/24").expect("Valid CIDR");
    assert!(cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55))));
    assert!(cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(!cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));

    // Single IP without prefix assumes /32
    let single = Cidr::parse("10.0.0.5").expect("Valid single IP");
    assert!(single.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
    assert!(!single.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6))));
}

#[test]
fn test_ipv6_cidr_matching() {
    let cidr = Cidr::parse("2001:db8::/32").expect("Valid IPv6 CIDR");
    let in_scope: IpAddr = "2001:db8:85a3::8a2e:370:7334".parse().unwrap();
    let out_scope: IpAddr = "2001:db9::1".parse().unwrap();

    assert!(cidr.contains(in_scope));
    assert!(!cidr.contains(out_scope));
}

#[test]
fn test_bogon_and_cloud_metadata_blacklist() {
    // AWS / GCP IMDS
    let imds: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(is_bogon_or_metadata(imds).is_some());

    // Azure WireServer
    let azure: IpAddr = "168.63.129.16".parse().unwrap();
    assert!(is_bogon_or_metadata(azure).is_some());

    // Loopback
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(is_bogon_or_metadata(loopback).is_some());

    let loopback_v6: IpAddr = "::1".parse().unwrap();
    assert!(is_bogon_or_metadata(loopback_v6).is_some());

    // Multicast & Broadcast
    let multicast: IpAddr = "224.0.0.1".parse().unwrap();
    assert!(is_bogon_or_metadata(multicast).is_some());

    let broadcast: IpAddr = "255.255.255.255".parse().unwrap();
    assert!(is_bogon_or_metadata(broadcast).is_some());

    // Legitimate public IP is not bogon
    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert!(is_bogon_or_metadata(public_ip).is_none());
}

#[test]
fn test_scope_gate_validation_pass() {
    let scope = SecurityScope {
        engagement_id: "ENG-2026-001".to_string(),
        valid_from: Some("2026-01-01T00:00:00Z".to_string()),
        valid_until: Some("2028-12-31T23:59:59Z".to_string()),
        authorized_cidrs: vec!["93.184.216.0/24".to_string()],
        excluded_cidrs: vec!["93.184.216.50/32".to_string()],
        authorized_domains: vec!["example.com".to_string()],
        authorized_ports: vec![80, 443],
        signature: None,
    };

    let gate = ScopeGate::new(scope);

    // In-scope IP
    let target_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let pinned = gate.validate_ip(target_ip, 80).expect("IP is authorized");
    assert_eq!(pinned.ip, target_ip);
    assert_eq!(pinned.port, 80);

    // Excluded IP should fail
    let excluded_ip: IpAddr = "93.184.216.50".parse().unwrap();
    assert!(matches!(
        gate.validate_ip(excluded_ip, 80),
        Err(NetError::ScopeViolation(_))
    ));

    // Out of scope IP should fail
    let unauth_ip: IpAddr = "8.8.8.8".parse().unwrap();
    assert!(matches!(
        gate.validate_ip(unauth_ip, 80),
        Err(NetError::ScopeViolation(_))
    ));

    // Unauthorized port should fail
    assert!(matches!(
        gate.validate_ip(target_ip, 22),
        Err(NetError::ScopeViolation(_))
    ));
}

#[test]
fn test_scope_gate_expiration() {
    let expired_scope = SecurityScope {
        engagement_id: "ENG-EXPIRED".to_string(),
        valid_from: Some("2020-01-01T00:00:00Z".to_string()),
        valid_until: Some("2021-01-01T00:00:00Z".to_string()),
        authorized_cidrs: vec!["93.184.216.0/24".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    };

    let gate = ScopeGate::new(expired_scope);
    let target_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let res = gate.validate_ip(target_ip, 80);
    assert!(matches!(res, Err(NetError::ScopeExpired { .. })));
}

#[test]
fn test_scope_gate_hmac_signature() {
    let mut scope = SecurityScope {
        engagement_id: "ENG-HMAC-TEST".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["198.51.100.0/24".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec!["secure.corp".to_string()],
        authorized_ports: vec![443],
        signature: None,
    };

    let secret_key = "secret-engagement-key-2026";
    let sig = generate_scope_hmac(&scope, secret_key.as_bytes());
    scope.signature = Some(sig.clone());

    // Valid signature verifies
    assert!(verify_scope_hmac(&scope, secret_key.as_bytes()).is_ok());

    // Tampered CIDR fails signature check
    let mut tampered = scope.clone();
    tampered.authorized_cidrs.push("10.0.0.0/8".to_string());
    assert!(matches!(
        verify_scope_hmac(&tampered, secret_key.as_bytes()),
        Err(NetError::InvalidSignature { .. })
    ));
}

#[test]
fn test_scope_gate_yaml_parsing() {
    let yaml = r#"
engagement_id: "ENG-YAML-TEST"
valid_from: "2026-01-01T00:00:00Z"
valid_until: "2030-01-01T00:00:00Z"
authorized_cidrs:
  - "192.0.2.0/24"
excluded_cidrs:
  - "192.0.2.100/32"
authorized_domains:
  - "*.test.internal"
authorized_ports:
  - 80
  - 443
"#;

    let gate = ScopeGate::from_yaml_str(yaml).expect("Valid YAML scope");
    assert_eq!(gate.scope.engagement_id, "ENG-YAML-TEST");
    assert_eq!(gate.authorized_cidrs.len(), 1);
    assert_eq!(gate.excluded_cidrs.len(), 1);
    assert_eq!(gate.scope.authorized_ports, vec![80, 443]);

    let ok_ip: IpAddr = "192.0.2.5".parse().unwrap();
    let pinned = gate.validate_ip(ok_ip, 443).unwrap();
    assert_eq!(pinned.ip, ok_ip);
    assert_eq!(pinned.port, 443);

    let excluded: IpAddr = "192.0.2.100".parse().unwrap();
    assert!(gate.validate_ip(excluded, 443).is_err());
}

#[test]
fn test_ipv4_mapped_ipv6_bogon_rejection() {
    // IPv4-mapped AWS/GCP IMDS
    let imds_mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
    assert!(is_bogon_or_metadata(imds_mapped).is_some());

    // IPv4-mapped Azure WireServer
    let azure_mapped: IpAddr = "::ffff:168.63.129.16".parse().unwrap();
    assert!(is_bogon_or_metadata(azure_mapped).is_some());

    // IPv4-mapped Loopback
    let loopback_mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    assert!(is_bogon_or_metadata(loopback_mapped).is_some());

    // IPv4-mapped legitimate public IP is not a bogon
    let public_mapped: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
    assert!(is_bogon_or_metadata(public_mapped).is_none());
}

#[test]
fn test_scope_gate_fail_closed_empty() {
    let empty_scope = SecurityScope {
        engagement_id: "ENG-EMPTY".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec![],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    };

    let gate = ScopeGate::new(empty_scope);
    let target_ip: IpAddr = "93.184.216.34".parse().unwrap();

    // Must fail-closed: empty scope authorizes zero assets
    assert!(matches!(
        gate.validate_ip(target_ip, 80),
        Err(NetError::ScopeViolation(_))
    ));
    assert!(matches!(
        gate.validate_target("93.184.216.34", 80),
        Err(NetError::ScopeViolation(_))
    ));
}

#[test]
fn test_domain_only_scope_rejects_direct_ips() {
    let domain_scope = SecurityScope {
        engagement_id: "ENG-DOMAIN-ONLY".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec![],
        excluded_cidrs: vec![],
        authorized_domains: vec!["example.com".to_string()],
        authorized_ports: vec![80],
        signature: None,
    };

    let gate = ScopeGate::new(domain_scope);

    // Direct IP target must be rejected because no CIDRs are whitelisted
    assert!(matches!(
        gate.validate_target("8.8.8.8", 80),
        Err(NetError::ScopeViolation(_))
    ));
}

#[test]
fn test_private_and_reserved_ranges_are_classified_as_bogons() {
    for raw in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.200",
        "fc00::1",
        "fd00:ec2::254",
        "2002::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(
            is_bogon_or_metadata(ip).is_some(),
            "{ip} must be classified as a bogon or reserved range"
        );
    }

    // Public documentation and private ranges are soft blocks; metadata is a hard block.
    let private: IpAddr = "10.0.0.1".parse().unwrap();
    assert!(!is_hard_block_bogon(private));
    let metadata: IpAddr = "169.254.169.254".parse().unwrap();
    assert!(is_hard_block_bogon(metadata));
}

#[test]
fn test_private_range_requires_explicit_scope_entry() {
    let mut scope = SecurityScope {
        engagement_id: "ENG-PRIVATE".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["93.184.216.0/24".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![80],
        signature: None,
    };
    let gate = ScopeGate::new(scope.clone());

    // Not listed: rejected even though it is a private range.
    assert!(gate.validate_ip("10.0.0.1".parse().unwrap(), 80).is_err());

    // Explicitly listed: allowed.
    scope.authorized_cidrs = vec!["10.0.0.0/8".to_string()];
    let gate = ScopeGate::new(scope);
    assert!(gate.validate_ip("10.0.0.1".parse().unwrap(), 80).is_ok());
}

#[test]
fn test_metadata_is_hard_blocked_even_when_authorized() {
    let scope = SecurityScope {
        engagement_id: "ENG-METADATA".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["169.254.0.0/16".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![80],
        signature: None,
    };
    let gate = ScopeGate::new(scope);
    assert!(matches!(
        gate.validate_ip("169.254.169.254".parse().unwrap(), 80),
        Err(NetError::BogonBlacklisted { .. })
    ));
}

#[test]
fn test_unverified_scope_is_rejected_by_engines() {
    let scope = SecurityScope {
        engagement_id: "ENG-UNVERIFIED".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["93.184.216.0/24".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![443],
        signature: None,
    };
    let gate = ScopeGate::new(scope);

    assert_eq!(gate.authorization(), ScopeAuthorization::Unverified);
    assert!(matches!(
        gate.require_authorized(),
        Err(NetError::ScopeUnverified(_))
    ));
}

#[test]
fn test_localhost_unverified_scope_is_loopback_only() {
    let gate = ScopeGate::localhost_unverified();
    assert_eq!(gate.authorization(), ScopeAuthorization::LocalUnverified);
    assert!(gate.require_authorized().is_ok());

    assert!(gate.validate_host("localhost", 8080).is_ok());
    assert!(gate.validate_host("127.0.0.1", 8080).is_ok());
    assert!(gate.validate_host("::1", 8080).is_ok());

    assert!(gate.validate_host("example.com", 443).is_err());
    assert!(gate.validate_host("10.0.0.1", 80).is_err());
    assert!(gate.validate_ip("8.8.8.8".parse().unwrap(), 443).is_err());
}

#[test]
fn test_hmac_covers_authorized_ports() {
    let mut scope = SecurityScope {
        engagement_id: "ENG-PORTS".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["198.51.100.0/24".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![443],
        signature: None,
    };

    let key = b"ports-are-signed";
    scope.signature = Some(generate_scope_hmac(&scope, key));
    assert!(verify_scope_hmac(&scope, key).is_ok());

    // Adding a port after signing must invalidate the signature.
    scope.authorized_ports.push(22);
    assert!(matches!(
        verify_scope_hmac(&scope, key),
        Err(NetError::InvalidSignature { .. })
    ));
}

#[test]
fn test_default_route_is_rejected() {
    let yaml = r#"
engagement_id: "ENG-DEFAULT-ROUTE"
authorized_cidrs:
  - "0.0.0.0/0"
"#;
    assert!(ScopeGate::from_yaml_str(yaml).is_err());

    let mut scope = SecurityScope {
        engagement_id: "ENG-DEFAULT-ROUTE".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["::/0".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![443],
        signature: None,
    };
    scope.signature = Some(generate_scope_hmac(&scope, b"default-route-key"));
    let mut gate = ScopeGate::new(scope);
    assert!(gate.verify_hmac(b"default-route-key").is_err());
}

#[test]
fn test_wildcard_domains_require_label_boundary() {
    let scope = SecurityScope {
        engagement_id: "ENG-WILDCARD".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec![],
        excluded_cidrs: vec![],
        authorized_domains: vec!["*.example.com".to_string()],
        authorized_ports: vec![443],
        signature: None,
    };
    let gate = ScopeGate::new(scope);

    // Subdomains are authorized, including multi-label ones and mixed case.
    assert!(gate.validate_host("a.example.com", 443).is_ok());
    assert!(gate.validate_host("a.b.example.com", 443).is_ok());
    assert!(gate.validate_host("A.EXAMPLE.COM", 443).is_ok());

    // The apex must be listed separately; the wildcard is subdomain-only.
    assert!(gate.validate_host("example.com", 443).is_err());

    // Suffix matches without a label boundary must be rejected.
    assert!(gate.validate_host("notexample.com", 443).is_err());
    assert!(gate.validate_host("attacker-example.com", 443).is_err());
    assert!(gate.validate_host("example.com.evil", 443).is_err());
    assert!(gate.validate_host(".example.com", 443).is_err());
}

#[test]
fn test_wildcard_scope_entries_are_validated() {
    for yaml in [
        r#"
engagement_id: "ENG-BAD-WILDCARD-EMPTY"
authorized_domains:
  - "*."
"#,
        r#"
engagement_id: "ENG-BAD-WILDCARD-INNER"
authorized_domains:
  - "api.*.example.com"
"#,
        r#"
engagement_id: "ENG-BAD-WILDCARD-STAR"
authorized_domains:
  - "*example.com"
"#,
    ] {
        assert!(
            matches!(
                ScopeGate::from_yaml_str(yaml),
                Err(NetError::ScopeParseError(_))
            ),
            "malformed wildcard must be rejected: {yaml}"
        );
    }
}

#[test]
fn test_exact_domain_ignores_trailing_root_dot() {
    let scope = SecurityScope {
        engagement_id: "ENG-EXACT-DOT".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec![],
        excluded_cidrs: vec![],
        authorized_domains: vec!["example.com".to_string()],
        authorized_ports: vec![443],
        signature: None,
    };
    let gate = ScopeGate::new(scope);

    assert!(gate.validate_host("example.com", 443).is_ok());
    assert!(gate.validate_host("example.com.", 443).is_ok());
    assert!(gate.validate_host("EXAMPLE.COM", 443).is_ok());
    assert!(gate.validate_host("www.example.com", 443).is_err());
}

#[test]
fn test_malformed_scope_dates_fail_closed() {
    for field in ["valid_from", "valid_until"] {
        let yaml = format!(
            "engagement_id: \"ENG-BAD-DATE\"\n{field}: \"2026-13-45T99:99:99Z\"\nauthorized_cidrs:\n  - \"127.0.0.1/32\"\n"
        );
        assert!(
            matches!(
                ScopeGate::from_yaml_str(&yaml),
                Err(NetError::ScopeParseError(_))
            ),
            "malformed {field} must be rejected at load"
        );
    }
}

#[test]
fn test_inverted_scope_window_is_rejected() {
    let yaml = r#"
engagement_id: "ENG-INVERTED"
valid_from: "2027-01-01T00:00:00Z"
valid_until: "2026-01-01T00:00:00Z"
authorized_cidrs:
  - "127.0.0.1/32"
"#;
    assert!(matches!(
        ScopeGate::from_yaml_str(yaml),
        Err(NetError::ScopeParseError(_))
    ));
}

#[test]
fn test_malformed_scope_dates_rejected_at_use_time() {
    let scope = SecurityScope {
        engagement_id: "ENG-BAD-DATE-DIRECT".to_string(),
        valid_from: None,
        valid_until: Some("not-a-date".to_string()),
        authorized_cidrs: vec!["127.0.0.1/32".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec![],
        authorized_ports: vec![],
        signature: None,
    };
    let gate = ScopeGate::new(scope);
    let target_ip: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(matches!(
        gate.validate_ip(target_ip, 443),
        Err(NetError::ScopeParseError(_))
    ));
}

#[test]
fn test_scope_accepts_bracketed_ipv6_and_single_root_dot_localhost() {
    let gate = ScopeGate::localhost_unverified();

    assert!(gate.validate_host("[::1]", 8080).is_ok());
    assert!(gate.validate_host("[::ffff:127.0.0.1]", 8080).is_ok());
    assert!(gate.validate_host("localhost.", 8080).is_ok());

    let pinned = gate
        .validate_target("[::1]", 8080)
        .expect("bracketed IPv6 loopback must validate");
    assert_eq!(pinned.ip, "::1".parse::<IpAddr>().unwrap());

    assert!(gate.validate_host("localhost..", 8080).is_err());
    assert!(gate.validate_host("[example.com]", 8080).is_err());
    assert!(gate.validate_host("localhost.evil.com", 8080).is_err());
}

#[test]
fn test_scope_rejects_comma_and_double_dot_domains() {
    for pattern in ["a.com,b.com", "api..example.com", "*.a..example.com"] {
        let yaml =
            format!("engagement_id: \"ENG-BAD-DOMAIN\"\nauthorized_domains:\n  - \"{pattern}\"\n");
        assert!(
            matches!(
                ScopeGate::from_yaml_str(&yaml),
                Err(NetError::ScopeParseError(_))
            ),
            "domain pattern '{pattern}' must be rejected"
        );
    }
}

#[test]
fn test_malformed_cidr_rejected_on_verify_and_validate_host() {
    let mut scope = SecurityScope {
        engagement_id: "ENG-BAD-CIDR".to_string(),
        valid_from: None,
        valid_until: None,
        authorized_cidrs: vec!["not-a-cidr".to_string()],
        excluded_cidrs: vec![],
        authorized_domains: vec!["example.com".to_string()],
        authorized_ports: vec![443],
        signature: None,
    };
    let key = b"bad-cidr-key";
    scope.signature = Some(generate_scope_hmac(&scope, key));
    let mut gate = ScopeGate::new(scope);

    assert!(matches!(
        gate.verify_hmac(key),
        Err(NetError::ScopeParseError(_))
    ));
    assert!(matches!(
        gate.validate_host("example.com", 443),
        Err(NetError::ScopeParseError(_))
    ));
}

#[test]
fn test_scope_yaml_alias_bomb_rejected() {
    let bomb = "\
a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
engagement_id: *e
";
    assert!(matches!(
        ScopeGate::from_yaml_str(bomb),
        Err(NetError::ScopeParseError(_))
    ));
}
