use crate::client::DastClient;
use crate::error::DastError;
use crate::models::{DastFinding, FindingSeverity};
use aegix_net::ScopeGate;
use reqwest::header::CONTENT_TYPE;
use reqwest::Method;
use std::collections::HashSet;
use url::Url;

const CURATED_PARAMS: &[&str] = &["q", "search", "id", "redirect", "url", "next"];

/// Hard ceiling on reflection probes per target. A hostile URL can otherwise
/// supply thousands of query parameters and turn one scan into a flood.
const MAX_REFLECTION_PARAMS: usize = 20;
const MAX_PARAM_NAME_CHARS: usize = 128;

pub async fn check_active_reflection(
    client: &DastClient,
    target_url: &Url,
    scope: &ScopeGate,
) -> Result<Vec<DastFinding>, DastError> {
    let empty_headers = std::collections::HashMap::new();
    check_active_reflection_with_headers(client, target_url, &empty_headers, scope, None).await
}

pub async fn check_active_reflection_with_headers(
    client: &DastClient,
    target_url: &Url,
    headers: &std::collections::HashMap<String, String>,
    scope: &ScopeGate,
    rate_delay: Option<std::time::Duration>,
) -> Result<Vec<DastFinding>, DastError> {
    let headers_opt = if headers.is_empty() {
        None
    } else {
        Some(headers)
    };
    let mut findings = Vec::new();
    let mut params_to_test = HashSet::new();

    // 1. Collect query parameters already present on the URL, bounded both in
    // count and name length.
    for (k, _) in target_url.query_pairs() {
        if params_to_test.len() >= MAX_REFLECTION_PARAMS {
            break;
        }
        if k.chars().count() <= MAX_PARAM_NAME_CHARS {
            params_to_test.insert(k.to_string());
        }
    }

    // 2. If no parameters are present, fall back to the top curated parameters
    if params_to_test.is_empty() {
        for p in CURATED_PARAMS {
            params_to_test.insert(p.to_string());
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let nonce = format!("cg{:08x}", nanos);
    let probe_payload = format!("{}<script>alert(1)</script>", nonce);

    let existing_pairs: Vec<(String, String)> = target_url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    for param in params_to_test.into_iter().take(MAX_REFLECTION_PARAMS) {
        if let Some(delay) = rate_delay {
            tokio::time::sleep(delay).await;
        }
        let probe_url = {
            let mut u = target_url.clone();
            let mut query = u.query_pairs_mut();
            query.clear();

            if existing_pairs.is_empty() {
                query.append_pair(&param, &probe_payload);
            } else {
                let mut found = false;
                for (k, v) in &existing_pairs {
                    if k == &param {
                        query.append_pair(k, &probe_payload);
                        found = true;
                    } else {
                        query.append_pair(k, v);
                    }
                }
                if !found {
                    query.append_pair(&param, &probe_payload);
                }
            }
            drop(query);
            u
        };

        if let Ok((status, headers, body)) = client
            .send_request(Method::GET, &probe_url, headers_opt, scope)
            .await
        {
            if !status.is_success() {
                continue;
            }

            // Verify Content-Type is HTML
            let is_html = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|ct| ct.contains("text/html") || ct.contains("application/xhtml+xml"))
                .unwrap_or(false);

            if !is_html {
                continue;
            }

            let body_str = String::from_utf8_lossy(&body);

            // True positive criteria: raw unencoded <script> payload appears in HTML body
            // and is NOT entity-encoded as &lt;script&gt;
            if body_str.contains(&probe_payload)
                && !body_str.contains(&format!("{}&lt;script&gt;alert(1)&lt;/script&gt;", nonce))
            {
                findings.push(DastFinding::new(
                    "CG-DAST-REFL-HTML",
                    "Unescaped Cross-Site Scripting (XSS) Parameter Reflection",
                    format!(
                        "Parameter '{}' reflects raw HTML metacharacters without contextual encoding.",
                        param
                    ),
                    FindingSeverity::High,
                    probe_url.path(),
                    format!("Reflected unescaped payload in parameter '{}': {}", param, probe_payload),
                    "Contextually HTML-encode user input or adopt a strict templating engine with auto-escaping enabled.",
                ));
            }
        }
    }

    Ok(findings)
}
