pub mod catalog;
pub mod matcher;

pub use catalog::get_embedded_rules;
pub use matcher::evaluate_matchers;

use crate::client::DastClient;
use crate::error::DastError;
use crate::models::{DastFinding, DastRule};
use aegix_net::ScopeGate;
use reqwest::Method;
use std::str::FromStr;
use url::Url;

pub async fn evaluate_rules(
    client: &DastClient,
    base_url: &Url,
    rules: &[DastRule],
    scope: &ScopeGate,
) -> Result<Vec<DastFinding>, DastError> {
    let empty_headers = std::collections::HashMap::new();
    evaluate_rules_with_headers(client, base_url, rules, &empty_headers, scope, None).await
}

pub async fn evaluate_rules_with_headers(
    client: &DastClient,
    base_url: &Url,
    rules: &[DastRule],
    target_headers: &std::collections::HashMap<String, String>,
    scope: &ScopeGate,
    rate_delay: Option<std::time::Duration>,
) -> Result<Vec<DastFinding>, DastError> {
    let mut findings = Vec::new();

    for rule in rules {
        if let Some(delay) = rate_delay {
            tokio::time::sleep(delay).await;
        }
        let method = Method::from_str(&rule.request.method).unwrap_or(Method::GET);
        let probe_url = match base_url.join(&rule.request.path) {
            Ok(u) => u,
            Err(_) => continue,
        };

        let mut merged_headers = target_headers.clone();
        for (k, v) in &rule.request.headers {
            merged_headers.insert(k.clone(), v.clone());
        }

        if let Ok((status, headers, body)) = client
            .send_request(method, &probe_url, Some(&merged_headers), scope)
            .await
        {
            let matched = evaluate_matchers(
                &rule.matchers,
                rule.condition,
                status.as_u16(),
                &headers,
                &body,
            )?;

            if matched {
                findings.push(DastFinding::new(
                    &rule.id,
                    &rule.name,
                    format!("Declarative security rule '{}' matched on endpoint.", rule.name),
                    rule.severity,
                    probe_url.path(),
                    format!("HTTP {} OK with rule matcher criteria", status),
                    "Review and restrict public exposure of this administrative or internal interface.",
                ));
            }
        }
    }

    Ok(findings)
}
