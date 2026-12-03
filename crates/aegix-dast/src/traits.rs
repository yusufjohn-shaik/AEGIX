use crate::error::DastError;
use crate::models::{DastAuditReport, DastTarget};
use aegix_net::ScopeGate;
use async_trait::async_trait;

#[async_trait]
pub trait DastScanner: Send + Sync {
    async fn scan(
        &self,
        target: &DastTarget,
        scope: &ScopeGate,
    ) -> Result<DastAuditReport, DastError>;
}
