use sha2::{Digest, Sha384};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEventType {
    AuthorizationCreated,
    AuthorizationRevoked,
    AuthorizationChecked,
    TransactionExecuted,
}

impl AuditEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthorizationCreated => "authorization_created",
            Self::AuthorizationRevoked => "authorization_revoked",
            Self::AuthorizationChecked => "authorization_checked",
            Self::TransactionExecuted => "transaction_executed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    event_id: String,
    authorization_id: String,
    agent_id: String,
    event_type: AuditEventType,
    timestamp: u64,
    details: String,
    previous_hash: String,
    event_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyEventId,
    EmptyAuthorizationId,
    EmptyAgentId,
    EmptyDetails,
    InvalidTimestamp,
    ClockError,
    Database(String),
    InvalidStoredRecord,
    HashChainBroken,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    format_version: u32,
    chain_id: String,
    created_at: u64,
    event_count: u64,
    last_sequence: u64,
    head_hash: String,
}

impl AuditCheckpoint {
    pub fn format_version(&self) -> u32 {
        self.format_version
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn event_count(&self) -> u64 {
        self.event_count
    }

    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub(crate) fn new(
        format_version: u32,
        chain_id: String,
        created_at: u64,
        event_count: u64,
        last_sequence: u64,
        head_hash: String,
    ) -> Self {
        Self {
            format_version,
            chain_id,
            created_at,
            event_count,
            last_sequence,
            head_hash,
        }
    }
}

impl AuditEvent {
    pub(crate) fn new(
        event_id: impl Into<String>,
        authorization_id: impl Into<String>,
        agent_id: impl Into<String>,
        event_type: AuditEventType,
        timestamp: u64,
        details: impl Into<String>,
        previous_hash: impl Into<String>,
    ) -> Result<Self, AuditError> {
        let event_id = event_id.into();
        let authorization_id = authorization_id.into();
        let agent_id = agent_id.into();
        let details = details.into();
        let previous_hash = previous_hash.into();

        if event_id.trim().is_empty() {
            return Err(AuditError::EmptyEventId);
        }

        if authorization_id.trim().is_empty() {
            return Err(AuditError::EmptyAuthorizationId);
        }

        if agent_id.trim().is_empty() {
            return Err(AuditError::EmptyAgentId);
        }

        if details.trim().is_empty() {
            return Err(AuditError::EmptyDetails);
        }

        if timestamp == 0 {
            return Err(AuditError::InvalidTimestamp);
        }

        let event_hash = Self::calculate_hash(
            &event_id,
            &authorization_id,
            &agent_id,
            &event_type,
            timestamp,
            &details,
            &previous_hash,
        );

        Ok(Self {
            event_id,
            authorization_id,
            agent_id,
            event_type,
            timestamp,
            details,
            previous_hash,
            event_hash,
        })
    }

    fn calculate_hash(
        event_id: &str,
        authorization_id: &str,
        agent_id: &str,
        event_type: &AuditEventType,
        timestamp: u64,
        details: &str,
        previous_hash: &str,
    ) -> String {
        let mut hasher = Sha384::new();

        for field in [
            event_id.as_bytes(),
            authorization_id.as_bytes(),
            agent_id.as_bytes(),
            event_type.as_str().as_bytes(),
            timestamp.to_string().as_bytes(),
            details.as_bytes(),
            previous_hash.as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }

        hex::encode(hasher.finalize())
    }

    pub fn verify_hash(&self) -> bool {
        self.event_hash
            == Self::calculate_hash(
                &self.event_id,
                &self.authorization_id,
                &self.agent_id,
                &self.event_type,
                self.timestamp,
                &self.details,
                &self.previous_hash,
            )
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn authorization_id(&self) -> &str {
        &self.authorization_id
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    pub fn event_type(&self) -> &AuditEventType {
        &self.event_type
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn details(&self) -> &str {
        &self.details
    }

    pub fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    pub fn event_hash(&self) -> &str {
        &self.event_hash
    }
}

pub fn current_timestamp() -> Result<u64, AuditError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuditError::ClockError)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_event() -> AuditEvent {
        AuditEvent::new(
            "event-001",
            "auth-001",
            "agent-001",
            AuditEventType::AuthorizationCreated,
            100,
            "Authorization created",
            "GENESIS",
        )
        .unwrap()
    }

    #[test]
    fn test_create_valid_event() {
        let event = create_event();

        assert_eq!(event.event_id(), "event-001");
        assert_eq!(event.authorization_id(), "auth-001");
        assert_eq!(event.agent_id(), "agent-001");
        assert_eq!(event.timestamp(), 100);
    }

    #[test]
    fn test_event_hash_is_valid() {
        let event = create_event();

        assert!(event.verify_hash());
        assert_eq!(event.event_hash().len(), 96);
    }

    #[test]
    fn test_reject_empty_event_id() {
        let result = AuditEvent::new(
            "",
            "auth-001",
            "agent-001",
            AuditEventType::AuthorizationCreated,
            100,
            "created",
            "GENESIS",
        );

        assert_eq!(result.unwrap_err(), AuditError::EmptyEventId);
    }

    #[test]
    fn test_reject_empty_authorization_id() {
        let result = AuditEvent::new(
            "event-001",
            "",
            "agent-001",
            AuditEventType::AuthorizationCreated,
            100,
            "created",
            "GENESIS",
        );

        assert_eq!(result.unwrap_err(), AuditError::EmptyAuthorizationId);
    }

    #[test]
    fn test_reject_empty_agent_id() {
        let result = AuditEvent::new(
            "event-001",
            "auth-001",
            "",
            AuditEventType::AuthorizationCreated,
            100,
            "created",
            "GENESIS",
        );

        assert_eq!(result.unwrap_err(), AuditError::EmptyAgentId);
    }

    #[test]
    fn test_reject_empty_details() {
        let result = AuditEvent::new(
            "event-001",
            "auth-001",
            "agent-001",
            AuditEventType::AuthorizationCreated,
            100,
            "",
            "GENESIS",
        );

        assert_eq!(result.unwrap_err(), AuditError::EmptyDetails);
    }

    #[test]
    fn test_reject_zero_timestamp() {
        let result = AuditEvent::new(
            "event-001",
            "auth-001",
            "agent-001",
            AuditEventType::AuthorizationCreated,
            0,
            "created",
            "GENESIS",
        );

        assert_eq!(result.unwrap_err(), AuditError::InvalidTimestamp);
    }

    #[test]
    fn test_current_timestamp_is_valid() {
        let timestamp = current_timestamp().unwrap();

        assert!(timestamp > 0);
    }

    #[test]
    fn test_event_type_string() {
        assert_eq!(
            AuditEventType::AuthorizationCreated.as_str(),
            "authorization_created"
        );

        assert_eq!(
            AuditEventType::AuthorizationRevoked.as_str(),
            "authorization_revoked"
        );
    }
}
mod store;

pub use store::AuditStore;

mod signer;
pub use signer::{verify_checkpoint_signature, CheckpointSigner, SignerError};

mod anchor;
pub use anchor::{AnchorError, AnchorRecord, CheckpointAnchor, MemoryCheckpointAnchor};

mod file_anchor;
pub use file_anchor::FileCheckpointAnchor;

mod remote_protocol;
pub use remote_protocol::{
    AnchorOperation, AnchorRequest, AnchorResponse, AnchorResponseStatus, ProtocolError,
    SignedAnchorResponse, REMOTE_PROTOCOL_VERSION,
};

mod remote_signer;
pub use remote_signer::{
    verify_signed_anchor_response, verify_signed_anchor_response_for_request, RemoteResponseSigner,
    RemoteSignerError,
};

mod remote_anchor_store;
pub use remote_anchor_store::RemoteAnchorStore;
