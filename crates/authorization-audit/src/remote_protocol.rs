use crate::anchor::AnchorRecord;
use serde::{Deserialize, Serialize};

pub const REMOTE_PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorOperation {
    Load,
    CompareAndSwap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRequest {
    protocol_version: u16,
    request_id: String,
    operation: AnchorOperation,
    chain_id: String,
    expected: Option<AnchorRecord>,
    new_record: Option<AnchorRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorResponseStatus {
    Success,
    NotFound,
    Conflict,
    RollbackDetected,
    ConflictingCheckpoint,
    InvalidRequest,
    Unauthorized,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorResponse {
    protocol_version: u16,
    request_id: String,
    operation: AnchorOperation,
    chain_id: String,
    status: AnchorResponseStatus,
    record: Option<AnchorRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAnchorResponse {
    response: AnchorResponse,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    UnsupportedVersion,
    EmptyRequestId,
    EmptyChainId,
    InvalidOperationParameters,
    ChainMismatch,
    InvalidStatusRecordCombination,
    InvalidAnchorRecord,
}

impl AnchorRequest {
    pub fn load(
        request_id: impl Into<String>,
        chain_id: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        let request = Self {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation: AnchorOperation::Load,
            chain_id: chain_id.into(),
            expected: None,
            new_record: None,
        };

        request.validate()?;
        Ok(request)
    }

    pub fn compare_and_swap(
        request_id: impl Into<String>,
        chain_id: impl Into<String>,
        expected: Option<AnchorRecord>,
        new_record: AnchorRecord,
    ) -> Result<Self, ProtocolError> {
        let request = Self {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation: AnchorOperation::CompareAndSwap,
            chain_id: chain_id.into(),
            expected,
            new_record: Some(new_record),
        };

        request.validate()?;
        Ok(request)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != REMOTE_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }

        if self.request_id.trim().is_empty() {
            return Err(ProtocolError::EmptyRequestId);
        }

        if self.chain_id.trim().is_empty() {
            return Err(ProtocolError::EmptyChainId);
        }

        match &self.operation {
            AnchorOperation::Load => {
                if self.expected.is_some() || self.new_record.is_some() {
                    return Err(ProtocolError::InvalidOperationParameters);
                }
            }
            AnchorOperation::CompareAndSwap => {
                let new_record = self
                    .new_record
                    .as_ref()
                    .ok_or(ProtocolError::InvalidOperationParameters)?;

                new_record
                    .validate()
                    .map_err(|_| ProtocolError::InvalidAnchorRecord)?;

                if new_record.chain_id() != self.chain_id {
                    return Err(ProtocolError::ChainMismatch);
                }

                if let Some(expected) = &self.expected {
                    expected
                        .validate()
                        .map_err(|_| ProtocolError::InvalidAnchorRecord)?;

                    if expected.chain_id() != self.chain_id {
                        return Err(ProtocolError::ChainMismatch);
                    }
                }
            }
        }

        Ok(())
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn operation(&self) -> &AnchorOperation {
        &self.operation
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn expected(&self) -> Option<&AnchorRecord> {
        self.expected.as_ref()
    }

    pub fn new_record(&self) -> Option<&AnchorRecord> {
        self.new_record.as_ref()
    }
}

impl AnchorResponse {
    pub fn new(
        request_id: impl Into<String>,
        operation: AnchorOperation,
        chain_id: impl Into<String>,
        status: AnchorResponseStatus,
        record: Option<AnchorRecord>,
    ) -> Self {
        Self {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation,
            chain_id: chain_id.into(),
            status,
            record,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != REMOTE_PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }

        if self.request_id.trim().is_empty() {
            return Err(ProtocolError::EmptyRequestId);
        }

        if self.chain_id.trim().is_empty() {
            return Err(ProtocolError::EmptyChainId);
        }

        if let Some(record) = &self.record {
            record
                .validate()
                .map_err(|_| ProtocolError::InvalidAnchorRecord)?;

            if record.chain_id() != self.chain_id {
                return Err(ProtocolError::ChainMismatch);
            }
        }

        match &self.status {
            AnchorResponseStatus::Success if self.record.is_none() => {
                return Err(ProtocolError::InvalidStatusRecordCombination);
            }
            AnchorResponseStatus::NotFound if self.record.is_some() => {
                return Err(ProtocolError::InvalidStatusRecordCombination);
            }
            AnchorResponseStatus::Conflict
            | AnchorResponseStatus::RollbackDetected
            | AnchorResponseStatus::ConflictingCheckpoint => {}
            AnchorResponseStatus::InvalidRequest
            | AnchorResponseStatus::Unauthorized
            | AnchorResponseStatus::InternalError
                if self.record.is_some() =>
            {
                return Err(ProtocolError::InvalidStatusRecordCombination);
            }
            AnchorResponseStatus::InvalidRequest
            | AnchorResponseStatus::Unauthorized
            | AnchorResponseStatus::InternalError => {}
            AnchorResponseStatus::Success | AnchorResponseStatus::NotFound => {}
        }

        Ok(())
    }
    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn operation(&self) -> &AnchorOperation {
        &self.operation
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn status(&self) -> &AnchorResponseStatus {
        &self.status
    }

    pub fn record(&self) -> Option<&AnchorRecord> {
        self.record.as_ref()
    }
}

impl SignedAnchorResponse {
    pub fn new(response: AnchorResponse, public_key: Vec<u8>, signature: Vec<u8>) -> Self {
        Self {
            response,
            public_key,
            signature,
        }
    }

    pub fn response(&self) -> &AnchorResponse {
        &self.response
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::AnchorRecord;

    fn record(chain_id: &str) -> AnchorRecord {
        AnchorRecord::new(chain_id, 1, 1, "head-1", "checkpoint-1").unwrap()
    }

    #[test]
    fn request_rejects_unsupported_protocol_version() {
        let json = r#"{
            "protocol_version": 2,
            "request_id": "request-version-2",
            "operation": "Load",
            "chain_id": "chain-1",
            "expected": null,
            "new_record": null
        }"#;

        let request: AnchorRequest = serde_json::from_str(json).unwrap();

        assert_eq!(request.validate(), Err(ProtocolError::UnsupportedVersion));
    }

    #[test]
    fn response_rejects_unsupported_protocol_version() {
        let json = r#"{
            "protocol_version": 2,
            "request_id": "request-version-2",
            "operation": "Load",
            "chain_id": "chain-1",
            "status": "NotFound",
            "record": null
        }"#;

        let response: AnchorResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.validate(), Err(ProtocolError::UnsupportedVersion));
    }

    #[test]
    fn load_request_is_valid() {
        let request = AnchorRequest::load("request-1", "chain-1").unwrap();

        assert_eq!(request.operation(), &AnchorOperation::Load);
        assert!(request.validate().is_ok());
    }

    #[test]
    fn compare_and_swap_request_is_valid() {
        let request =
            AnchorRequest::compare_and_swap("request-2", "chain-1", None, record("chain-1"))
                .unwrap();

        assert_eq!(request.operation(), &AnchorOperation::CompareAndSwap);
        assert!(request.validate().is_ok());
    }

    #[test]
    fn empty_request_id_is_rejected() {
        assert_eq!(
            AnchorRequest::load("", "chain-1"),
            Err(ProtocolError::EmptyRequestId)
        );
    }

    #[test]
    fn empty_chain_id_is_rejected() {
        assert_eq!(
            AnchorRequest::load("request-1", ""),
            Err(ProtocolError::EmptyChainId)
        );
    }

    #[test]
    fn cross_chain_record_is_rejected() {
        assert_eq!(
            AnchorRequest::compare_and_swap("request-3", "chain-1", None, record("chain-2"),),
            Err(ProtocolError::ChainMismatch)
        );
    }

    #[test]
    fn cross_chain_expected_record_is_rejected() {
        assert_eq!(
            AnchorRequest::compare_and_swap(
                "request-4",
                "chain-1",
                Some(record("chain-2")),
                record("chain-1"),
            ),
            Err(ProtocolError::ChainMismatch)
        );
    }

    #[test]
    fn response_preserves_request_identity() {
        let response = AnchorResponse::new(
            "request-5",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(record("chain-1")),
        );

        assert_eq!(response.request_id(), "request-5");
        assert_eq!(response.chain_id(), "chain-1");
        assert_eq!(response.status(), &AnchorResponseStatus::Success);
    }

    #[test]
    fn successful_response_requires_record() {
        let response = AnchorResponse::new(
            "request-6",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            None,
        );

        assert_eq!(
            response.validate(),
            Err(ProtocolError::InvalidStatusRecordCombination)
        );
    }

    #[test]
    fn not_found_response_rejects_record() {
        let response = AnchorResponse::new(
            "request-7",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::NotFound,
            Some(record("chain-1")),
        );

        assert_eq!(
            response.validate(),
            Err(ProtocolError::InvalidStatusRecordCombination)
        );
    }

    #[test]
    fn response_rejects_cross_chain_record() {
        let response = AnchorResponse::new(
            "request-8",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(record("chain-2")),
        );

        assert_eq!(response.validate(), Err(ProtocolError::ChainMismatch));
    }

    #[test]
    fn response_rejects_empty_request_id() {
        let response = AnchorResponse::new(
            "",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(record("chain-1")),
        );

        assert_eq!(response.validate(), Err(ProtocolError::EmptyRequestId));
    }

    #[test]
    fn response_rejects_empty_chain_id() {
        let response = AnchorResponse::new(
            "request-9",
            AnchorOperation::Load,
            "",
            AnchorResponseStatus::Success,
            None,
        );

        assert_eq!(response.validate(), Err(ProtocolError::EmptyChainId));
    }

    #[test]
    fn conflict_responses_allow_optional_records() {
        for status in [
            AnchorResponseStatus::Conflict,
            AnchorResponseStatus::RollbackDetected,
            AnchorResponseStatus::ConflictingCheckpoint,
        ] {
            let with_record = AnchorResponse::new(
                "request-conflict",
                AnchorOperation::Load,
                "chain-1",
                status.clone(),
                Some(record("chain-1")),
            );
            assert!(with_record.validate().is_ok());

            let without_record = AnchorResponse::new(
                "request-conflict",
                AnchorOperation::Load,
                "chain-1",
                status,
                None,
            );
            assert!(without_record.validate().is_ok());
        }
    }

    #[test]
    fn request_error_responses_reject_records() {
        for status in [
            AnchorResponseStatus::InvalidRequest,
            AnchorResponseStatus::Unauthorized,
            AnchorResponseStatus::InternalError,
        ] {
            let with_record = AnchorResponse::new(
                "request-error",
                AnchorOperation::Load,
                "chain-1",
                status.clone(),
                Some(record("chain-1")),
            );
            assert_eq!(
                with_record.validate(),
                Err(ProtocolError::InvalidStatusRecordCombination)
            );

            let without_record = AnchorResponse::new(
                "request-error",
                AnchorOperation::Load,
                "chain-1",
                status,
                None,
            );
            assert!(without_record.validate().is_ok());
        }
    }

    #[test]
    fn valid_success_response_passes_validation() {
        let response = AnchorResponse::new(
            "request-10",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(record("chain-1")),
        );

        assert!(response.validate().is_ok());
    }

    #[test]
    fn response_rejects_deserialized_record_with_empty_chain_id() {
        let json = r#"{
            "protocol_version": 1,
            "request_id": "request-invalid-1",
            "operation": "Load",
            "chain_id": "chain-1",
            "status": "Success",
            "record": {
                "chain_id": "",
                "event_count": 1,
                "last_sequence": 1,
                "head_hash": "head",
                "checkpoint_hash": "checkpoint"
            }
        }"#;

        let response: AnchorResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.validate(), Err(ProtocolError::InvalidAnchorRecord));
    }

    #[test]
    fn response_rejects_deserialized_record_with_invalid_event_count() {
        let json = r#"{
            "protocol_version": 1,
            "request_id": "request-invalid-2",
            "operation": "Load",
            "chain_id": "chain-1",
            "status": "Success",
            "record": {
                "chain_id": "chain-1",
                "event_count": 3,
                "last_sequence": 2,
                "head_hash": "head",
                "checkpoint_hash": "checkpoint"
            }
        }"#;

        let response: AnchorResponse = serde_json::from_str(json).unwrap();

        assert_eq!(response.validate(), Err(ProtocolError::InvalidAnchorRecord));
    }

    #[test]
    fn request_rejects_deserialized_record_with_empty_hash() {
        let json = r#"{
            "protocol_version": 1,
            "request_id": "request-invalid-3",
            "operation": "CompareAndSwap",
            "chain_id": "chain-1",
            "expected": null,
            "new_record": {
                "chain_id": "chain-1",
                "event_count": 1,
                "last_sequence": 1,
                "head_hash": "",
                "checkpoint_hash": "checkpoint"
            }
        }"#;

        let request: AnchorRequest = serde_json::from_str(json).unwrap();

        assert_eq!(request.validate(), Err(ProtocolError::InvalidAnchorRecord));
    }
}
