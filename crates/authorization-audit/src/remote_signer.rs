use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::{
    AnchorRecord, AnchorRequest, AnchorResponse, AnchorResponseStatus, ProtocolError,
    SignedAnchorResponse,
};

const SIGNING_DOMAIN: &[u8] = b"AGENT-WALLET-REMOTE-ANCHOR-RESPONSE-V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteSignerError {
    RandomnessUnavailable,
    InvalidPublicKey,
    InvalidSignature,
    InvalidResponse(ProtocolError),
    InvalidRequest(ProtocolError),
    RequestMismatch,
    EmbeddedPublicKeyMismatch,
    MalformedSignedResponse,
}

pub struct RemoteResponseSigner {
    signing_key: SigningKey,
}

impl RemoteResponseSigner {
    pub fn generate() -> Result<Self, RemoteSignerError> {
        let mut secret = [0u8; 32];

        if getrandom::fill(&mut secret).is_err() {
            secret.zeroize();
            return Err(RemoteSignerError::RandomnessUnavailable);
        }

        let signing_key = SigningKey::from_bytes(&secret);
        secret.zeroize();

        Ok(Self { signing_key })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_response(
        &self,
        response: AnchorResponse,
    ) -> Result<SignedAnchorResponse, RemoteSignerError> {
        response
            .validate()
            .map_err(RemoteSignerError::InvalidResponse)?;

        let message = canonical_response_bytes(&response);
        let signature = self.signing_key.sign(&message).to_bytes();

        Ok(SignedAnchorResponse::new(
            response,
            self.public_key_bytes().to_vec(),
            signature.to_vec(),
        ))
    }
}

pub fn verify_signed_anchor_response(
    signed: &SignedAnchorResponse,
    trusted_public_key_bytes: &[u8; 32],
) -> Result<(), RemoteSignerError> {
    signed
        .response()
        .validate()
        .map_err(RemoteSignerError::InvalidResponse)?;

    if signed.public_key().len() != 32 || signed.signature().len() != 64 {
        return Err(RemoteSignerError::MalformedSignedResponse);
    }

    if signed.public_key() != trusted_public_key_bytes {
        return Err(RemoteSignerError::EmbeddedPublicKeyMismatch);
    }

    let public_key = VerifyingKey::from_bytes(trusted_public_key_bytes)
        .map_err(|_| RemoteSignerError::InvalidPublicKey)?;

    let signature_bytes: &[u8; 64] = signed
        .signature()
        .try_into()
        .map_err(|_| RemoteSignerError::MalformedSignedResponse)?;

    let signature = Signature::from_bytes(signature_bytes);
    let message = canonical_response_bytes(signed.response());

    public_key
        .verify_strict(&message, &signature)
        .map_err(|_| RemoteSignerError::InvalidSignature)
}

pub fn verify_signed_anchor_response_for_request(
    signed: &SignedAnchorResponse,
    trusted_public_key_bytes: &[u8; 32],
    request: &AnchorRequest,
) -> Result<(), RemoteSignerError> {
    request
        .validate()
        .map_err(RemoteSignerError::InvalidRequest)?;

    verify_signed_anchor_response(signed, trusted_public_key_bytes)?;

    let response = signed.response();

    if response.request_id() != request.request_id()
        || response.chain_id() != request.chain_id()
        || response.operation() != request.operation()
    {
        return Err(RemoteSignerError::RequestMismatch);
    }

    Ok(())
}

fn write_string(output: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    output.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    output.extend_from_slice(bytes);
}

fn write_record(output: &mut Vec<u8>, record: &AnchorRecord) {
    write_string(output, record.chain_id());
    output.extend_from_slice(&record.event_count().to_be_bytes());
    output.extend_from_slice(&record.last_sequence().to_be_bytes());
    write_string(output, record.head_hash());
    write_string(output, record.checkpoint_hash());
}

fn status_tag(status: &AnchorResponseStatus) -> u8 {
    match status {
        AnchorResponseStatus::Success => 1,
        AnchorResponseStatus::NotFound => 2,
        AnchorResponseStatus::Conflict => 3,
        AnchorResponseStatus::RollbackDetected => 4,
        AnchorResponseStatus::ConflictingCheckpoint => 5,
        AnchorResponseStatus::InvalidRequest => 6,
        AnchorResponseStatus::Unauthorized => 7,
        AnchorResponseStatus::InternalError => 8,
    }
}

fn canonical_response_bytes(response: &AnchorResponse) -> Vec<u8> {
    let mut output = Vec::with_capacity(256);

    output.extend_from_slice(SIGNING_DOMAIN);
    output.extend_from_slice(&response.protocol_version().to_be_bytes());

    write_string(&mut output, response.request_id());
    output.push(match response.operation() {
        crate::AnchorOperation::Load => 1,
        crate::AnchorOperation::CompareAndSwap => 2,
    });
    write_string(&mut output, response.chain_id());

    output.push(status_tag(response.status()));

    match response.record() {
        Some(record) => {
            output.push(1);
            write_record(&mut output, record);
        }
        None => output.push(0),
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AnchorOperation;

    fn sample_record() -> AnchorRecord {
        AnchorRecord::new("chain-1", 12, 12, "head-hash-12", "checkpoint-hash-12").unwrap()
    }

    fn sample_response() -> AnchorResponse {
        AnchorResponse::new(
            "request-1",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(sample_record()),
        )
    }

    #[test]
    fn signs_and_verifies_response() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();

        assert!(verify_signed_anchor_response(&signed, &trusted_key).is_ok());
    }

    #[test]
    fn rejects_modified_response() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();

        let modified_response = AnchorResponse::new(
            "request-1",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Conflict,
            Some(sample_record()),
        );

        let modified_signed = SignedAnchorResponse::new(
            modified_response,
            signed.public_key().to_vec(),
            signed.signature().to_vec(),
        );

        assert_eq!(
            verify_signed_anchor_response(&modified_signed, &trusted_key),
            Err(RemoteSignerError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_wrong_trusted_public_key() {
        let signer_a = RemoteResponseSigner::generate().unwrap();
        let signer_b = RemoteResponseSigner::generate().unwrap();

        let signed = signer_a.sign_response(sample_response()).unwrap();
        let wrong_key = signer_b.public_key_bytes();

        assert_eq!(
            verify_signed_anchor_response(&signed, &wrong_key),
            Err(RemoteSignerError::EmbeddedPublicKeyMismatch)
        );
    }

    #[test]
    fn rejects_modified_signature() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();

        let mut modified_signature = signed.signature().to_vec();
        modified_signature[0] ^= 1;

        let modified_signed = SignedAnchorResponse::new(
            signed.response().clone(),
            signed.public_key().to_vec(),
            modified_signature,
        );

        assert_eq!(
            verify_signed_anchor_response(&modified_signed, &trusted_key),
            Err(RemoteSignerError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_invalid_response_before_verification() {
        let signer = RemoteResponseSigner::generate().unwrap();

        let invalid_response = AnchorResponse::new(
            "",
            AnchorOperation::Load,
            "chain-1",
            AnchorResponseStatus::Success,
            Some(sample_record()),
        );

        assert_eq!(
            signer.sign_response(invalid_response),
            Err(RemoteSignerError::InvalidResponse(
                ProtocolError::EmptyRequestId
            ))
        );
    }

    #[test]
    fn rejects_malformed_signature_length() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();

        let malformed = SignedAnchorResponse::new(
            signed.response().clone(),
            signed.public_key().to_vec(),
            vec![0u8; 63],
        );

        assert_eq!(
            verify_signed_anchor_response(&malformed, &trusted_key),
            Err(RemoteSignerError::MalformedSignedResponse)
        );
    }

    #[test]
    fn verifies_response_for_matching_request() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();
        let request = AnchorRequest::load("request-1", "chain-1").unwrap();

        assert!(
            verify_signed_anchor_response_for_request(&signed, &trusted_key, &request,).is_ok()
        );
    }

    #[test]
    fn rejects_response_for_different_request_id() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();
        let request = AnchorRequest::load("request-2", "chain-1").unwrap();

        assert_eq!(
            verify_signed_anchor_response_for_request(&signed, &trusted_key, &request,),
            Err(RemoteSignerError::RequestMismatch)
        );
    }

    #[test]
    fn rejects_response_for_different_chain_id() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();
        let request = AnchorRequest::load("request-1", "chain-2").unwrap();

        assert_eq!(
            verify_signed_anchor_response_for_request(&signed, &trusted_key, &request,),
            Err(RemoteSignerError::RequestMismatch)
        );
    }

    #[test]
    fn rejects_response_for_different_operation() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();
        let request =
            AnchorRequest::compare_and_swap("request-1", "chain-1", None, sample_record()).unwrap();

        assert_eq!(
            verify_signed_anchor_response_for_request(&signed, &trusted_key, &request),
            Err(RemoteSignerError::RequestMismatch)
        );
    }

    #[test]
    fn rejects_invalid_deserialized_request() {
        let signer = RemoteResponseSigner::generate().unwrap();
        let signed = signer.sign_response(sample_response()).unwrap();
        let trusted_key = signer.public_key_bytes();

        let request: AnchorRequest = serde_json::from_str(
            r#"{
                "protocol_version": 1,
                "request_id": "",
                "operation": "Load",
                "chain_id": "chain-1",
                "expected": null,
                "new_record": null
            }"#,
        )
        .unwrap();

        assert_eq!(
            verify_signed_anchor_response_for_request(&signed, &trusted_key, &request,),
            Err(RemoteSignerError::InvalidRequest(
                ProtocolError::EmptyRequestId
            ))
        );
    }
}
