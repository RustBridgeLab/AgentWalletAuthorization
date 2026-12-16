use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroize;

use crate::AuditCheckpoint;

const SIGNING_DOMAIN: &[u8] = b"AGENT-WALLET-AUDIT-CHECKPOINT-V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    RandomnessUnavailable,
    InvalidPublicKey,
    InvalidSignature,
}

pub struct CheckpointSigner {
    signing_key: SigningKey,
}

impl CheckpointSigner {
    pub fn generate() -> Result<Self, SignerError> {
        let mut secret = [0u8; 32];

        if getrandom::fill(&mut secret).is_err() {
            secret.zeroize();
            return Err(SignerError::RandomnessUnavailable);
        }

        let signing_key = SigningKey::from_bytes(&secret);
        secret.zeroize();

        Ok(Self { signing_key })
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_checkpoint(&self, checkpoint: &AuditCheckpoint) -> [u8; 64] {
        let message = canonical_checkpoint_bytes(checkpoint);
        self.signing_key.sign(&message).to_bytes()
    }
}

pub fn verify_checkpoint_signature(
    checkpoint: &AuditCheckpoint,
    public_key_bytes: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<(), SignerError> {
    let public_key =
        VerifyingKey::from_bytes(public_key_bytes).map_err(|_| SignerError::InvalidPublicKey)?;

    let signature = Signature::from_bytes(signature_bytes);
    let message = canonical_checkpoint_bytes(checkpoint);

    public_key
        .verify(&message, &signature)
        .map_err(|_| SignerError::InvalidSignature)
}

fn canonical_checkpoint_bytes(checkpoint: &AuditCheckpoint) -> Vec<u8> {
    let mut output = Vec::with_capacity(160);

    output.extend_from_slice(SIGNING_DOMAIN);

    output.extend_from_slice(&checkpoint.format_version().to_be_bytes());

    let chain_id = checkpoint.chain_id().as_bytes();
    output.extend_from_slice(&(chain_id.len() as u64).to_be_bytes());
    output.extend_from_slice(chain_id);

    output.extend_from_slice(&checkpoint.created_at().to_be_bytes());
    output.extend_from_slice(&checkpoint.event_count().to_be_bytes());
    output.extend_from_slice(&checkpoint.last_sequence().to_be_bytes());

    let head_hash = checkpoint.head_hash().as_bytes();
    output.extend_from_slice(&(head_hash.len() as u64).to_be_bytes());
    output.extend_from_slice(head_hash);

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditCheckpoint;

    fn sample_checkpoint() -> AuditCheckpoint {
        AuditCheckpoint::new(
            1,
            "test-chain-001".to_string(),
            1_800_000_000,
            12,
            12,
            "abcdef0123456789".to_string(),
        )
    }

    #[test]
    fn test_sign_and_verify_checkpoint() {
        let signer = CheckpointSigner::generate().unwrap();
        let checkpoint = sample_checkpoint();

        let signature = signer.sign_checkpoint(&checkpoint);
        let public_key = signer.public_key_bytes();

        assert!(verify_checkpoint_signature(&checkpoint, &public_key, &signature).is_ok());
    }

    #[test]
    fn test_modified_checkpoint_is_rejected() {
        let signer = CheckpointSigner::generate().unwrap();
        let checkpoint = sample_checkpoint();

        let signature = signer.sign_checkpoint(&checkpoint);
        let public_key = signer.public_key_bytes();

        let modified = AuditCheckpoint::new(
            1,
            "test-chain-001".to_string(),
            1_800_000_000,
            13,
            13,
            "abcdef0123456789".to_string(),
        );

        assert_eq!(
            verify_checkpoint_signature(&modified, &public_key, &signature),
            Err(SignerError::InvalidSignature)
        );
    }

    #[test]
    fn test_wrong_public_key_is_rejected() {
        let signer_a = CheckpointSigner::generate().unwrap();
        let signer_b = CheckpointSigner::generate().unwrap();
        let checkpoint = sample_checkpoint();

        let signature = signer_a.sign_checkpoint(&checkpoint);
        let wrong_public_key = signer_b.public_key_bytes();

        assert_eq!(
            verify_checkpoint_signature(&checkpoint, &wrong_public_key, &signature),
            Err(SignerError::InvalidSignature)
        );
    }

    #[test]
    fn test_invalid_public_key_is_rejected() {
        let checkpoint = sample_checkpoint();
        let signature = [0u8; 64];

        let invalid_public_key = (0u16..=255)
            .map(|value| {
                let mut bytes = [0u8; 32];
                bytes[0] = value as u8;
                bytes
            })
            .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
            .expect("expected to find an invalid Ed25519 public key encoding");

        assert_eq!(
            verify_checkpoint_signature(&checkpoint, &invalid_public_key, &signature),
            Err(SignerError::InvalidPublicKey)
        );
    }
}
