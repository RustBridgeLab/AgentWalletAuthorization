use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    chain_id: String,
    event_count: u64,
    last_sequence: u64,
    head_hash: String,
    checkpoint_hash: String,
}

impl AnchorRecord {
    pub fn new(
        chain_id: impl Into<String>,
        event_count: u64,
        last_sequence: u64,
        head_hash: impl Into<String>,
        checkpoint_hash: impl Into<String>,
    ) -> Result<Self, AnchorError> {
        let chain_id = chain_id.into();
        let head_hash = head_hash.into();
        let checkpoint_hash = checkpoint_hash.into();

        if chain_id.trim().is_empty()
            || head_hash.trim().is_empty()
            || checkpoint_hash.trim().is_empty()
        {
            return Err(AnchorError::InvalidRecord);
        }

        if event_count > last_sequence {
            return Err(AnchorError::InvalidRecord);
        }

        Ok(Self {
            chain_id,
            event_count,
            last_sequence,
            head_hash,
            checkpoint_hash,
        })
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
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

    pub fn checkpoint_hash(&self) -> &str {
        &self.checkpoint_hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    InvalidRecord,
    ChainMismatch,
    RollbackDetected,
    ConflictingCheckpoint,
    ConcurrentModification,
    StorageUnavailable,
}

pub trait CheckpointAnchor: Send + Sync {
    fn load(&self, chain_id: &str) -> Result<Option<AnchorRecord>, AnchorError>;

    fn compare_and_swap(
        &self,
        expected: Option<&AnchorRecord>,
        new_record: AnchorRecord,
    ) -> Result<(), AnchorError>;
}

#[derive(Default)]
pub struct MemoryCheckpointAnchor {
    records: RwLock<HashMap<String, AnchorRecord>>,
}

impl MemoryCheckpointAnchor {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CheckpointAnchor for MemoryCheckpointAnchor {
    fn load(&self, chain_id: &str) -> Result<Option<AnchorRecord>, AnchorError> {
        let records = self
            .records
            .read()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        Ok(records.get(chain_id).cloned())
    }

    fn compare_and_swap(
        &self,
        expected: Option<&AnchorRecord>,
        new_record: AnchorRecord,
    ) -> Result<(), AnchorError> {
        if let Some(expected_record) = expected {
            if expected_record.chain_id() != new_record.chain_id() {
                return Err(AnchorError::ChainMismatch);
            }
        }

        let mut records = self
            .records
            .write()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        let current = records.get(new_record.chain_id()).cloned();

        if current.as_ref() != expected {
            return Err(AnchorError::ConcurrentModification);
        }

        if let Some(ref existing) = current {
            if new_record.last_sequence() < existing.last_sequence()
                || new_record.event_count() < existing.event_count()
            {
                return Err(AnchorError::RollbackDetected);
            }

            if new_record.last_sequence() == existing.last_sequence() {
                if new_record != *existing {
                    return Err(AnchorError::ConflictingCheckpoint);
                }

                return Ok(());
            }
        }

        records.insert(new_record.chain_id().to_owned(), new_record);

        Ok(())
    }
}

impl AnchorRecord {
    pub(crate) fn validate(&self) -> Result<(), AnchorError> {
        if self.chain_id.trim().is_empty()
            || self.head_hash.trim().is_empty()
            || self.checkpoint_hash.trim().is_empty()
            || self.event_count > self.last_sequence
        {
            return Err(AnchorError::InvalidRecord);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        chain_id: &str,
        event_count: u64,
        sequence: u64,
        head: &str,
        checkpoint: &str,
    ) -> AnchorRecord {
        AnchorRecord::new(chain_id, event_count, sequence, head, checkpoint).unwrap()
    }

    #[test]
    fn test_first_anchor_write() {
        let anchor = MemoryCheckpointAnchor::new();
        let first = record("test-chain", 1, 1, "head-1", "checkpoint-1");

        assert!(anchor.compare_and_swap(None, first.clone()).is_ok());
        assert_eq!(anchor.load("test-chain").unwrap(), Some(first));
    }

    #[test]
    fn test_anchor_advances() {
        let anchor = MemoryCheckpointAnchor::new();
        let first = record("test-chain", 1, 1, "head-1", "checkpoint-1");
        let second = record("test-chain", 2, 2, "head-2", "checkpoint-2");

        anchor.compare_and_swap(None, first.clone()).unwrap();

        assert!(anchor
            .compare_and_swap(Some(&first), second.clone())
            .is_ok());

        assert_eq!(anchor.load("test-chain").unwrap(), Some(second));
    }

    #[test]
    fn test_event_count_can_differ_from_last_sequence() {
        let value = record("test-chain", 2, 3, "head-3", "checkpoint-3");

        assert_eq!(value.event_count(), 2);
        assert_eq!(value.last_sequence(), 3);
    }

    #[test]
    fn test_whitespace_only_anchor_fields_are_rejected() {
        assert_eq!(
            AnchorRecord::new("   ", 1, 1, "head", "checkpoint"),
            Err(AnchorError::InvalidRecord)
        );

        assert_eq!(
            AnchorRecord::new("chain", 1, 1, "   ", "checkpoint"),
            Err(AnchorError::InvalidRecord)
        );

        assert_eq!(
            AnchorRecord::new("chain", 1, 1, "head", "   "),
            Err(AnchorError::InvalidRecord)
        );
    }

    #[test]
    fn test_event_count_greater_than_sequence_is_invalid() {
        assert_eq!(
            AnchorRecord::new("test-chain", 3, 2, "head", "checkpoint"),
            Err(AnchorError::InvalidRecord)
        );
    }

    #[test]
    fn test_rollback_is_rejected() {
        let anchor = MemoryCheckpointAnchor::new();
        let current = record("test-chain", 2, 2, "head-2", "checkpoint-2");
        let older = record("test-chain", 1, 1, "head-1", "checkpoint-1");

        anchor.compare_and_swap(None, current.clone()).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&current), older),
            Err(AnchorError::RollbackDetected)
        );
    }

    #[test]
    fn test_event_count_rollback_is_rejected() {
        let anchor = MemoryCheckpointAnchor::new();
        let current = record("test-chain", 2, 3, "head-3", "checkpoint-3");
        let older = record("test-chain", 1, 4, "head-4", "checkpoint-4");

        anchor.compare_and_swap(None, current.clone()).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&current), older),
            Err(AnchorError::RollbackDetected)
        );
    }

    #[test]
    fn test_conflicting_same_sequence_is_rejected() {
        let anchor = MemoryCheckpointAnchor::new();
        let current = record("test-chain", 2, 2, "head-2", "checkpoint-2");
        let conflict = record("test-chain", 2, 2, "different-head", "different-checkpoint");

        anchor.compare_and_swap(None, current.clone()).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&current), conflict),
            Err(AnchorError::ConflictingCheckpoint)
        );
    }

    #[test]
    fn test_stale_expected_value_is_rejected() {
        let anchor = MemoryCheckpointAnchor::new();
        let first = record("test-chain", 1, 1, "head-1", "checkpoint-1");
        let second = record("test-chain", 2, 2, "head-2", "checkpoint-2");
        let third = record("test-chain", 3, 3, "head-3", "checkpoint-3");

        anchor.compare_and_swap(None, first.clone()).unwrap();
        anchor.compare_and_swap(Some(&first), second).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&first), third),
            Err(AnchorError::ConcurrentModification)
        );
    }

    #[test]
    fn test_cross_chain_expected_value_is_rejected() {
        let anchor = MemoryCheckpointAnchor::new();
        let first = record("chain-a", 1, 1, "head-a", "checkpoint-a");
        let other = record("chain-b", 2, 2, "head-b", "checkpoint-b");

        anchor.compare_and_swap(None, first.clone()).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&first), other),
            Err(AnchorError::ChainMismatch)
        );
    }

    #[test]
    fn test_invalid_empty_chain_id_is_rejected() {
        assert_eq!(
            AnchorRecord::new("", 1, 1, "head", "checkpoint"),
            Err(AnchorError::InvalidRecord)
        );
    }

    #[test]
    fn test_invalid_empty_hash_is_rejected() {
        assert_eq!(
            AnchorRecord::new("test-chain", 1, 1, "", "checkpoint"),
            Err(AnchorError::InvalidRecord)
        );
    }
}
