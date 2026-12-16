use crate::{AnchorError, AnchorRecord, CheckpointAnchor};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

pub struct RemoteAnchorStore {
    connection: Mutex<Connection>,
}

impl RemoteAnchorStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, AnchorError> {
        let connection = Connection::open(path).map_err(|_| AnchorError::StorageUnavailable)?;

        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|_| AnchorError::StorageUnavailable)?;

        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS remote_anchors (
                    chain_id TEXT PRIMARY KEY NOT NULL,
                    event_count INTEGER NOT NULL CHECK (event_count >= 0),
                    last_sequence INTEGER NOT NULL CHECK (last_sequence >= 0),
                    head_hash TEXT NOT NULL,
                    checkpoint_hash TEXT NOT NULL
                );",
            )
            .map_err(|_| AnchorError::StorageUnavailable)?;

        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn load_from_connection(
        connection: &Connection,
        chain_id: &str,
    ) -> Result<Option<AnchorRecord>, AnchorError> {
        let row = connection
            .query_row(
                "SELECT event_count, last_sequence, head_hash, checkpoint_hash
                 FROM remote_anchors WHERE chain_id = ?1",
                params![chain_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        row.map(|(event_count, last_sequence, head_hash, checkpoint_hash)| {
            let event_count = u64::try_from(event_count).map_err(|_| AnchorError::InvalidRecord)?;
            let last_sequence =
                u64::try_from(last_sequence).map_err(|_| AnchorError::InvalidRecord)?;

            AnchorRecord::new(
                chain_id.to_owned(),
                event_count,
                last_sequence,
                head_hash,
                checkpoint_hash,
            )
            .map_err(|_| AnchorError::InvalidRecord)
        })
        .transpose()
    }
}

impl CheckpointAnchor for RemoteAnchorStore {
    fn load(&self, chain_id: &str) -> Result<Option<AnchorRecord>, AnchorError> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        Self::load_from_connection(&connection, chain_id)
    }

    fn compare_and_swap(
        &self,
        expected: Option<&AnchorRecord>,
        new_record: AnchorRecord,
    ) -> Result<(), AnchorError> {
        new_record.validate()?;

        if let Some(expected_record) = expected {
            expected_record.validate()?;

            if expected_record.chain_id() != new_record.chain_id() {
                return Err(AnchorError::ChainMismatch);
            }
        }

        let mut connection = self
            .connection
            .lock()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AnchorError::StorageUnavailable)?;

        let current = Self::load_from_connection(&transaction, new_record.chain_id())?;

        if current.as_ref() != expected {
            return Err(AnchorError::ConcurrentModification);
        }

        if let Some(current_record) = current.as_ref() {
            if new_record.last_sequence() < current_record.last_sequence()
                || new_record.event_count() < current_record.event_count()
            {
                return Err(AnchorError::RollbackDetected);
            }

            if new_record.last_sequence() == current_record.last_sequence() {
                if new_record != *current_record {
                    return Err(AnchorError::ConflictingCheckpoint);
                }

                transaction
                    .commit()
                    .map_err(|_| AnchorError::StorageUnavailable)?;

                return Ok(());
            }
        }

        let event_count =
            i64::try_from(new_record.event_count()).map_err(|_| AnchorError::InvalidRecord)?;
        let last_sequence =
            i64::try_from(new_record.last_sequence()).map_err(|_| AnchorError::InvalidRecord)?;

        transaction
            .execute(
                "INSERT INTO remote_anchors (
                    chain_id, event_count, last_sequence, head_hash, checkpoint_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(chain_id) DO UPDATE SET
                    event_count = excluded.event_count,
                    last_sequence = excluded.last_sequence,
                    head_hash = excluded.head_hash,
                    checkpoint_hash = excluded.checkpoint_hash",
                params![
                    new_record.chain_id(),
                    event_count,
                    last_sequence,
                    new_record.head_hash(),
                    new_record.checkpoint_hash(),
                ],
            )
            .map_err(|_| AnchorError::StorageUnavailable)?;

        transaction
            .commit()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn test_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("remote-anchor-{}.db", Uuid::new_v4()))
    }

    fn record(chain: &str, count: u64, sequence: u64) -> AnchorRecord {
        AnchorRecord::new(
            chain,
            count,
            sequence,
            format!("head-{sequence}"),
            format!("checkpoint-{sequence}"),
        )
        .unwrap()
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        for suffix in ["-journal", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }

    #[test]
    fn opens_empty_database() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            assert_eq!(store.load("chain-a").unwrap(), None);
        }
        cleanup(&path);
    }

    #[test]
    fn inserts_and_loads_record() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            let first = record("chain-a", 1, 1);

            store.compare_and_swap(None, first.clone()).unwrap();

            assert_eq!(store.load("chain-a").unwrap(), Some(first));
        }
        cleanup(&path);
    }

    #[test]
    fn persists_record_after_reopen() {
        let path = test_path();
        let first = record("chain-a", 1, 1);

        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            store.compare_and_swap(None, first.clone()).unwrap();
        }

        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            assert_eq!(store.load("chain-a").unwrap(), Some(first));
        }

        cleanup(&path);
    }

    #[test]
    fn rejects_stale_expected_record() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            let first = record("chain-a", 1, 1);
            let second = record("chain-a", 2, 2);
            let stale = record("chain-a", 0, 0);

            store.compare_and_swap(None, first.clone()).unwrap();
            store.compare_and_swap(Some(&first), second).unwrap();

            assert_eq!(
                store.compare_and_swap(Some(&stale), record("chain-a", 3, 3)),
                Err(AnchorError::ConcurrentModification)
            );
        }
        cleanup(&path);
    }
    #[test]
    fn rejects_rollback_even_with_current_expected_record() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            let current = record("chain-a", 2, 2);
            let older = record("chain-a", 1, 1);

            store.compare_and_swap(None, current.clone()).unwrap();

            assert_eq!(
                store.compare_and_swap(Some(&current), older),
                Err(AnchorError::RollbackDetected)
            );

            assert_eq!(store.load("chain-a").unwrap(), Some(current));
        }
        cleanup(&path);
    }
    #[test]
    fn rejects_conflicting_checkpoint_at_same_sequence() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            let current = record("chain-a", 2, 2);
            let conflicting =
                AnchorRecord::new("chain-a", 2, 2, "different-head", "different-checkpoint")
                    .unwrap();

            store.compare_and_swap(None, current.clone()).unwrap();

            assert_eq!(
                store.compare_and_swap(Some(&current), conflicting),
                Err(AnchorError::ConflictingCheckpoint)
            );

            assert_eq!(store.load("chain-a").unwrap(), Some(current));
        }
        cleanup(&path);
    }
    #[test]
    fn accepts_idempotent_write_of_same_checkpoint() {
        let path = test_path();
        {
            let store = RemoteAnchorStore::open(&path).unwrap();
            let current = record("chain-a", 2, 2);

            store.compare_and_swap(None, current.clone()).unwrap();

            assert_eq!(
                store.compare_and_swap(Some(&current), current.clone()),
                Ok(())
            );

            assert_eq!(store.load("chain-a").unwrap(), Some(current));
        }
        cleanup(&path);
    }

    #[test]
    fn concurrent_compare_and_swap_allows_only_one_writer() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let path = test_path();
        {
            let store = Arc::new(RemoteAnchorStore::open(&path).unwrap());
            let initial = record("chain-a", 1, 1);
            store.compare_and_swap(None, initial.clone()).unwrap();

            let barrier = Arc::new(Barrier::new(3));
            let mut handles = Vec::new();

            for sequence in [2, 3] {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let expected = initial.clone();

                handles.push(thread::spawn(move || {
                    let next = record("chain-a", sequence, sequence);
                    barrier.wait();
                    store.compare_and_swap(Some(&expected), next)
                }));
            }

            barrier.wait();

            let results: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();

            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            assert_eq!(
                results
                    .iter()
                    .filter(|result| **result == Err(AnchorError::ConcurrentModification))
                    .count(),
                1
            );

            let stored = store.load("chain-a").unwrap().unwrap();
            assert!(stored.last_sequence() == 2 || stored.last_sequence() == 3);
        }
        cleanup(&path);
    }
}
