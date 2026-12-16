use crate::anchor::{AnchorError, AnchorRecord, CheckpointAnchor};
use fs2::FileExt;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub struct FileCheckpointAnchor {
    path: PathBuf,
    lock_path: PathBuf,
}

impl FileCheckpointAnchor {
    pub fn new(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");

        Self {
            path,
            lock_path: PathBuf::from(lock_name),
        }
    }

    fn open_lock(&self) -> Result<File, AnchorError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|_| AnchorError::StorageUnavailable)?;

        FileExt::lock_exclusive(&file).map_err(|_| AnchorError::StorageUnavailable)?;

        Ok(file)
    }

    fn read_records(&self) -> Result<HashMap<String, AnchorRecord>, AnchorError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HashMap::new());
            }
            Err(_) => return Err(AnchorError::StorageUnavailable),
        };

        let reader = BufReader::new(file);
        let mut latest: HashMap<String, AnchorRecord> = HashMap::new();

        for line in reader.lines() {
            let line = line.map_err(|_| AnchorError::StorageUnavailable)?;

            if line.trim().is_empty() {
                return Err(AnchorError::InvalidRecord);
            }

            let record: AnchorRecord =
                serde_json::from_str(&line).map_err(|_| AnchorError::InvalidRecord)?;

            AnchorRecord::new(
                record.chain_id().to_owned(),
                record.event_count(),
                record.last_sequence(),
                record.head_hash().to_owned(),
                record.checkpoint_hash().to_owned(),
            )?;

            if let Some(existing) = latest.get(record.chain_id()) {
                if record.last_sequence() < existing.last_sequence()
                    || record.event_count() < existing.event_count()
                {
                    return Err(AnchorError::RollbackDetected);
                }

                if record.last_sequence() == existing.last_sequence() {
                    if record != *existing {
                        return Err(AnchorError::ConflictingCheckpoint);
                    }
                    continue;
                }
            }

            latest.insert(record.chain_id().to_owned(), record);
        }

        Ok(latest)
    }
}

impl CheckpointAnchor for FileCheckpointAnchor {
    fn load(&self, chain_id: &str) -> Result<Option<AnchorRecord>, AnchorError> {
        let lock = self.open_lock()?;
        let records = self.read_records()?;
        drop(lock);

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

        let lock = self.open_lock()?;
        let records = self.read_records()?;
        let current = records.get(new_record.chain_id());

        if current != expected {
            return Err(AnchorError::ConcurrentModification);
        }

        if let Some(existing) = current {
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

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|_| AnchorError::StorageUnavailable)?;

        let encoded =
            serde_json::to_string(&new_record).map_err(|_| AnchorError::StorageUnavailable)?;

        writeln!(file, "{encoded}").map_err(|_| AnchorError::StorageUnavailable)?;
        file.flush().map_err(|_| AnchorError::StorageUnavailable)?;
        file.sync_all()
            .map_err(|_| AnchorError::StorageUnavailable)?;

        drop(lock);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn test_path() -> PathBuf {
        std::env::temp_dir().join(format!("anchor-{}.jsonl", Uuid::new_v4()))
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
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(PathBuf::from(lock_path));
    }

    #[test]
    fn test_file_anchor_persists_after_reopen() {
        let path = test_path();
        let first = record("chain-a", 1, 1);

        {
            let anchor = FileCheckpointAnchor::new(&path);
            anchor.compare_and_swap(None, first.clone()).unwrap();
        }

        {
            let anchor = FileCheckpointAnchor::new(&path);
            assert_eq!(anchor.load("chain-a").unwrap(), Some(first));
        }

        cleanup(&path);
    }

    #[test]
    fn test_file_anchor_advances() {
        let path = test_path();
        let first = record("chain-a", 1, 1);
        let second = record("chain-a", 2, 2);
        let anchor = FileCheckpointAnchor::new(&path);

        anchor.compare_and_swap(None, first.clone()).unwrap();
        anchor
            .compare_and_swap(Some(&first), second.clone())
            .unwrap();

        assert_eq!(anchor.load("chain-a").unwrap(), Some(second));
        cleanup(&path);
    }

    #[test]
    fn test_file_anchor_isolates_chains() {
        let path = test_path();
        let anchor = FileCheckpointAnchor::new(&path);
        let first = record("chain-a", 1, 1);
        let second = record("chain-b", 1, 1);

        anchor.compare_and_swap(None, first.clone()).unwrap();
        anchor.compare_and_swap(None, second.clone()).unwrap();

        assert_eq!(anchor.load("chain-a").unwrap(), Some(first));
        assert_eq!(anchor.load("chain-b").unwrap(), Some(second));
        cleanup(&path);
    }

    #[test]
    fn test_file_anchor_rejects_stale_expected_value() {
        let path = test_path();
        let anchor = FileCheckpointAnchor::new(&path);
        let first = record("chain-a", 1, 1);
        let second = record("chain-a", 2, 2);
        let third = record("chain-a", 3, 3);

        anchor.compare_and_swap(None, first.clone()).unwrap();
        anchor.compare_and_swap(Some(&first), second).unwrap();

        assert_eq!(
            anchor.compare_and_swap(Some(&first), third),
            Err(AnchorError::ConcurrentModification)
        );

        cleanup(&path);
    }

    #[test]
    fn test_file_anchor_serializes_independent_instances() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let path = test_path();
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();

        for sequence in [1_u64, 2_u64] {
            let thread_path = path.clone();
            let thread_barrier = Arc::clone(&barrier);

            handles.push(thread::spawn(move || {
                let anchor = FileCheckpointAnchor::new(thread_path);
                let candidate = record("chain-a", sequence, sequence);

                thread_barrier.wait();

                anchor.compare_and_swap(None, candidate)
            }));
        }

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

        let anchor = FileCheckpointAnchor::new(&path);
        let stored = anchor.load("chain-a").unwrap();
        assert!(stored.is_some());

        cleanup(&path);
    }

    #[test]
    fn test_file_anchor_rejects_corrupted_log() {
        let path = test_path();
        std::fs::write(&path, b"{invalid-json}\n").unwrap();

        let anchor = FileCheckpointAnchor::new(&path);

        assert_eq!(anchor.load("chain-a"), Err(AnchorError::InvalidRecord));

        cleanup(&path);
    }
}
