use crate::{current_timestamp, AuditCheckpoint, AuditError, AuditEvent, AuditEventType};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

const GENESIS_HASH: &str = "GENESIS";

pub struct AuditStore {
    connection: Connection,
    chain_id: String,
}

impl AuditStore {
    pub fn create_checkpoint(&self) -> Result<AuditCheckpoint, AuditError> {
        let (event_count, last_sequence, head_hash): (i64, Option<i64>, Option<String>) = self
            .connection
            .query_row(
                "SELECT
                    COUNT(*),
                    MAX(sequence),
                    (SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1)
                 FROM audit_events",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let event_count =
            u64::try_from(event_count).map_err(|_| AuditError::InvalidStoredRecord)?;

        let last_sequence = match last_sequence {
            Some(value) => u64::try_from(value).map_err(|_| AuditError::InvalidStoredRecord)?,
            None => 0,
        };

        let head_hash = head_hash.unwrap_or_else(|| GENESIS_HASH.to_string());

        Ok(AuditCheckpoint::new(
            1,
            self.chain_id.clone(),
            current_timestamp()?,
            event_count,
            last_sequence,
            head_hash,
        ))
    }

    pub fn verify_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<bool, AuditError> {
        if checkpoint.format_version() != 1 || checkpoint.chain_id() != self.chain_id {
            return Ok(false);
        }

        if !self.verify_chain()? {
            return Ok(false);
        }

        let current = self.create_checkpoint()?;

        Ok(current.event_count() == checkpoint.event_count()
            && current.last_sequence() == checkpoint.last_sequence()
            && current.head_hash() == checkpoint.head_hash())
    }

    pub fn open(path: &str) -> Result<Self, AuditError> {
        let connection = Connection::open(path).map_err(|e| AuditError::Database(e.to_string()))?;

        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| AuditError::Database(e.to_string()))?;

        connection
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS audit_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    authorization_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    details TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );

                CREATE INDEX IF NOT EXISTS idx_audit_authorization
                ON audit_events(authorization_id, sequence);
                ",
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS audit_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );",
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let existing_chain_id: Option<String> = connection
            .query_row(
                "SELECT value FROM audit_metadata WHERE key = 'chain_id'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AuditError::Database(e.to_string()))?;

        if existing_chain_id.is_none() {
            let generated_chain_id = uuid::Uuid::new_v4().to_string();

            connection
                .execute(
                    "INSERT OR IGNORE INTO audit_metadata (key, value) VALUES ('chain_id', ?1)",
                    params![generated_chain_id],
                )
                .map_err(|e| AuditError::Database(e.to_string()))?;
        }

        let chain_id: String = connection
            .query_row(
                "SELECT value FROM audit_metadata WHERE key = 'chain_id'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;
        Ok(Self {
            connection,
            chain_id,
        })
    }

    pub fn append(
        &mut self,
        event_id: impl Into<String>,
        authorization_id: impl Into<String>,
        agent_id: impl Into<String>,
        event_type: AuditEventType,
        timestamp: u64,
        details: impl Into<String>,
    ) -> Result<AuditEvent, AuditError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let previous_hash: String = tx
            .query_row(
                "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AuditError::Database(e.to_string()))?
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let event = AuditEvent::new(
            event_id,
            authorization_id,
            agent_id,
            event_type,
            timestamp,
            details,
            previous_hash,
        )
        .map_err(|e| e)?;

        let timestamp_db =
            i64::try_from(event.timestamp()).map_err(|_| AuditError::InvalidTimestamp)?;

        tx.execute(
            "INSERT INTO audit_events (
                event_id,
                authorization_id,
                agent_id,
                event_type,
                timestamp,
                details,
                previous_hash,
                event_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.event_id(),
                event.authorization_id(),
                event.agent_id(),
                event.event_type().as_str(),
                timestamp_db,
                event.details(),
                event.previous_hash(),
                event.event_hash(),
            ],
        )
        .map_err(|e| AuditError::Database(e.to_string()))?;

        tx.commit()
            .map_err(|e| AuditError::Database(e.to_string()))?;

        Ok(event)
    }

    pub fn get(&self, event_id: &str) -> Result<Option<AuditEvent>, AuditError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT
                    event_id,
                    authorization_id,
                    agent_id,
                    event_type,
                    timestamp,
                    details,
                    previous_hash,
                    event_hash
                 FROM audit_events
                 WHERE event_id = ?1",
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let row = statement
            .query_row(params![event_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })
            .optional()
            .map_err(|e| AuditError::Database(e.to_string()))?;

        row.map(|record| Self::decode_record(record)).transpose()
    }

    fn decode_record(
        record: (String, String, String, String, i64, String, String, String),
    ) -> Result<AuditEvent, AuditError> {
        let event_type = match record.3.as_str() {
            "authorization_created" => AuditEventType::AuthorizationCreated,
            "authorization_revoked" => AuditEventType::AuthorizationRevoked,
            "authorization_checked" => AuditEventType::AuthorizationChecked,
            "transaction_executed" => AuditEventType::TransactionExecuted,
            _ => return Err(AuditError::InvalidStoredRecord),
        };

        let timestamp = u64::try_from(record.4).map_err(|_| AuditError::InvalidStoredRecord)?;

        let event = AuditEvent::new(
            record.0, record.1, record.2, event_type, timestamp, record.5, record.6,
        )
        .map_err(|_| AuditError::InvalidStoredRecord)?;

        if event.event_hash() != record.7 {
            return Err(AuditError::HashChainBroken);
        }

        Ok(event)
    }

    pub fn list_by_authorization(
        &self,
        authorization_id: &str,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT
                    event_id,
                    authorization_id,
                    agent_id,
                    event_type,
                    timestamp,
                    details,
                    previous_hash,
                    event_hash
                 FROM audit_events
                 WHERE authorization_id = ?1
                 ORDER BY sequence ASC",
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let rows = statement
            .query_map(params![authorization_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let mut events = Vec::new();

        for row in rows {
            let record = row.map_err(|e| AuditError::Database(e.to_string()))?;
            events.push(Self::decode_record(record)?);
        }

        Ok(events)
    }

    pub fn verify_chain(&self) -> Result<bool, AuditError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT
                    event_id,
                    authorization_id,
                    agent_id,
                    event_type,
                    timestamp,
                    details,
                    previous_hash,
                    event_hash
                 FROM audit_events
                 ORDER BY sequence ASC",
            )
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            })
            .map_err(|e| AuditError::Database(e.to_string()))?;

        let mut expected_previous_hash = GENESIS_HASH.to_string();

        for row in rows {
            let record = row.map_err(|e| AuditError::Database(e.to_string()))?;
            let event = Self::decode_record(record)?;

            if event.previous_hash() != expected_previous_hash {
                return Ok(false);
            }

            expected_previous_hash = event.event_hash().to_string();
        }

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db_path(name: &str) -> std::path::PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "audit_{}_{}_{}.db",
            name,
            std::process::id(),
            timestamp
        ))
    }

    fn append_test_event(
        store: &mut AuditStore,
        event_id: &str,
        authorization_id: &str,
        timestamp: u64,
    ) -> AuditEvent {
        store
            .append(
                event_id,
                authorization_id,
                "agent-001",
                AuditEventType::AuthorizationCreated,
                timestamp,
                "Authorization created",
            )
            .unwrap()
    }

    #[test]
    fn test_append_and_query_events() {
        let path = temp_db_path("append");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();

            append_test_event(&mut store, "event-001", "auth-001", 100);
            append_test_event(&mut store, "event-002", "auth-001", 110);

            let events = store.list_by_authorization("auth-001").unwrap();

            assert_eq!(events.len(), 2);
            assert_eq!(events[0].event_id(), "event-001");
            assert_eq!(events[1].event_id(), "event-002");

            let loaded = store.get("event-001").unwrap().unwrap();
            assert!(loaded.verify_hash());
            assert!(store.verify_chain().unwrap());
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_persist_events_after_reopen() {
        let path = temp_db_path("reopen");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();
            append_test_event(&mut store, "event-001", "auth-001", 100);
            append_test_event(&mut store, "event-002", "auth-002", 110);
        }

        {
            let store = AuditStore::open(path.to_str().unwrap()).unwrap();

            assert!(store.get("event-001").unwrap().is_some());
            assert!(store.get("event-002").unwrap().is_some());
            assert!(store.verify_chain().unwrap());
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_chain_id_persists_after_reopen() {
        let path = temp_db_path("chain_id_reopen");

        let original_chain_id;

        {
            let store = AuditStore::open(path.to_str().unwrap()).unwrap();
            original_chain_id = store.create_checkpoint().unwrap().chain_id().to_string();
        }

        {
            let store = AuditStore::open(path.to_str().unwrap()).unwrap();
            let reopened_chain_id = store.create_checkpoint().unwrap().chain_id().to_string();

            assert_eq!(original_chain_id, reopened_chain_id);
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_different_databases_have_different_chain_ids() {
        let path_a = temp_db_path("chain_isolation_a");
        let path_b = temp_db_path("chain_isolation_b");

        let store_a = AuditStore::open(path_a.to_str().unwrap()).unwrap();
        let store_b = AuditStore::open(path_b.to_str().unwrap()).unwrap();

        let chain_id_a = store_a.create_checkpoint().unwrap().chain_id().to_string();
        let chain_id_b = store_b.create_checkpoint().unwrap().chain_id().to_string();

        assert_ne!(chain_id_a, chain_id_b);

        drop(store_a);
        drop(store_b);

        std::fs::remove_file(path_a).unwrap();
        std::fs::remove_file(path_b).unwrap();
    }
    #[test]
    fn test_checkpoint_validity_and_invalidation() {
        let path = temp_db_path("checkpoint_validity");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();

            append_test_event(&mut store, "event-001", "auth-001", 100);

            let checkpoint = store.create_checkpoint().unwrap();

            assert!(store.verify_checkpoint(&checkpoint).unwrap());

            append_test_event(&mut store, "event-002", "auth-001", 110);

            assert!(!store.verify_checkpoint(&checkpoint).unwrap());
        }

        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn test_reject_duplicate_event_id() {
        let path = temp_db_path("duplicate");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();

            append_test_event(&mut store, "event-001", "auth-001", 100);

            let result = store.append(
                "event-001",
                "auth-002",
                "agent-001",
                AuditEventType::AuthorizationCreated,
                110,
                "Duplicate event",
            );

            assert!(matches!(result, Err(AuditError::Database(_))));
            assert!(store.verify_chain().unwrap());

            let events = store.list_by_authorization("auth-001").unwrap();
            assert_eq!(events.len(), 1);
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_detect_modified_event_data() {
        let path = temp_db_path("tamper");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();

            append_test_event(&mut store, "event-001", "auth-001", 100);

            store
                .connection
                .execute(
                    "UPDATE audit_events
                     SET details = 'Modified event'
                     WHERE event_id = 'event-001'",
                    [],
                )
                .unwrap();

            assert!(matches!(
                store.verify_chain(),
                Err(AuditError::HashChainBroken)
            ));
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_concurrent_appends_preserve_chain() {
        let path = temp_db_path("concurrent");
        let db_path = path.to_str().unwrap().to_string();

        {
            let store = AuditStore::open(&db_path).unwrap();
            assert!(store.verify_chain().unwrap());
        }

        let barrier = Arc::new(Barrier::new(2));

        let path_a = db_path.clone();
        let barrier_a = Arc::clone(&barrier);

        let handle_a = thread::spawn(move || {
            let mut store = AuditStore::open(&path_a).unwrap();
            barrier_a.wait();

            store.append(
                "event-001",
                "auth-001",
                "agent-001",
                AuditEventType::AuthorizationCreated,
                100,
                "First event",
            )
        });

        let path_b = db_path.clone();
        let barrier_b = Arc::clone(&barrier);

        let handle_b = thread::spawn(move || {
            let mut store = AuditStore::open(&path_b).unwrap();
            barrier_b.wait();

            store.append(
                "event-002",
                "auth-002",
                "agent-002",
                AuditEventType::AuthorizationCreated,
                110,
                "Second event",
            )
        });

        assert!(handle_a.join().unwrap().is_ok());
        assert!(handle_b.join().unwrap().is_ok());

        {
            let store = AuditStore::open(&db_path).unwrap();

            assert!(store.verify_chain().unwrap());

            assert_eq!(
                store.list_by_authorization("auth-001").unwrap().len()
                    + store.list_by_authorization("auth-002").unwrap().len(),
                2
            );
        }

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_detect_deleted_tail_event() {
        let path = temp_db_path("deleted_tail");

        {
            let mut store = AuditStore::open(path.to_str().unwrap()).unwrap();

            append_test_event(&mut store, "event-001", "auth-001", 100);
            append_test_event(&mut store, "event-002", "auth-001", 110);
            append_test_event(&mut store, "event-003", "auth-001", 120);

            let checkpoint = store.create_checkpoint().unwrap();

            assert!(store.verify_chain().unwrap());
            assert!(store.verify_checkpoint(&checkpoint).unwrap());

            store
                .connection
                .execute("DELETE FROM audit_events WHERE event_id = 'event-003'", [])
                .unwrap();

            assert!(!store.verify_checkpoint(&checkpoint).unwrap());
        }

        std::fs::remove_file(path).unwrap();
    }
}
