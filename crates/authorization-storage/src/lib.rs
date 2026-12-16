use authorization::{Authorization, AuthorizationError, Permission};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fmt;

#[derive(Debug)]
pub enum StorageError {
    Database(String),
    Authorization(AuthorizationError),
    InvalidTimestamp,
    InvalidStoredPermission(String),
    InvalidStoredRecord,
    NotFound,
    AlreadyRevoked,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.to_string())
    }
}

impl From<AuthorizationError> for StorageError {
    fn from(error: AuthorizationError) -> Self {
        Self::Authorization(error)
    }
}

/// Persistent SQLite storage for Agent authorizations.
pub struct AuthorizationStore {
    connection: Connection,
}

impl AuthorizationStore {
    /// Opens a SQLite database and initializes its schema.
    pub fn open(path: &str) -> Result<Self, StorageError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;

        connection.execute_batch(
            "
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS authorizations (
                authorization_id TEXT PRIMARY KEY NOT NULL,
                agent_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                permissions TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            ",
        )?;

        Ok(Self { connection })
    }

    /// Saves a new authorization record.
    pub fn save(&self, authorization: &Authorization) -> Result<(), StorageError> {
        let created_at = i64::try_from(authorization.created_at())
            .map_err(|_| StorageError::InvalidTimestamp)?;

        let expires_at = i64::try_from(authorization.expires_at())
            .map_err(|_| StorageError::InvalidTimestamp)?;

        let revoked_at = authorization
            .revoked_at()
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StorageError::InvalidTimestamp)?;

        let permissions = authorization
            .permissions()
            .iter()
            .map(encode_permission)
            .collect::<Vec<_>>()
            .join(",");

        self.connection.execute(
            "
            INSERT INTO authorizations (
                authorization_id,
                agent_id,
                owner_id,
                permissions,
                created_at,
                expires_at,
                revoked_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ",
            params![
                authorization.authorization_id(),
                authorization.agent_id(),
                authorization.owner_id(),
                permissions,
                created_at,
                expires_at,
                revoked_at
            ],
        )?;

        Ok(())
    }

    /// Retrieves an authorization by its unique ID.
    pub fn get(&self, authorization_id: &str) -> Result<Option<Authorization>, StorageError> {
        let record = self
            .connection
            .query_row(
                "
                SELECT
                    authorization_id,
                    agent_id,
                    owner_id,
                    permissions,
                    created_at,
                    expires_at,
                    revoked_at
                FROM authorizations
                WHERE authorization_id = ?1
                ",
                params![authorization_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                    ))
                },
            )
            .optional()?;

        let Some(record) = record else {
            return Ok(None);
        };

        let (
            authorization_id,
            agent_id,
            owner_id,
            permissions_string,
            created_at,
            expires_at,
            revoked_at,
        ) = record;

        let created_at =
            u64::try_from(created_at).map_err(|_| StorageError::InvalidStoredRecord)?;

        let expires_at =
            u64::try_from(expires_at).map_err(|_| StorageError::InvalidStoredRecord)?;

        let revoked_at = revoked_at
            .map(u64::try_from)
            .transpose()
            .map_err(|_| StorageError::InvalidStoredRecord)?;

        let permissions = permissions_string
            .split(',')
            .map(decode_permission)
            .collect::<Result<Vec<_>, _>>()?;

        let mut authorization = Authorization::new(
            &authorization_id,
            &agent_id,
            &owner_id,
            permissions,
            created_at,
            expires_at,
        )?;

        if let Some(timestamp) = revoked_at {
            authorization.revoke(timestamp)?;
        }

        Ok(Some(authorization))
    }

    /// Permanently revokes a stored authorization.
    pub fn revoke(&mut self, authorization_id: &str, revoked_at: u64) -> Result<(), StorageError> {
        let revoked_at_db =
            i64::try_from(revoked_at).map_err(|_| StorageError::InvalidTimestamp)?;

        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let record = tx
            .query_row(
                "SELECT created_at, revoked_at FROM authorizations WHERE authorization_id = ?1",
                params![authorization_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .optional()?;

        let Some((created_at_db, existing_revoked_at)) = record else {
            return Err(StorageError::NotFound);
        };

        if existing_revoked_at.is_some() {
            return Err(StorageError::AlreadyRevoked);
        }

        let created_at =
            u64::try_from(created_at_db).map_err(|_| StorageError::InvalidStoredRecord)?;

        if revoked_at < created_at {
            return Err(AuthorizationError::RevocationBeforeCreation.into());
        }

        let changed = tx.execute(
            "UPDATE authorizations
             SET revoked_at = ?1
             WHERE authorization_id = ?2 AND revoked_at IS NULL",
            params![revoked_at_db, authorization_id],
        )?;

        if changed != 1 {
            return Err(StorageError::AlreadyRevoked);
        }

        tx.commit()?;
        Ok(())
    }
}

fn encode_permission(permission: &Permission) -> &'static str {
    match permission {
        Permission::ReadBalance => "read_balance",
        Permission::PrepareTransaction => "prepare_transaction",
        Permission::SubmitTransaction => "submit_transaction",
    }
}

fn decode_permission(value: &str) -> Result<Permission, StorageError> {
    match value {
        "read_balance" => Ok(Permission::ReadBalance),
        "prepare_transaction" => Ok(Permission::PrepareTransaction),
        "submit_transaction" => Ok(Permission::SubmitTransaction),
        other => Err(StorageError::InvalidStoredPermission(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_authorization() -> Authorization {
        Authorization::new(
            "auth-001",
            "agent-001",
            "owner-001",
            vec![Permission::ReadBalance, Permission::PrepareTransaction],
            100,
            200,
        )
        .unwrap()
    }

    fn create_store() -> AuthorizationStore {
        AuthorizationStore::open(":memory:").unwrap()
    }

    #[test]
    fn test_create_database() {
        let store = create_store();
        assert!(store.get("missing").unwrap().is_none());
    }

    #[test]
    fn test_save_and_retrieve_authorization() {
        let store = create_store();
        let auth = create_authorization();

        store.save(&auth).unwrap();

        let loaded = store.get("auth-001").unwrap().unwrap();

        assert_eq!(loaded, auth);
    }

    #[test]
    fn test_reject_duplicate_authorization_id() {
        let store = create_store();
        let auth = create_authorization();

        store.save(&auth).unwrap();

        assert!(store.save(&auth).is_err());
    }

    #[test]
    fn test_retrieve_missing_authorization() {
        let store = create_store();

        assert!(store.get("unknown").unwrap().is_none());
    }

    #[test]
    fn test_revoke_stored_authorization() {
        let mut store = create_store();
        let auth = create_authorization();

        store.save(&auth).unwrap();
        store.revoke("auth-001", 150).unwrap();

        let loaded = store.get("auth-001").unwrap().unwrap();

        assert_eq!(loaded.revoked_at(), Some(150));

        assert_eq!(
            loaded.authorize("agent-001", "owner-001", Permission::ReadBalance, 160,),
            Err(AuthorizationError::Revoked)
        );
    }

    #[test]
    fn test_reject_revocation_of_missing_record() {
        let mut store = create_store();

        assert!(matches!(
            store.revoke("missing", 150),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn test_reject_invalid_revocation_time() {
        let mut store = create_store();
        let auth = create_authorization();

        store.save(&auth).unwrap();

        assert!(store.revoke("auth-001", 99).is_err());

        let loaded = store.get("auth-001").unwrap().unwrap();
        assert_eq!(loaded.revoked_at(), None);
    }

    #[test]
    fn test_persist_revocation_state() {
        let mut store = create_store();
        let auth = create_authorization();

        store.save(&auth).unwrap();
        store.revoke("auth-001", 150).unwrap();

        let loaded = store.get("auth-001").unwrap().unwrap();

        assert_eq!(loaded.authorization_id(), "auth-001");
        assert_eq!(loaded.revoked_at(), Some(150));
        assert_eq!(loaded.permissions().len(), 2);
    }

    #[test]
    fn test_persist_authorization_after_reopen() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(format!(
            "agent_authorization_{}_{}.db",
            std::process::id(),
            timestamp
        ));

        let db_path = path.to_str().unwrap();

        let auth = create_authorization();

        // First connection: save authorization.
        {
            let store = AuthorizationStore::open(db_path).unwrap();
            store.save(&auth).unwrap();
        }

        // Second connection: reopen and retrieve authorization.
        {
            let store = AuthorizationStore::open(db_path).unwrap();

            let loaded = store
                .get("auth-001")
                .unwrap()
                .expect("Authorization should survive database reopen");

            assert_eq!(loaded, auth);
        }

        // Clean up temporary database file.
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn test_concurrent_revocation_only_one_succeeds() {
        use std::sync::{Arc, Barrier};
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(format!(
            "agent_authorization_concurrent_{}_{}.db",
            std::process::id(),
            timestamp
        ));

        let db_path = path.to_str().unwrap().to_string();

        {
            let store = AuthorizationStore::open(&db_path).unwrap();
            store.save(&create_authorization()).unwrap();
        }

        let barrier = Arc::new(Barrier::new(2));

        let path_a = db_path.clone();
        let barrier_a = Arc::clone(&barrier);

        let handle_a = thread::spawn(move || {
            let mut store = AuthorizationStore::open(&path_a).unwrap();
            barrier_a.wait();
            store.revoke("auth-001", 150)
        });

        let path_b = db_path.clone();
        let barrier_b = Arc::clone(&barrier);

        let handle_b = thread::spawn(move || {
            let mut store = AuthorizationStore::open(&path_b).unwrap();
            barrier_b.wait();
            store.revoke("auth-001", 160)
        });

        let result_a = handle_a.join().unwrap();
        let result_b = handle_b.join().unwrap();

        let success_count = usize::from(result_a.is_ok()) + usize::from(result_b.is_ok());

        let already_revoked_count =
            usize::from(matches!(result_a, Err(StorageError::AlreadyRevoked)))
                + usize::from(matches!(result_b, Err(StorageError::AlreadyRevoked)));

        assert_eq!(success_count, 1);
        assert_eq!(already_revoked_count, 1);

        {
            let store = AuthorizationStore::open(&db_path).unwrap();
            let loaded = store.get("auth-001").unwrap().unwrap();

            assert!(loaded.revoked_at() == Some(150) || loaded.revoked_at() == Some(160));
        }

        std::fs::remove_file(&path).unwrap();
    }
}
