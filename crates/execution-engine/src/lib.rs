use std::collections::HashMap;
use std::sync::Mutex;

use agent_identity::{AgentIdentity, IdentityError};
use authorization::{Authorization, AuthorizationError, Permission};
use spending_policy::{PolicyError, SpendingPolicy, SpendingRequest};

/// Final state of a transaction execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionState {
    Created,
    Authorized,
    Validated,
    Executed,
    Rejected,
}

/// A unique transaction request submitted by an AI Agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRequest {
    pub request_id: String,
    pub spending: SpendingRequest,
}

/// Errors produced during execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    EmptyRequestId,
    RequestIdConflict,
    Identity(IdentityError),
    Authorization(AuthorizationError),
    Policy(PolicyError),
    LedgerPoisoned,
}

/// A stored execution result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRecord {
    pub request: ExecutionRequest,
    pub state: ExecutionState,
    pub utc_day: u64,
    pub error: Option<ExecutionError>,
}

#[derive(Debug, Default)]
struct Ledger {
    records: HashMap<String, ExecutionRecord>,
    daily_spending: HashMap<(u64, String), u64>,
}

/// Coordinates identity, authorization, spending policy and execution.
pub struct ExecutionEngine {
    identity: AgentIdentity,
    authorization: Authorization,
    policy: SpendingPolicy,
    ledger: Mutex<Ledger>,
}

impl ExecutionEngine {
    pub fn new(
        identity: AgentIdentity,
        authorization: Authorization,
        policy: SpendingPolicy,
    ) -> Self {
        Self {
            identity,
            authorization,
            policy,
            ledger: Mutex::new(Ledger::default()),
        }
    }

    /// Simulates a transaction execution.
    ///
    /// `now` is a Unix timestamp in seconds.
    /// UTC day is derived internally from the Unix timestamp.
    ///
    /// The ledger lock covers duplicate detection, policy evaluation
    /// and spending updates, preventing concurrent limit bypasses.
    pub fn execute(
        &self,
        request: ExecutionRequest,
        now: u64,
    ) -> Result<ExecutionRecord, ExecutionError> {
        if request.request_id.trim().is_empty() {
            return Err(ExecutionError::EmptyRequestId);
        }

        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| ExecutionError::LedgerPoisoned)?;

        let utc_day = now / 86_400;

        // Idempotency: the same ID and same request return the original result.
        if let Some(existing) = ledger.records.get(&request.request_id) {
            if existing.request == request {
                return Ok(existing.clone());
            }
            return Err(ExecutionError::RequestIdConflict);
        }

        let mut record = ExecutionRecord {
            request,
            state: ExecutionState::Created,
            utc_day,
            error: None,
        };

        // Step 1: validate Agent identity.
        if let Err(error) = self.identity.validate() {
            return Self::reject(&mut ledger, record, ExecutionError::Identity(error));
        }

        // Step 2: verify authorization and submission permission.
        if let Err(error) = self.authorization.authorize(
            self.identity.agent_id(),
            self.identity.owner_id(),
            Permission::SubmitTransaction,
            now,
        ) {
            return Self::reject(&mut ledger, record, ExecutionError::Authorization(error));
        }

        record.state = ExecutionState::Authorized;

        // Step 3: check the daily spending amount for this asset.
        let asset = record.request.spending.asset.clone();
        let key = (utc_day, asset);
        let spent_today = ledger.daily_spending.get(&key).copied().unwrap_or(0);

        if let Err(error) = self.policy.evaluate(&record.request.spending, spent_today) {
            return Self::reject(&mut ledger, record, ExecutionError::Policy(error));
        }

        record.state = ExecutionState::Validated;

        // Step 4: update the ledger atomically while holding the lock.
        let new_total = match spent_today.checked_add(record.request.spending.amount) {
            Some(total) => total,
            None => {
                return Self::reject(
                    &mut ledger,
                    record,
                    ExecutionError::Policy(PolicyError::AmountOverflow),
                );
            }
        };

        ledger.daily_spending.insert(key, new_total);

        record.state = ExecutionState::Executed;

        ledger
            .records
            .insert(record.request.request_id.clone(), record.clone());

        Ok(record)
    }

    fn reject(
        ledger: &mut Ledger,
        mut record: ExecutionRecord,
        error: ExecutionError,
    ) -> Result<ExecutionRecord, ExecutionError> {
        record.state = ExecutionState::Rejected;
        record.error = Some(error);

        ledger
            .records
            .insert(record.request.request_id.clone(), record.clone());

        Ok(record)
    }

    /// Returns the recorded result for a request ID.
    pub fn get_record(&self, request_id: &str) -> Result<Option<ExecutionRecord>, ExecutionError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| ExecutionError::LedgerPoisoned)?;

        Ok(ledger.records.get(request_id).cloned())
    }

    /// Returns the recorded spending for one asset on one UTC day.
    pub fn spent_today(&self, asset: &str, utc_day: u64) -> Result<u64, ExecutionError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| ExecutionError::LedgerPoisoned)?;

        Ok(ledger
            .daily_spending
            .get(&(utc_day, asset.to_string()))
            .copied()
            .unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::thread;

    const NOW: u64 = 1_765_700_000;

    fn create_engine(
        max_per_transaction: u64,
        max_per_day: u64,
        permissions: Vec<Permission>,
    ) -> ExecutionEngine {
        let identity =
            AgentIdentity::new("agent-001", "owner-001", "sha256:test-fingerprint", 100).unwrap();

        let authorization = Authorization::new(
            "auth-001",
            "agent-001",
            "owner-001",
            permissions,
            100,
            u64::MAX,
        )
        .unwrap();

        let policy = SpendingPolicy::new(
            max_per_transaction,
            max_per_day,
            HashSet::from(["USDT".to_string()]),
            HashSet::from(["recipient-001".to_string()]),
        )
        .unwrap();

        ExecutionEngine::new(identity, authorization, policy)
    }

    fn valid_engine() -> ExecutionEngine {
        create_engine(100, 200, vec![Permission::SubmitTransaction])
    }

    fn request(id: &str, amount: u64) -> ExecutionRequest {
        ExecutionRequest {
            request_id: id.to_string(),
            spending: SpendingRequest {
                asset: "USDT".to_string(),
                recipient: "recipient-001".to_string(),
                amount,
            },
        }
    }

    #[test]
    fn test_execute_valid_transaction() {
        let engine = create_engine(100, 200, vec![Permission::SubmitTransaction]);

        let result = engine.execute(request("req-001", 50), NOW).unwrap();

        assert_eq!(result.state, ExecutionState::Executed);
        assert_eq!(result.error, None);

        let day = NOW / 86_400;
        assert_eq!(engine.spent_today("USDT", day).unwrap(), 50);
    }

    #[test]
    fn test_reject_missing_submit_permission() {
        let engine = create_engine(100, 200, vec![Permission::PrepareTransaction]);

        let result = engine.execute(request("req-002", 50), NOW).unwrap();

        assert_eq!(result.state, ExecutionState::Rejected);
        assert_eq!(
            result.error,
            Some(ExecutionError::Authorization(
                AuthorizationError::PermissionDenied
            ))
        );
    }

    #[test]
    fn test_reject_transaction_limit() {
        let engine = create_engine(100, 200, vec![Permission::SubmitTransaction]);

        let result = engine.execute(request("req-003", 101), NOW).unwrap();

        assert_eq!(result.state, ExecutionState::Rejected);
        assert_eq!(
            result.error,
            Some(ExecutionError::Policy(
                PolicyError::TransactionLimitExceeded
            ))
        );

        assert_eq!(engine.spent_today("USDT", NOW / 86_400).unwrap(), 0);
    }

    #[test]
    fn test_reject_daily_limit() {
        let engine = create_engine(200, 200, vec![Permission::SubmitTransaction]);

        engine.execute(request("req-004", 150), NOW).unwrap();

        let result = engine.execute(request("req-005", 51), NOW).unwrap();

        assert_eq!(result.state, ExecutionState::Rejected);
        assert_eq!(
            result.error,
            Some(ExecutionError::Policy(PolicyError::DailyLimitExceeded))
        );

        assert_eq!(engine.spent_today("USDT", NOW / 86_400).unwrap(), 150);
    }

    #[test]
    fn test_duplicate_request_does_not_spend_twice() {
        let engine = create_engine(100, 200, vec![Permission::SubmitTransaction]);

        let first = engine.execute(request("req-006", 50), NOW).unwrap();
        let second = engine.execute(request("req-006", 50), NOW).unwrap();

        assert_eq!(first, second);
        assert_eq!(engine.spent_today("USDT", NOW / 86_400).unwrap(), 50);
    }

    #[test]
    fn test_reject_request_id_conflict() {
        let engine = create_engine(100, 200, vec![Permission::SubmitTransaction]);

        engine.execute(request("req-007", 50), NOW).unwrap();

        let result = engine.execute(request("req-007", 60), NOW);

        assert_eq!(result, Err(ExecutionError::RequestIdConflict));
        assert_eq!(engine.spent_today("USDT", NOW / 86_400).unwrap(), 50);
    }

    #[test]
    fn test_daily_limit_resets_on_next_utc_day() {
        let engine = create_engine(200, 200, vec![Permission::SubmitTransaction]);

        let first_day = NOW / 86_400;
        let second_day = first_day + 1;

        let first = engine.execute(request("req-008", 150), NOW).unwrap();
        let second = engine
            .execute(request("req-009", 150), NOW + 86_400)
            .unwrap();

        assert_eq!(first.state, ExecutionState::Executed);
        assert_eq!(second.state, ExecutionState::Executed);

        assert_eq!(engine.spent_today("USDT", first_day).unwrap(), 150);
        assert_eq!(engine.spent_today("USDT", second_day).unwrap(), 150);
    }

    #[test]
    fn test_concurrent_requests_cannot_exceed_daily_limit() {
        let engine = Arc::new(valid_engine());
        let mut handles = Vec::new();

        for index in 0..10 {
            let shared_engine = Arc::clone(&engine);

            handles.push(thread::spawn(move || {
                shared_engine
                    .execute(request(&format!("concurrent-{index}"), 20), NOW)
                    .unwrap()
            }));
        }

        let mut executed = 0;

        for handle in handles {
            let result = handle.join().unwrap();

            if result.state == ExecutionState::Executed {
                executed += 1;
            }
        }

        assert_eq!(executed, 10);
        assert_eq!(engine.spent_today("USDT", NOW / 86_400).unwrap(), 200);
    }
}
