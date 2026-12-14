use std::collections::HashSet;

/// Spending policy configuration for an AI agent.
#[derive(Debug, Clone)]
pub struct SpendingPolicy {
    max_per_transaction: u64,
    max_per_day: u64,
    allowed_assets: HashSet<String>,
    allowed_recipients: HashSet<String>,
}

/// A proposed spending operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendingRequest {
    pub asset: String,
    pub recipient: String,
    pub amount: u64,
}

/// Errors returned by spending policy validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    ZeroAmount,
    EmptyAsset,
    EmptyRecipient,
    InvalidLimits,
    AssetNotAllowed,
    RecipientNotAllowed,
    TransactionLimitExceeded,
    DailyLimitExceeded,
    AmountOverflow,
}

impl SpendingPolicy {
    pub fn new(
        max_per_transaction: u64,
        max_per_day: u64,
        allowed_assets: HashSet<String>,
        allowed_recipients: HashSet<String>,
    ) -> Result<Self, PolicyError> {
        if max_per_transaction == 0
            || max_per_day == 0
            || max_per_transaction > max_per_day
            || allowed_assets.is_empty()
            || allowed_recipients.is_empty()
            || allowed_assets.iter().any(|v| v.trim().is_empty())
            || allowed_recipients.iter().any(|v| v.trim().is_empty())
        {
            return Err(PolicyError::InvalidLimits);
        }

        Ok(Self {
            max_per_transaction,
            max_per_day,
            allowed_assets,
            allowed_recipients,
        })
    }

    /// Validate a proposed payment against policy and current daily spending.
    ///
    /// This method only evaluates the request. It does not record spending.
    pub fn evaluate(&self, request: &SpendingRequest, spent_today: u64) -> Result<(), PolicyError> {
        if request.amount == 0 {
            return Err(PolicyError::ZeroAmount);
        }

        if request.asset.trim().is_empty() {
            return Err(PolicyError::EmptyAsset);
        }

        if request.recipient.trim().is_empty() {
            return Err(PolicyError::EmptyRecipient);
        }

        if !self.allowed_assets.contains(&request.asset) {
            return Err(PolicyError::AssetNotAllowed);
        }

        if !self.allowed_recipients.contains(&request.recipient) {
            return Err(PolicyError::RecipientNotAllowed);
        }

        if request.amount > self.max_per_transaction {
            return Err(PolicyError::TransactionLimitExceeded);
        }

        let total = spent_today
            .checked_add(request.amount)
            .ok_or(PolicyError::AmountOverflow)?;

        if total > self.max_per_day {
            return Err(PolicyError::DailyLimitExceeded);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy() -> SpendingPolicy {
        SpendingPolicy::new(
            500_000,
            1_000_000,
            HashSet::from(["USDT".to_string(), "AUW".to_string()]),
            HashSet::from(["recipient_001".to_string(), "recipient_002".to_string()]),
        )
        .unwrap()
    }

    fn valid_request() -> SpendingRequest {
        SpendingRequest {
            asset: "USDT".to_string(),
            recipient: "recipient_001".to_string(),
            amount: 100_000,
        }
    }

    #[test]
    fn test_allow_valid_spending() {
        assert_eq!(test_policy().evaluate(&valid_request(), 200_000), Ok(()));
    }

    #[test]
    fn test_reject_zero_amount() {
        let mut request = valid_request();
        request.amount = 0;

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::ZeroAmount)
        );
    }

    #[test]
    fn test_reject_unauthorized_asset() {
        let mut request = valid_request();
        request.asset = "BTC".to_string();

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::AssetNotAllowed)
        );
    }

    #[test]
    fn test_reject_unauthorized_recipient() {
        let mut request = valid_request();
        request.recipient = "unknown_address".to_string();

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::RecipientNotAllowed)
        );
    }

    #[test]
    fn test_reject_transaction_limit() {
        let mut request = valid_request();
        request.amount = 600_000;

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::TransactionLimitExceeded)
        );
    }

    #[test]
    fn test_reject_daily_limit() {
        assert_eq!(
            test_policy().evaluate(&valid_request(), 950_000),
            Err(PolicyError::DailyLimitExceeded)
        );
    }

    #[test]
    fn test_reject_amount_overflow() {
        assert_eq!(
            test_policy().evaluate(&valid_request(), u64::MAX),
            Err(PolicyError::AmountOverflow)
        );
    }

    #[test]
    fn test_allow_exact_daily_limit() {
        let mut request = valid_request();
        request.amount = 500_000;

        assert_eq!(test_policy().evaluate(&request, 500_000), Ok(()));
    }

    #[test]
    fn test_reject_invalid_policy_limits() {
        let result = SpendingPolicy::new(
            0,
            1_000_000,
            HashSet::from(["USDT".to_string()]),
            HashSet::from(["recipient_001".to_string()]),
        );

        assert_eq!(result.err(), Some(PolicyError::InvalidLimits));
    }

    #[test]
    fn test_reject_empty_asset() {
        let mut request = valid_request();
        request.asset = " ".to_string();

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::EmptyAsset)
        );
    }

    #[test]
    fn test_reject_empty_recipient() {
        let mut request = valid_request();
        request.recipient = " ".to_string();

        assert_eq!(
            test_policy().evaluate(&request, 0),
            Err(PolicyError::EmptyRecipient)
        );
    }
}
