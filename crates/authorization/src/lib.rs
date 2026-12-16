use std::fmt;

/// Permissions that can be granted to an AI Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ReadBalance,
    PrepareTransaction,
    SubmitTransaction,
}

/// Errors returned by the authorization engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    EmptyAuthorizationId,
    EmptyAgentId,
    EmptyOwnerId,
    EmptyPermissions,
    InvalidExpiration,
    RevocationBeforeCreation,
    AlreadyRevoked,
    NotYetValid,
    Expired,
    Revoked,
    AgentMismatch,
    OwnerMismatch,
    PermissionDenied,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for AuthorizationError {}

/// An authorization record binding an Agent to its human owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    authorization_id: String,
    agent_id: String,
    owner_id: String,
    permissions: Vec<Permission>,
    created_at: u64,
    expires_at: u64,
    revoked_at: Option<u64>,
}

impl Authorization {
    /// Creates a new authorization record.
    pub fn new(
        authorization_id: &str,
        agent_id: &str,
        owner_id: &str,
        permissions: Vec<Permission>,
        created_at: u64,
        expires_at: u64,
    ) -> Result<Self, AuthorizationError> {
        if authorization_id.trim().is_empty() {
            return Err(AuthorizationError::EmptyAuthorizationId);
        }

        if agent_id.trim().is_empty() {
            return Err(AuthorizationError::EmptyAgentId);
        }

        if owner_id.trim().is_empty() {
            return Err(AuthorizationError::EmptyOwnerId);
        }

        if permissions.is_empty() {
            return Err(AuthorizationError::EmptyPermissions);
        }

        if expires_at <= created_at {
            return Err(AuthorizationError::InvalidExpiration);
        }

        Ok(Self {
            authorization_id: authorization_id.to_string(),
            agent_id: agent_id.to_string(),
            owner_id: owner_id.to_string(),
            permissions,
            created_at,
            expires_at,
            revoked_at: None,
        })
    }

    /// Checks whether the requested operation is authorized.
    pub fn authorize(
        &self,
        agent_id: &str,
        owner_id: &str,
        permission: Permission,
        now: u64,
    ) -> Result<(), AuthorizationError> {
        if agent_id != self.agent_id {
            return Err(AuthorizationError::AgentMismatch);
        }

        if owner_id != self.owner_id {
            return Err(AuthorizationError::OwnerMismatch);
        }

        if self.revoked_at.is_some() {
            return Err(AuthorizationError::Revoked);
        }

        if now < self.created_at {
            return Err(AuthorizationError::NotYetValid);
        }

        if now >= self.expires_at {
            return Err(AuthorizationError::Expired);
        }

        if !self.permissions.contains(&permission) {
            return Err(AuthorizationError::PermissionDenied);
        }

        Ok(())
    }

    /// Revokes this authorization permanently.
    pub fn revoke(&mut self, revoked_at: u64) -> Result<(), AuthorizationError> {
        if self.revoked_at.is_some() {
            return Err(AuthorizationError::AlreadyRevoked);
        }

        if revoked_at < self.created_at {
            return Err(AuthorizationError::RevocationBeforeCreation);
        }

        self.revoked_at = Some(revoked_at);
        Ok(())
    }

    pub fn authorization_id(&self) -> &str {
        &self.authorization_id
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn revoked_at(&self) -> Option<u64> {
        self.revoked_at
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

    #[test]
    fn test_create_valid_authorization() {
        let auth = create_authorization();

        assert_eq!(auth.authorization_id(), "auth-001");
        assert_eq!(auth.agent_id(), "agent-001");
        assert_eq!(auth.owner_id(), "owner-001");
        assert_eq!(auth.expires_at(), 200);
        assert_eq!(auth.revoked_at(), None);
    }

    #[test]
    fn test_authorize_allowed_permission() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 150,),
            Ok(())
        );
    }

    #[test]
    fn test_reject_wrong_agent() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-002", "owner-001", Permission::ReadBalance, 150,),
            Err(AuthorizationError::AgentMismatch)
        );
    }

    #[test]
    fn test_reject_wrong_owner() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-002", Permission::ReadBalance, 150,),
            Err(AuthorizationError::OwnerMismatch)
        );
    }

    #[test]
    fn test_reject_ungranted_permission() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::SubmitTransaction, 150,),
            Err(AuthorizationError::PermissionDenied)
        );
    }

    #[test]
    fn test_reject_expired_authorization() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 200,),
            Err(AuthorizationError::Expired)
        );
    }

    #[test]
    fn test_reject_not_yet_valid_authorization() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 99,),
            Err(AuthorizationError::NotYetValid)
        );
    }

    #[test]
    fn test_revoke_authorization() {
        let mut auth = create_authorization();

        assert_eq!(auth.revoke(150), Ok(()));
        assert_eq!(auth.revoked_at(), Some(150));

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 160,),
            Err(AuthorizationError::Revoked)
        );
    }

    #[test]
    fn test_reject_second_revocation() {
        let mut auth = create_authorization();

        auth.revoke(150).unwrap();

        assert_eq!(auth.revoke(160), Err(AuthorizationError::AlreadyRevoked));
    }

    #[test]
    fn test_reject_empty_permissions() {
        let result = Authorization::new("auth-001", "agent-001", "owner-001", vec![], 100, 200);

        assert_eq!(result.unwrap_err(), AuthorizationError::EmptyPermissions);
    }

    #[test]
    fn test_reject_invalid_expiration() {
        let result = Authorization::new(
            "auth-001",
            "agent-001",
            "owner-001",
            vec![Permission::ReadBalance],
            200,
            200,
        );

        assert_eq!(result.unwrap_err(), AuthorizationError::InvalidExpiration);
    }

    #[test]
    fn test_reject_revocation_before_creation() {
        let mut auth = create_authorization();

        assert_eq!(
            auth.revoke(99),
            Err(AuthorizationError::RevocationBeforeCreation)
        );
    }

    #[test]
    fn test_authorize_at_creation_time() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 100,),
            Ok(())
        );
    }

    #[test]
    fn test_reject_at_exact_expiration_time() {
        let auth = create_authorization();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 200,),
            Err(AuthorizationError::Expired)
        );
    }

    #[test]
    fn test_reject_at_revocation_time() {
        let mut auth = create_authorization();

        auth.revoke(150).unwrap();

        assert_eq!(
            auth.authorize("agent-001", "owner-001", Permission::ReadBalance, 150,),
            Err(AuthorizationError::Revoked)
        );
    }

    #[test]
    fn test_allow_revocation_at_creation_time() {
        let mut auth = create_authorization();

        assert_eq!(auth.revoke(100), Ok(()));
        assert_eq!(auth.revoked_at(), Some(100));
    }

    #[test]
    fn test_reject_whitespace_authorization_id() {
        let result = Authorization::new(
            "   ",
            "agent-001",
            "owner-001",
            vec![Permission::ReadBalance],
            100,
            200,
        );

        assert_eq!(
            result.unwrap_err(),
            AuthorizationError::EmptyAuthorizationId
        );
    }

    #[test]
    fn test_reject_whitespace_owner_id() {
        let result = Authorization::new(
            "auth-001",
            "agent-001",
            "   ",
            vec![Permission::ReadBalance],
            100,
            200,
        );

        assert_eq!(result.unwrap_err(), AuthorizationError::EmptyOwnerId);
    }

    #[test]
    fn test_reject_whitespace_agent_id() {
        let result = Authorization::new(
            "auth-001",
            "   ",
            "owner-001",
            vec![Permission::ReadBalance],
            100,
            200,
        );

        assert_eq!(result.unwrap_err(), AuthorizationError::EmptyAgentId);
    }
}
