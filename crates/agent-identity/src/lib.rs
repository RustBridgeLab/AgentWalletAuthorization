
use std::fmt;

/// Basic identity representation for an AI Agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    /// Unique identifier assigned to the agent.
    pub agent_id: String,

    /// Identifier of the human owner.
    pub owner_id: String,

    /// Fingerprint of the agent's public key.
    pub public_key_fingerprint: String,

    /// Unix timestamp (seconds) when the identity was created.
    pub created_at: u64,
}

/// Identity validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    EmptyAgentId,
    EmptyOwnerId,
    EmptyKeyFingerprint,
    InvalidTimestamp,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAgentId => write!(f, "Agent ID cannot be empty"),
            Self::EmptyOwnerId => write!(f, "Owner ID cannot be empty"),
            Self::EmptyKeyFingerprint => {
                write!(f, "Public key fingerprint cannot be empty")
            }
            Self::InvalidTimestamp => write!(f, "Creation timestamp must be positive"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl AgentIdentity {
    /// Creates a new agent identity.
    pub fn new(
        agent_id: impl Into<String>,
        owner_id: impl Into<String>,
        public_key_fingerprint: impl Into<String>,
        created_at: u64,
    ) -> Result<Self, IdentityError> {
        let identity = Self {
            agent_id: agent_id.into(),
            owner_id: owner_id.into(),
            public_key_fingerprint: public_key_fingerprint.into(),
            created_at,
        };

        identity.validate()?;
        Ok(identity)
    }

    /// Validates the required identity fields.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.agent_id.trim().is_empty() {
            return Err(IdentityError::EmptyAgentId);
        }

        if self.owner_id.trim().is_empty() {
            return Err(IdentityError::EmptyOwnerId);
        }

        if self.public_key_fingerprint.trim().is_empty() {
            return Err(IdentityError::EmptyKeyFingerprint);
        }

        if self.created_at == 0 {
            return Err(IdentityError::InvalidTimestamp);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_identity() -> AgentIdentity {
        AgentIdentity::new(
            "agent-001",
            "human-owner-001",
            "sha256:example-fingerprint",
            1765700000,
        )
        .unwrap()
    }

    #[test]
    fn test_create_valid_identity() {
        let identity = valid_identity();

        assert_eq!(identity.agent_id, "agent-001");
        assert_eq!(identity.owner_id, "human-owner-001");
        assert!(identity.validate().is_ok());
    }

    #[test]
    fn test_reject_empty_agent_id() {
        let result = AgentIdentity::new(
            "",
            "human-owner-001",
            "sha256:example",
            1765700000,
        );

        assert_eq!(result, Err(IdentityError::EmptyAgentId));
    }

    #[test]
    fn test_reject_empty_owner_id() {
        let result = AgentIdentity::new(
            "agent-001",
            " ",
            "sha256:example",
            1765700000,
        );

        assert_eq!(result, Err(IdentityError::EmptyOwnerId));
    }

    #[test]
    fn test_reject_empty_fingerprint() {
        let result = AgentIdentity::new(
            "agent-001",
            "human-owner-001",
            " ",
            1765700000,
        );

        assert_eq!(result, Err(IdentityError::EmptyKeyFingerprint));
    }

    #[test]
    fn test_reject_zero_timestamp() {
        let result = AgentIdentity::new(
            "agent-001",
            "human-owner-001",
            "sha256:example",
            0,
        );

        assert_eq!(result, Err(IdentityError::InvalidTimestamp));
    }

    #[test]
    fn test_identity_clone() {
        let identity = valid_identity();
        let cloned = identity.clone();

        assert_eq!(identity, cloned);
    }
}
