//! Why a setting was turned down.

use std::fmt;

use crate::key::MAX_TENANT_LEN;
use crate::tenant::{MAX_PRINCIPAL_LEN, MAX_SERVER_NAME_LEN};

/// Why a setting of [`TenantCheck`](crate::TenantCheck) or
/// [`RateLimit`](crate::RateLimit) was turned down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The table already holds as many entries as it may.
    Full,
    /// A tenant name is empty, longer than [`MAX_TENANT_LEN`], or contains
    /// the separator byte.
    Tenant,
    /// A principal is empty or longer than [`MAX_PRINCIPAL_LEN`].
    Principal,
    /// A server name is empty or longer than [`MAX_SERVER_NAME_LEN`].
    ServerName,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Full => f.write_str("the table is full"),
            ConfigError::Tenant => write!(
                f,
                "a tenant name must be 1 to {MAX_TENANT_LEN} bytes without the byte 0x1F"
            ),
            ConfigError::Principal => {
                write!(f, "a principal must be 1 to {MAX_PRINCIPAL_LEN} bytes")
            }
            ConfigError::ServerName => {
                write!(f, "a server name must be 1 to {MAX_SERVER_NAME_LEN} bytes")
            }
        }
    }
}

impl std::error::Error for ConfigError {}
