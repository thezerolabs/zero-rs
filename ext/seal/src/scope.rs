//! Key selection policies and non-self-destroying erasure guards.
//!
//! A fact that erases a placement key — and every co-recorded fact required to
//! apply that erasure at position `q` — must remain readable after that
//! placement key's encryption key is destroyed. The helpers here enforce that
//! invariant across all three deployment modes:
//!
//! * [`SealMode::PartialScope`]: only selected scopes are sealed, each under
//!   its own key; erasure facts and cross-scope facts use a surviving
//!   deployment key if configured, or remain plain.
//! * [`SealMode::AllScope`]: every scope is sealed under its own key; every
//!   erasure fact and every fact with cross-scope effect uses a surviving
//!   deployment key distinct from the erased scope's key.
//! * [`SealMode::Unsealed`]: nothing is sealed; erasure removes stored values
//!   only.

use std::fmt;

/// Deployment sealing policy governing how per-fact encryption keys are chosen.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealMode {
    /// Only selected scopes carry per-scope keys. Unsealed scopes stay plain;
    /// erasure facts and cross-scope facts use `deployment_key` when `Some`, or
    /// remain plain when `None`.
    PartialScope {
        /// Optional surviving deployment key used for erasure and cross-scope
        /// facts.
        deployment_key: Option<u32>,
    },
    /// Every scope carries a dedicated per-scope key. Erasure facts and
    /// cross-scope facts must be sealed under `deployment_key`.
    AllScope {
        /// Surviving deployment key distinct from every per-scope key.
        deployment_key: u32,
    },
    /// Nothing is sealed; facts remain plain.
    Unsealed,
}

/// How a fact participates in scope erasure for key selection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactRole {
    /// An ordinary fact whose effects stay inside the command's placement key.
    ScopeLocal,
    /// A fact whose effects reach outside the command's placement key.
    CrossScope,
    /// An erasure fact — or another fact in the same record required to apply
    /// the erasure — targeting a placement key whose own key id (if any) is
    /// `erased_scope_key`.
    Erasure {
        /// Encryption key identifier owned by the placement key being erased,
        /// or `None` if that placement key is unsealed.
        erased_scope_key: Option<u32>,
    },
}

/// Key decision returned by [`choose_fact_key`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyChoice {
    /// Store the fact unsealed.
    Plain,
    /// Seal the fact with this key identifier.
    Key(u32),
}

/// Why a key selection or erasure guard check was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardError {
    /// Refused to seal an erasure fact (or co-recorded fact at `q`) under the
    /// same key identifier that the erasure destroys.
    SelfDestroyingKey {
        /// The colliding key identifier.
        key_id: u32,
    },
    /// Refused to seal an erasure fact under a per-scope key belonging to the
    /// exact placement key being erased.
    SelfDestroyingScope,
    /// [`SealMode::AllScope`] requires a dedicated scope key for every
    /// [`FactRole::ScopeLocal`] fact.
    MissingScopeKey,
    /// Configured `deployment_key` equals a scope key identifier, so destroying
    /// that scope key would also destroy deployment-keyed facts.
    DeploymentKeyMatchesScope {
        /// The colliding key identifier.
        key_id: u32,
    },
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::SelfDestroyingKey { key_id } => write!(
                f,
                "cannot seal an erasure fact under key {key_id}, which the erasure destroys"
            ),
            GuardError::SelfDestroyingScope => {
                f.write_str("cannot seal an erasure fact under the placement key it destroys")
            }
            GuardError::MissingScopeKey => {
                f.write_str("all-scope sealing mode requires a key for each scope-local fact")
            }
            GuardError::DeploymentKeyMatchesScope { key_id } => write!(
                f,
                "deployment key {key_id} matches the scope key and would be destroyed"
            ),
        }
    }
}

impl std::error::Error for GuardError {}

/// Selects whether to seal a fact (and under which key identifier) given the
/// deployment's [`SealMode`], the command placement key's optional `scope_key`,
/// and the fact's [`FactRole`].
///
/// Guarantees that an [`FactRole::Erasure`] fact is never assigned the key id
/// it destroys.
pub fn choose_fact_key(
    mode: SealMode,
    scope_key: Option<u32>,
    role: FactRole,
) -> Result<KeyChoice, GuardError> {
    match mode {
        SealMode::Unsealed => Ok(KeyChoice::Plain),
        SealMode::PartialScope { deployment_key } => match role {
            FactRole::ScopeLocal => match scope_key {
                Some(id) if deployment_key == Some(id) => {
                    Err(GuardError::DeploymentKeyMatchesScope { key_id: id })
                }
                Some(id) => Ok(KeyChoice::Key(id)),
                None => Ok(KeyChoice::Plain),
            },
            FactRole::CrossScope => match deployment_key {
                Some(id) if scope_key == Some(id) => {
                    Err(GuardError::DeploymentKeyMatchesScope { key_id: id })
                }
                Some(id) => Ok(KeyChoice::Key(id)),
                None => Ok(KeyChoice::Plain),
            },
            FactRole::Erasure { erased_scope_key } => match deployment_key {
                Some(id) if erased_scope_key == Some(id) => {
                    Err(GuardError::DeploymentKeyMatchesScope { key_id: id })
                }
                Some(id) => Ok(KeyChoice::Key(id)),
                None => Ok(KeyChoice::Plain),
            },
        },
        SealMode::AllScope { deployment_key } => match role {
            FactRole::ScopeLocal => match scope_key {
                Some(id) if id == deployment_key => {
                    Err(GuardError::DeploymentKeyMatchesScope { key_id: id })
                }
                Some(id) => Ok(KeyChoice::Key(id)),
                None => Err(GuardError::MissingScopeKey),
            },
            FactRole::CrossScope => {
                if scope_key == Some(deployment_key) {
                    Err(GuardError::DeploymentKeyMatchesScope {
                        key_id: deployment_key,
                    })
                } else {
                    Ok(KeyChoice::Key(deployment_key))
                }
            }
            FactRole::Erasure { erased_scope_key } => {
                if erased_scope_key == Some(deployment_key) {
                    Err(GuardError::DeploymentKeyMatchesScope {
                        key_id: deployment_key,
                    })
                } else {
                    Ok(KeyChoice::Key(deployment_key))
                }
            }
        },
    }
}

/// Rejects sealing an erasure fact (or co-recorded fact at `q`) when `chosen`
/// equals `erased_scope_key`.
#[inline]
pub fn reject_self_destroying_key(
    chosen: KeyChoice,
    erased_scope_key: Option<u32>,
) -> Result<(), GuardError> {
    if let (KeyChoice::Key(key_id), Some(erased)) = (chosen, erased_scope_key)
        && key_id == erased
    {
        return Err(GuardError::SelfDestroyingKey { key_id });
    }
    Ok(())
}

/// Rejects sealing an erasure fact targeting `erased_placement_key` under a
/// per-scope key whose owner is `key_placement_key` when the two placement keys
/// are equal byte for byte.
#[inline]
pub fn reject_self_destroying_placement(
    erased_placement_key: &[u8],
    key_placement_key: &[u8],
) -> Result<(), GuardError> {
    if erased_placement_key == key_placement_key {
        return Err(GuardError::SelfDestroyingScope);
    }
    Ok(())
}
