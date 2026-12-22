//! Validator set management for Nexora.
//!
//! Owns validator lifecycle transitions used by PoRA consensus: registration,
//! bonding, unbonding, jailing, unjailing, and voting-power snapshots.

use crate::crypto::PublicKey;
use crate::types::cluster::ClusterId;
use crate::types::validator::{SlashReason, ValidatorId, ValidatorInfo, ValidatorStatus};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// In-memory validator registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: HashMap<ValidatorId, ValidatorInfo>,
}

impl ValidatorSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_validators(validators: Vec<ValidatorInfo>) -> Self {
        let validators = validators.into_iter().map(|v| (v.id, v)).collect();
        ValidatorSet { validators }
    }

    pub fn register(
        &mut self,
        public_key: PublicKey,
        cluster_id: ClusterId,
        stake: u128,
        now_ms: u64,
    ) -> Result<ValidatorId, String> {
        let validator = ValidatorInfo::new(public_key, cluster_id, stake, now_ms);
        let id = validator.id;
        if self.validators.contains_key(&id) {
            return Err("Validator already registered".to_string());
        }

        self.validators.insert(id, validator);
        Ok(id)
    }

    pub fn bond(&mut self, id: ValidatorId) -> Result<(), String> {
        let validator = self
            .validators
            .get_mut(&id)
            .ok_or_else(|| "Validator not found".to_string())?;

        if validator.stake < ValidatorInfo::MIN_STAKE {
            return Err("Validator stake below minimum bond".to_string());
        }

        match validator.status {
            ValidatorStatus::Pending | ValidatorStatus::Unbonded => {
                validator.status = ValidatorStatus::Bonded;
                Ok(())
            }
            _ => Err("Validator cannot bond from current status".to_string()),
        }
    }

    pub fn start_unbonding(&mut self, id: ValidatorId, now_ms: u64) -> Result<(), String> {
        let validator = self
            .validators
            .get_mut(&id)
            .ok_or_else(|| "Validator not found".to_string())?;

        match validator.status {
            ValidatorStatus::Bonded | ValidatorStatus::Active => {
                validator.status = ValidatorStatus::Unbonding {
                    completion_time: now_ms + ValidatorInfo::UNBONDING_PERIOD_MS,
                };
                Ok(())
            }
            _ => Err("Validator cannot unbond from current status".to_string()),
        }
    }

    pub fn complete_unbonding(&mut self, id: ValidatorId, now_ms: u64) -> Result<(), String> {
        let validator = self
            .validators
            .get_mut(&id)
            .ok_or_else(|| "Validator not found".to_string())?;

        match validator.status {
            ValidatorStatus::Unbonding { completion_time } if now_ms >= completion_time => {
                validator.status = ValidatorStatus::Unbonded;
                Ok(())
            }
            ValidatorStatus::Unbonding { .. } => Err("Unbonding period not complete".to_string()),
            _ => Err("Validator is not unbonding".to_string()),
        }
    }

    pub fn slash(
        &mut self,
        id: ValidatorId,
        reason: SlashReason,
        now_ms: u64,
    ) -> Result<u128, String> {
        let validator = self
            .validators
            .get_mut(&id)
            .ok_or_else(|| "Validator not found".to_string())?;

        let burned = reason.penalty_amount(validator.stake);
        validator.stake = validator.stake.saturating_sub(burned);
        validator.status = ValidatorStatus::Jailed {
            release_time: now_ms + reason.jail_duration_ms(),
            reason,
        };
        Ok(burned)
    }

    pub fn unjail(&mut self, id: ValidatorId, now_ms: u64) -> Result<(), String> {
        let validator = self
            .validators
            .get_mut(&id)
            .ok_or_else(|| "Validator not found".to_string())?;

        match validator.status {
            ValidatorStatus::Jailed { release_time, .. } if now_ms >= release_time => {
                validator.status = ValidatorStatus::Bonded;
                Ok(())
            }
            ValidatorStatus::Jailed { .. } => Err("Jail period not complete".to_string()),
            _ => Err("Validator is not jailed".to_string()),
        }
    }

    pub fn get(&self, id: &ValidatorId) -> Option<&ValidatorInfo> {
        self.validators.get(id)
    }

    pub fn all(&self) -> Vec<&ValidatorInfo> {
        let mut validators: Vec<&ValidatorInfo> = self.validators.values().collect();
        validators.sort_by_key(|v| v.id.0 .0);
        validators
    }

    pub fn to_vec(&self) -> Vec<ValidatorInfo> {
        self.all().into_iter().cloned().collect()
    }

    pub fn eligible(&self) -> Vec<&ValidatorInfo> {
        self.all().into_iter().filter(|v| v.is_eligible()).collect()
    }

    pub fn eligible_in_cluster(&self, cluster_id: ClusterId) -> Vec<&ValidatorInfo> {
        self.eligible()
            .into_iter()
            .filter(|v| v.cluster_id == cluster_id)
            .collect()
    }

    pub fn voting_power(&self) -> HashMap<ValidatorId, u128> {
        self.eligible()
            .into_iter()
            .map(|v| (v.id, v.stake))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::PrivateKey;

    fn key() -> PublicKey {
        PrivateKey::generate().public_key()
    }

    #[test]
    fn test_register_and_bond_validator() {
        let mut set = ValidatorSet::new();
        let id = set
            .register(key(), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE, 1_000)
            .unwrap();

        assert_eq!(set.len(), 1);
        assert_eq!(set.eligible().len(), 0);

        set.bond(id).unwrap();
        assert_eq!(set.eligible().len(), 1);
    }

    #[test]
    fn test_reject_bond_below_minimum() {
        let mut set = ValidatorSet::new();
        let id = set.register(key(), ClusterId::AFRICA, 1, 1_000).unwrap();

        assert!(set.bond(id).unwrap_err().contains("below minimum"));
    }

    #[test]
    fn test_unbonding_requires_wait() {
        let mut set = ValidatorSet::new();
        let id = set
            .register(key(), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE, 1_000)
            .unwrap();
        set.bond(id).unwrap();
        set.start_unbonding(id, 2_000).unwrap();

        assert!(set.complete_unbonding(id, 3_000).is_err());
        set.complete_unbonding(id, 2_000 + ValidatorInfo::UNBONDING_PERIOD_MS)
            .unwrap();
        assert!(matches!(
            set.get(&id).unwrap().status,
            ValidatorStatus::Unbonded
        ));
    }

    #[test]
    fn test_slash_jails_and_burns_stake() {
        let mut set = ValidatorSet::new();
        let id = set
            .register(key(), ClusterId::AFRICA, ValidatorInfo::MIN_STAKE, 1_000)
            .unwrap();
        set.bond(id).unwrap();

        let burned = set.slash(id, SlashReason::DoubleSign, 5_000).unwrap();
        assert_eq!(burned, ValidatorInfo::MIN_STAKE / 20);
        assert!(matches!(
            set.get(&id).unwrap().status,
            ValidatorStatus::Jailed { .. }
        ));
        assert_eq!(set.eligible().len(), 0);
    }
}
