//! Genesis configuration for bootstrapping a Nexora chain.

use crate::crypto::{Address, PublicKey};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};

/// Account balance allocated at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub address: Address,
    pub balance: u128,
}

/// Validator allocated at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisValidator {
    pub public_key: PublicKey,
    pub cluster_id: ClusterId,
    pub stake: u128,
}

/// Full genesis document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: String,
    pub timestamp: u64,
    pub accounts: Vec<GenesisAccount>,
    pub validators: Vec<GenesisValidator>,
}

impl GenesisConfig {
    pub fn new(chain_id: impl Into<String>, timestamp: u64) -> Self {
        GenesisConfig {
            chain_id: chain_id.into(),
            timestamp,
            accounts: Vec::new(),
            validators: Vec::new(),
        }
    }

    pub fn with_account(mut self, address: Address, balance: u128) -> Self {
        self.accounts.push(GenesisAccount { address, balance });
        self
    }

    pub fn with_validator(
        mut self,
        public_key: PublicKey,
        cluster_id: ClusterId,
        stake: u128,
    ) -> Self {
        self.validators.push(GenesisValidator {
            public_key,
            cluster_id,
            stake,
        });
        self
    }
}
