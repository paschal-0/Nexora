//! Genesis configuration for bootstrapping a Nexora chain.

use crate::attestation::AnchorInfo;
use crate::crypto::{Address, PrivateKey, PublicKey, VrfPublicKey};
use crate::types::cluster::ClusterId;
use serde::{Deserialize, Serialize};

/// Account balance allocated at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub address: Address,
    pub balance: u128,
}

/// Validator allocated at genesis, bonded from block 0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisValidator {
    /// Ed25519 consensus key.
    pub public_key: PublicKey,
    /// sr25519 VRF key, derived from the same seed as the consensus key.
    pub vrf_public_key: VrfPublicKey,
    /// Account that owns the stake and receives rewards.
    pub operator: Address,
    pub cluster_id: ClusterId,
    pub stake: u128,
    /// Where it answers region-attestation challenges (UDP `host:port`).
    #[serde(default)]
    pub attest_endpoint: Option<String>,
}

/// Full genesis document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: String,
    pub timestamp: u64,
    pub accounts: Vec<GenesisAccount>,
    pub validators: Vec<GenesisValidator>,
    /// Region anchors (see `crate::attestation`); none means no cluster is
    /// attested.
    #[serde(default)]
    pub anchors: Vec<AnchorInfo>,
}

impl GenesisConfig {
    pub fn new(chain_id: impl Into<String>, timestamp: u64) -> Self {
        GenesisConfig {
            chain_id: chain_id.into(),
            timestamp,
            accounts: Vec::new(),
            validators: Vec::new(),
            anchors: Vec::new(),
        }
    }

    pub fn with_account(mut self, address: Address, balance: u128) -> Self {
        self.accounts.push(GenesisAccount { address, balance });
        self
    }

    pub fn with_anchor(
        mut self,
        public_key: PublicKey,
        cluster_id: ClusterId,
        name: impl Into<String>,
    ) -> Self {
        self.anchors.push(AnchorInfo {
            public_key,
            cluster_id,
            name: name.into(),
        });
        self
    }

    /// Set the attestation endpoint of the most recently added validator.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        if let Some(v) = self.validators.last_mut() {
            v.attest_endpoint = Some(endpoint.into());
        }
        self
    }

    pub fn with_validator(mut self, validator: GenesisValidator) -> Self {
        self.validators.push(validator);
        self
    }

    /// A validator whose keys come from `key`'s seed and whose operator is
    /// `operator`.
    pub fn with_validator_operated_by(
        self,
        key: &PrivateKey,
        operator: Address,
        cluster_id: ClusterId,
        stake: u128,
    ) -> Self {
        self.with_validator(GenesisValidator {
            public_key: key.public_key(),
            vrf_public_key: key.vrf_key().public_key(),
            operator,
            cluster_id,
            stake,
            attest_endpoint: None,
        })
    }

    /// A validator operated by its own consensus address: convenient for dev
    /// chains and tests, where nobody needs a separate cold account.
    pub fn with_validator_key(self, key: &PrivateKey, cluster_id: ClusterId, stake: u128) -> Self {
        let operator = Address::from_public_key(&key.public_key());
        self.with_validator_operated_by(key, operator, cluster_id, stake)
    }
}
