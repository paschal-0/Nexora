//! `--dev` mode: a one-validator chain with well-known keys.
//!
//! The keys are derived from public strings. **Anyone can recompute them, so
//! they must never hold value on a real network.**

use super::GenesisFile;
use crate::config::ChainConfig;
use crate::crypto::{Address, Hash, PrivateKey};
use crate::genesis::GenesisConfig;
use crate::types::account::Account;
use crate::types::cluster::ClusterId;
use crate::types::validator::ValidatorInfo;

/// NXR pre-funded to the dev faucet account.
pub const DEV_FAUCET_NXR: u64 = 1_000_000;

fn dev_key(label: &str) -> PrivateKey {
    PrivateKey::from_bytes(&Hash::compute(label.as_bytes()).0)
}

/// The dev chain's only validator.
pub fn validator_key() -> PrivateKey {
    dev_key("nexora/dev/validator")
}

/// A pre-funded account for sending test transactions.
pub fn faucet_key() -> PrivateKey {
    dev_key("nexora/dev/faucet")
}

/// Genesis for a fresh dev chain starting at `genesis_time_ms`.
pub fn genesis(genesis_time_ms: u64) -> GenesisFile {
    let config = ChainConfig::dev();
    let genesis = GenesisConfig::new(config.chain_id.clone(), genesis_time_ms)
        .with_account(
            Address::from_public_key(&faucet_key().public_key()),
            Account::nxr_to_base(DEV_FAUCET_NXR),
        )
        .with_validator(
            validator_key().public_key(),
            ClusterId::AFRICA,
            ValidatorInfo::MIN_STAKE,
        );
    GenesisFile::from_parts(config, &genesis)
}
