//! Staking calls: how operators register, top up, unbond and unjail.
//!
//! A staking call is an ordinary signed transaction sent to
//! [`staking_address`], with the call encoded in `data`. The transaction's
//! `value` is the NXR to stake (for `Register` and `AddStake`) and must be
//! zero otherwise. Staked NXR leaves the sender's balance and is held by the
//! validator set: it is not the staking address's balance. The sender is
//! always the **operator**, the cold account that owns the stake; the hot
//! consensus key proves it consents to being registered by signing a
//! proof of possession.
//!
//! Set-membership requests take effect at the next epoch boundary
//! (`ValidatorSet::apply_epoch_transition`). Two calls serve region
//! attestation (`crate::attestation`) instead: `SetEndpoint` (by the
//! operator) and `Attest`, which carries an anchor's signed report.
//!
//! A call that fails leaves state untouched and charges nothing, like any
//! other failed transaction in this version.

use crate::attestation::AnchorReport;
use crate::crypto::{Address, Hash, PrivateKey, PublicKey, Signature, VrfPublicKey};
use crate::encoding::{domain, Decoder, Encoder};
use crate::execution::TransactionReceipt;
use crate::state::WorldState;
use crate::types::cluster::ClusterId;
use crate::types::transaction::SignedTransaction;
use crate::types::validator::{ValidatorId, ValidatorInfo};
use crate::validators::ValidatorSet;

/// Gas a staking call costs (flat, like a transfer).
pub const STAKING_GAS: u64 = 21_000;

/// The reserved address staking calls are sent to. No key controls it.
pub fn staking_address() -> Address {
    let digest = Hash::compute(domain::STAKING_ADDRESS.as_bytes());
    let mut bytes = [0u8; 20];
    bytes.copy_from_slice(&digest.as_bytes()[..20]);
    Address(bytes)
}

#[derive(Debug, Clone, PartialEq)]
// Decoded once per transaction and dropped; boxing Register buys nothing.
#[allow(clippy::large_enum_variant)]
pub enum StakingCall {
    /// Register a new validator operated by the sender, staking `value`.
    Register {
        consensus_key: PublicKey,
        vrf_key: VrfPublicKey,
        cluster: ClusterId,
        /// The consensus key's signature over [`pop_message`].
        proof_of_possession: Signature,
    },
    /// Add `value` to the validator's stake.
    AddStake { validator: ValidatorId },
    /// Leave at the next epoch boundary; the stake returns after the
    /// unbonding period.
    Unbond { validator: ValidatorId },
    /// Return to the validator set at the next epoch boundary, once the jail
    /// sentence has been served.
    Unjail { validator: ValidatorId },
    /// Set where the validator answers region-attestation challenges
    /// (UDP `host:port`); takes effect at once.
    SetEndpoint {
        validator: ValidatorId,
        endpoint: String,
    },
    /// Publish a region anchor's signed report for the current epoch. Any
    /// account may relay it; the anchor's signature is what counts.
    Attest(AnchorReport),
}

/// Longest attestation endpoint accepted.
pub const MAX_ENDPOINT_LEN: usize = 128;

/// Is `endpoint` a plausible `host:port`?
pub fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let bad = || format!("Endpoint {endpoint:?} is not host:port");
    if endpoint.is_empty() || endpoint.len() > MAX_ENDPOINT_LEN || endpoint.trim() != endpoint {
        return Err(bad());
    }
    let (host, port) = endpoint.rsplit_once(':').ok_or_else(bad)?;
    if host.is_empty() || port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(bad());
    }
    Ok(())
}

/// What the consensus key signs to consent to registration by `operator`.
/// Binding the operator and VRF key stops anyone from registering someone
/// else's consensus key under their own account.
pub fn pop_message(
    chain_id: &str,
    operator: &Address,
    vrf_key: &VrfPublicKey,
    cluster: ClusterId,
) -> Vec<u8> {
    let mut e = Encoder::new(domain::VALIDATOR_POP);
    e.str(chain_id)
        .fixed(&operator.0)
        .fixed(&vrf_key.0)
        .u8(cluster.0);
    e.finish()
}

impl StakingCall {
    /// The `Register` call for `validator_key`, operated by `operator`.
    pub fn register(
        chain_id: &str,
        validator_key: &PrivateKey,
        operator: Address,
        cluster: ClusterId,
    ) -> Self {
        let vrf_key = validator_key.vrf_key().public_key();
        StakingCall::Register {
            consensus_key: validator_key.public_key(),
            vrf_key,
            cluster,
            proof_of_possession: validator_key
                .sign(&pop_message(chain_id, &operator, &vrf_key, cluster)),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(domain::STAKING_CALL);
        match self {
            StakingCall::Register {
                consensus_key,
                vrf_key,
                cluster,
                proof_of_possession,
            } => {
                e.u8(0)
                    .fixed(&consensus_key.to_bytes())
                    .fixed(&vrf_key.0)
                    .u8(cluster.0)
                    .fixed(&proof_of_possession.to_bytes());
            }
            StakingCall::AddStake { validator } => {
                e.u8(1).fixed(&validator.0 .0);
            }
            StakingCall::Unbond { validator } => {
                e.u8(2).fixed(&validator.0 .0);
            }
            StakingCall::Unjail { validator } => {
                e.u8(3).fixed(&validator.0 .0);
            }
            StakingCall::SetEndpoint {
                validator,
                endpoint,
            } => {
                e.u8(4).fixed(&validator.0 .0).str(endpoint);
            }
            StakingCall::Attest(report) => {
                e.u8(5);
                report.encode_into(&mut e);
            }
        }
        e.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self, String> {
        let mut d = Decoder::new(data, domain::STAKING_CALL)?;
        let validator = |d: &mut Decoder| -> Result<ValidatorId, String> {
            Ok(ValidatorId(Address(d.fixed()?)))
        };
        let call = match d.u8()? {
            0 => StakingCall::Register {
                consensus_key: PublicKey::from_bytes(&d.fixed()?)
                    .map_err(|e| format!("invalid consensus key: {e}"))?,
                vrf_key: VrfPublicKey::from_bytes(&d.fixed()?)?,
                cluster: ClusterId(d.u8()?),
                proof_of_possession: Signature::from_bytes(&d.fixed()?),
            },
            1 => StakingCall::AddStake {
                validator: validator(&mut d)?,
            },
            2 => StakingCall::Unbond {
                validator: validator(&mut d)?,
            },
            3 => StakingCall::Unjail {
                validator: validator(&mut d)?,
            },
            4 => StakingCall::SetEndpoint {
                validator: validator(&mut d)?,
                endpoint: String::from_utf8(d.bytes()?.to_vec())
                    .map_err(|_| "endpoint is not UTF-8".to_string())?,
            },
            5 => StakingCall::Attest(AnchorReport::decode_from(&mut d)?),
            tag => return Err(format!("unknown staking call {tag}")),
        };
        d.finish()?;
        Ok(call)
    }
}

/// Chain facts a staking call is judged against.
pub struct StakingContext<'a> {
    pub chain_id: &'a str,
    pub epoch: u64,
    pub now_ms: u64,
    pub max_clusters: u8,
}

fn failed(tx_hash: Hash, error: String) -> TransactionReceipt {
    TransactionReceipt {
        tx_hash,
        success: false,
        gas_used: 0,
        error: Some(error),
    }
}

/// Execute a transaction sent to [`staking_address`].
pub fn execute(
    state: &mut WorldState,
    validators: &mut ValidatorSet,
    tx: &SignedTransaction,
    ctx: &StakingContext,
) -> TransactionReceipt {
    let tx_hash = tx.hash();
    if !tx.is_valid() {
        return failed(tx_hash, "Invalid signature".into());
    }
    let mut sender = state.get_account(&tx.from);
    if tx.nonce != sender.nonce {
        return failed(
            tx_hash,
            format!(
                "Nonce mismatch: expected={}, got={}",
                sender.nonce, tx.nonce
            ),
        );
    }
    let fee = STAKING_GAS as u128 * tx.gas_price as u128;
    let Some(total) = tx.value.checked_add(fee) else {
        return failed(tx_hash, "Value overflows".into());
    };
    if sender.balance < total {
        return failed(tx_hash, "Insufficient balance".into());
    }
    let call = match StakingCall::decode(&tx.data) {
        Ok(call) => call,
        Err(err) => return failed(tx_hash, format!("Bad staking call: {err}")),
    };

    // Apply to a copy, so a failed call changes nothing.
    let mut next = validators.clone();
    if let Err(err) = apply(&mut next, &call, tx, ctx) {
        return failed(tx_hash, err);
    }
    *validators = next;
    sender.balance -= total;
    sender.nonce += 1;
    state.set_account(tx.from, sender);
    TransactionReceipt {
        tx_hash,
        success: true,
        gas_used: STAKING_GAS,
        error: None,
    }
}

fn operated_by(
    validators: &ValidatorSet,
    id: &ValidatorId,
    sender: &Address,
) -> Result<(), String> {
    let v = validators
        .get(id)
        .ok_or_else(|| "Validator not found".to_string())?;
    if &v.operator != sender {
        return Err("Only the validator's operator may do this".to_string());
    }
    Ok(())
}

fn apply(
    validators: &mut ValidatorSet,
    call: &StakingCall,
    tx: &SignedTransaction,
    ctx: &StakingContext,
) -> Result<(), String> {
    let no_value = || {
        if tx.value == 0 {
            Ok(())
        } else {
            Err("This call takes no value".to_string())
        }
    };
    match call {
        StakingCall::Register {
            consensus_key,
            vrf_key,
            cluster,
            proof_of_possession,
        } => {
            if cluster.0 >= ctx.max_clusters {
                return Err(format!("Cluster {} does not exist", cluster.0));
            }
            if tx.value < ValidatorInfo::MIN_STAKE {
                return Err(format!(
                    "Stake {} is below the minimum {}",
                    tx.value,
                    ValidatorInfo::MIN_STAKE
                ));
            }
            let message = pop_message(ctx.chain_id, &tx.from, vrf_key, *cluster);
            if !consensus_key.verify(&message, proof_of_possession) {
                return Err("Proof of possession is invalid".to_string());
            }
            validators.register(ValidatorInfo::new(
                *consensus_key,
                *vrf_key,
                tx.from,
                *cluster,
                tx.value,
                ctx.now_ms,
            ))?;
            Ok(())
        }
        StakingCall::AddStake { validator } => {
            operated_by(validators, validator, &tx.from)?;
            if tx.value == 0 {
                return Err("AddStake needs a value".to_string());
            }
            validators.add_stake(*validator, tx.value)
        }
        StakingCall::Unbond { validator } => {
            no_value()?;
            operated_by(validators, validator, &tx.from)?;
            validators.request_exit(*validator)
        }
        StakingCall::Unjail { validator } => {
            no_value()?;
            operated_by(validators, validator, &tx.from)?;
            validators.request_unjail(*validator, ctx.epoch)
        }
        StakingCall::SetEndpoint {
            validator,
            endpoint,
        } => {
            no_value()?;
            operated_by(validators, validator, &tx.from)?;
            check_endpoint(endpoint)?;
            validators.get_mut(validator)?.attest_endpoint = Some(endpoint.clone());
            Ok(())
        }
        StakingCall::Attest(report) => {
            no_value()?;
            validators
                .attestation
                .submit(report, ctx.chain_id, ctx.epoch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::account::Account;
    use crate::types::transaction::TransactionBuilder;
    use crate::types::validator::{SlashReason, ValidatorStatus};

    const CHAIN: &str = "nexora-test";

    fn ctx(epoch: u64) -> StakingContext<'static> {
        StakingContext {
            chain_id: CHAIN,
            epoch,
            now_ms: 1,
            max_clusters: 8,
        }
    }

    struct Setup {
        state: WorldState,
        validators: ValidatorSet,
        operator: PrivateKey,
        validator: PrivateKey,
        nonce: u64,
    }

    impl Setup {
        fn new() -> Self {
            let operator = PrivateKey::from_bytes(&[1; 32]);
            let mut state = WorldState::new();
            state.set_account(
                Address::from_public_key(&operator.public_key()),
                Account::new(Account::nxr_to_base(5_000)),
            );
            Setup {
                state,
                validators: ValidatorSet::new(),
                operator,
                validator: PrivateKey::from_bytes(&[2; 32]),
                nonce: 0,
            }
        }

        fn operator_addr(&self) -> Address {
            Address::from_public_key(&self.operator.public_key())
        }

        fn id(&self) -> ValidatorId {
            ValidatorId::of(&self.validator.public_key())
        }

        fn send(&mut self, call: &StakingCall, value: u128, epoch: u64) -> TransactionReceipt {
            let tx = TransactionBuilder::new(self.nonce, ClusterId::EUROPE)
                .chain_id(CHAIN)
                .to(staking_address())
                .value(value)
                .data(call.encode())
                .sign(&self.operator);
            let receipt = execute(&mut self.state, &mut self.validators, &tx, &ctx(epoch));
            if receipt.success {
                self.nonce += 1;
            }
            receipt
        }

        fn register(&mut self) -> TransactionReceipt {
            let call = StakingCall::register(
                CHAIN,
                &self.validator,
                self.operator_addr(),
                ClusterId::ASIA,
            );
            self.send(&call, ValidatorInfo::MIN_STAKE, 0)
        }
    }

    #[test]
    fn calls_round_trip_through_their_encoding() {
        let key = PrivateKey::from_bytes(&[2; 32]);
        let id = ValidatorId::of(&key.public_key());
        for call in [
            StakingCall::register(CHAIN, &key, Address([3; 20]), ClusterId::AMERICAS),
            StakingCall::AddStake { validator: id },
            StakingCall::Unbond { validator: id },
            StakingCall::Unjail { validator: id },
            StakingCall::SetEndpoint {
                validator: id,
                endpoint: "41.1.2.3:9944".into(),
            },
            StakingCall::Attest(AnchorReport::sign(
                &key,
                CHAIN,
                4,
                vec![crate::attestation::Observation {
                    validator: id,
                    median_rtt_us: 12_000,
                    samples: 10,
                    asn: 37_100,
                }],
            )),
        ] {
            assert_eq!(StakingCall::decode(&call.encode()).unwrap(), call);
        }
        assert!(StakingCall::decode(b"junk").is_err());
        let mut long = StakingCall::Unbond { validator: id }.encode();
        long.push(0);
        assert!(StakingCall::decode(&long).is_err());
    }

    #[test]
    fn operator_sets_the_attestation_endpoint() {
        let mut s = Setup::new();
        assert!(s.register().success);
        let id = s.id();
        let set = |endpoint: &str| StakingCall::SetEndpoint {
            validator: id,
            endpoint: endpoint.into(),
        };
        for bad in ["", "no-port", "host:0", "host:99999", ":9944", " h:1"] {
            assert!(!s.send(&set(bad), 0, 0).success, "{bad:?} accepted");
        }
        assert!(s.send(&set("v1.example.net:9944"), 0, 0).success);
        assert_eq!(
            s.validators.get(&id).unwrap().attest_endpoint.as_deref(),
            Some("v1.example.net:9944")
        );
        // Only the operator.
        let tx = TransactionBuilder::new(0, ClusterId::EUROPE)
            .chain_id(CHAIN)
            .to(staking_address())
            .data(set("x:1").encode())
            .sign(&s.validator);
        assert!(!execute(&mut s.state, &mut s.validators, &tx, &ctx(0)).success);
    }

    #[test]
    fn anyone_can_relay_an_anchors_report() {
        let mut s = Setup::new();
        let anchor = PrivateKey::from_bytes(&[40; 32]);
        s.validators
            .attestation
            .add_anchor(crate::attestation::AnchorInfo {
                public_key: anchor.public_key(),
                cluster_id: ClusterId::ASIA,
                name: "a".into(),
            })
            .unwrap();
        // Relayed by the operator's account, signed by the anchor.
        let report = AnchorReport::sign(&anchor, CHAIN, 2, vec![]);
        assert!(s.send(&StakingCall::Attest(report.clone()), 0, 2).success);
        assert_eq!(s.validators.attestation.report_count(), 1);
        assert!(!s.send(&StakingCall::Attest(report), 0, 2).success, "twice");
        let stale = AnchorReport::sign(&anchor, CHAIN, 1, vec![]);
        assert!(!s.send(&StakingCall::Attest(stale), 0, 2).success);
        let impostor = AnchorReport::sign(&s.operator, CHAIN, 2, vec![]);
        assert!(!s.send(&StakingCall::Attest(impostor), 0, 2).success);
    }

    #[test]
    fn register_locks_stake_and_creates_a_pending_validator() {
        let mut s = Setup::new();
        let before = s.state.balance_of(&s.operator_addr());
        let receipt = s.register();
        assert!(receipt.success, "{receipt:?}");
        let v = s.validators.get(&s.id()).unwrap();
        assert_eq!(v.status, ValidatorStatus::Pending);
        assert_eq!(v.operator, s.operator_addr());
        assert_eq!(v.cluster_id, ClusterId::ASIA);
        assert_eq!(v.vrf_public_key, s.validator.vrf_key().public_key());
        let fee = STAKING_GAS as u128;
        assert_eq!(
            s.state.balance_of(&s.operator_addr()),
            before - ValidatorInfo::MIN_STAKE - fee
        );
        assert_eq!(s.state.balance_of(&staking_address()), 0);

        assert!(!s.register().success, "already registered");
    }

    #[test]
    fn register_needs_the_consensus_keys_consent_and_minimum_stake() {
        let mut s = Setup::new();
        // Proof of possession made for a different operator.
        let stolen = StakingCall::register(CHAIN, &s.validator, Address([9; 20]), ClusterId::ASIA);
        let receipt = s.send(&stolen, ValidatorInfo::MIN_STAKE, 0);
        assert!(receipt.error.unwrap().contains("possession"));
        let call = StakingCall::register(CHAIN, &s.validator, s.operator_addr(), ClusterId::ASIA);
        assert!(s
            .send(&call, ValidatorInfo::MIN_STAKE - 1, 0)
            .error
            .unwrap()
            .contains("minimum"));
        assert!(s.validators.is_empty());
        assert_eq!(s.nonce, 0, "failed calls consume nothing");
    }

    #[test]
    fn only_the_operator_can_unbond_or_unjail() {
        let mut s = Setup::new();
        assert!(s.register().success);
        let id = s.id();
        s.validators.bond(id).unwrap();

        let mut thief = Setup::new();
        thief.operator = PrivateKey::from_bytes(&[8; 32]);
        thief.state = s.state.clone();
        thief.state.set_account(
            thief.operator_addr(),
            Account::new(Account::nxr_to_base(10)),
        );
        thief.validators = s.validators.clone();
        let receipt = thief.send(&StakingCall::Unbond { validator: id }, 0, 1);
        assert!(receipt.error.unwrap().contains("operator"));

        assert!(s
            .send(&StakingCall::Unbond { validator: id }, 5, 1)
            .error
            .unwrap()
            .contains("no value"));
        assert!(s.send(&StakingCall::Unbond { validator: id }, 0, 1).success);
        s.validators.apply_epoch_transition(2, 3);
        assert!(matches!(
            s.validators.get(&id).unwrap().status,
            ValidatorStatus::Unbonding { .. }
        ));
    }

    #[test]
    fn a_slashed_validator_tops_up_then_unjails() {
        let mut s = Setup::new();
        assert!(s.register().success);
        let id = s.id();
        s.validators.bond(id).unwrap();
        let burned = s.validators.slash(id, SlashReason::DoubleSign, 4).unwrap();

        assert!(
            !s.send(&StakingCall::Unjail { validator: id }, 0, 4).success,
            "below minimum"
        );
        assert!(
            s.send(&StakingCall::AddStake { validator: id }, burned, 4)
                .success
        );
        assert!(
            !s.send(&StakingCall::Unjail { validator: id }, 0, 3).success,
            "too early"
        );
        assert!(s.send(&StakingCall::Unjail { validator: id }, 0, 4).success);
        s.validators.apply_epoch_transition(5, 3);
        assert!(s.validators.get(&id).unwrap().is_eligible());
    }
}
