//! Double-sign protection for a validator key.
//!
//! Signing two different blocks at the same height, round and step is
//! slashable (`Evidence::DoubleVote`, `Evidence::DoubleProposal`). The
//! consensus machine never does that within one process, but a validator
//! can still do it by restarting mid-round, or by being run twice: a
//! migration where the old machine is not quite stopped, a failover script,
//! a copied key. The guard is the machine's sign gate (`SignGate`): it is
//! asked before anything is signed, and a refused step is sat out, never
//! signed or counted:
//!
//! - **Last signed step, on disk.** Every vote and proposal must be for a
//!   later `(height, round, step)` than the last one signed, or the same
//!   step for the same block. The new step is written to `sign_state.json`
//!   (atomically, synced to disk) *before* the message is even signed, so
//!   a crash can never forget a signature that went out. Move this file
//!   together with the key when migrating a validator.
//! - **Watch before signing.** A node that has no sign state (a new
//!   machine, a wiped data directory, a snapshot restore) first watches
//!   `check_blocks` finalized blocks. Each block whose commit carries our
//!   key restarts the wait: another instance signed it. Skipped at genesis
//!   (nobody can have signed yet) and when we hold over a third of the
//!   power (nothing finalizes without us, so there is nothing to watch).
//! - **Another instance at work.** A vote signed with our key for a step
//!   we have not reached (or a different block at the step we are at) can
//!   only come from another instance of this validator. Signing stops
//!   until the node is restarted.
//!
//! What this cannot catch: two instances started at the same moment from
//! the same sign state, on a network split so neither hears the other. Run
//! one instance.

use crate::consensus::VoteType;
use crate::crypto::Hash;
use crate::types::block::CommitInfo;
use crate::types::validator::ValidatorId;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Blocks to watch before a validator without sign state signs.
pub const DEFAULT_CHECK_BLOCKS: u64 = 3;

/// Consensus steps in the order a round goes through them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

impl From<VoteType> for Step {
    fn from(kind: VoteType) -> Self {
        match kind {
            VoteType::Prevote => Step::Prevote,
            VoteType::Precommit => Step::Precommit,
        }
    }
}

/// The last thing this validator signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignState {
    pub height: u64,
    pub round: u32,
    pub step: Step,
    #[serde(with = "hex_hash")]
    pub block_hash: Hash,
}

/// The block hash as hex, so the file reads like the rest of our output.
mod hex_hash {
    use crate::crypto::Hash;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(hash: &Hash, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hash.to_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hash, D::Error> {
        let text = String::deserialize(d)?;
        Hash::from_hex(&text).map_err(serde::de::Error::custom)
    }
}

impl SignState {
    fn position(&self) -> (u64, u32, Step) {
        (self.height, self.round, self.step)
    }
}

pub struct SignGuard {
    me: ValidatorId,
    /// Where the sign state lives; `None` keeps it in memory (tests).
    path: Option<PathBuf>,
    last: Option<SignState>,
    check_blocks: u64,
    /// Clean finalized blocks still to watch before signing.
    watch_left: u64,
    /// Why signing stopped for good, if it did.
    halted: Option<String>,
}

impl SignGuard {
    /// A guard that keeps its state in memory only and signs at once.
    pub fn in_memory(me: ValidatorId) -> Self {
        SignGuard {
            me,
            path: None,
            last: None,
            check_blocks: 0,
            watch_left: 0,
            halted: None,
        }
    }

    /// Load the sign state at `path`. Without one, the guard watches
    /// `check_blocks` finalized blocks before it lets anything be signed.
    pub fn open(path: &Path, me: ValidatorId, check_blocks: u64) -> Result<Self, String> {
        let last = match std::fs::read_to_string(path) {
            Ok(text) => Some(
                serde_json::from_str::<SignState>(&text)
                    .map_err(|e| format!("{}: not a sign state: {e}", path.display()))?,
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(format!("{}: {err}", path.display())),
        };
        let watch_left = if last.is_some() { 0 } else { check_blocks };
        Ok(SignGuard {
            me,
            path: Some(path.to_path_buf()),
            last,
            check_blocks,
            watch_left,
            halted: None,
        })
    }

    pub fn last(&self) -> Option<SignState> {
        self.last
    }

    /// Whether signing is held back (watching, or halted).
    pub fn paused(&self) -> bool {
        self.halted.is_some() || self.watch_left > 0
    }

    /// Still waiting for blocks before the first signature (not halted).
    pub fn watching(&self) -> bool {
        self.halted.is_none() && self.watch_left > 0
    }

    /// Sign without watching first: the chain is at genesis (nobody can
    /// have signed with our key yet), or nothing finalizes without us.
    pub fn skip_watch(&mut self) {
        self.watch_left = 0;
    }

    /// May we sign `block_hash` at this step? On yes, the step is already
    /// recorded (on disk, if the guard has a file).
    pub fn approve(
        &mut self,
        height: u64,
        round: u32,
        step: Step,
        block_hash: Hash,
    ) -> Result<(), String> {
        if let Some(reason) = &self.halted {
            return Err(reason.clone());
        }
        if self.watch_left > 0 {
            return Err(format!(
                "watching {} more block(s) for another instance of this validator",
                self.watch_left
            ));
        }
        let next = SignState {
            height,
            round,
            step,
            block_hash,
        };
        if let Some(last) = self.last {
            if next.position() < last.position() {
                return Err(format!(
                    "already signed at height {} round {} {:?}; refusing to go back to height {height} round {round} {step:?}",
                    last.height, last.round, last.step
                ));
            }
            if next.position() == last.position() {
                return if block_hash == last.block_hash {
                    Ok(())
                } else {
                    Err(format!(
                        "already signed {} at height {height} round {round} {step:?}; refusing {}",
                        last.block_hash, block_hash
                    ))
                };
            }
        }
        self.persist(&next)?;
        self.last = Some(next);
        Ok(())
    }

    fn persist(&self, state: &SignState) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| format!("cannot record sign state in {}: {e}", path.display()))
    }

    /// A signature by our key that came from the network. Returns the
    /// reason if it proves another instance is signing.
    pub fn observe(
        &mut self,
        height: u64,
        round: u32,
        step: Step,
        block_hash: Hash,
    ) -> Option<String> {
        let ours = self.last.is_some_and(|last| {
            let seen = (height, round, step);
            seen < last.position() || (seen == last.position() && block_hash == last.block_hash)
        });
        if ours {
            return None;
        }
        let reason = format!(
            "another instance of this validator signed at height {height} round {round} {step:?}"
        );
        if self.watch_left > 0 {
            // Still watching: just wait longer.
            self.watch_left = self.check_blocks;
        } else if self.halted.is_none() {
            self.halted = Some(format!("{reason}; signing stopped until restart"));
        }
        Some(reason)
    }

    /// A block was finalized with `commit`. While watching, a commit with
    /// our signature restarts the wait; a clean one counts down.
    pub fn finalized(&mut self, commit: &CommitInfo) -> Option<String> {
        let signed_by_us = commit.signatures.iter().any(|s| s.validator == self.me);
        self.finalized_block(commit.height, commit.round, commit.block_hash, signed_by_us)
    }

    /// `finalized` from the parts of the commit it needs (what a remote
    /// signer is told).
    pub fn finalized_block(
        &mut self,
        height: u64,
        round: u32,
        block_hash: Hash,
        signed_by_us: bool,
    ) -> Option<String> {
        if signed_by_us {
            return self.observe(height, round, Step::Precommit, block_hash);
        }
        self.watch_left = self.watch_left.saturating_sub(1);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Address, PrivateKey, Signature};
    use crate::types::block::CommitSignature;

    fn me() -> ValidatorId {
        ValidatorId::from_address(Address::from_public_key(
            &PrivateKey::from_bytes(&[5; 32]).public_key(),
        ))
    }

    fn h(byte: u8) -> Hash {
        Hash([byte; 32])
    }

    fn commit(height: u64, signers: &[ValidatorId]) -> CommitInfo {
        CommitInfo {
            height,
            round: 0,
            block_hash: h(height as u8),
            signatures: signers
                .iter()
                .map(|v| CommitSignature {
                    validator: *v,
                    signature: Signature::from_bytes(&[0; 64]),
                    timestamp: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn steps_only_move_forward_and_never_change_their_block() {
        let mut guard = SignGuard::in_memory(me());
        assert!(guard.approve(5, 0, Step::Propose, h(1)).is_ok());
        assert!(guard.approve(5, 0, Step::Prevote, h(1)).is_ok());
        // The same signature again is fine (a resend after restart).
        assert!(guard.approve(5, 0, Step::Prevote, h(1)).is_ok());
        // A different block at the same step is a double vote.
        assert!(guard.approve(5, 0, Step::Prevote, h(2)).is_err());
        // Going back is refused.
        assert!(guard.approve(5, 0, Step::Propose, h(1)).is_err());
        assert!(guard.approve(4, 9, Step::Precommit, h(1)).is_err());
        // A later round may vote for anything.
        assert!(guard.approve(5, 1, Step::Prevote, h(2)).is_ok());
        assert!(guard.approve(6, 0, Step::Precommit, h(3)).is_ok());
    }

    #[test]
    fn the_last_step_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sign_state.json");
        let mut guard = SignGuard::open(&path, me(), 3).unwrap();
        // No state yet: watch first, unless at genesis.
        assert!(guard.paused());
        guard.skip_watch();
        guard.approve(9, 2, Step::Precommit, h(7)).unwrap();
        drop(guard);

        let mut again = SignGuard::open(&path, me(), 3).unwrap();
        assert!(!again.paused(), "a known sign state needs no watching");
        assert_eq!(again.last().unwrap().height, 9);
        assert!(again.approve(9, 2, Step::Precommit, h(8)).is_err());
        assert!(again.approve(9, 2, Step::Prevote, h(7)).is_err());
        assert!(again.approve(9, 2, Step::Precommit, h(7)).is_ok());
        assert!(again.approve(10, 0, Step::Propose, h(1)).is_ok());

        std::fs::write(&path, "garbage").unwrap();
        assert!(SignGuard::open(&path, me(), 3).is_err());
    }

    #[test]
    fn a_fresh_guard_waits_for_blocks_without_our_key() {
        let other = ValidatorId::from_address(Address::from_public_key(
            &PrivateKey::from_bytes(&[6; 32]).public_key(),
        ));
        let dir = tempfile::tempdir().unwrap();
        let mut guard = SignGuard::open(&dir.path().join("s.json"), me(), 2).unwrap();
        assert!(guard.approve(10, 0, Step::Prevote, h(1)).is_err());
        guard.finalized(&commit(10, &[other]));
        // Another instance signs block 11: the wait starts over.
        assert!(guard.finalized(&commit(11, &[other, me()])).is_some());
        guard.finalized(&commit(12, &[other]));
        assert!(guard.paused());
        guard.finalized(&commit(13, &[other]));
        assert!(!guard.paused());
        assert!(guard.approve(14, 0, Step::Prevote, h(1)).is_ok());
    }

    #[test]
    fn a_vote_we_did_not_sign_stops_signing() {
        let mut guard = SignGuard::in_memory(me());
        guard.approve(20, 1, Step::Prevote, h(1)).unwrap();
        // Echoes of our own signatures are fine.
        assert!(guard.observe(20, 1, Step::Prevote, h(1)).is_none());
        assert!(guard.observe(20, 0, Step::Precommit, h(9)).is_none());
        // A step ahead of us, or another block at ours, is someone else.
        assert!(guard.observe(20, 1, Step::Precommit, h(1)).is_some());
        assert!(guard.paused());
        assert!(guard.approve(21, 0, Step::Prevote, h(2)).is_err());

        let mut other = SignGuard::in_memory(me());
        other.approve(20, 1, Step::Prevote, h(1)).unwrap();
        assert!(other.observe(20, 1, Step::Prevote, h(2)).is_some());
        assert!(other.paused());
    }
}
