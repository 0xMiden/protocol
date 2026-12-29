//! The faucet's note allowlist, transaction-script allowlist, and fee configuration.

use alloc::collections::BTreeSet;

use miden_protocol::account::AccountId;
use miden_protocol::note::NoteScriptRoot;
use miden_standards::account::auth::AuthNetworkAccount;
use miden_standards::account::fees::{BasicConstantFeePolicy, FeePolicyManager};
use miden_standards::note::config::{
    BlocklistConfigNote,
    ConstantFeePolicyConfigNote,
    FaucetMetadataConfigNote,
    NetworkAccountConfigNote,
    PauseConfigNote,
    RbacConfigNote,
};
use miden_standards::note::{BurnNote, FeeSponsorshipNote, MintNote, UpgradeNote};
use miden_standards::tx_script::ExpirationTransactionScript;

use super::{XReserveStablecoinBuilder, XReserveStablecoinBuilderError};
use crate::note::xreserve_admin::{XReserveMinBurnAmountNote, XReserveSetAttesterNote};

impl XReserveStablecoinBuilder {
    /// Returns the note scripts allowed on a new faucet.
    ///
    /// `ADMIN` can change the script and fee-policy allowlists with `NetworkAccountConfigNote`,
    /// or upgrade the faucet code with `UpgradeNote`.
    /// Allowing `FaucetMetadataConfigNote` does not make all metadata mutable: its setters still
    /// check the account's mutability settings.
    pub fn allowed_note_scripts() -> BTreeSet<NoteScriptRoot> {
        BTreeSet::from([
            // Supply notes.
            MintNote::script_root(),
            BurnNote::script_root(),
            // Faucet administration notes.
            XReserveSetAttesterNote::script_root(),
            XReserveMinBurnAmountNote::script_root(),
            FaucetMetadataConfigNote::script_root(),
            // Standard administration notes.
            PauseConfigNote::script_root(),
            BlocklistConfigNote::script_root(),
            RbacConfigNote::script_root(),
            UpgradeNote::script_root(),
            NetworkAccountConfigNote::script_root(),
            // Fee administration and sponsorship notes.
            ConstantFeePolicyConfigNote::script_root(),
            FeeSponsorshipNote::script_root(),
        ])
    }

    /// Builds network-account authorization charging fees from `fee_policy`, denominated in the
    /// asset issued by `fee_faucet_id`.
    /// A new faucet allows only `ExpirationTransactionScript` as its transaction script.
    pub fn auth_component(
        fee_faucet_id: AccountId,
        fee_policy: BasicConstantFeePolicy,
    ) -> Result<AuthNetworkAccount, XReserveStablecoinBuilderError> {
        let fee_policy_manager = FeePolicyManager::builder()
            .fee_faucet_id(fee_faucet_id)
            .active_fee_policy(fee_policy.into())
            .build();
        Ok(AuthNetworkAccount::custom(Self::allowed_note_scripts(), fee_policy_manager)?
            .with_allowed_tx_scripts(BTreeSet::from([ExpirationTransactionScript::script_root()])))
    }
}
