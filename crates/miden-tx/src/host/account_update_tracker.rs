use alloc::sync::Arc;

use miden_processor::mast::MastForest;
use miden_protocol::Felt;
use miden_protocol::account::{
    AccountCode,
    AccountCodePatch,
    AccountCodeUpgrade,
    AccountDelta,
    AccountId,
    AccountPatch,
    AssetDelta,
    PartialAccount,
};

use crate::TransactionKernelError;
use crate::host::storage_patch_tracker::StoragePatchTracker;
use crate::host::tx_event::AssetPatch;
use crate::host::vault_update_tracker::VaultUpdateTracker;

// ACCOUNT DELTA TRACKER
// ================================================================================================

/// Keeps track of changes made to the account during transaction execution.
///
/// Currently, this tracks:
/// - Changes to the account storage, slots and maps.
/// - Changes to the account vault.
/// - Changes to the account nonce.
/// - Changes to the account code.
#[derive(Debug, Clone)]
pub struct AccountUpdateTracker {
    account_id: AccountId,
    storage: StoragePatchTracker,
    vault: VaultUpdateTracker,
    code: AccountCodeState,
    initial_nonce: Felt,
    nonce_delta: Felt,
}

impl AccountUpdateTracker {
    /// Returns a new [`AccountUpdateTracker`] instantiated for the specified account.
    ///
    /// # Errors
    ///
    /// Returns an error if the [`StoragePatchTracker`] cannot be created for the account.
    pub fn new(account: &PartialAccount) -> Result<Self, TransactionKernelError> {
        let code = if account.is_new() {
            AccountCodeState::New(account.code().clone())
        } else {
            AccountCodeState::Unchanged(account.code().clone())
        };

        Ok(Self {
            account_id: account.id(),
            storage: StoragePatchTracker::new(account)?,
            vault: VaultUpdateTracker::default(),
            code,
            nonce_delta: Felt::ZERO,
            initial_nonce: account.nonce(),
        })
    }

    /// Returns true if the nonce delta is non-zero.
    pub fn was_nonce_incremented(&self) -> bool {
        self.nonce_delta != Felt::ZERO
    }

    /// Increments the nonce delta by one.
    pub fn increment_nonce(&mut self) {
        self.nonce_delta += Felt::ONE;
    }

    /// Records the code that results from the code upgrade the kernel is initializing, which takes
    /// the code of the procedures that the current code lacks from `procedure_forests` (see
    /// [`AccountCode::apply_upgrade`]).
    ///
    /// An upgrade that results in the current code is not recorded, matching the kernel, which
    /// treats it as a no-op.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the account is new.
    /// - the upgrade was already initialized.
    /// - the upgrade cannot be applied to the current code.
    pub fn record_code_upgrade(
        &mut self,
        code_upgrade: &AccountCodeUpgrade,
        procedure_forests: &[Arc<MastForest>],
    ) -> Result<(), TransactionKernelError> {
        match &self.code {
            AccountCodeState::Unchanged(code) => {
                let upgraded_code = code
                    .apply_upgrade(code_upgrade, procedure_forests)
                    .map_err(TransactionKernelError::AccountCodeUpgradeFailed)?;
                if upgraded_code.commitment() != code.commitment() {
                    self.code = AccountCodeState::Upgraded {
                        code: upgraded_code,
                        code_upgrade: code_upgrade.clone(),
                    };
                }
                Ok(())
            },
            AccountCodeState::New(_) => {
                Err(TransactionKernelError::AccountCodeUpgradeNotAllowedForNewAccount)
            },
            AccountCodeState::Upgraded { .. } => {
                Err(TransactionKernelError::other("account code upgrade was already initialized"))
            },
        }
    }

    /// Returns the code of the account, which reflects the code upgrade if one was recorded.
    pub(crate) fn code(&self) -> &AccountCode {
        match &self.code {
            AccountCodeState::Unchanged(code)
            | AccountCodeState::New(code)
            | AccountCodeState::Upgraded { code, .. } => code,
        }
    }

    /// Returns the code upgrade of the transaction, or `None` if the transaction does not upgrade
    /// the code.
    pub(crate) fn code_upgrade(&self) -> Option<&AccountCodeUpgrade> {
        match &self.code {
            AccountCodeState::Upgraded { code_upgrade, .. } => Some(code_upgrade),
            AccountCodeState::Unchanged(_) | AccountCodeState::New(_) => None,
        }
    }

    /// Updates the vault patch.
    pub fn update_asset_patch(&mut self, patch: AssetPatch) -> Result<(), TransactionKernelError> {
        self.vault.update_patch(patch)
    }

    /// Records an asset delta reported by the kernel.
    pub fn add_asset_delta(&mut self, delta: AssetDelta) {
        self.vault.add_delta(delta);
    }

    /// Clears the accumulating vault delta so the next pass of the kernel's delta computation
    /// rebuilds it from scratch.
    pub fn reset_vault_delta(&mut self) {
        self.vault.reset_delta();
    }

    /// Returns a mutable reference to the current storage patch tracker.
    pub fn storage(&mut self) -> &mut StoragePatchTracker {
        &mut self.storage
    }

    /// Returns the number of double words in the account patch commitment body.
    ///
    /// This excludes the fixed metadata header block. The transaction kernel asks the host for
    /// this value before initializing Eidos, then proves it by counting the blocks it actually
    /// commits.
    pub fn patch_commitment_body_block_count(&self) -> usize {
        let vault_patch = self.vault.clone().into_patch();
        let storage_patch = self.storage.clone().into_patch();

        AccountPatch::commitment_body_block_count(
            vault_patch.num_assets(),
            &storage_patch,
            !matches!(self.code, AccountCodeState::Unchanged(_)),
        )
    }

    /// Returns the number of double words in the account delta commitment body.
    ///
    /// This excludes the fixed metadata header block. The vault-delta section is derived from the
    /// tracked initial/final asset values instead of the accumulated delta events, because those
    /// events are emitted by the same kernel pass which consumes this advised count.
    pub fn delta_commitment_body_block_count(&self) -> usize {
        let storage_patch = self.storage.clone().into_patch();
        AccountDelta::commitment_body_block_count(
            self.vault.num_changed_assets(),
            &storage_patch,
            !matches!(self.code, AccountCodeState::Unchanged(_)),
        )
    }

    /// Consumes `self` and returns the resulting [AccountDelta].
    ///
    /// Normalizes the delta by removing entries for storage slots where the initial and new
    /// value are equal.
    pub fn into_delta(self) -> AccountDelta {
        let account_id = self.account_id;
        let nonce_delta = self.nonce_delta;

        let storage_patch = self.storage.into_patch();
        let vault_delta = self.vault.into_delta();

        AccountDelta::new(
            account_id,
            storage_patch,
            vault_delta,
            AccountCodePatch::new(self.code.into_option_code()),
            nonce_delta,
        )
        .expect("account delta created in delta tracker should be valid")
    }

    /// Consumes `self` and returns the resulting [`AccountPatch`].
    ///
    /// Normalizes the patch by removing entries for storage slots where the initial and new
    /// value are equal.
    pub fn into_patch(self) -> AccountPatch {
        let storage_patch = self.storage.into_patch();
        let vault_patch = self.vault.into_patch();

        let new_nonce = if self.nonce_delta == Felt::ZERO {
            None
        } else {
            debug_assert!(
                self.initial_nonce.as_canonical_u64() < (Felt::ORDER - 1),
                "tx kernel should abort if nonce would overflow"
            );
            Some(self.initial_nonce + self.nonce_delta)
        };

        AccountPatch::new(
            self.account_id,
            storage_patch,
            vault_patch,
            AccountCodePatch::new(self.code.into_option_code()),
            new_nonce,
        )
        .expect("account patch created in delta tracker should be valid")
    }
}

/// The account code that the resulting [`AccountCodePatch`] carries.
///
/// New accounts and code upgrades both put their code into the patch, but they are kept separate
/// because only an existing account can upgrade its code.
#[derive(Debug, Clone)]
enum AccountCodeState {
    /// The code of an existing account, which the transaction does not change.
    Unchanged(AccountCode),
    /// The code of a new account, which the transaction creates.
    New(AccountCode),
    /// The upgraded code of an existing account, which the transaction applies, and the code
    /// upgrade that results in it.
    Upgraded {
        code: AccountCode,
        code_upgrade: AccountCodeUpgrade,
    },
}

impl AccountCodeState {
    /// Consumes `self` and returns the code for the [`AccountCodePatch`], if any.
    fn into_option_code(self) -> Option<AccountCode> {
        match self {
            AccountCodeState::Unchanged(_) => None,
            AccountCodeState::New(code) | AccountCodeState::Upgraded { code, .. } => Some(code),
        }
    }
}
