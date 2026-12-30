use alloc::vec::Vec;

use crate::account::{AccountCodeUpgrade, AccountStorageUpgrade};
use crate::{Felt, Word};

// ACCOUNT UPGRADE
// ================================================================================================

/// An upgrade of the code and storage of an existing account.
///
/// The commitments of the [code upgrade](AccountCodeUpgrade::commitment) and the
/// [storage upgrade](AccountStorageUpgrade::commitment) are the inputs of
/// `native_account::upgrade`. An empty code or storage upgrade leaves that part of the account
/// unchanged.
///
/// # Warning
///
/// The upgraded code must use the storage layout that the transaction results in, i.e. the current
/// layout plus the slots that the storage upgrade creates. Otherwise, the account can become
/// unusable. The kernel does not enforce this, so the account authority must make sure that the
/// layout matches.
///
/// The kernel only learns the commitments, so the kernel and the host load the upgrade from the
/// advice map (see [`AccountUpgrade::to_advice_map_entries`]). Local transactions provide it e.g.
/// via [`TransactionArgs::with_account_upgrade`](crate::transaction::TransactionArgs::with_account_upgrade),
/// while a note script can insert it during execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountUpgrade {
    code: AccountCodeUpgrade,
    storage: AccountStorageUpgrade,
}

impl AccountUpgrade {
    /// Returns a new [`AccountUpgrade`] that consists of the provided code and storage upgrade.
    pub fn new(code: AccountCodeUpgrade, storage: AccountStorageUpgrade) -> Self {
        Self { code, storage }
    }

    /// Returns the upgrade of the account's code.
    pub fn code(&self) -> &AccountCodeUpgrade {
        &self.code
    }

    /// Returns the upgrade of the account's storage.
    pub fn storage(&self) -> &AccountStorageUpgrade {
        &self.storage
    }

    /// Returns `true` if the upgrade changes neither the code nor the storage.
    pub fn is_empty(&self) -> bool {
        self.code.is_empty() && self.storage.is_empty()
    }

    /// Returns the advice map entries that provide the code and storage upgrade to a transaction.
    pub fn to_advice_map_entries(&self) -> Vec<(Word, Vec<Felt>)> {
        let mut entries = self.code.to_advice_map_entries();
        entries.extend(self.storage.to_advice_map_entries());
        entries
    }
}
