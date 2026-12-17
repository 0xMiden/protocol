use alloc::vec::Vec;

use crate::account::AccountCode;
use crate::utils::serde::{Deserializable, DeserializationError, Serializable};
use crate::utils::{bytes_to_word_padded_elements, word_padded_elements_to_bytes};
use crate::{ACCOUNT_CODE_UPGRADE_ADVICE_DOMAIN, Felt, Hasher, Word};

// ACCOUNT CODE UPGRADE
// ================================================================================================

/// An upgrade of the [`AccountCode`] of an existing account.
///
/// # Warning
///
/// The new code must use the storage layout that the transaction results in, i.e. the current
/// layout plus the slots that an [`AccountStorageUpgrade`](crate::account::AccountStorageUpgrade)
/// creates. Otherwise, the account can become unusable. The kernel does not enforce this, so the
/// account authority must make sure that the layout matches.
///
/// The kernel only learns the commitment of the new code, so the host must obtain the new code when
/// the kernel initializes the upgrade. It looks for the code, encoded by
/// [`AccountCodeUpgrade::to_elements`], in the advice map under
/// [`AccountCodeUpgrade::advice_map_key`]. Local transactions provide it e.g. via
/// [`TransactionArgs::with_account_code_upgrade`](crate::transaction::TransactionArgs::with_account_code_upgrade),
/// while a note script can insert it during execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCodeUpgrade {
    code: AccountCode,
}

impl AccountCodeUpgrade {
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`AccountCodeUpgrade`] that upgrades the account to `code`.
    pub fn new(code: AccountCode) -> Self {
        Self { code }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the advice map key under which the upgrade to the code with `new_code_commitment` is
    /// provided.
    ///
    /// The code commitment itself maps to the procedure roots of the code, so the upgrade is keyed
    /// by a domain-separated hash of the commitment instead.
    pub fn advice_map_key(new_code_commitment: Word) -> Word {
        Hasher::hash_elements_in_domain(
            new_code_commitment.as_elements(),
            ACCOUNT_CODE_UPGRADE_ADVICE_DOMAIN,
        )
    }

    /// Returns a reference to the new account code.
    pub fn code(&self) -> &AccountCode {
        &self.code
    }

    /// Returns the commitment of the new account code.
    pub fn commitment(&self) -> Word {
        self.code.commitment()
    }

    /// Consumes self and returns the new account code.
    pub fn into_code(self) -> AccountCode {
        self.code
    }

    /// Returns the encoding of the new code as field elements, padded to a whole number of words.
    pub fn to_elements(&self) -> Vec<Felt> {
        bytes_to_word_padded_elements(&self.code.to_bytes())
    }

    /// Returns the advice map entry that provides this upgrade to a transaction.
    pub fn to_advice_map_entry(&self) -> (Word, Vec<Felt>) {
        (Self::advice_map_key(self.commitment()), self.to_elements())
    }

    /// Decodes an [`AccountCodeUpgrade`] from the elements produced by
    /// [`AccountCodeUpgrade::to_elements`].
    ///
    /// # Errors
    ///
    /// Returns an error if `elements` do not encode valid account code.
    pub fn try_from_elements(elements: &[Felt]) -> Result<Self, DeserializationError> {
        let bytes = word_padded_elements_to_bytes(elements).ok_or_else(|| {
            DeserializationError::InvalidValue("encoded account code is not padded".into())
        })?;

        AccountCode::read_from_bytes(&bytes).map(Self::new)
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::AccountCodeUpgrade;
    use crate::WORD_SIZE;
    use crate::account::AccountCode;

    #[test]
    fn advice_map_entry_roundtrips() -> anyhow::Result<()> {
        let upgrade = AccountCodeUpgrade::new(AccountCode::mock());

        let (key, elements) = upgrade.to_advice_map_entry();

        assert_eq!(key, AccountCodeUpgrade::advice_map_key(upgrade.commitment()));
        assert_eq!(elements.len() % WORD_SIZE, 0);
        assert_eq!(AccountCodeUpgrade::try_from_elements(&elements)?, upgrade);

        Ok(())
    }
}
