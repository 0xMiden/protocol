use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::account::{StorageSlotId, StorageSlotName};
use crate::{ACCOUNT_STORAGE_SLOT_NAME_ADVICE_DOMAIN, Felt, Hasher, Word};

// ACCOUNT STORAGE UPGRADE
// ================================================================================================

/// An upgrade of the storage of an existing account.
///
/// The kernel identifies a slot that an upgrade creates only by its [`StorageSlotId`], from which
/// the slot's name cannot be recovered. The host needs the names to build the account patch, so it
/// looks up the name of each created slot in the advice map under
/// [`AccountStorageUpgrade::slot_name_advice_map_key`]. Local transactions provide the names e.g.
/// via [`TransactionArgs::with_account_storage_upgrade`](crate::transaction::TransactionArgs::with_account_storage_upgrade),
/// while a note script can insert them during execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountStorageUpgrade {
    created_slots: BTreeSet<StorageSlotName>,
}

impl AccountStorageUpgrade {
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`AccountStorageUpgrade`] that creates the slots with the provided names.
    pub fn new(created_slots: impl IntoIterator<Item = StorageSlotName>) -> Self {
        Self {
            created_slots: created_slots.into_iter().collect(),
        }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the names of the slots that the upgrade creates.
    pub fn created_slots(&self) -> &BTreeSet<StorageSlotName> {
        &self.created_slots
    }

    /// Returns the advice map key under which the name of the created slot with `slot_id` is
    /// provided.
    pub fn slot_name_advice_map_key(slot_id: StorageSlotId) -> Word {
        Hasher::hash_elements_in_domain(
            &[slot_id.suffix(), slot_id.prefix()],
            ACCOUNT_STORAGE_SLOT_NAME_ADVICE_DOMAIN,
        )
    }

    /// Returns the advice map entries that provide the names of the created slots to a
    /// transaction, one entry per slot.
    pub fn to_advice_map_entries(&self) -> impl Iterator<Item = (Word, Vec<Felt>)> + '_ {
        self.created_slots.iter().map(|slot_name| {
            (Self::slot_name_advice_map_key(slot_name.id()), slot_name.to_elements())
        })
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::AccountStorageUpgrade;
    use crate::WORD_SIZE;
    use crate::account::StorageSlotName;

    #[test]
    fn advice_map_entries_roundtrip() -> anyhow::Result<()> {
        let slot_name = StorageSlotName::new("miden::test::created_slot")?;
        let upgrade = AccountStorageUpgrade::new([slot_name.clone()]);

        let entries: Vec<_> = upgrade.to_advice_map_entries().collect();

        assert_eq!(entries.len(), 1);
        let (key, elements) = &entries[0];
        assert_eq!(*key, AccountStorageUpgrade::slot_name_advice_map_key(slot_name.id()));
        assert_eq!(elements.len() % WORD_SIZE, 0);
        assert_eq!(StorageSlotName::try_from_elements(elements)?, slot_name);

        Ok(())
    }
}
