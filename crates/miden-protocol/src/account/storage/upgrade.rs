use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::account::{
    AccountStorage,
    StorageSlot,
    StorageSlotContent,
    StorageSlotHeader,
    StorageSlotId,
    StorageSlotName,
};
use crate::errors::AccountStorageUpgradeError;
use crate::{
    ACCOUNT_STORAGE_SLOT_NAME_ADVICE_DOMAIN,
    ACCOUNT_STORAGE_UPGRADE_COMMITMENT_DOMAIN,
    Felt,
    Hasher,
    Word,
};

// ACCOUNT STORAGE UPGRADE
// ================================================================================================

/// An upgrade of the [`AccountStorage`] of an existing account, which creates storage slots.
///
/// See [`AccountUpgrade`](crate::account::AccountUpgrade) for how a transaction applies it.
///
/// The kernel identifies a created slot only by its [`StorageSlotId`], from which the slot's name
/// cannot be recovered. The host needs the names to build the account patch, so the
/// [advice map entries](Self::to_advice_map_entries) also provide the name of each created slot
/// under its [`AccountStorageUpgrade::slot_name_advice_map_key`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountStorageUpgrade {
    /// The created slots, which the slot name sorts by slot ID.
    created_slots: BTreeMap<StorageSlotName, StorageSlotContent>,
}

impl AccountStorageUpgrade {
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`AccountStorageUpgrade`] that creates the provided slots.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - more than [`AccountStorage::MAX_NUM_STORAGE_SLOTS`] slots are created.
    /// - multiple slots have the same name.
    pub fn new(
        created_slots: impl IntoIterator<Item = StorageSlot>,
    ) -> Result<Self, AccountStorageUpgradeError> {
        let mut slots = BTreeMap::new();
        for slot in created_slots {
            let (name, content) = slot.into_parts();
            if slots.contains_key(&name) {
                return Err(AccountStorageUpgradeError::DuplicateCreatedSlot(name));
            }
            slots.insert(name, content);
        }

        if slots.len() > AccountStorage::MAX_NUM_STORAGE_SLOTS {
            return Err(AccountStorageUpgradeError::TooManyCreatedSlots(slots.len()));
        }

        Ok(Self { created_slots: slots })
    }

    /// Returns the [`AccountStorageUpgrade`] that creates the slots of `new_storage` that
    /// `old_storage` does not contain.
    ///
    /// An upgrade cannot change the content of an existing slot, so the upgraded storage keeps the
    /// content of `old_storage` for the slots that both storages contain, even if the content in
    /// `new_storage` differs.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `new_storage` does not contain a slot of `old_storage`, since removing slots is not
    ///   supported.
    /// - a slot has a different type in `new_storage` than in `old_storage`.
    pub fn compute_diff(
        old_storage: &AccountStorage,
        new_storage: &AccountStorage,
    ) -> Result<Self, AccountStorageUpgradeError> {
        for old_slot in old_storage.slots() {
            let new_slot = new_storage.get(old_slot.name()).ok_or_else(|| {
                AccountStorageUpgradeError::SlotRemovalUnsupported(old_slot.name().clone())
            })?;

            if new_slot.slot_type() != old_slot.slot_type() {
                return Err(AccountStorageUpgradeError::SlotTypeChanged {
                    slot_name: old_slot.name().clone(),
                    old_type: old_slot.slot_type(),
                    new_type: new_slot.slot_type(),
                });
            }
        }

        Self::new(
            new_storage
                .slots()
                .iter()
                .filter(|new_slot| old_storage.get(new_slot.name()).is_none())
                .cloned(),
        )
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the slots that the upgrade creates, sorted by slot ID.
    pub fn created_slots(&self) -> &BTreeMap<StorageSlotName, StorageSlotContent> {
        &self.created_slots
    }

    /// Returns `true` if the upgrade does not change the storage.
    pub fn is_empty(&self) -> bool {
        self.created_slots.is_empty()
    }

    /// Returns the commitment to the upgrade, which `native_account::upgrade` takes as its
    /// `STORAGE_UPGRADE_COMMITMENT`.
    ///
    /// The commitment to an empty upgrade is the empty word. Otherwise, it is the hash in the
    /// [`ACCOUNT_STORAGE_UPGRADE_COMMITMENT_DOMAIN`] of the sequential hash of the created slots
    /// and the sequential hash of the removed slots. Removing slots is not supported, so the latter
    /// is always the hash of the empty sequence.
    pub fn commitment(&self) -> Word {
        if self.is_empty() {
            return Word::empty();
        }

        Hasher::hash_elements_in_domain(
            &Self::commitment_preimage(&self.created_slots_elements()),
            ACCOUNT_STORAGE_UPGRADE_COMMITMENT_DOMAIN,
        )
    }

    /// Returns the advice map key under which the name of the created slot with `slot_id` is
    /// provided.
    pub fn slot_name_advice_map_key(slot_id: StorageSlotId) -> Word {
        Hasher::hash_elements_in_domain(
            &[slot_id.suffix(), slot_id.prefix()],
            ACCOUNT_STORAGE_SLOT_NAME_ADVICE_DOMAIN,
        )
    }

    /// Returns the advice map entries that provide this upgrade to a transaction, which are none if
    /// the upgrade is empty.
    ///
    /// The entries are the preimage of the [commitment](Self::commitment), the created slots, the
    /// name of each created slot and the entries of each created map slot.
    pub fn to_advice_map_entries(&self) -> Vec<(Word, Vec<Felt>)> {
        if self.is_empty() {
            return Vec::new();
        }

        let created_slots = self.created_slots_elements();
        let mut advice_entries = vec![
            (self.commitment(), Self::commitment_preimage(&created_slots)),
            (Hasher::hash_elements(&created_slots), created_slots),
        ];

        for (name, content) in &self.created_slots {
            advice_entries.push((Self::slot_name_advice_map_key(name.id()), name.to_elements()));

            if let StorageSlotContent::Map(map) = content {
                let map_entries = map
                    .entries()
                    .flat_map(|(key, value)| {
                        value.as_elements().iter().chain(key.as_elements()).copied()
                    })
                    .collect();
                advice_entries.push((map.root(), map_entries));
            }
        }

        advice_entries
    }

    // HELPERS
    // --------------------------------------------------------------------------------------------

    /// Returns the elements of the created slots in the layout of the kernel's storage slots.
    fn created_slots_elements(&self) -> Vec<Felt> {
        self.created_slots
            .iter()
            .flat_map(|(name, content)| {
                StorageSlotHeader::new(name.clone(), content.slot_type(), content.value())
                    .to_double_word()
            })
            .collect()
    }

    /// Returns the commitments to the created and the removed slots.
    fn commitment_preimage(created_slots: &[Felt]) -> Vec<Felt> {
        let created_slots_commitment = Hasher::hash_elements(created_slots);
        let removed_slots_commitment = Hasher::hash_elements::<Felt>(&[]);

        Word::words_as_elements(&[created_slots_commitment, removed_slots_commitment]).to_vec()
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    use assert_matches::assert_matches;

    use super::AccountStorageUpgrade;
    use crate::account::{
        AccountStorage,
        StorageMap,
        StorageMapKey,
        StorageSlot,
        StorageSlotName,
        StorageSlotType,
    };
    use crate::errors::AccountStorageUpgradeError;
    use crate::{Felt, Word};

    fn slot_name(index: usize) -> anyhow::Result<StorageSlotName> {
        Ok(StorageSlotName::new(format!("miden::test::slot{index}"))?)
    }

    #[test]
    fn empty_upgrade_has_empty_commitment_and_no_advice() -> anyhow::Result<()> {
        let upgrade = AccountStorageUpgrade::new([])?;

        assert!(upgrade.is_empty());
        assert_eq!(upgrade, AccountStorageUpgrade::default());
        assert_eq!(upgrade.commitment(), Word::empty());
        assert!(upgrade.to_advice_map_entries().is_empty());

        Ok(())
    }

    /// The advice map entries form a chain from the commitment to the created slots and their map
    /// entries, and provide the slot names.
    #[test]
    fn advice_map_entries_provide_created_slots() -> anyhow::Result<()> {
        let key = StorageMapKey::from_raw(Word::from([1, 2, 3, 4u32]));
        let value = Word::from([5, 6, 7, 8u32]);
        let map = StorageMap::with_entries([(key, value)])?;
        let slots = [
            StorageSlot::with_value(slot_name(0)?, value),
            StorageSlot::with_map(slot_name(1)?, map.clone()),
        ];
        let upgrade = AccountStorageUpgrade::new(slots.clone())?;

        let entries: BTreeMap<Word, Vec<Felt>> =
            upgrade.to_advice_map_entries().into_iter().collect();

        let created_slots_commitment =
            Word::try_from(&entries[&upgrade.commitment()][..Word::NUM_ELEMENTS])?;
        assert_eq!(
            entries[&created_slots_commitment],
            AccountStorage::new(slots.to_vec())?.to_elements()
        );
        assert_eq!(entries[&map.root()], Word::words_as_elements(&[value, Word::from(key)]));
        for slot in &slots {
            let name_elements =
                &entries[&AccountStorageUpgrade::slot_name_advice_map_key(slot.id())];
            assert_eq!(&StorageSlotName::try_from_elements(name_elements)?, slot.name());
        }

        Ok(())
    }

    #[test]
    fn new_rejects_invalid_slots() -> anyhow::Result<()> {
        let slot = StorageSlot::with_empty_value(slot_name(0)?);
        let same_name_slot =
            StorageSlot::with_value(slot.name().clone(), Word::from([1, 2, 3, 4u32]));
        for duplicate_slot in [slot.clone(), same_name_slot] {
            assert_matches!(
                AccountStorageUpgrade::new([slot.clone(), duplicate_slot]),
                Err(AccountStorageUpgradeError::DuplicateCreatedSlot(name)) if &name == slot.name()
            );
        }

        let slots = (0..=AccountStorage::MAX_NUM_STORAGE_SLOTS)
            .map(|index| Ok(StorageSlot::with_empty_value(slot_name(index)?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        assert_matches!(
            AccountStorageUpgrade::new(slots.clone()),
            Err(AccountStorageUpgradeError::TooManyCreatedSlots(num)) if num == slots.len()
        );

        Ok(())
    }

    /// The difference consists of the slots that only the new storage contains and ignores the
    /// changed value of an existing slot.
    #[test]
    fn compute_diff_creates_new_slots() -> anyhow::Result<()> {
        let value = Word::from([1, 2, 3, 4u32]);
        let created_slot = StorageSlot::with_value(slot_name(1)?, value);
        let old_storage = AccountStorage::new(vec![StorageSlot::with_empty_value(slot_name(0)?)])?;
        let new_storage = AccountStorage::new(vec![
            StorageSlot::with_value(slot_name(0)?, value),
            created_slot.clone(),
        ])?;

        let upgrade = AccountStorageUpgrade::compute_diff(&old_storage, &new_storage)?;

        assert_eq!(upgrade, AccountStorageUpgrade::new([created_slot])?);
        assert!(AccountStorageUpgrade::compute_diff(&old_storage, &old_storage)?.is_empty());

        Ok(())
    }

    #[test]
    fn compute_diff_rejects_removed_and_retyped_slots() -> anyhow::Result<()> {
        let name = slot_name(0)?;
        let value_storage = AccountStorage::new(vec![StorageSlot::with_empty_value(name.clone())])?;
        let map_storage = AccountStorage::new(vec![StorageSlot::with_empty_map(name.clone())])?;

        assert_matches!(
            AccountStorageUpgrade::compute_diff(&value_storage, &AccountStorage::default()),
            Err(AccountStorageUpgradeError::SlotRemovalUnsupported(slot_name)) if slot_name == name
        );
        assert_matches!(
            AccountStorageUpgrade::compute_diff(&value_storage, &map_storage),
            Err(AccountStorageUpgradeError::SlotTypeChanged {
                slot_name,
                old_type: StorageSlotType::Value,
                new_type: StorageSlotType::Map,
            }) if slot_name == name
        );
        assert_matches!(
            AccountStorageUpgrade::compute_diff(&map_storage, &value_storage),
            Err(AccountStorageUpgradeError::SlotTypeChanged {
                slot_name,
                old_type: StorageSlotType::Map,
                new_type: StorageSlotType::Value,
            }) if slot_name == name
        );

        Ok(())
    }
}
