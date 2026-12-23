use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::account::AccountVaultDelta;
use crate::asset::{Asset, AssetId};
use crate::errors::AccountPatchError;
use crate::utils::serde::{
    ByteReader,
    ByteWriter,
    Deserializable,
    DeserializationError,
    Serializable,
};
use crate::{Felt, Word};

/// Describes the updates to an [`AssetVault`](crate::account::AssetVault) after a transaction.
///
/// The patch entries map an [`AssetId`] to the final [`Word`] value of the asset after the
/// update. If the asset was removed, the value is [`Word::empty`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountVaultPatch {
    entries: BTreeMap<AssetId, Word>,
}

impl AccountVaultPatch {
    /// The asset sections of a delta and a patch share one domain. They cannot collide,
    /// because the delta and patch commitments already use distinct hasher domains.
    const DOMAIN: Felt = AccountVaultDelta::DOMAIN;

    /// The maximum number of updates in a vault patch, where each patched asset counts as one
    /// update.
    ///
    /// See [`AccountStoragePatch::MAX_NUM_UPDATES`](crate::account::AccountStoragePatch::MAX_NUM_UPDATES)
    /// for where the limit applies.
    pub const MAX_NUM_UPDATES: usize = 512;

    /// Creates a new vault patch directly from its raw key/value entries.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the provided entries are not valid assets, unless the value is [`Word::empty`].
    /// - the number of entries exceeds [`Self::MAX_NUM_UPDATES`].
    pub fn new(entries: BTreeMap<AssetId, Word>) -> Result<Self, AccountPatchError> {
        for (key, value) in entries.iter() {
            // If the asset was not removed (final value != Word::empty), ensure the provided entry
            // is a valid asset.
            if !value.is_empty() {
                Asset::new(*key, *value).map_err(AccountPatchError::InvalidVaultAsset)?;
            }
        }

        Self::validate_num_updates(entries.len())?;

        Ok(Self { entries })
    }

    /// Inserts an asset into the patch, overwriting the previous value.
    ///
    /// # Errors
    ///
    /// Returns an error if the patch would exceed [`Self::MAX_NUM_UPDATES`]. In that case, the
    /// patch is not changed.
    pub fn insert_asset(&mut self, asset: Asset) -> Result<(), AccountPatchError> {
        self.insert_entry(asset.id(), asset.to_value_word())
    }

    /// Marks an asset as removed by inserting [`Word::empty`] into the patch.
    ///
    /// # Errors
    ///
    /// Returns an error if the patch would exceed [`Self::MAX_NUM_UPDATES`]. In that case, the
    /// patch is not changed.
    pub fn remove_asset(&mut self, asset_id: AssetId) -> Result<(), AccountPatchError> {
        self.insert_entry(asset_id, Word::empty())
    }

    /// Returns the number of assets being patched.
    pub fn num_assets(&self) -> usize {
        self.entries.len()
    }

    /// Returns a reference to the underlying map of the vault patch.
    pub fn as_map(&self) -> &BTreeMap<AssetId, Word> {
        &self.entries
    }

    /// Consumes self and returns the underlying map of the vault patch.
    pub fn into_map(self) -> BTreeMap<AssetId, Word> {
        self.entries
    }

    /// Returns an iterator over the assets contained in this patch, sorted by ID.
    pub fn iter(&self) -> impl Iterator<Item = (&AssetId, &Word)> {
        self.entries.iter()
    }

    /// Returns `true` if this vault patch contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Merges another vault patch into this one. Entries from `other` overwrite any existing
    /// entries in `self` for the same [`AssetId`].
    ///
    /// # Errors
    ///
    /// Returns an error if the merged patch exceeds [`Self::MAX_NUM_UPDATES`]. In that case, `self`
    /// contains the merged entries.
    pub fn merge(&mut self, other: Self) -> Result<(), AccountPatchError> {
        self.entries.extend(other.entries);
        Self::validate_num_updates(self.entries.len())
    }

    /// Appends the vault patch to the given `elements` from which the patch commitment will be
    /// computed.
    pub(super) fn append_patch_elements(&self, elements: &mut Vec<Felt>) {
        for (asset_id, asset_value_or_empty_word) in self.entries.iter() {
            elements.extend_from_slice(asset_id.to_word().as_elements());
            elements.extend_from_slice(asset_value_or_empty_word.as_elements());
        }

        let num_changed_assets = self.entries.len();
        if num_changed_assets != 0 {
            let num_changed_assets = Felt::try_from(num_changed_assets as u64)
                .expect("number of assets should not exceed max representable felt");

            elements.extend_from_slice(&[Self::DOMAIN, num_changed_assets, Felt::ZERO, Felt::ZERO]);
            elements.extend_from_slice(Word::empty().as_elements());
        }
    }

    /// Returns an iterator over the keys of assets that were removed (i.e. whose value is
    /// [`Word::empty`]).
    pub fn removed_asset_ids(&self) -> impl Iterator<Item = &AssetId> {
        self.entries
            .iter()
            .filter(|(_key, value)| value.is_empty())
            .map(|(key, _value)| key)
    }

    /// Inserts the entry if the patch stays within [`Self::MAX_NUM_UPDATES`].
    fn insert_entry(&mut self, asset_id: AssetId, value: Word) -> Result<(), AccountPatchError> {
        let num_updates = self.entries.len() + usize::from(!self.entries.contains_key(&asset_id));
        Self::validate_num_updates(num_updates)?;

        self.entries.insert(asset_id, value);
        Ok(())
    }

    /// Validates that `num_updates` does not exceed [`Self::MAX_NUM_UPDATES`].
    fn validate_num_updates(num_updates: usize) -> Result<(), AccountPatchError> {
        if num_updates > Self::MAX_NUM_UPDATES {
            return Err(AccountPatchError::TooManyVaultUpdates(num_updates));
        }

        Ok(())
    }

    /// Returns an iterator over the assets that were added or updated (i.e. whose value is not
    /// [`Word::empty`]).
    pub fn updated_assets(&self) -> impl Iterator<Item = Asset> {
        self.entries
            .iter()
            .filter(|(_key, value)| !value.is_empty())
            .map(|(key, value)| Asset::new(*key, *value).expect("patch should track valid assets"))
    }
}

impl Serializable for AccountVaultPatch {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_usize(self.removed_asset_ids().count());
        target.write_many(self.removed_asset_ids());

        target.write_usize(self.updated_assets().count());
        target.write_many(self.updated_assets());
    }

    fn get_size_hint(&self) -> usize {
        let removed_size: usize =
            self.removed_asset_ids().map(|asset_id| asset_id.get_size_hint()).sum();
        let updated_size: usize = self.updated_assets().map(|asset| asset.get_size_hint()).sum();

        2 * 0usize.get_size_hint() + removed_size + updated_size
    }
}

impl Deserializable for AccountVaultPatch {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let num_removed_assets = source.read_usize()?;
        let mut entries: BTreeMap<AssetId, Word> = source
            .read_many_iter::<AssetId>(num_removed_assets)?
            .map(|result| result.map(|id| (id, Word::empty())))
            .collect::<Result<_, _>>()?;

        let num_added_assets = source.read_usize()?;
        for result in source.read_many_iter::<Asset>(num_added_assets)? {
            let asset = result?;
            entries.insert(asset.id(), asset.to_value_word());
        }

        Self::new(entries).map_err(|err| DeserializationError::InvalidValue(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;

    use super::*;
    use crate::asset::{FungibleAsset, NonFungibleAsset};
    use crate::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;

    #[test]
    fn account_vault_patch_serde() -> anyhow::Result<()> {
        let empty_patch = AccountVaultPatch::default();
        let serialized = empty_patch.to_bytes();
        let deserialized = AccountVaultPatch::read_from_bytes(&serialized)?;
        assert_eq!(empty_patch, deserialized);
        assert_eq!(empty_patch.get_size_hint(), serialized.len());

        let asset_0: Asset = FungibleAsset::mock(100);
        let asset_1: Asset =
            FungibleAsset::new(ACCOUNT_ID_PRIVATE_SENDER.try_into()?, 500_000)?.into();
        let asset_2: Asset = NonFungibleAsset::mock(&[10]);
        let asset_3: Asset = NonFungibleAsset::mock(&[20]);
        let patch = AccountVaultPatch::from_iters([asset_0, asset_1, asset_2], [asset_3]);

        let serialized = patch.to_bytes();
        let deserialized = AccountVaultPatch::read_from_bytes(&serialized)?;
        assert_eq!(deserialized, patch);
        assert_eq!(patch.get_size_hint(), serialized.len());

        Ok(())
    }

    /// Returns a vault patch that adds `num_updates` distinct non-fungible assets.
    fn vault_patch_with_updates(num_updates: usize) -> anyhow::Result<AccountVaultPatch> {
        let entries = (0..u16::try_from(num_updates)?)
            .map(|index| {
                let asset = NonFungibleAsset::mock(&index.to_le_bytes());
                (asset.id(), asset.to_value_word())
            })
            .collect();

        Ok(AccountVaultPatch::new(entries)?)
    }

    #[test]
    fn new_rejects_too_many_updates() -> anyhow::Result<()> {
        vault_patch_with_updates(AccountVaultPatch::MAX_NUM_UPDATES)?;

        let err = vault_patch_with_updates(AccountVaultPatch::MAX_NUM_UPDATES + 1)
            .unwrap_err()
            .downcast::<AccountPatchError>()?;
        assert_matches!(
            err,
            AccountPatchError::TooManyVaultUpdates(count)
                if count == AccountVaultPatch::MAX_NUM_UPDATES + 1
        );

        Ok(())
    }

    /// Inserting a new asset into a full patch fails and leaves the patch unchanged, while
    /// overwriting an existing asset succeeds.
    #[test]
    fn insert_asset_rejects_too_many_updates() -> anyhow::Result<()> {
        let mut patch = vault_patch_with_updates(AccountVaultPatch::MAX_NUM_UPDATES)?;
        let original_patch = patch.clone();
        let new_asset_data = u16::try_from(AccountVaultPatch::MAX_NUM_UPDATES)?.to_le_bytes();

        let err = patch.insert_asset(NonFungibleAsset::mock(&new_asset_data)).unwrap_err();
        assert_matches!(
            err,
            AccountPatchError::TooManyVaultUpdates(count)
                if count == AccountVaultPatch::MAX_NUM_UPDATES + 1
        );
        assert_eq!(patch, original_patch);

        patch.remove_asset(NonFungibleAsset::mock(&0u16.to_le_bytes()).id())?;

        Ok(())
    }

    /// Two patches within the limit cannot merge into a patch that exceeds it.
    #[test]
    fn merge_rejects_too_many_updates() -> anyhow::Result<()> {
        let mut patch = vault_patch_with_updates(AccountVaultPatch::MAX_NUM_UPDATES)?;
        let new_asset_data = u16::try_from(AccountVaultPatch::MAX_NUM_UPDATES)?.to_le_bytes();
        let other = AccountVaultPatch::with_assets([NonFungibleAsset::mock(&new_asset_data)]);

        let err = patch.merge(other).unwrap_err();
        assert_matches!(
            err,
            AccountPatchError::TooManyVaultUpdates(count)
                if count == AccountVaultPatch::MAX_NUM_UPDATES + 1
        );

        Ok(())
    }
}
