use crate::account::{
    StorageMapPatch,
    StorageMapPatchEntries,
    StoragePatchOperation,
    StorageSlotContent,
    StorageSlotName,
    StorageSlotType,
    StorageValuePatch,
};
use crate::errors::AccountPatchError;

// STORAGE SLOT PATCH
// ================================================================================================

/// The patch of a single storage slot.
///
/// - [`StorageSlotPatch::Value`] carries the [`StorageValuePatch`] for a value slot.
/// - [`StorageSlotPatch::Map`] carries the [`StorageMapPatch`] for a map slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageSlotPatch {
    Value(StorageValuePatch),
    Map(StorageMapPatch),
}

impl StorageSlotPatch {
    // ACCESSORS
    // ----------------------------------------------------------------------------------------

    /// Returns the [`StorageSlotType`] of this slot patch.
    pub fn slot_type(&self) -> StorageSlotType {
        match self {
            StorageSlotPatch::Value(_) => StorageSlotType::Value,
            StorageSlotPatch::Map(_) => StorageSlotType::Map,
        }
    }

    /// Returns the [`StoragePatchOperation`] that this slot patch represents.
    pub fn patch_op(&self) -> StoragePatchOperation {
        match self {
            StorageSlotPatch::Value(value_patch) => value_patch.patch_op(),
            StorageSlotPatch::Map(map_patch) => map_patch.patch_op(),
        }
    }

    /// Returns `true` if the slot patch is of type [`StorageSlotPatch::Value`], `false` otherwise.
    pub fn is_value(&self) -> bool {
        matches!(self, Self::Value(_))
    }

    /// Returns `true` if the slot patch is of type [`StorageSlotPatch::Map`], `false` otherwise.
    pub fn is_map(&self) -> bool {
        matches!(self, Self::Map(_))
    }

    // HELPERS
    // ----------------------------------------------------------------------------------------

    /// Merges `other` into `self`, with `other` taking precedence.
    ///
    /// Returns whether the merged slot patch should be kept or removed because it cancels out (see
    /// [`MergeOutcome`]).
    ///
    /// # Errors
    ///
    /// Returns an error if merging failed due to a slot type mismatch.
    pub(super) fn merge(
        &mut self,
        slot_name: &StorageSlotName,
        other: Self,
    ) -> Result<MergeOutcome, AccountPatchError> {
        match (self, other) {
            (StorageSlotPatch::Value(current), StorageSlotPatch::Value(new)) => {
                current.merge(slot_name, new)
            },
            (StorageSlotPatch::Map(current), StorageSlotPatch::Map(new)) => {
                current.merge(slot_name, new)
            },
            (..) => Err(AccountPatchError::StorageSlotUsedAsDifferentTypes(slot_name.clone())),
        }
    }
}

impl From<StorageSlotContent> for StorageSlotPatch {
    /// Converts a slot's content into a [`StorageSlotPatch`] that creates the slot. Used when
    /// building a creation patch from an existing account.
    fn from(content: StorageSlotContent) -> Self {
        match content {
            StorageSlotContent::Value(value) => {
                StorageSlotPatch::Value(StorageValuePatch::Create { value })
            },
            StorageSlotContent::Map(storage_map) => {
                StorageSlotPatch::Map(StorageMapPatch::Create {
                    entries: StorageMapPatchEntries::from(storage_map),
                })
            },
        }
    }
}

// MERGE OUTCOME
// ================================================================================================

/// The outcome of merging one slot patch into another.
///
/// Merging can cause a slot patch to cancel out, in which case the parent
/// [`AccountStoragePatch`](crate::account::AccountStoragePatch) drops the slot patch rather than
/// commit to a no-op. This happens when a `Create` is followed by a `Remove`: the slot is taken
/// from absent to present and back to absent, so the base state is left unchanged.
pub(super) enum MergeOutcome {
    /// The merged slot patch should be kept.
    Keep,
    /// The merged slot patch cancels out and should be removed.
    Remove,
}
