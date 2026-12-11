use miden_protocol::account::{
    AccountStorage,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::asset::AssetClass;
use miden_protocol::errors::AccountError;
use miden_protocol::utils::sync::LazyLock;
use miden_protocol::{Felt, Word};
use thiserror::Error;

mod manager;

pub use manager::TokenRestrictionManager;

// TOKEN RESTRICTION ERROR
// ================================================================================================

/// Errors returned by [`TokenRestrictionStorage::get_restriction`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TokenRestrictionError {
    /// The restrictions storage map could not be read.
    #[error("failed to read the token restrictions storage map")]
    StorageLookupFailed(#[source] AccountError),

    /// The restrictions storage map holds an unknown restriction state.
    #[error("token restrictions storage map holds unknown restriction state {0}")]
    UnknownState(Felt),
}

// TOKEN RESTRICTION
// ================================================================================================

/// The restriction of a token of a non-fungible faucet, identified by its token ID.
///
/// The token ID is the [`AssetClass`] of the asset, i.e. the first two elements of its asset value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRestriction {
    /// The token is not restricted.
    Unrestricted,
    /// The token is frozen and can be unfrozen.
    Frozen,
    /// The token is confiscated, which is final, and its replacement token was issued.
    Confiscated {
        /// The token ID of the replacement token issued by the confiscation (see
        /// [`TokenRestrictionManager::replacement_token`]).
        replacement: AssetClass,
    },
}

impl TokenRestriction {
    // Restriction states stored at element 0 of the restriction value. These must match the
    // `STATE_*` constants in the token restriction MASM.
    const STATE_UNRESTRICTED: u8 = 0;
    const STATE_FROZEN: u8 = 1;
    const STATE_CONFISCATED: u8 = 2;

    /// Decodes a restriction from its storage map value
    /// `[state, replacement_token_id_suffix, replacement_token_id_prefix, 0]`.
    fn from_storage_value(value: Word) -> Result<Self, TokenRestrictionError> {
        let state = value[0];
        if state == Felt::from(Self::STATE_UNRESTRICTED) {
            Ok(Self::Unrestricted)
        } else if state == Felt::from(Self::STATE_FROZEN) {
            Ok(Self::Frozen)
        } else if state == Felt::from(Self::STATE_CONFISCATED) {
            Ok(Self::Confiscated {
                replacement: AssetClass::new(value[1], value[2]),
            })
        } else {
            Err(TokenRestrictionError::UnknownState(state))
        }
    }
}

// TOKEN RESTRICTION STORAGE
// ================================================================================================

static RESTRICTIONS_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new(
        "miden::standards::faucets::policies::transfer::token_restriction::restrictions",
    )
    .expect("storage slot name should be valid")
});

/// Storage backing the restrictions of a non-fungible faucet's tokens per token ID.
///
/// A restriction is recorded per token ID, independent of which account holds the token. A token
/// can be frozen only while it is issued in the faucet's asset-status registry, and a frozen token
/// can be unfrozen. An issued token can be confiscated, which is final and issues its replacement
/// token.
///
/// This is **not** an installable account component on its own. The component that installs the
/// storage map ([`TokenRestrictionPolicy`](crate::account::policies::TokenRestrictionPolicy))
/// takes the slot from here, and the [`TokenRestrictionManager`] updates it.
///
/// ## Storage
///
/// - [`Self::restrictions_slot()`]: storage map laid out as:
///   - key: `[token_id_suffix, token_id_prefix, 0, 0]`
///   - value: `[state, replacement_token_id_suffix, replacement_token_id_prefix, 0]`, where `state`
///     is `1` for a frozen token and `2` for a confiscated token. The replacement token ID is set
///     only for a confiscated token. An unrestricted token has no entry.
#[derive(Debug)]
pub struct TokenRestrictionStorage;

impl TokenRestrictionStorage {
    /// Storage slot name for the map of token restrictions.
    pub fn restrictions_slot() -> &'static StorageSlotName {
        &RESTRICTIONS_SLOT_NAME
    }

    /// Reads the [`TokenRestriction`] of the token with the given `token_id` from the faucet
    /// account's `storage`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the restrictions slot cannot be read.
    /// - the slot holds an unknown restriction state for the token.
    pub fn get_restriction(
        storage: &AccountStorage,
        token_id: AssetClass,
    ) -> Result<TokenRestriction, TokenRestrictionError> {
        let key = StorageMapKey::new(Word::new([
            token_id.suffix(),
            token_id.prefix(),
            Felt::ZERO,
            Felt::ZERO,
        ]));
        let value = storage
            .get_map_item(Self::restrictions_slot(), key)
            .map_err(TokenRestrictionError::StorageLookupFailed)?;
        TokenRestriction::from_storage_value(value)
    }

    /// Returns the [`StorageSlot`] holding an empty restrictions map.
    pub(crate) fn empty_slot() -> StorageSlot {
        StorageSlot::with_map(RESTRICTIONS_SLOT_NAME.clone(), StorageMap::default())
    }
}
