use alloc::vec::Vec;

use miden_protocol::account::AccountId;
use miden_protocol::assembly::Path;
use miden_protocol::asset::AssetClass;
use miden_protocol::errors::NoteError;
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteAttachment,
    NoteAttachments,
    NoteRecipient,
    NoteScript,
    NoteScriptRoot,
    NoteStorage,
    NoteTag,
    NoteType,
    PartialNoteMetadata,
};
use miden_protocol::utils::sync::LazyLock;
use miden_protocol::{Felt, Word};
use rand::{Rng, RngExt};

use crate::StandardsLib;
use crate::note::NetworkAccountTarget;
use crate::note::costs::{NoteConsumptionCost, TOKEN_RESTRICTION_CONFIG_CONSUMPTION_CYCLES};

// NOTE SCRIPT
// ================================================================================================

/// Path to the TOKEN_RESTRICTION_CONFIG note script procedure in the standards library.
const TOKEN_RESTRICTION_CONFIG_SCRIPT_PATH: &str =
    "::miden::standards::notes::token_restriction_config::main";

// Initialize the TOKEN_RESTRICTION_CONFIG note script only once.
static TOKEN_RESTRICTION_CONFIG_SCRIPT: LazyLock<NoteScript> = LazyLock::new(|| {
    let standards_lib = StandardsLib::default();
    let path = Path::new(TOKEN_RESTRICTION_CONFIG_SCRIPT_PATH);
    NoteScript::from_package_reference(standards_lib.as_ref(), path)
        .expect("Standards library contains TOKEN_RESTRICTION_CONFIG note script procedure")
});

// TOKEN RESTRICTION CONFIG
// ================================================================================================

/// A management action of the
/// [`TokenRestrictionManager`](crate::account::policies::TokenRestrictionManager) component.
///
/// The action, together with its arguments, is encoded into the note's storage. A token is
/// identified by its token ID, the [`AssetClass`] of the asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRestrictionConfig {
    /// Freeze the token with the given token ID.
    Freeze { token_id: AssetClass },
    /// Unfreeze the frozen token with the given token ID.
    Unfreeze { token_id: AssetClass },
}

impl TokenRestrictionConfig {
    // VARIANTS
    // --------------------------------------------------------------------------------------------

    // Config note variants stored in the first storage item.
    const VARIANT_FREEZE: u8 = 0;
    const VARIANT_UNFREEZE: u8 = 1;

    /// Returns the variant encoding this action.
    const fn variant(self) -> u8 {
        match self {
            TokenRestrictionConfig::Freeze { .. } => Self::VARIANT_FREEZE,
            TokenRestrictionConfig::Unfreeze { .. } => Self::VARIANT_UNFREEZE,
        }
    }

    /// Returns the token ID the action operates on.
    const fn token_id(self) -> AssetClass {
        match self {
            TokenRestrictionConfig::Freeze { token_id }
            | TokenRestrictionConfig::Unfreeze { token_id } => token_id,
        }
    }

    /// Returns the note storage values encoding this action, laid out as `[variant,
    /// token_id_suffix, token_id_prefix]`.
    fn to_storage_values(self) -> Vec<Felt> {
        let token_id = self.token_id();
        vec![Felt::from(self.variant()), token_id.suffix(), token_id.prefix()]
    }
}

impl From<TokenRestrictionConfig> for NoteStorage {
    fn from(config: TokenRestrictionConfig) -> Self {
        NoteStorage::new(config.to_storage_values())
            .expect("number of storage items should not exceed max storage items")
    }
}

// TOKEN RESTRICTION CONFIG NOTE
// ================================================================================================

/// A TokenRestrictionConfig note: triggers a
/// [`TokenRestrictionManager`](crate::account::policies::TokenRestrictionManager) admin action on
/// the account that consumes it.
///
/// The note is always public and tagged for `target`, the faucet carrying the
/// [`TokenRestrictionManager`](crate::account::policies::TokenRestrictionManager) component.
///
/// The note is bound to `target` by a
/// [`NetworkAccountTarget`](crate::note::NetworkAccountTarget) attachment: the script asserts
/// that the consuming account matches that target before dispatching.
#[derive(Debug, Clone)]
pub struct TokenRestrictionConfigNote {
    sender: AccountId,
    target: AccountId,
    config: TokenRestrictionConfig,
    serial_number: Word,
    attachments: NoteAttachments,
}

#[bon::bon]
impl TokenRestrictionConfigNote {
    /// Builds a new [`TokenRestrictionConfigNote`] that applies `config` to `target`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `target` is not a public account.
    /// - the attachments carry a `NetworkAccountTarget` for an account other than `target`.
    /// - the attachments exceed their protocol limit (see [`NoteAttachments::new`]); the target
    ///   attachment occupies one of the available slots when the caller does not supply it.
    #[builder]
    pub fn new(
        #[builder(field)] mut attachments: Vec<NoteAttachment>,
        sender: AccountId,
        target: AccountId,
        config: TokenRestrictionConfig,
        serial_number: Word,
    ) -> Result<Self, NoteError> {
        // The note script asserts that the consuming account matches this target before
        // dispatching.
        NetworkAccountTarget::ensure_presence(&mut attachments, target).map_err(|err| {
            NoteError::other_with_source(
                "failed to bind the TokenRestrictionConfig note to its target account",
                err,
            )
        })?;

        let attachments = NoteAttachments::new(attachments)?;

        Ok(Self {
            sender,
            target,
            config,
            serial_number,
            attachments,
        })
    }
}

impl TokenRestrictionConfigNote {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Number of storage items of a TokenRestrictionConfig note: a variant followed by the token ID
    /// the action operates on.
    pub const NUM_STORAGE_ITEMS: usize = 3;

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the script of the TokenRestrictionConfig note.
    pub fn script() -> NoteScript {
        TOKEN_RESTRICTION_CONFIG_SCRIPT.clone()
    }

    /// Returns the TokenRestrictionConfig note script root.
    pub fn script_root() -> NoteScriptRoot {
        TOKEN_RESTRICTION_CONFIG_SCRIPT.root()
    }

    /// Returns the account ID of the note's sender (the authorizing party under an owner- or
    /// role-controlled `Authority`).
    pub fn sender(&self) -> AccountId {
        self.sender
    }

    /// Returns the account ID of the managed account (the account the note is tagged for).
    pub fn target(&self) -> AccountId {
        self.target
    }

    /// Returns the admin action carried by the note.
    pub fn config(&self) -> TokenRestrictionConfig {
        self.config
    }

    /// Returns the note's serial number.
    pub fn serial_number(&self) -> Word {
        self.serial_number
    }

    /// Returns the attachments carried by the note.
    pub fn attachments(&self) -> &NoteAttachments {
        &self.attachments
    }
}

// BUILDER EXTENSIONS
// ================================================================================================

impl<S: token_restriction_config_note_builder::State> TokenRestrictionConfigNoteBuilder<S> {
    /// Adds a single attachment to the note.
    pub fn attachment(mut self, attachment: impl Into<NoteAttachment>) -> Self {
        self.attachments.push(attachment.into());
        self
    }

    /// Adds multiple attachments to the note.
    pub fn attachments(
        mut self,
        attachments: impl IntoIterator<Item = impl Into<NoteAttachment>>,
    ) -> Self {
        self.attachments.extend(attachments.into_iter().map(Into::into));
        self
    }
}

impl<S: token_restriction_config_note_builder::State> TokenRestrictionConfigNoteBuilder<S>
where
    S::SerialNumber: token_restriction_config_note_builder::IsUnset,
{
    /// Draws a serial number from `rng` and sets it on the builder.
    pub fn generate_serial_number(
        self,
        rng: &mut impl Rng,
    ) -> TokenRestrictionConfigNoteBuilder<token_restriction_config_note_builder::SetSerialNumber<S>>
    {
        self.serial_number(rng.random())
    }
}

// CONVERSIONS
// ================================================================================================

impl From<TokenRestrictionConfigNote> for Note {
    fn from(note: TokenRestrictionConfigNote) -> Self {
        let metadata = PartialNoteMetadata::new(note.sender, NoteType::Public)
            .with_tag(NoteTag::with_account_target(note.target));
        let recipient = NoteRecipient::new(
            note.serial_number,
            TokenRestrictionConfigNote::script(),
            NoteStorage::from(note.config),
        );

        Note::with_attachments(NoteAssets::default(), metadata, recipient, note.attachments)
    }
}

// NOTE CONSUMPTION COST
// ================================================================================================

impl NoteConsumptionCost for TokenRestrictionConfigNote {
    fn consumption_cycles() -> u32 {
        TOKEN_RESTRICTION_CONFIG_CONSUMPTION_CYCLES
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use miden_protocol::account::AccountType;
    use miden_protocol::crypto::rand::EidosRandomCoin;

    use super::*;

    fn account_id(seed: u8) -> AccountId {
        AccountId::builder()
            .account_type(AccountType::Public)
            .build_with_seed([seed; 32])
    }

    fn token_id() -> AssetClass {
        AssetClass::new(Felt::from(5u32), Felt::from(6u32))
    }

    /// The builder produces a public, asset-less note tagged for the faucet.
    #[test]
    fn builder_builds_token_restriction_config_note() {
        let mut rng = EidosRandomCoin::new(Word::empty());
        let faucet = account_id(1);
        let owner = account_id(2);

        let note = TokenRestrictionConfigNote::builder()
            .sender(owner)
            .target(faucet)
            .config(TokenRestrictionConfig::Freeze { token_id: token_id() })
            .generate_serial_number(&mut rng)
            .build()
            .unwrap();

        assert_eq!(note.sender(), owner);
        assert_eq!(note.target(), faucet);

        let note = Note::from(note);
        assert_eq!(note.metadata().note_type(), NoteType::Public);
        assert_eq!(note.metadata().tag(), NoteTag::with_account_target(faucet));
        assert_eq!(note.assets().num_assets(), 0);
    }

    /// Every action's storage is `[variant, token_id_suffix, token_id_prefix]`.
    #[rstest::rstest]
    #[case::freeze(
        TokenRestrictionConfig::Freeze { token_id: token_id() },
        TokenRestrictionConfig::VARIANT_FREEZE
    )]
    #[case::unfreeze(
        TokenRestrictionConfig::Unfreeze { token_id: token_id() },
        TokenRestrictionConfig::VARIANT_UNFREEZE
    )]
    fn storage_layout(#[case] config: TokenRestrictionConfig, #[case] variant: u8) {
        let storage = NoteStorage::from(config);

        assert_eq!(storage.num_items() as usize, TokenRestrictionConfigNote::NUM_STORAGE_ITEMS);
        assert_eq!(
            storage.items(),
            &[Felt::from(variant), token_id().suffix(), token_id().prefix()]
        );
    }
}
