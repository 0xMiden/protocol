use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use miden_protocol::account::{
    AccountCodeUpgrade,
    AccountId,
    AccountProcedureRoot,
    AccountStorageUpgrade,
    AccountUpgrade,
    StorageSlot,
    StorageSlotContent,
    StorageSlotHeader,
    StorageSlotName,
};
use miden_protocol::assembly::Path;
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
use miden_protocol::{DoubleWord, Felt, MAX_NOTE_STORAGE_ITEMS, Word};
use rand::{Rng, RngExt};

use crate::StandardsLib;
use crate::note::costs::{NoteConsumptionCost, UPGRADE_CONSUMPTION_CYCLES};
use crate::note::{NetworkAccountTarget, NumStorageItems};

// NOTE SCRIPT
// ================================================================================================

/// Path to the UPGRADE note script procedure in the standards library.
const UPGRADE_SCRIPT_PATH: &str = "::miden::standards::notes::upgrade::main";

// Initialize the UPGRADE note script only once.
static UPGRADE_SCRIPT: LazyLock<NoteScript> = LazyLock::new(|| {
    let standards_lib = StandardsLib::default();
    let path = Path::new(UPGRADE_SCRIPT_PATH);
    NoteScript::from_package_reference(standards_lib.as_ref(), path)
        .expect("Standards library contains UPGRADE note script procedure")
});

// UPGRADE NOTE
// ================================================================================================

/// An Upgrade note: upgrades the code and storage of the network account that consumes it by
/// calling the `upgrade` procedure of its
/// [`UpgradeManager`](crate::account::upgrade::UpgradeManager) component.
///
/// The note's storage holds the [`AccountUpgrade`]; the note script documents the layout. The
/// script inserts this data into the advice map, from which the transaction kernel and host load
/// the upgrade. If the transaction already provides a different value under one of the keys through
/// the advice map, consuming the note fails.
///
/// The upgrade carries only procedure roots, so the code of the procedures it adds must be
/// available to the transaction executor, e.g. because it is registered.
///
/// The called `upgrade` procedure authorizes the sender through the account-wide
/// [`Authority`](crate::account::access::Authority) component.
///
/// The note is always public (for network execution) and bound to the `target` account by a
/// [`NetworkAccountTarget`] attachment. The script asserts both before calling `upgrade`.
#[derive(Debug, Clone)]
pub struct UpgradeNote {
    sender: AccountId,
    target: AccountId,
    account_upgrade: AccountUpgrade,
    serial_number: Word,
    attachments: NoteAttachments,
}

#[bon::bon]
impl UpgradeNote {
    /// Builds a new [`UpgradeNote`] that removes the procedures set with the builder's
    /// `remove_procedure`, adds the procedures set with `add_procedure` and replaces the
    /// authentication procedure with the one set with `replace_auth` in the code of `target`, and
    /// creates the slots set with `create_slot` in its storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the procedures do not form a valid [`AccountCodeUpgrade`] (see
    ///   [`AccountCodeUpgrade::new`]).
    /// - the created slots do not form a valid [`AccountStorageUpgrade`] (see
    ///   [`AccountStorageUpgrade::new`]).
    /// - the upgrade does not fit into the note storage (see [`NoteStorage::new`]).
    /// - `target` is not a public account (the note is bound to it via a `NetworkAccountTarget`,
    ///   which requires a public target).
    /// - the attachments carry a `NetworkAccountTarget` for an account other than `target`.
    /// - the attachments exceed their protocol limit (see [`NoteAttachments::new`]); the target
    ///   attachment occupies one of the available slots.
    #[builder]
    pub fn new(
        #[builder(field)] mut attachments: Vec<NoteAttachment>,
        #[builder(field)] removed_procedures: BTreeSet<AccountProcedureRoot>,
        #[builder(field)] added_procedures: BTreeSet<AccountProcedureRoot>,
        #[builder(field)] new_auth_procedure: Option<AccountProcedureRoot>,
        #[builder(field)] created_slots: BTreeMap<StorageSlotName, StorageSlotContent>,
        sender: AccountId,
        target: AccountId,
        serial_number: Word,
    ) -> Result<Self, NoteError> {
        let code_upgrade =
            AccountCodeUpgrade::new(removed_procedures, added_procedures, new_auth_procedure)
                .map_err(|err| {
                    NoteError::other_with_source(
                        "upgrade note carries an invalid code upgrade",
                        err,
                    )
                })?;
        let storage_upgrade = AccountStorageUpgrade::new(
            created_slots.into_iter().map(|(name, content)| StorageSlot::new(name, content)),
        )
        .map_err(|err| {
            NoteError::other_with_source("upgrade note carries an invalid storage upgrade", err)
        })?;

        // Bind the note to `target`.
        NetworkAccountTarget::ensure_presence(&mut attachments, target).map_err(|err| {
            NoteError::other_with_source(
                "failed to bind the upgrade note to its target account",
                err,
            )
        })?;

        let attachments = NoteAttachments::new(attachments)?;

        let note = Self {
            sender,
            target,
            account_upgrade: AccountUpgrade::new(code_upgrade, storage_upgrade),
            serial_number,
            attachments,
        };
        // Make sure that the upgrade fits into the note storage.
        note.to_note_storage()?;

        Ok(note)
    }
}

impl UpgradeNote {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Numbers of storage items of an Upgrade note: at least the headers of the code and storage
    /// upgrade and the root of the new authentication procedure.
    ///
    /// The note script rejects storage whose number of items does not match the counts it contains.
    pub const NUM_STORAGE_ITEMS: NumStorageItems = NumStorageItems::Range {
        min: 3 * Word::NUM_ELEMENTS,
        max: MAX_NOTE_STORAGE_ITEMS,
    };

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the script of the Upgrade note.
    pub fn script() -> NoteScript {
        UPGRADE_SCRIPT.clone()
    }

    /// Returns the script root of the Upgrade note.
    pub fn script_root() -> NoteScriptRoot {
        UPGRADE_SCRIPT.root()
    }

    /// Returns the account ID of the note's sender (the account authorized for the upgrade).
    pub fn sender(&self) -> AccountId {
        self.sender
    }

    /// Returns the account ID of the upgraded account; the target of the note.
    pub fn target(&self) -> AccountId {
        self.target
    }

    /// Returns the upgrade the note applies to the target account.
    pub fn account_upgrade(&self) -> &AccountUpgrade {
        &self.account_upgrade
    }

    /// Returns the note's serial number.
    pub fn serial_number(&self) -> Word {
        self.serial_number
    }

    /// Returns the attachments carried by the note.
    pub fn attachments(&self) -> &NoteAttachments {
        &self.attachments
    }

    // HELPERS
    // --------------------------------------------------------------------------------------------

    /// Encodes the upgrade in the layout that the note script documents.
    ///
    /// # Errors
    ///
    /// Returns an error if the upgrade does not fit into the note storage.
    fn to_note_storage(&self) -> Result<NoteStorage, NoteError> {
        let created_slots = self.account_upgrade.storage().created_slots();
        let code_upgrade = self.account_upgrade.code();

        let mut storage_items = Vec::from([
            Felt::from(code_upgrade.removed_procedures().len() as u32),
            Felt::from(code_upgrade.added_procedures().len() as u32),
            Felt::ZERO,
            Felt::ZERO,
        ]);
        storage_items.extend(code_upgrade.new_auth_procedure().map_or(Word::empty(), Word::from));
        storage_items.extend(
            code_upgrade
                .removed_procedures()
                .iter()
                .chain(code_upgrade.added_procedures())
                .flat_map(AccountProcedureRoot::as_elements)
                .copied(),
        );
        storage_items.extend([
            Felt::from(created_slots.len() as u32),
            Felt::ZERO,
            Felt::ZERO,
            Felt::ZERO,
        ]);

        for (name, content) in created_slots {
            let header = StorageSlotHeader::new(name.clone(), content.slot_type(), content.value());
            storage_items.extend(header.to_double_word());
        }

        for (name, content) in created_slots {
            let name = name.to_elements();
            let map_entries: Vec<DoubleWord> = match content {
                StorageSlotContent::Value(_) => Vec::new(),
                StorageSlotContent::Map(map) => map
                    .entries()
                    .map(|(key, value)| DoubleWord::new(*value, Word::from(*key)))
                    .collect(),
            };
            storage_items.extend([
                Felt::from((name.len() / Word::NUM_ELEMENTS) as u32),
                Felt::from(map_entries.len() as u32),
                Felt::ZERO,
                Felt::ZERO,
            ]);
            storage_items.extend(name);
            storage_items.extend(map_entries.into_iter().flatten());
        }

        NoteStorage::new(storage_items)
    }
}

// BUILDER EXTENSIONS
// ================================================================================================

impl<S: upgrade_note_builder::State> UpgradeNoteBuilder<S> {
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

    /// Adds the procedure with `root` to the procedures that follow the authentication procedure.
    pub fn add_procedure(mut self, root: AccountProcedureRoot) -> Self {
        self.added_procedures.insert(root);
        self
    }

    /// Removes the procedure with `root` from the procedures that follow the authentication
    /// procedure.
    pub fn remove_procedure(mut self, root: AccountProcedureRoot) -> Self {
        self.removed_procedures.insert(root);
        self
    }

    /// Replaces the authentication procedure with the procedure with `root`.
    pub fn replace_auth(mut self, root: AccountProcedureRoot) -> Self {
        self.new_auth_procedure = Some(root);
        self
    }

    /// Creates `slot` in the storage of the account.
    ///
    /// Replaces a slot with the same name that was set before.
    pub fn create_slot(mut self, slot: StorageSlot) -> Self {
        let (name, content) = slot.into_parts();
        self.created_slots.insert(name, content);
        self
    }

    /// Sets the procedures that the note removes, adds and replaces and the slots that it creates
    /// to those of `account_upgrade`, replacing any procedures and slots set before.
    pub fn account_upgrade(mut self, account_upgrade: AccountUpgrade) -> Self {
        let code_upgrade = account_upgrade.code();
        self.removed_procedures = code_upgrade.removed_procedures().clone();
        self.added_procedures = code_upgrade.added_procedures().clone();
        self.new_auth_procedure = code_upgrade.new_auth_procedure();
        self.created_slots = account_upgrade.storage().created_slots().clone();
        self
    }
}

impl<S: upgrade_note_builder::State> UpgradeNoteBuilder<S>
where
    S::SerialNumber: upgrade_note_builder::IsUnset,
{
    /// Draws a serial number from `rng` and sets it on the builder.
    pub fn generate_serial_number(
        self,
        rng: &mut impl Rng,
    ) -> UpgradeNoteBuilder<upgrade_note_builder::SetSerialNumber<S>> {
        self.serial_number(rng.random())
    }
}

// CONVERSIONS
// ================================================================================================

impl From<UpgradeNote> for Note {
    fn from(note: UpgradeNote) -> Self {
        // Upgrade notes carry no assets and are always public for network execution; the
        // upgrade lives in the note storage.
        let metadata = PartialNoteMetadata::new(note.sender, NoteType::Public)
            .with_tag(NoteTag::with_account_target(note.target));
        let storage = note
            .to_note_storage()
            .expect("upgrade note constructor should make sure that the upgrade fits");
        let recipient = NoteRecipient::new(note.serial_number, UpgradeNote::script(), storage);

        Note::with_attachments(NoteAssets::default(), metadata, recipient, note.attachments)
    }
}

// NOTE CONSUMPTION COST
// ================================================================================================

impl NoteConsumptionCost for UpgradeNote {
    fn consumption_cycles() -> u32 {
        UPGRADE_CONSUMPTION_CYCLES
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use miden_protocol::account::AccountType;
    use miden_protocol::crypto::rand::EidosRandomCoin;
    use miden_protocol::errors::AccountCodeUpgradeError;

    use super::*;

    fn account_id(seed: u8) -> AccountId {
        AccountId::builder()
            .account_type(AccountType::Public)
            .build_with_seed([seed; 32])
    }

    /// Returns the procedure root with the given `seed`.
    fn root(seed: u32) -> AccountProcedureRoot {
        AccountProcedureRoot::from_raw(Word::from([seed, 0, 0, 0]))
    }

    /// Returns a builder for an upgrade note that removes `num_removed` and adds `num_added`
    /// procedures.
    fn upgrade_note(
        num_removed: u32,
        num_added: u32,
    ) -> UpgradeNoteBuilder<
        upgrade_note_builder::SetSerialNumber<
            upgrade_note_builder::SetTarget<upgrade_note_builder::SetSender>,
        >,
    > {
        let builder = UpgradeNote::builder()
            .sender(account_id(2))
            .target(account_id(1))
            .serial_number(Word::empty());
        let builder =
            (0..num_removed).fold(builder, |builder, seed| builder.remove_procedure(root(seed)));
        (num_removed..num_removed + num_added)
            .fold(builder, |builder, seed| builder.add_procedure(root(seed)))
    }

    /// The builder produces a public, asset-less note tagged for and bound to the upgraded account,
    /// which applies the procedures set on the builder.
    #[test]
    fn builder_builds_upgrade_note() -> anyhow::Result<()> {
        let mut rng = EidosRandomCoin::new(Word::empty());
        let target = account_id(1);
        let sender = account_id(2);

        let note = UpgradeNote::builder()
            .sender(sender)
            .target(target)
            .remove_procedure(root(1))
            .add_procedure(root(2))
            .add_procedure(root(3))
            .replace_auth(root(4))
            .generate_serial_number(&mut rng)
            .build()?;

        let expected_upgrade = AccountCodeUpgrade::new(
            BTreeSet::from([root(1)]),
            BTreeSet::from([root(2), root(3)]),
            Some(root(4)),
        )?;
        assert_eq!(note.sender(), sender);
        assert_eq!(note.target(), target);
        assert_eq!(note.account_upgrade().code(), &expected_upgrade);
        assert!(note.account_upgrade().storage().is_empty());

        let note = Note::from(note);
        assert_eq!(note.metadata().note_type(), NoteType::Public);
        assert_eq!(note.metadata().tag(), NoteTag::with_account_target(target));
        assert_eq!(note.assets().num_assets(), 0);
        // the header of the storage upgrade is empty because the note creates no slots
        let expected_storage: Vec<Felt> = [1u32, 2, 0, 0]
            .into_iter()
            .map(Felt::from)
            .chain(Word::from(root(4)))
            .chain([root(1), root(2), root(3)].into_iter().flat_map(Word::from))
            .chain(Word::empty())
            .collect();
        assert_eq!(note.storage().items(), expected_storage);
        assert_eq!(NetworkAccountTarget::try_from(note.attachments())?.target_id(), target);

        Ok(())
    }

    /// An upgrade that fills the note storage is accepted, and one more procedure root or a created
    /// slot is rejected.
    #[test]
    fn upgrade_note_rejects_too_many_storage_items() -> anyhow::Result<()> {
        const MAX_NUM_ROOTS: u32 = 253;
        const NUM_REMOVED: u32 = MAX_NUM_ROOTS / 2;
        const NUM_ADDED: u32 = MAX_NUM_ROOTS - NUM_REMOVED;

        let note = Note::from(upgrade_note(NUM_REMOVED, NUM_ADDED).build()?);
        assert_eq!(note.storage().items().len(), MAX_NOTE_STORAGE_ITEMS);

        assert_matches!(
            upgrade_note(NUM_REMOVED, NUM_ADDED + 1).build(),
            Err(NoteError::TooManyStorageItems(_))
        );
        assert_matches!(
            upgrade_note(NUM_REMOVED, NUM_ADDED)
                .create_slot(StorageSlot::with_empty_value(StorageSlotName::new("test::value")?))
                .build(),
            Err(NoteError::TooManyStorageItems(_))
        );

        Ok(())
    }

    /// An upgrade that removes and adds the same procedure is rejected.
    #[test]
    fn upgrade_note_rejects_invalid_code_upgrade() {
        let result = upgrade_note(1, 0).add_procedure(root(0)).build();

        assert_matches!(result, Err(NoteError::Other { source: Some(source), .. })
            if matches!(
                source.downcast_ref::<AccountCodeUpgradeError>(),
                Some(AccountCodeUpgradeError::ProcedureRemovedAndAdded(procedure))
                    if *procedure == root(0)
            )
        );
    }
}
