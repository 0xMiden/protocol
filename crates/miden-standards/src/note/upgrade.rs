use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use miden_protocol::account::{AccountCodeUpgrade, AccountId, AccountProcedureRoot};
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
use miden_protocol::{Felt, MAX_NOTE_STORAGE_ITEMS, Word};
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

/// An Upgrade note: upgrades the code of the network account that consumes it by calling the
/// `upgrade` procedure of its [`UpgradeManager`](crate::account::upgrade::UpgradeManager)
/// component.
///
/// The note's storage holds the [`AccountCodeUpgrade`] as
/// `[num_removed, num_added, 0, 0, NEW_AUTH_ROOT, [REMOVED_ROOT*], [ADDED_ROOT*]]`, where the roots
/// in each list are sorted in ascending order and `NEW_AUTH_ROOT` is the empty word if the upgrade
/// keeps the current authentication procedure. The note script inserts the
/// [advice map entries](AccountCodeUpgrade::to_advice_map_entries) of the upgrade, from which the
/// transaction kernel and host load the upgrade. If the transaction already provides a different
/// value under one of their keys through the advice map, consuming the note fails.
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
    code_upgrade: AccountCodeUpgrade,
    serial_number: Word,
    attachments: NoteAttachments,
}

#[bon::bon]
impl UpgradeNote {
    /// Builds a new [`UpgradeNote`] that removes the procedures set with the builder's `remove`,
    /// adds the procedures set with `add` and replaces the authentication procedure with the one
    /// set with `replace_auth` in the code of `target`.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the procedures do not form a valid [`AccountCodeUpgrade`] (see
    ///   [`AccountCodeUpgrade::new`]).
    /// - more than [`Self::MAX_NUM_PROCEDURE_ROOTS`] procedures are removed and added in total.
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
        sender: AccountId,
        target: AccountId,
        serial_number: Word,
    ) -> Result<Self, NoteError> {
        let num_procedure_roots = removed_procedures.len() + added_procedures.len();
        if num_procedure_roots > Self::MAX_NUM_PROCEDURE_ROOTS {
            return Err(NoteError::other(format!(
                "upgrade note can remove and add at most {} procedures, but the upgrade removes \
                 and adds {num_procedure_roots}",
                Self::MAX_NUM_PROCEDURE_ROOTS
            )));
        }

        let code_upgrade =
            AccountCodeUpgrade::new(removed_procedures, added_procedures, new_auth_procedure)
                .map_err(|err| {
                    NoteError::other_with_source(
                        "upgrade note carries an invalid code upgrade",
                        err,
                    )
                })?;

        // Bind the note to `target`.
        NetworkAccountTarget::ensure_presence(&mut attachments, target).map_err(|err| {
            NoteError::other_with_source(
                "failed to bind the upgrade note to its target account",
                err,
            )
        })?;

        let attachments = NoteAttachments::new(attachments)?;

        Ok(Self {
            sender,
            target,
            code_upgrade,
            serial_number,
            attachments,
        })
    }
}

impl UpgradeNote {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Number of storage items that precede the procedure roots: a header word with the numbers of
    /// removed and added procedures, and the root of the new authentication procedure.
    ///
    /// Must be kept in sync with `NUM_HEADER_STORAGE_ITEMS` in the note script.
    const NUM_HEADER_STORAGE_ITEMS: usize = 2 * Word::NUM_ELEMENTS;

    /// The maximum number of procedures an Upgrade note removes and adds in total, which is the
    /// number of procedure roots that fit into the note storage.
    pub const MAX_NUM_PROCEDURE_ROOTS: usize =
        (MAX_NOTE_STORAGE_ITEMS - Self::NUM_HEADER_STORAGE_ITEMS) / Word::NUM_ELEMENTS;

    /// Numbers of storage items of an Upgrade note: the header and four items per procedure root.
    ///
    /// The note script rejects storage whose number of items does not match the numbers of
    /// procedure roots in its header.
    pub const NUM_STORAGE_ITEMS: NumStorageItems = NumStorageItems::Range {
        min: Self::NUM_HEADER_STORAGE_ITEMS,
        max: Self::NUM_HEADER_STORAGE_ITEMS + Self::MAX_NUM_PROCEDURE_ROOTS * Word::NUM_ELEMENTS,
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

    /// Returns the code upgrade the note applies to the target account.
    pub fn code_upgrade(&self) -> &AccountCodeUpgrade {
        &self.code_upgrade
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

    /// Returns the storage items of an Upgrade note that applies `code_upgrade`, see
    /// [`UpgradeNote`] for the layout.
    fn storage_items(code_upgrade: &AccountCodeUpgrade) -> Vec<Felt> {
        let header = [
            Felt::from(code_upgrade.removed_procedures().len() as u32),
            Felt::from(code_upgrade.added_procedures().len() as u32),
            Felt::ZERO,
            Felt::ZERO,
        ];
        let new_auth_procedure =
            code_upgrade.new_auth_procedure().map_or(Word::empty(), Word::from);
        let roots = code_upgrade
            .removed_procedures()
            .iter()
            .chain(code_upgrade.added_procedures())
            .flat_map(AccountProcedureRoot::as_elements);

        header.into_iter().chain(new_auth_procedure).chain(roots.copied()).collect()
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
    pub fn add(mut self, root: AccountProcedureRoot) -> Self {
        self.added_procedures.insert(root);
        self
    }

    /// Removes the procedure with `root` from the procedures that follow the authentication
    /// procedure.
    pub fn remove(mut self, root: AccountProcedureRoot) -> Self {
        self.removed_procedures.insert(root);
        self
    }

    /// Replaces the authentication procedure with the procedure with `root`.
    pub fn replace_auth(mut self, root: AccountProcedureRoot) -> Self {
        self.new_auth_procedure = Some(root);
        self
    }

    /// Sets the procedures that the note removes, adds and replaces to those of `code_upgrade`,
    /// replacing any procedures set before.
    pub fn code_upgrade(mut self, code_upgrade: AccountCodeUpgrade) -> Self {
        self.removed_procedures = code_upgrade.removed_procedures().clone();
        self.added_procedures = code_upgrade.added_procedures().clone();
        self.new_auth_procedure = code_upgrade.new_auth_procedure();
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
        // Upgrade notes carry no assets and are always public for network execution; the code
        // upgrade lives in the note storage.
        let metadata = PartialNoteMetadata::new(note.sender, NoteType::Public)
            .with_tag(NoteTag::with_account_target(note.target));
        let storage = NoteStorage::new(UpgradeNote::storage_items(&note.code_upgrade))
            .expect("upgrade note constructor should limit the number of procedure roots");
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
        let builder = (0..num_removed).fold(builder, |builder, seed| builder.remove(root(seed)));
        (num_removed..num_removed + num_added)
            .fold(builder, |builder, seed| builder.add(root(seed)))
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
            .remove(root(1))
            .add(root(2))
            .add(root(3))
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
        assert_eq!(note.code_upgrade(), &expected_upgrade);

        let note = Note::from(note);
        assert_eq!(note.metadata().note_type(), NoteType::Public);
        assert_eq!(note.metadata().tag(), NoteTag::with_account_target(target));
        assert_eq!(note.assets().num_assets(), 0);
        let expected_storage: Vec<Felt> = [1u32, 2, 0, 0]
            .into_iter()
            .map(Felt::from)
            .chain(Word::from(root(4)))
            .chain([root(1), root(2), root(3)].into_iter().flat_map(Word::from))
            .collect();
        assert_eq!(note.storage().items(), expected_storage);
        assert_eq!(NetworkAccountTarget::try_from(note.attachments())?.target_id(), target);

        Ok(())
    }

    /// An upgrade with as many procedure roots as fit into the note storage is accepted, and one
    /// more root is rejected.
    #[test]
    fn upgrade_note_rejects_too_many_procedure_roots() -> anyhow::Result<()> {
        let max_num_roots = UpgradeNote::MAX_NUM_PROCEDURE_ROOTS as u32;

        let note = Note::from(upgrade_note(max_num_roots / 2, max_num_roots / 2).build()?);
        assert_eq!(note.storage().items().len(), MAX_NOTE_STORAGE_ITEMS);

        assert_matches!(
            upgrade_note(max_num_roots / 2, max_num_roots / 2 + 1).build(),
            Err(NoteError::Other { error_msg, .. }) if error_msg.contains("at most 254 procedures")
        );

        Ok(())
    }

    /// An upgrade that removes and adds the same procedure is rejected.
    #[test]
    fn upgrade_note_rejects_invalid_code_upgrade() {
        let result = upgrade_note(1, 0).add(root(0)).build();

        assert_matches!(result, Err(NoteError::Other { source: Some(source), .. })
            if matches!(
                source.downcast_ref::<AccountCodeUpgradeError>(),
                Some(AccountCodeUpgradeError::ProcedureRemovedAndAdded(procedure))
                    if *procedure == root(0)
            )
        );
    }
}
