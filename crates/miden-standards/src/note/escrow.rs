use alloc::vec::Vec;

use miden_protocol::account::AccountId;
use miden_protocol::assembly::Path;
use miden_protocol::asset::{Asset, AssetAmount};
use miden_protocol::errors::NoteError;
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteRecipient,
    NoteScript,
    NoteScriptRoot,
    NoteStorage,
    NoteTag,
    NoteType,
    PartialNoteMetadata,
};
use miden_protocol::utils::sync::LazyLock;
use miden_protocol::{Felt, ONE, Word};
use rand::{Rng, RngExt};

use crate::StandardsLib;
use crate::note::P2idNoteStorage;

// NOTE SCRIPT
// ================================================================================================

/// Path to the `ESCROW` note script procedure in the standards library.
const ESCROW_SCRIPT_PATH: &str = "::miden::standards::notes::escrow::main";

// Initialize the ESCROW note script only once
static ESCROW_SCRIPT: LazyLock<NoteScript> = LazyLock::new(|| {
    let standards_lib = StandardsLib::default();
    let path = Path::new(ESCROW_SCRIPT_PATH);
    NoteScript::from_package_reference(standards_lib.as_ref(), path)
        .expect("Standards library contains ESCROW note script procedure")
});

// ESCROW NOTE
// ================================================================================================

/// An `ESCROW` note: holds one asset and pays it out only in a transaction that first consumes the
/// note it commits to, its sibling note, and that delivers the assets it names to the note's
/// sender.
///
/// # Consumption
///
/// The note is consumed by a transaction that consumes exactly two notes, the sibling note first
/// and the `ESCROW` note second. The sibling note is identified by its script root and its storage
/// commitment. No output note exists before the first input note is executed, so the two output
/// notes that must exist when the `ESCROW` note is executed are created while the sibling note is
/// executed:
///
/// - the delivery note, the first output note. It must have the recipient
///   [`EscrowNote::delivery_recipient`], i.e. be a `P2ID` note for the note's sender whose serial
///   number is derived from the note's serial number, hold exactly the delivery assets, be
///   [private](NoteType::Private) and be sealed.
/// - the payment note, the second output note, which the sibling note leaves unsealed. The script
///   checks nothing else about it: its recipient is whatever the sibling note chose.
///
/// The script removes the asset the note was created with from the note, adds it to the consuming
/// account's vault and moves it from the vault into the payment note, which it seals.
/// [`EscrowNote::payment_assets`] returns the assets it adds to that note. An `ESCROW` note that is
/// consumed together with another note therefore either fails or pays the whole asset it was
/// created with into the second output note, which is then final.
///
/// The delivery note is derived from the note's sender and serial number. The account that
/// consumes the note knows both, so it can compute the delivery note and its nullifier, and sees
/// when the delivery note is consumed. Any party that knows the note's sender, its serial number
/// and the delivered assets can do the same once the delivery note is created: it computes the
/// delivery note's details commitment, finds the published output note with that commitment and
/// takes the note's metadata, which the ID and the nullifier also depend on, from it.
///
/// The script does not check the delivery note's attachments. The faucet of a delivered asset may
/// add an attachment when the note is sealed, which changes the delivery note's ID and nullifier.
/// The `ESCROW` note's creator then finds the delivery note among the output notes of the
/// transaction that consumed its `ESCROW` note.
///
/// # What the sibling commitment covers
///
/// The script identifies the sibling note by its script root and storage commitment only, so the
/// creator needs neither the sibling's serial number nor its note ID. It checks neither the
/// sibling's sender, nor its serial number, nor its assets, and any account other than the note's
/// sender can consume the pair. The delivery is checked on the delivery note itself. Where the
/// payment goes is up to the sibling note, so the creator must only commit to a script and storage
/// that send it where the creator agreed to.
///
/// # Reclaim
///
/// The note's sender can consume the note at any time, which returns the asset to it. The
/// reclaiming transaction must consume no other note, so a reclaim never shares a transaction with
/// a sibling note.
///
/// # Privacy of the sender
///
/// The note's sender is not linked to the transaction that consumes the note only if the note is
/// [private](NoteType::Private) and is consumed as an authenticated input note, i.e. once the note
/// is in a committed block. A transaction that consumes it as an unauthenticated input note
/// publishes the note's ID and metadata, which includes the sender.
///
/// Construct one with the [builder](EscrowNote::builder); convert it into a protocol [`Note`]
/// infallibly via `Note::from`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowNote {
    sender: AccountId,
    asset: Asset,
    serial_number: Word,
    note_type: NoteType,
    tag: NoteTag,
    storage: EscrowNoteStorage,
}

#[bon::bon]
impl EscrowNote {
    /// Builds a new [`EscrowNote`] that pays `asset` once a note with `sibling_script_root` and
    /// `sibling_storage_commitment` has delivered `delivery_assets` to `sender`.
    ///
    /// Prefer the builder's `generate_serial_number` over supplying a serial number by hand. The
    /// serial number must be unique among the `ESCROW` notes of `sender`: the delivery note is
    /// derived from it, so two `ESCROW` notes of one sender with the same serial number expect the
    /// same delivery note.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The asset is a zero-amount fungible asset.
    /// - `delivery_assets` is empty.
    #[builder]
    pub fn new(
        sender: AccountId,
        #[builder(into)] asset: Asset,
        sibling_script_root: NoteScriptRoot,
        /// The commitment to the sibling note's storage (see [`NoteStorage::commitment`]).
        sibling_storage_commitment: Word,
        /// The assets of the delivery note, in the order in which they are added to it.
        delivery_assets: NoteAssets,
        serial_number: Word,
        /// Defaults to [`NoteType::Private`].
        #[builder(default)]
        note_type: NoteType,
        /// Defaults to the default [`NoteTag`], as the note names no account that consumes it.
        #[builder(default)]
        tag: NoteTag,
    ) -> Result<Self, NoteError> {
        if asset.as_fungible().is_some_and(|asset| asset.amount() == AssetAmount::ZERO) {
            return Err(NoteError::other("ESCROW note asset must be non-zero"));
        }

        let storage = EscrowNoteStorage::new(
            sibling_script_root,
            sibling_storage_commitment,
            delivery_assets.commitment(),
        )?;

        Ok(Self {
            sender,
            asset,
            serial_number,
            note_type,
            tag,
            storage,
        })
    }
}

impl EscrowNote {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Expected number of storage items of the `ESCROW` note.
    pub const NUM_STORAGE_ITEMS: usize = EscrowNoteStorage::NUM_ITEMS;

    /// Expected number of assets of the `ESCROW` note.
    ///
    /// Must match `NUM_ASSETS` in `asm/standards/notes/escrow.masm`.
    pub const NUM_ASSETS: usize = 1;

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the script of the `ESCROW` note.
    pub fn script() -> NoteScript {
        ESCROW_SCRIPT.clone()
    }

    /// Returns the `ESCROW` note script root.
    pub fn script_root() -> NoteScriptRoot {
        ESCROW_SCRIPT.root()
    }

    /// Returns the account ID of the note's sender, which can reclaim the note.
    pub fn sender(&self) -> AccountId {
        self.sender
    }

    /// Returns the asset held by the note.
    pub fn asset(&self) -> Asset {
        self.asset
    }

    /// Returns the note's serial number.
    pub fn serial_number(&self) -> Word {
        self.serial_number
    }

    /// Returns the note's type.
    pub fn note_type(&self) -> NoteType {
        self.note_type
    }

    /// Returns the note's tag.
    pub fn tag(&self) -> NoteTag {
        self.tag
    }

    /// Returns the note's storage.
    pub fn storage(&self) -> &EscrowNoteStorage {
        &self.storage
    }

    /// Returns the assets the `ESCROW` script adds to the payment note when the note is consumed
    /// after its sibling note.
    pub fn payment_assets(&self) -> NoteAssets {
        self.assets()
    }

    /// Returns the recipient the delivery note must have for this note to pay out (see
    /// [`EscrowNote::compute_delivery_recipient`]).
    pub fn delivery_recipient(&self) -> NoteRecipient {
        Self::compute_delivery_recipient(self.sender, self.serial_number)
    }

    /// Returns the recipient of the delivery note of an `ESCROW` note with the given sender and
    /// serial number: a `P2ID` note for `sender` whose serial number is `serial_number` with its
    /// first element incremented by one.
    ///
    /// Mirrors `compute_delivery_recipient` in the note script.
    pub fn compute_delivery_recipient(sender: AccountId, serial_number: Word) -> NoteRecipient {
        let delivery_serial_number = Word::from([
            serial_number[0] + ONE,
            serial_number[1],
            serial_number[2],
            serial_number[3],
        ]);

        P2idNoteStorage::new(sender).into_recipient(delivery_serial_number)
    }

    /// Returns the assets held by the note.
    fn assets(&self) -> NoteAssets {
        NoteAssets::new(vec![self.asset])
            .expect("a single asset never exceeds the note asset limit")
    }
}

// BUILDER EXTENSIONS
// ================================================================================================

impl<S: escrow_note_builder::State> EscrowNoteBuilder<S>
where
    S::SerialNumber: escrow_note_builder::IsUnset,
{
    /// Draws a serial number from `rng` and sets it on the builder.
    pub fn generate_serial_number(
        self,
        rng: &mut impl Rng,
    ) -> EscrowNoteBuilder<escrow_note_builder::SetSerialNumber<S>> {
        self.serial_number(rng.random())
    }
}

// CONVERSIONS
// ================================================================================================

impl From<EscrowNote> for Note {
    fn from(note: EscrowNote) -> Self {
        let assets = note.assets();
        let metadata = PartialNoteMetadata::new(note.sender, note.note_type).with_tag(note.tag);

        Note::new(assets, metadata, note.storage.into_recipient(note.serial_number))
    }
}

// ESCROW NOTE STORAGE
// ================================================================================================

/// Canonical storage representation for an `ESCROW` note.
///
/// Commits to the script root and the storage commitment of the sibling note, and holds the
/// assets commitment of the delivery note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowNoteStorage {
    sibling_script_root: NoteScriptRoot,
    sibling_storage_commitment: Word,
    delivery_assets_commitment: Word,
}

impl EscrowNoteStorage {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Number of storage items in this layout.
    pub const NUM_ITEMS: usize = 12;

    // Indices of the storage items. Must match the `*_PTR` offsets from `STORAGE_PTR` in
    // `asm/standards/notes/escrow.masm`. Each word occupies four items.
    const SIBLING_SCRIPT_ROOT_IDX: usize = 0;
    const SIBLING_STORAGE_COMMITMENT_IDX: usize = 4;
    const DELIVERY_ASSETS_COMMITMENT_IDX: usize = 8;

    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates new `ESCROW` note storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `delivery_assets_commitment` is the commitment to an empty list of assets.
    pub fn new(
        sibling_script_root: NoteScriptRoot,
        sibling_storage_commitment: Word,
        delivery_assets_commitment: Word,
    ) -> Result<Self, NoteError> {
        if delivery_assets_commitment == NoteAssets::default().commitment() {
            return Err(NoteError::other("ESCROW delivery assets must not be empty"));
        }

        Ok(Self {
            sibling_script_root,
            sibling_storage_commitment,
            delivery_assets_commitment,
        })
    }

    /// Consumes the storage and returns an `ESCROW` [`NoteRecipient`] with the provided serial
    /// number.
    pub fn into_recipient(self, serial_num: Word) -> NoteRecipient {
        NoteRecipient::new(serial_num, EscrowNote::script(), self.into())
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the script root of the sibling note.
    pub fn sibling_script_root(&self) -> NoteScriptRoot {
        self.sibling_script_root
    }

    /// Returns the storage commitment of the sibling note.
    pub fn sibling_storage_commitment(&self) -> Word {
        self.sibling_storage_commitment
    }

    /// Returns the commitment to the assets of the delivery note (see
    /// [`NoteAssets::commitment`]).
    pub fn delivery_assets_commitment(&self) -> Word {
        self.delivery_assets_commitment
    }
}

impl From<EscrowNoteStorage> for NoteStorage {
    fn from(storage: EscrowNoteStorage) -> Self {
        // the item order must match the `*_IDX` constants that `try_from` decodes with
        let mut items = Vec::with_capacity(EscrowNoteStorage::NUM_ITEMS);
        items.extend_from_slice(storage.sibling_script_root.as_word().as_elements());
        items.extend_from_slice(storage.sibling_storage_commitment.as_elements());
        items.extend_from_slice(storage.delivery_assets_commitment.as_elements());

        NoteStorage::new(items)
            .expect("number of storage items should not exceed max storage items")
    }
}

impl TryFrom<&[Felt]> for EscrowNoteStorage {
    type Error = NoteError;

    /// Decodes `ESCROW` note storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the number of items is not [`EscrowNoteStorage::NUM_ITEMS`].
    /// - the delivery assets commitment is the commitment to an empty list of assets.
    fn try_from(note_storage: &[Felt]) -> Result<Self, Self::Error> {
        if note_storage.len() != Self::NUM_ITEMS {
            return Err(NoteError::InvalidNoteStorageLength {
                expected: Self::NUM_ITEMS,
                actual: note_storage.len(),
            });
        }

        let word_at = |idx: usize| {
            Word::new([
                note_storage[idx],
                note_storage[idx + 1],
                note_storage[idx + 2],
                note_storage[idx + 3],
            ])
        };

        Self::new(
            NoteScriptRoot::from_raw(word_at(Self::SIBLING_SCRIPT_ROOT_IDX)),
            word_at(Self::SIBLING_STORAGE_COMMITMENT_IDX),
            word_at(Self::DELIVERY_ASSETS_COMMITMENT_IDX),
        )
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use miden_protocol::account::AccountType;
    use miden_protocol::asset::FungibleAsset;
    use miden_protocol::crypto::rand::EidosRandomCoin;

    use super::*;
    use crate::note::{P2idNote, StandardNote};

    fn account_id(account_type: AccountType, seed: u8) -> AccountId {
        AccountId::builder().account_type(account_type).build_with_seed([seed; 32])
    }

    fn sender() -> AccountId {
        account_id(AccountType::Private, 1)
    }

    fn asset(amount: u64) -> FungibleAsset {
        FungibleAsset::new(account_id(AccountType::Public, 3), amount).unwrap()
    }

    fn sibling_storage_commitment() -> Word {
        Word::from([5, 6, 7, 8u32])
    }

    fn delivery_assets() -> NoteAssets {
        let delivered = FungibleAsset::new(account_id(AccountType::Public, 4), 7).unwrap();
        NoteAssets::new(vec![delivered.into()]).unwrap()
    }

    fn storage() -> EscrowNoteStorage {
        EscrowNoteStorage::new(
            P2idNote::script_root(),
            sibling_storage_commitment(),
            delivery_assets().commitment(),
        )
        .unwrap()
    }

    /// The builder produces a private note with the default tag, the single asset and the 12
    /// storage items: the sibling's script root and storage commitment and the delivery assets
    /// commitment.
    #[test]
    fn builder_builds_private_escrow_note() {
        let mut rng = EidosRandomCoin::new(Word::empty());

        let escrow = EscrowNote::builder()
            .sender(sender())
            .asset(asset(100))
            .sibling_script_root(P2idNote::script_root())
            .sibling_storage_commitment(sibling_storage_commitment())
            .delivery_assets(delivery_assets())
            .generate_serial_number(&mut rng)
            .build()
            .unwrap();

        assert_eq!(escrow.storage(), &storage());
        assert_eq!(escrow.payment_assets().iter().collect::<Vec<_>>(), [&Asset::from(asset(100))]);

        let note = Note::from(escrow.clone());
        assert_eq!(note.metadata().sender(), sender());
        assert_eq!(note.metadata().note_type(), NoteType::Private);
        assert_eq!(note.metadata().tag(), NoteTag::default());
        assert_eq!(note.assets(), &escrow.payment_assets());
        assert_eq!(note.attachments().num_attachments(), 0);
        assert_eq!(note.script().root(), EscrowNote::script_root());

        let items = note.storage().items();
        assert_eq!(items.len(), EscrowNote::NUM_STORAGE_ITEMS);
        assert_eq!(&items[..4], P2idNote::script_root().as_word().as_elements());
        assert_eq!(&items[4..8], sibling_storage_commitment().as_elements());
        assert_eq!(&items[8..], delivery_assets().commitment().as_elements());
    }

    /// The delivery recipient is the `P2ID` recipient for the note's sender whose serial number is
    /// the note's serial number with its first element incremented by one.
    #[test]
    fn delivery_recipient_is_p2id_recipient_for_sender_with_derived_serial_number() {
        let escrow = EscrowNote::builder()
            .sender(sender())
            .asset(asset(100))
            .sibling_script_root(P2idNote::script_root())
            .sibling_storage_commitment(sibling_storage_commitment())
            .delivery_assets(delivery_assets())
            .serial_number(Word::from([1, 2, 3, 4u32]))
            .build()
            .unwrap();

        let recipient = escrow.delivery_recipient();
        assert_eq!(recipient.script().root(), P2idNote::script_root());
        assert_eq!(recipient.serial_num(), Word::from([2, 2, 3, 4u32]));
        assert_eq!(
            P2idNoteStorage::try_from(recipient.storage().items()).unwrap().target(),
            sender()
        );
        assert_eq!(
            recipient,
            P2idNoteStorage::new(sender()).into_recipient(Word::from([2, 2, 3, 4u32]))
        );
    }

    /// The builder's note type and tag override the defaults.
    #[test]
    fn builder_sets_note_type_and_tag() {
        let tag = NoteTag::new(42);

        let escrow = EscrowNote::builder()
            .sender(sender())
            .asset(asset(100))
            .sibling_script_root(P2idNote::script_root())
            .sibling_storage_commitment(sibling_storage_commitment())
            .delivery_assets(delivery_assets())
            .serial_number(Word::empty())
            .note_type(NoteType::Public)
            .tag(tag)
            .build()
            .unwrap();

        let note = Note::from(escrow);
        assert_eq!(note.metadata().note_type(), NoteType::Public);
        assert_eq!(note.metadata().tag(), tag);
    }

    #[rstest::rstest]
    #[case::zero_amount_asset(asset(0), delivery_assets(), "must be non-zero")]
    #[case::empty_delivery_assets(asset(100), NoteAssets::default(), "must not be empty")]
    fn builder_rejects_invalid_assets(
        #[case] asset: FungibleAsset,
        #[case] delivery_assets: NoteAssets,
        #[case] expected_message: &str,
    ) {
        let err = EscrowNote::builder()
            .sender(sender())
            .asset(asset)
            .sibling_script_root(P2idNote::script_root())
            .sibling_storage_commitment(sibling_storage_commitment())
            .delivery_assets(delivery_assets)
            .serial_number(Word::empty())
            .build()
            .expect_err("invalid assets must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains(expected_message))
        });
    }

    #[test]
    fn standard_note_detects_escrow_script_root() {
        assert_eq!(
            StandardNote::from_script_root(EscrowNote::script_root()),
            Some(StandardNote::ESCROW)
        );
    }

    // STORAGE TESTS
    // --------------------------------------------------------------------------------------------

    #[test]
    fn storage_round_trips_through_note_storage() {
        let encoded = NoteStorage::from(storage());
        let decoded = EscrowNoteStorage::try_from(encoded.items()).unwrap();

        assert_eq!(decoded, storage());
    }

    #[rstest::rstest]
    #[case::too_few(EscrowNoteStorage::NUM_ITEMS - 1)]
    #[case::too_many(EscrowNoteStorage::NUM_ITEMS + 1)]
    fn try_from_invalid_length_fails(#[case] num_items: usize) {
        let items = vec![Felt::ZERO; num_items];

        let err =
            EscrowNoteStorage::try_from(items.as_slice()).expect_err("wrong length must fail");

        assert_matches!(
            err,
            NoteError::InvalidNoteStorageLength { expected: EscrowNoteStorage::NUM_ITEMS, actual }
                if actual == num_items
        );
    }

    #[test]
    fn try_from_empty_delivery_assets_commitment_fails() {
        let mut items = NoteStorage::from(storage()).items().to_vec();
        items[8..].copy_from_slice(NoteAssets::default().commitment().as_elements());

        let err = EscrowNoteStorage::try_from(items.as_slice())
            .expect_err("the commitment to no assets must fail");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains("must not be empty"))
        });
    }
}
