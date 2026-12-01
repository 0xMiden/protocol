use alloc::vec::Vec;

use miden_protocol::account::AccountId;
use miden_protocol::assembly::Path;
use miden_protocol::asset::{Asset, AssetAmount, NonFungibleAsset};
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
use miden_protocol::{Felt, Hasher, Word};
use rand::{Rng, RngExt};

use crate::{MINT_ON_PAYMENT_SENDER_COMMITMENT_DOMAIN, StandardsLib};

// NOTE SCRIPT
// ================================================================================================

/// Path to the `MINT_ON_PAYMENT` note script procedure in the standards library.
const MINT_ON_PAYMENT_SCRIPT_PATH: &str = "::miden::standards::notes::mint_on_payment::main";

// Initialize the MINT_ON_PAYMENT note script only once
static MINT_ON_PAYMENT_SCRIPT: LazyLock<NoteScript> = LazyLock::new(|| {
    let standards_lib = StandardsLib::default();
    let path = Path::new(MINT_ON_PAYMENT_SCRIPT_PATH);
    NoteScript::from_package_reference(standards_lib.as_ref(), path)
        .expect("Standards library contains MINT_ON_PAYMENT note script procedure")
});

// MINT ON PAYMENT NOTE
// ================================================================================================

/// A `MINT_ON_PAYMENT` note: makes a non-fungible faucet mint an asset in a transaction that pays
/// the agreed asset to the agreed recipient.
///
/// The note names the payment it requires, but neither who makes it nor who receives the minted
/// asset: it is created before either is known. It holds no assets.
///
/// # Consumption
///
/// The faucet of the asset consumes the note in a transaction that consumes exactly two notes,
/// the `MINT_ON_PAYMENT` note first and an [`EscrowNote`](crate::note::EscrowNote) second. The
/// `ESCROW` note must have been created with exactly the payment asset. The script creates the
/// transaction's first two output notes:
///
/// - the minted note, a [private](NoteType::Private) note with the default tag for the recipient
///   the faucet passes as the note arguments (see [`MintOnPaymentNote::note_args`]). It holds
///   [`MintOnPaymentNoteStorage::minted_assets`] and is sealed.
/// - the payment note, a private note with the default tag for the payment recipient, which the
///   script leaves empty and unsealed: see [`MintOnPaymentNoteStorage::payment_note`].
///
/// An `ESCROW` note that is consumed together with another note either fails or pays the whole
/// asset it was created with into the second output note and seals it. The asset is therefore
/// minted only in a transaction that pays the payment asset to the payment recipient.
///
/// The script neither chooses the recipient of the minted note nor checks the storage of the
/// `ESCROW` note. The `ESCROW` note decides for itself whether it commits to this note and whether
/// the minted note is the one its sender expects. Its sender identifies this note by
/// [`MintOnPaymentNote::script_root`] and [`MintOnPaymentNoteStorage::commitment`], and expects
/// [`MintOnPaymentNoteStorage::minted_assets`] at a recipient of its own.
///
/// Only the faucet named by the asset can mint it: the faucet's `mint_and_send` procedure rejects
/// an asset of another faucet. The note is for non-fungible faucets only. The faucet's mint policy
/// runs while the `MINT_ON_PAYMENT` note is the active note and must accept the mint.
///
/// Anyone can create a `MINT_ON_PAYMENT` note for an asset of the faucet. The faucet must
/// therefore only consume a `MINT_ON_PAYMENT` note whose asset and payment it agreed to.
///
/// # Sender commitment
///
/// The note storage commits to the note's serial number and sender (see
/// [`MintOnPaymentNoteStorage::compute_sender_commitment`]). A note with the same storage that has
/// another serial number or another sender mints nothing: the asset is minted only through the
/// sender's own note, and not once the sender has cancelled it. The note storage can therefore be
/// shown to a prospective sender of the `ESCROW` note, which then identifies the note by its
/// script root and storage commitment.
///
/// # Privacy of the sender
///
/// The note is always [private](NoteType::Private): a public note publishes its serial number,
/// storage and sender. The serial number must be random and must not be shared with a party that
/// is shown the note storage: together they identify the note, and thereby its sender, on chain.
///
/// The sender also stays hidden from that party only if the faucet consumes the note as an
/// authenticated input note, i.e. once the note is in a committed block. A transaction that
/// consumes it as an unauthenticated input note publishes the note's ID and metadata, which
/// includes the sender, next to the nullifier of the `ESCROW` note.
///
/// # Cancellation
///
/// The note's sender can consume the note at any time, which mints nothing. The cancelling
/// transaction must consume no other note, so a cancellation never shares a transaction with an
/// `ESCROW` note. The faucet of the asset can therefore not be the note's sender.
///
/// # Limits
///
/// The script does not tie the asset value to the payment. The faucet can mint the same asset
/// through another note, whose payment can come from a party that was shown that note's storage.
/// This note can then no longer be consumed by the faucet.
///
/// Construct one with the [builder](MintOnPaymentNote::builder); convert it into a protocol
/// [`Note`] infallibly via `Note::from`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintOnPaymentNote {
    sender: AccountId,
    serial_number: Word,
    tag: NoteTag,
    storage: MintOnPaymentNoteStorage,
}

#[bon::bon]
impl MintOnPaymentNote {
    /// Builds a new [`MintOnPaymentNote`] that mints `asset` once `payment_asset` is paid to
    /// `payment_recipient`.
    ///
    /// Prefer the builder's `generate_serial_number` over supplying a serial number by hand.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `sender` is the faucet of `asset`, which could only cancel the note.
    /// - `payment_asset` is a zero-amount fungible asset.
    #[builder]
    pub fn new(
        sender: AccountId,
        asset: NonFungibleAsset,
        /// The recipient digest of the payment note (see [`NoteRecipient::digest`]).
        ///
        /// Must be built from a fresh serial number for every `MINT_ON_PAYMENT` note: payment
        /// notes with the same recipient, asset, tag and sender are the same note.
        payment_recipient: Word,
        /// The asset of the payment note, which is the asset the `ESCROW` note must hold.
        #[builder(into)]
        payment_asset: Asset,
        serial_number: Word,
        /// Defaults to the default [`NoteTag`].
        #[builder(default)]
        tag: NoteTag,
    ) -> Result<Self, NoteError> {
        if sender == asset.faucet_id() {
            return Err(NoteError::other(
                "MINT_ON_PAYMENT note sender must not be the faucet of the asset",
            ));
        }

        if payment_asset
            .as_fungible()
            .is_some_and(|asset| asset.amount() == AssetAmount::ZERO)
        {
            return Err(NoteError::other("MINT_ON_PAYMENT note payment asset must be non-zero"));
        }

        let payment_assets = NoteAssets::new(vec![payment_asset])
            .expect("a single asset never exceeds the note asset limit");
        let storage = MintOnPaymentNoteStorage::new(
            asset,
            payment_recipient,
            payment_assets.commitment(),
            MintOnPaymentNoteStorage::compute_sender_commitment(serial_number, sender),
        )?;

        Ok(Self { sender, serial_number, tag, storage })
    }
}

impl MintOnPaymentNote {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Expected number of storage items of the `MINT_ON_PAYMENT` note.
    pub const NUM_STORAGE_ITEMS: usize = MintOnPaymentNoteStorage::NUM_ITEMS;

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the script of the `MINT_ON_PAYMENT` note.
    pub fn script() -> NoteScript {
        MINT_ON_PAYMENT_SCRIPT.clone()
    }

    /// Returns the `MINT_ON_PAYMENT` note script root.
    pub fn script_root() -> NoteScriptRoot {
        MINT_ON_PAYMENT_SCRIPT.root()
    }

    /// Returns the note arguments with which the faucet consumes a `MINT_ON_PAYMENT` note to mint
    /// the asset into a note with the recipient digest `minted_note_recipient` (see
    /// [`NoteRecipient::digest`]).
    ///
    /// Must match the layout in which the note script reads its `NOTE_ARGS`.
    pub fn note_args(minted_note_recipient: Word) -> Word {
        minted_note_recipient
    }

    /// Returns the account ID of the note's sender, which can cancel the note.
    pub fn sender(&self) -> AccountId {
        self.sender
    }

    /// Returns the note's serial number.
    pub fn serial_number(&self) -> Word {
        self.serial_number
    }

    /// Returns the note's tag.
    pub fn tag(&self) -> NoteTag {
        self.tag
    }

    /// Returns the note's storage.
    pub fn storage(&self) -> &MintOnPaymentNoteStorage {
        &self.storage
    }
}

// BUILDER EXTENSIONS
// ================================================================================================

impl<S: mint_on_payment_note_builder::State> MintOnPaymentNoteBuilder<S>
where
    S::SerialNumber: mint_on_payment_note_builder::IsUnset,
{
    /// Draws a serial number from `rng` and sets it on the builder.
    pub fn generate_serial_number(
        self,
        rng: &mut impl Rng,
    ) -> MintOnPaymentNoteBuilder<mint_on_payment_note_builder::SetSerialNumber<S>> {
        self.serial_number(rng.random())
    }
}

// CONVERSIONS
// ================================================================================================

impl From<MintOnPaymentNote> for Note {
    fn from(note: MintOnPaymentNote) -> Self {
        // the asset to mint lives in the note's storage; the note itself holds no assets
        let metadata = PartialNoteMetadata::new(note.sender, NoteType::Private).with_tag(note.tag);

        Note::new(NoteAssets::default(), metadata, note.storage.into_recipient(note.serial_number))
    }
}

// MINT ON PAYMENT NOTE STORAGE
// ================================================================================================

/// Canonical storage representation for a `MINT_ON_PAYMENT` note.
///
/// Holds the non-fungible asset to mint, the recipient digest and the assets commitment of the
/// payment note, and the commitment to the note's serial number and sender.
///
/// A party that is asked to make the payment decodes the storage it is shown with `try_from` and
/// checks it. It identifies the note by [`MintOnPaymentNote::script_root`] and
/// [`Self::commitment`], and receives [`Self::minted_assets`] in exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintOnPaymentNoteStorage {
    asset: NonFungibleAsset,
    payment_recipient: Word,
    payment_assets_commitment: Word,
    sender_commitment: Word,
}

impl MintOnPaymentNoteStorage {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Number of storage items in this layout.
    pub const NUM_ITEMS: usize = 20;

    // Indices of the storage items. Must match the `*_PTR` offsets from `STORAGE_PTR` in
    // `asm/standards/notes/mint_on_payment.masm`. Each word occupies four items.
    const ASSET_ID_IDX: usize = 0;
    const ASSET_VALUE_IDX: usize = 4;
    const PAYMENT_RECIPIENT_IDX: usize = 8;
    const PAYMENT_ASSETS_COMMITMENT_IDX: usize = 12;
    const SENDER_COMMITMENT_IDX: usize = 16;

    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates new `MINT_ON_PAYMENT` note storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `payment_assets_commitment` is the commitment to an empty list of assets.
    pub fn new(
        asset: NonFungibleAsset,
        payment_recipient: Word,
        payment_assets_commitment: Word,
        sender_commitment: Word,
    ) -> Result<Self, NoteError> {
        if payment_assets_commitment == NoteAssets::default().commitment() {
            return Err(NoteError::other("MINT_ON_PAYMENT payment assets must not be empty"));
        }

        Ok(Self {
            asset,
            payment_recipient,
            payment_assets_commitment,
            sender_commitment,
        })
    }

    /// Consumes the storage and returns a `MINT_ON_PAYMENT` [`NoteRecipient`] with the provided
    /// serial number.
    pub fn into_recipient(self, serial_num: Word) -> NoteRecipient {
        NoteRecipient::new(serial_num, MintOnPaymentNote::script(), self.into())
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the asset to mint.
    pub fn asset(&self) -> NonFungibleAsset {
        self.asset
    }

    /// Returns the account ID of the faucet that mints the asset, the only account other than
    /// the note's sender that can consume the note.
    pub fn faucet_id(&self) -> AccountId {
        self.asset.faucet_id()
    }

    /// Returns the recipient digest of the payment note.
    pub fn payment_recipient(&self) -> Word {
        self.payment_recipient
    }

    /// Returns the commitment to the assets of the payment note (see
    /// [`NoteAssets::commitment`]).
    pub fn payment_assets_commitment(&self) -> Word {
        self.payment_assets_commitment
    }

    /// Returns the commitment to the note's serial number and sender.
    pub fn sender_commitment(&self) -> Word {
        self.sender_commitment
    }

    /// Returns the commitment to this storage (see [`NoteStorage::commitment`]), which together
    /// with [`MintOnPaymentNote::script_root`] identifies the note.
    pub fn commitment(&self) -> Word {
        NoteStorage::from(*self).commitment()
    }

    // OUTPUT NOTES
    // --------------------------------------------------------------------------------------------

    /// Returns the assets of the note the `MINT_ON_PAYMENT` script mints the asset into: a
    /// [private](NoteType::Private) note sent by the faucet, with the default [`NoteTag`], for the
    /// recipient the faucet passes as the note arguments.
    ///
    /// The minted note may carry an attachment that the faucet adds when the note is sealed, so
    /// its ID is not determined by its recipient and assets alone.
    pub fn minted_assets(&self) -> NoteAssets {
        NoteAssets::new(vec![self.asset.into()])
            .expect("a single asset never exceeds the note asset limit")
    }

    /// Returns the payment note of a transaction that mints through this note: the note with
    /// `recipient` that holds `asset`.
    ///
    /// It is a [private](NoteType::Private) note sent by the faucet, with the default
    /// [`NoteTag`]. The returned note has no attachments, which is the note the faucet creates
    /// unless the faucet of `asset` adds attachments to the notes its asset is moved into.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `recipient` is not the payment recipient in this storage.
    /// - `asset` is not the payment asset this storage commits to.
    pub fn payment_note(&self, recipient: NoteRecipient, asset: Asset) -> Result<Note, NoteError> {
        if recipient.digest() != self.payment_recipient {
            return Err(NoteError::other(
                "recipient is not the payment recipient of the MINT_ON_PAYMENT note",
            ));
        }

        let assets = NoteAssets::new(vec![asset])
            .expect("a single asset never exceeds the note asset limit");
        if assets.commitment() != self.payment_assets_commitment {
            return Err(NoteError::other(
                "asset is not the payment asset of the MINT_ON_PAYMENT note",
            ));
        }

        let metadata = PartialNoteMetadata::new(self.faucet_id(), NoteType::Private);

        Ok(Note::new(assets, metadata, recipient))
    }

    // SENDER COMMITMENT
    // --------------------------------------------------------------------------------------------

    /// Returns the commitment to the serial number and the sender of a `MINT_ON_PAYMENT` note: the
    /// hash of `serial_number` and `[sender_id_suffix, sender_id_prefix, 0, 0]` in the
    /// [`MINT_ON_PAYMENT_SENDER_COMMITMENT_DOMAIN`].
    ///
    /// Mirrors `assert_sender_committed` in the note script.
    pub fn compute_sender_commitment(serial_number: Word, sender: AccountId) -> Word {
        let sender =
            Word::from([sender.suffix(), sender.prefix().as_felt(), Felt::ZERO, Felt::ZERO]);

        Hasher::hash_double_word_in_domain(
            &[serial_number, sender],
            MINT_ON_PAYMENT_SENDER_COMMITMENT_DOMAIN,
        )
    }
}

impl From<MintOnPaymentNoteStorage> for NoteStorage {
    fn from(storage: MintOnPaymentNoteStorage) -> Self {
        // the item order must match the `*_IDX` constants that `try_from` decodes with
        let mut items = Vec::with_capacity(MintOnPaymentNoteStorage::NUM_ITEMS);
        items.extend_from_slice(storage.asset.to_id_word().as_elements());
        items.extend_from_slice(storage.asset.to_value_word().as_elements());
        items.extend_from_slice(storage.payment_recipient.as_elements());
        items.extend_from_slice(storage.payment_assets_commitment.as_elements());
        items.extend_from_slice(storage.sender_commitment.as_elements());

        NoteStorage::new(items)
            .expect("number of storage items should not exceed max storage items")
    }
}

impl TryFrom<&[Felt]> for MintOnPaymentNoteStorage {
    type Error = NoteError;

    /// Decodes `MINT_ON_PAYMENT` note storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the number of items is not [`MintOnPaymentNoteStorage::NUM_ITEMS`].
    /// - the asset ID and asset value do not form a non-fungible asset.
    /// - the payment assets commitment is the commitment to an empty list of assets.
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

        let asset = NonFungibleAsset::from_id_and_value_words(
            word_at(Self::ASSET_ID_IDX),
            word_at(Self::ASSET_VALUE_IDX),
        )
        .map_err(|err| {
            NoteError::other_with_source(
                "asset in MINT_ON_PAYMENT note storage is not a non-fungible asset",
                err,
            )
        })?;

        Self::new(
            asset,
            word_at(Self::PAYMENT_RECIPIENT_IDX),
            word_at(Self::PAYMENT_ASSETS_COMMITMENT_IDX),
            word_at(Self::SENDER_COMMITMENT_IDX),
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
    use miden_protocol::crypto::hash::eidos::domain::EidosDomain;
    use miden_protocol::crypto::rand::EidosRandomCoin;

    use super::*;
    use crate::MintOnPaymentSenderCommitmentDomain;
    use crate::note::{P2idNoteStorage, StandardNote};

    fn account_id(account_type: AccountType, seed: u8) -> AccountId {
        AccountId::builder().account_type(account_type).build_with_seed([seed; 32])
    }

    fn sender() -> AccountId {
        account_id(AccountType::Private, 1)
    }

    fn other_account() -> AccountId {
        account_id(AccountType::Private, 2)
    }

    fn asset() -> NonFungibleAsset {
        NonFungibleAsset::from_parts(
            account_id(AccountType::Public, 3),
            Word::from([1, 2, 3, 4u32]),
        )
    }

    fn payment_recipient() -> NoteRecipient {
        P2idNoteStorage::new(sender()).into_recipient(Word::from([5, 6, 7, 8u32]))
    }

    fn payment_asset(amount: u64) -> Asset {
        FungibleAsset::new(account_id(AccountType::Public, 4), amount).unwrap().into()
    }

    fn serial_number() -> Word {
        Word::from([9, 10, 11, 12u32])
    }

    fn storage() -> MintOnPaymentNoteStorage {
        MintOnPaymentNoteStorage::new(
            asset(),
            payment_recipient().digest(),
            NoteAssets::new(vec![payment_asset(100)]).unwrap().commitment(),
            MintOnPaymentNoteStorage::compute_sender_commitment(serial_number(), sender()),
        )
        .unwrap()
    }

    /// The builder produces a private note with the default tag, no assets and the 20 storage
    /// items: the asset ID and value, the payment recipient, the payment assets commitment and
    /// the commitment to the note's serial number and sender.
    #[test]
    fn builder_builds_private_asset_less_note() {
        let note = MintOnPaymentNote::builder()
            .sender(sender())
            .asset(asset())
            .payment_recipient(payment_recipient().digest())
            .payment_asset(payment_asset(100))
            .serial_number(serial_number())
            .build()
            .unwrap();

        assert_eq!(note.storage(), &storage());
        assert_eq!(note.storage().faucet_id(), asset().faucet_id());

        let note = Note::from(note);
        assert_eq!(note.metadata().sender(), sender());
        assert_eq!(note.metadata().note_type(), NoteType::Private);
        assert_eq!(note.metadata().tag(), NoteTag::default());
        assert!(note.assets().is_empty());
        assert_eq!(note.attachments().num_attachments(), 0);
        assert_eq!(note.script().root(), MintOnPaymentNote::script_root());
        assert_eq!(note.recipient().serial_num(), serial_number());
        assert_eq!(note.storage().commitment(), storage().commitment());

        let items = note.storage().items();
        assert_eq!(items.len(), MintOnPaymentNote::NUM_STORAGE_ITEMS);
        assert_eq!(&items[..8], Asset::from(asset()).as_elements().as_slice());
        assert_eq!(&items[8..12], payment_recipient().digest().as_elements());
        assert_eq!(&items[12..16], storage().payment_assets_commitment().as_elements());
        assert_eq!(&items[16..], storage().sender_commitment().as_elements());
    }

    /// The builder's tag overrides the default. The note is private whatever the builder is given.
    #[test]
    fn builder_sets_tag() {
        let tag = NoteTag::new(42);

        let note = MintOnPaymentNote::builder()
            .sender(sender())
            .asset(asset())
            .payment_recipient(payment_recipient().digest())
            .payment_asset(payment_asset(100))
            .generate_serial_number(&mut EidosRandomCoin::new(Word::empty()))
            .tag(tag)
            .build()
            .unwrap();

        let note = Note::from(note);
        assert_eq!(note.metadata().note_type(), NoteType::Private);
        assert_eq!(note.metadata().tag(), tag);
    }

    #[test]
    fn builder_rejects_faucet_as_sender() {
        let err = MintOnPaymentNote::builder()
            .sender(asset().faucet_id())
            .asset(asset())
            .payment_recipient(payment_recipient().digest())
            .payment_asset(payment_asset(100))
            .serial_number(serial_number())
            .build()
            .expect_err("the faucet as sender must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains("must not be the faucet"))
        });
    }

    #[test]
    fn builder_rejects_zero_amount_payment_asset() {
        let err = MintOnPaymentNote::builder()
            .sender(sender())
            .asset(asset())
            .payment_recipient(payment_recipient().digest())
            .payment_asset(payment_asset(0))
            .serial_number(serial_number())
            .build()
            .expect_err("a zero-amount payment asset must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains("payment asset must be non-zero"))
        });
    }

    #[test]
    fn standard_note_detects_mint_on_payment_script_root() {
        assert_eq!(
            StandardNote::from_script_root(MintOnPaymentNote::script_root()),
            Some(StandardNote::MINT_ON_PAYMENT)
        );
    }

    // STORAGE TESTS
    // --------------------------------------------------------------------------------------------

    #[test]
    fn storage_round_trips_through_note_storage() {
        let encoded = NoteStorage::from(storage());
        let decoded = MintOnPaymentNoteStorage::try_from(encoded.items()).unwrap();

        assert_eq!(decoded, storage());
    }

    #[rstest::rstest]
    #[case::too_few(MintOnPaymentNoteStorage::NUM_ITEMS - 1)]
    #[case::too_many(MintOnPaymentNoteStorage::NUM_ITEMS + 1)]
    fn try_from_invalid_length_fails(#[case] num_items: usize) {
        let items = vec![Felt::ZERO; num_items];

        let err = MintOnPaymentNoteStorage::try_from(items.as_slice())
            .expect_err("wrong length must fail");

        assert_matches!(
            err,
            NoteError::InvalidNoteStorageLength { expected: MintOnPaymentNoteStorage::NUM_ITEMS, actual }
                if actual == num_items
        );
    }

    #[test]
    fn try_from_fungible_asset_fails() {
        let mut items = NoteStorage::from(storage()).items().to_vec();
        items[..8].copy_from_slice(&payment_asset(100).as_elements());

        let err = MintOnPaymentNoteStorage::try_from(items.as_slice())
            .expect_err("a fungible asset must fail");

        assert_matches!(err, NoteError::Other { error_msg, source: Some(_), .. } => {
            assert!(error_msg.contains("not a non-fungible asset"));
        });
    }

    #[test]
    fn try_from_empty_payment_assets_commitment_fails() {
        let mut items = NoteStorage::from(storage()).items().to_vec();
        items[12..16].copy_from_slice(NoteAssets::default().commitment().as_elements());

        let err = MintOnPaymentNoteStorage::try_from(items.as_slice())
            .expect_err("the commitment to no assets must fail");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains("must not be empty"))
        });
    }

    // SENDER COMMITMENT TESTS
    // --------------------------------------------------------------------------------------------

    /// The domain tag hard-coded in the note script is the tag of the registered domain.
    #[test]
    fn sender_commitment_domain_tag_matches_note_script() {
        assert_eq!(MintOnPaymentSenderCommitmentDomain::TAG.as_u32(), 0x0280_0101);
    }

    #[test]
    fn sender_commitment_binds_serial_number_and_sender() {
        let commitment =
            MintOnPaymentNoteStorage::compute_sender_commitment(serial_number(), sender());

        assert_ne!(
            commitment,
            MintOnPaymentNoteStorage::compute_sender_commitment(serial_number(), other_account())
        );
        assert_ne!(
            commitment,
            MintOnPaymentNoteStorage::compute_sender_commitment(Word::empty(), sender())
        );
    }

    // OUTPUT NOTE TESTS
    // --------------------------------------------------------------------------------------------

    /// The minted note holds the asset, for the recipient the faucet names in the note arguments.
    #[test]
    fn minted_assets_are_the_asset_for_recipient_in_note_args() {
        let recipient = P2idNoteStorage::new(other_account()).into_recipient(Word::empty());

        assert_eq!(storage().minted_assets().iter().collect::<Vec<_>>(), [&Asset::from(asset())]);
        assert_eq!(MintOnPaymentNote::note_args(recipient.digest()), recipient.digest());
    }

    /// The payment note is a private note of the faucet with the default tag that holds the
    /// payment asset, for the payment recipient.
    #[test]
    fn payment_note_is_private_note_of_faucet_for_payment_recipient() {
        let payment = storage().payment_note(payment_recipient(), payment_asset(100)).unwrap();

        assert_eq!(payment.metadata().sender(), asset().faucet_id());
        assert_eq!(payment.metadata().note_type(), NoteType::Private);
        assert_eq!(payment.metadata().tag(), NoteTag::default());
        assert_eq!(payment.assets().commitment(), storage().payment_assets_commitment());
        assert_eq!(payment.recipient(), &payment_recipient());
        assert_eq!(payment.attachments().num_attachments(), 0);
    }

    #[rstest::rstest]
    #[case::other_recipient(
        P2idNoteStorage::new(other_account()).into_recipient(Word::empty()),
        payment_asset(100),
        "not the payment recipient"
    )]
    #[case::other_asset(payment_recipient(), payment_asset(99), "not the payment asset")]
    fn payment_note_rejects_other_payment(
        #[case] recipient: NoteRecipient,
        #[case] asset: Asset,
        #[case] expected_message: &str,
    ) {
        let err = storage()
            .payment_note(recipient, asset)
            .expect_err("a payment other than the agreed one must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains(expected_message))
        });
    }
}
