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
use miden_protocol::{Felt, Hasher, ONE, Word};
use rand::{Rng, RngExt};

use crate::note::{EscrowNote, P2idNoteStorage};
use crate::{
    MINT_ON_PAYMENT_ASSET_VALUE_DOMAIN,
    MINT_ON_PAYMENT_SENDER_COMMITMENT_DOMAIN,
    StandardsLib,
};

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

/// A `MINT_ON_PAYMENT` note: makes a non-fungible faucet mint an asset for whoever pays the agreed
/// asset to the note's sender in the same transaction.
///
/// The note names the faucet, the payment it requires and a commitment to the terms the asset
/// stands for, but not who makes the payment: it is created before that party is known. It holds
/// no assets.
///
/// # Consumption
///
/// The faucet consumes the note in a transaction that consumes exactly two notes, the
/// `MINT_ON_PAYMENT` note first and an [`EscrowNote`] second. The `ESCROW` note must have been
/// created with exactly the payment asset. The script creates the transaction's first two output
/// notes, both [private](NoteType::Private) `P2ID` notes with the default tag:
///
/// - the minted note, for the sender of the `ESCROW` note. It holds the asset and is sealed: see
///   [`MintOnPaymentNoteStorage::minted_note`]. It is the delivery note the `ESCROW` note expects
///   (see [`EscrowNote::compute_delivery_recipient`]).
/// - the payment note, for the note's own sender, which the script leaves empty and unsealed: see
///   [`MintOnPaymentNoteStorage::payment_note`].
///
/// An `ESCROW` note that is consumed together with another note either fails or pays the whole
/// asset it was created with into the second output note and seals it. The asset is therefore
/// minted only in a transaction that pays the payment asset to the note's sender.
///
/// The script does not check the storage of the `ESCROW` note. The `ESCROW` note decides for
/// itself whether it commits to this note and to the minted asset. Its sender identifies this note
/// by [`MintOnPaymentNote::script_root`] and [`MintOnPaymentNoteStorage::commitment`], and expects
/// [`MintOnPaymentNoteStorage::minted_assets`].
///
/// Only the faucet named in the note storage can mint the asset: the faucet's `mint_and_send`
/// procedure rejects an asset of another faucet. The note is for non-fungible faucets only. The
/// faucet's mint policy runs while the `MINT_ON_PAYMENT` note is the active note and must accept
/// the mint.
///
/// Anyone can create a `MINT_ON_PAYMENT` note for the faucet. The faucet must therefore only
/// consume a `MINT_ON_PAYMENT` note whose terms commitment and payment it agreed to.
///
/// Both output notes are derived from the senders and the serial numbers of the two input notes,
/// so the faucet can compute them and their nullifiers.
///
/// # Asset value
///
/// The value of the minted asset is derived from the note storage (see
/// [`MintOnPaymentNoteStorage::compute_asset_value`]): it is the hash of the terms commitment, the
/// payment assets commitment and the sender commitment. The sender commitment is the hash of the
/// note's serial number and sender (see [`MintOnPaymentNoteStorage::compute_sender_commitment`]),
/// and the script rejects a note whose storage commits to another serial number or sender.
///
/// Two notes with the same terms commitment that differ in the sender, the serial number or the
/// payment asset mint different assets. A faucet that mints only through this note script therefore
/// mints an asset with a given value only through a note that its sender sent with that serial
/// number, and only in a transaction that pays that sender exactly the payment asset. It cannot
/// mint that asset through a note of its own.
///
/// A party that relies on the minted asset must check on the public faucet account that the
/// faucet mints only through this note script: its active mint policy accepts a mint only while
/// a note with [`MintOnPaymentNote::script_root`] is the active note, i.e. only a mint that this
/// script makes, it allows no other mint policy, and it has no other procedure that mints. The
/// account must also be unable to change this later: it has no procedure that upgrades its code,
/// allows another mint policy, activates a mint policy that is not allowed, changes what its
/// active mint policy accepts or marks an issued asset as not issued. All of these conditions must
/// have held since the account was created: a faucet that had other code or another mint policy
/// at an earlier point may have minted the asset another way.
///
/// The script does not interpret the terms commitment. A party that is shown the note storage
/// decodes it with `try_from`, recomputes the asset from it and checks the terms commitment against
/// the terms it agreed to.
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
/// `ESCROW` note. The faucet can therefore not be the note's sender.
///
/// The faucet's `mint_and_send` issues an asset with a given value at most once. Another note
/// that the sender sent with the same serial number and storage, e.g. with another tag, is not
/// cancelled with it and can still mint the asset.
///
/// A note that is built by hand and holds assets cannot be consumed, not even cancelled.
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
    /// Builds a new [`MintOnPaymentNote`] that makes the faucet `faucet_id` mint the asset derived
    /// from `terms_commitment` once `payment_asset` is paid to `sender`.
    ///
    /// Prefer the builder's `generate_serial_number` over supplying a serial number by hand: the
    /// payment note is derived from the serial number, and payment notes with the same recipient,
    /// asset, tag and sender are the same note.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `sender` is `faucet_id`, which could only cancel the note.
    /// - `payment_asset` is a zero-amount fungible asset.
    #[builder]
    pub fn new(
        sender: AccountId,
        /// The non-fungible faucet that mints the asset.
        faucet_id: AccountId,
        /// The commitment to the terms the asset stands for, which the asset value commits to.
        terms_commitment: Word,
        /// The asset of the payment note, which is the asset the `ESCROW` note must hold.
        #[builder(into)]
        payment_asset: Asset,
        serial_number: Word,
        /// Defaults to the default [`NoteTag`].
        #[builder(default)]
        tag: NoteTag,
    ) -> Result<Self, NoteError> {
        if sender == faucet_id {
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
            faucet_id,
            terms_commitment,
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
        // the asset to mint is derived from the note's storage; the note itself holds no assets
        let metadata = PartialNoteMetadata::new(note.sender, NoteType::Private).with_tag(note.tag);

        Note::new(NoteAssets::default(), metadata, note.storage.into_recipient(note.serial_number))
    }
}

// MINT ON PAYMENT NOTE STORAGE
// ================================================================================================

/// Canonical storage representation for a `MINT_ON_PAYMENT` note.
///
/// Holds the ID of the non-fungible asset to mint, the commitment to the terms the asset stands
/// for, the assets commitment of the payment note, and the commitment to the note's serial number
/// and sender. The value of the asset is derived from the last three (see
/// [`Self::compute_asset_value`]).
///
/// A party that is asked to make the payment decodes the storage it is shown with `try_from` and
/// checks its faucet, its terms commitment and its payment assets commitment. It identifies the
/// note by [`MintOnPaymentNote::script_root`] and [`Self::commitment`], and receives
/// [`Self::minted_assets`] in exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintOnPaymentNoteStorage {
    faucet_id: AccountId,
    terms_commitment: Word,
    payment_assets_commitment: Word,
    sender_commitment: Word,
}

impl MintOnPaymentNoteStorage {
    // CONSTANTS
    // --------------------------------------------------------------------------------------------

    /// Number of storage items in this layout.
    pub const NUM_ITEMS: usize = 16;

    // Indices of the storage items. Must match the `*_PTR` offsets from `STORAGE_PTR` in
    // `asm/standards/notes/mint_on_payment.masm`. Each word occupies four items.
    const ASSET_ID_IDX: usize = 0;
    const TERMS_COMMITMENT_IDX: usize = 4;
    const PAYMENT_ASSETS_COMMITMENT_IDX: usize = 8;
    const SENDER_COMMITMENT_IDX: usize = 12;

    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates new `MINT_ON_PAYMENT` note storage.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `payment_assets_commitment` is the commitment to an empty list of assets.
    pub fn new(
        faucet_id: AccountId,
        terms_commitment: Word,
        payment_assets_commitment: Word,
        sender_commitment: Word,
    ) -> Result<Self, NoteError> {
        if payment_assets_commitment == NoteAssets::default().commitment() {
            return Err(NoteError::other("MINT_ON_PAYMENT payment assets must not be empty"));
        }

        Ok(Self {
            faucet_id,
            terms_commitment,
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

    /// Returns the asset to mint: the asset of the faucet whose value is
    /// [`Self::compute_asset_value`] of the commitments in this storage.
    pub fn asset(&self) -> NonFungibleAsset {
        let value = Self::compute_asset_value(
            self.terms_commitment,
            self.payment_assets_commitment,
            self.sender_commitment,
        );

        NonFungibleAsset::from_parts(self.faucet_id, value)
    }

    /// Returns the account ID of the faucet that mints the asset, the only account other than
    /// the note's sender that can consume the note.
    pub fn faucet_id(&self) -> AccountId {
        self.faucet_id
    }

    /// Returns the commitment to the terms the asset stands for.
    pub fn terms_commitment(&self) -> Word {
        self.terms_commitment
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

    /// Returns the assets of the minted note: [`Self::asset`].
    pub fn minted_assets(&self) -> NoteAssets {
        NoteAssets::new(vec![self.asset().into()])
            .expect("a single asset never exceeds the note asset limit")
    }

    /// Returns the minted note of a transaction in which the faucet consumes this note together
    /// with an `ESCROW` note that has the given sender and serial number.
    ///
    /// It is a [private](NoteType::Private) `P2ID` note for `escrow_sender`, sent by the faucet,
    /// with the default [`NoteTag`], which holds [`Self::minted_assets`]. Its recipient is the
    /// delivery recipient of the `ESCROW` note (see [`EscrowNote::compute_delivery_recipient`]).
    ///
    /// The returned note has no attachments. An attachment that the faucet adds when the note is
    /// sealed changes the note's ID and nullifier.
    pub fn minted_note(&self, escrow_sender: AccountId, escrow_serial_number: Word) -> Note {
        let recipient = EscrowNote::compute_delivery_recipient(escrow_sender, escrow_serial_number);
        let metadata = PartialNoteMetadata::new(self.faucet_id, NoteType::Private);

        Note::new(self.minted_assets(), metadata, recipient)
    }

    /// Returns the payment note of a transaction that mints through the note that `sender` sent
    /// with `serial_number` and this storage: the note that pays `asset` to `sender`.
    ///
    /// It is a [private](NoteType::Private) `P2ID` note for `sender`, sent by the faucet, with the
    /// default [`NoteTag`], whose serial number is `serial_number` with its first element
    /// incremented by one. The returned note has no attachments, which is the note the faucet
    /// creates unless the faucet of `asset` adds attachments to the notes its asset is moved
    /// into.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - this storage does not commit to `serial_number` and `sender`.
    /// - `asset` is not the payment asset this storage commits to.
    pub fn payment_note(
        &self,
        sender: AccountId,
        serial_number: Word,
        asset: Asset,
    ) -> Result<Note, NoteError> {
        if Self::compute_sender_commitment(serial_number, sender) != self.sender_commitment {
            return Err(NoteError::other(
                "MINT_ON_PAYMENT note storage does not commit to the serial number and sender",
            ));
        }

        let assets = NoteAssets::new(vec![asset])
            .expect("a single asset never exceeds the note asset limit");
        if assets.commitment() != self.payment_assets_commitment {
            return Err(NoteError::other(
                "asset is not the payment asset of the MINT_ON_PAYMENT note",
            ));
        }

        // must match `prepare_p2id_note` in the note script
        let payment_serial_number = Word::from([
            serial_number[0] + ONE,
            serial_number[1],
            serial_number[2],
            serial_number[3],
        ]);
        let recipient = P2idNoteStorage::new(sender).into_recipient(payment_serial_number);
        let metadata = PartialNoteMetadata::new(self.faucet_id, NoteType::Private);

        Ok(Note::new(assets, metadata, recipient))
    }

    // COMMITMENTS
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

    /// Returns the value of the asset a `MINT_ON_PAYMENT` note mints: the hash of
    /// `terms_commitment`, `payment_assets_commitment` and `sender_commitment` in the
    /// [`MINT_ON_PAYMENT_ASSET_VALUE_DOMAIN`].
    ///
    /// Mirrors `compute_mint_asset_value` in the note script.
    pub fn compute_asset_value(
        terms_commitment: Word,
        payment_assets_commitment: Word,
        sender_commitment: Word,
    ) -> Word {
        Hasher::hash_elements_in_domain(
            Word::words_as_elements(&[
                terms_commitment,
                payment_assets_commitment,
                sender_commitment,
            ]),
            MINT_ON_PAYMENT_ASSET_VALUE_DOMAIN,
        )
    }
}

impl From<MintOnPaymentNoteStorage> for NoteStorage {
    fn from(storage: MintOnPaymentNoteStorage) -> Self {
        // the item order must match the `*_IDX` constants that `try_from` decodes with
        let mut items = Vec::with_capacity(MintOnPaymentNoteStorage::NUM_ITEMS);
        items.extend_from_slice(storage.asset().to_id_word().as_elements());
        items.extend_from_slice(storage.terms_commitment.as_elements());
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
    /// - the asset ID is not the ID of a non-fungible asset with the value derived from the
    ///   commitments in the storage (see [`MintOnPaymentNoteStorage::compute_asset_value`]).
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

        let terms_commitment = word_at(Self::TERMS_COMMITMENT_IDX);
        let payment_assets_commitment = word_at(Self::PAYMENT_ASSETS_COMMITMENT_IDX);
        let sender_commitment = word_at(Self::SENDER_COMMITMENT_IDX);

        // the asset ID names the faucet, and its asset class is part of the derived value
        let asset = NonFungibleAsset::from_id_and_value_words(
            word_at(Self::ASSET_ID_IDX),
            Self::compute_asset_value(
                terms_commitment,
                payment_assets_commitment,
                sender_commitment,
            ),
        )
        .map_err(|err| {
            NoteError::other_with_source(
                "asset ID in MINT_ON_PAYMENT note storage is not the ID of the derived asset",
                err,
            )
        })?;

        Self::new(
            asset.faucet_id(),
            terms_commitment,
            payment_assets_commitment,
            sender_commitment,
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
    use crate::note::{P2idNote, StandardNote};
    use crate::{MintOnPaymentAssetValueDomain, MintOnPaymentSenderCommitmentDomain};

    fn account_id(account_type: AccountType, seed: u8) -> AccountId {
        AccountId::builder().account_type(account_type).build_with_seed([seed; 32])
    }

    fn sender() -> AccountId {
        account_id(AccountType::Private, 1)
    }

    fn other_account() -> AccountId {
        account_id(AccountType::Private, 2)
    }

    fn faucet_id() -> AccountId {
        account_id(AccountType::Public, 3)
    }

    fn terms_commitment() -> Word {
        Word::from([1, 2, 3, 4u32])
    }

    fn payment_asset(amount: u64) -> Asset {
        FungibleAsset::new(account_id(AccountType::Public, 4), amount).unwrap().into()
    }

    fn payment_assets_commitment() -> Word {
        NoteAssets::new(vec![payment_asset(100)]).unwrap().commitment()
    }

    fn serial_number() -> Word {
        Word::from([9, 10, 11, 12u32])
    }

    fn sender_commitment() -> Word {
        MintOnPaymentNoteStorage::compute_sender_commitment(serial_number(), sender())
    }

    fn storage() -> MintOnPaymentNoteStorage {
        MintOnPaymentNoteStorage::new(
            faucet_id(),
            terms_commitment(),
            payment_assets_commitment(),
            sender_commitment(),
        )
        .unwrap()
    }

    /// The builder produces a private note with the default tag, no assets and the 16 storage
    /// items: the ID of the derived asset, the terms commitment, the payment assets commitment and
    /// the commitment to the note's serial number and sender.
    #[test]
    fn builder_builds_private_asset_less_note() {
        let note = MintOnPaymentNote::builder()
            .sender(sender())
            .faucet_id(faucet_id())
            .terms_commitment(terms_commitment())
            .payment_asset(payment_asset(100))
            .serial_number(serial_number())
            .build()
            .unwrap();

        assert_eq!(note.storage(), &storage());
        assert_eq!(note.storage().faucet_id(), faucet_id());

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
        assert_eq!(&items[..4], storage().asset().to_id_word().as_elements());
        assert_eq!(&items[4..8], terms_commitment().as_elements());
        assert_eq!(&items[8..12], payment_assets_commitment().as_elements());
        assert_eq!(&items[12..], sender_commitment().as_elements());
    }

    /// The builder's tag overrides the default. The note is private whatever the builder is given.
    #[test]
    fn builder_sets_tag() {
        let tag = NoteTag::new(42);

        let note = MintOnPaymentNote::builder()
            .sender(sender())
            .faucet_id(faucet_id())
            .terms_commitment(terms_commitment())
            .payment_asset(payment_asset(100))
            .generate_serial_number(&mut EidosRandomCoin::new(Word::empty()))
            .tag(tag)
            .build()
            .unwrap();

        let note = Note::from(note);
        assert_eq!(note.metadata().note_type(), NoteType::Private);
        assert_eq!(note.metadata().tag(), tag);
    }

    #[rstest::rstest]
    #[case::faucet_as_sender(faucet_id(), payment_asset(100), "must not be the faucet")]
    #[case::zero_amount_payment_asset(sender(), payment_asset(0), "payment asset must be non-zero")]
    fn builder_rejects_invalid_note(
        #[case] sender: AccountId,
        #[case] payment_asset: Asset,
        #[case] expected_message: &str,
    ) {
        let err = MintOnPaymentNote::builder()
            .sender(sender)
            .faucet_id(faucet_id())
            .terms_commitment(terms_commitment())
            .payment_asset(payment_asset)
            .serial_number(serial_number())
            .build()
            .expect_err("an invalid note must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains(expected_message))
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

    /// The asset ID in the storage must be the ID of the asset derived from the commitments in the
    /// storage: a storage with another terms commitment, or with the ID of a fungible asset, does
    /// not decode.
    #[rstest::rstest]
    #[case::other_terms_commitment(4..8, Word::from([4, 3, 2, 1u32]))]
    #[case::fungible_asset_id(0..4, payment_asset(100).to_id_word())]
    fn try_from_asset_id_of_other_asset_fails(
        #[case] replaced_items: core::ops::Range<usize>,
        #[case] replacement: Word,
    ) {
        let mut items = NoteStorage::from(storage()).items().to_vec();
        items[replaced_items].copy_from_slice(replacement.as_elements());

        let err = MintOnPaymentNoteStorage::try_from(items.as_slice())
            .expect_err("an asset ID of another asset must fail");

        assert_matches!(err, NoteError::Other { error_msg, source: Some(_), .. } => {
            assert!(error_msg.contains("not the ID of the derived asset"));
        });
    }

    #[test]
    fn empty_payment_assets_commitment_fails() {
        let err = MintOnPaymentNoteStorage::new(
            faucet_id(),
            terms_commitment(),
            NoteAssets::default().commitment(),
            sender_commitment(),
        )
        .expect_err("the commitment to no assets must fail");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains("must not be empty"))
        });
    }

    // COMMITMENT TESTS
    // --------------------------------------------------------------------------------------------

    /// The domain tags hard-coded in the note script are the tags of the registered domains.
    #[test]
    fn domain_tags_match_note_script() {
        assert_eq!(MintOnPaymentSenderCommitmentDomain::TAG.as_u32(), 0x0280_0101);
        assert_eq!(MintOnPaymentAssetValueDomain::TAG.as_u32(), 0x0280_0201);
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

    /// The asset value is the hash of the three commitments in the asset value domain, in the
    /// order in which the note storage holds them.
    #[test]
    fn asset_value_is_domain_hash_of_storage_commitments() {
        let value = MintOnPaymentNoteStorage::compute_asset_value(
            terms_commitment(),
            payment_assets_commitment(),
            sender_commitment(),
        );

        let items = NoteStorage::from(storage()).items().to_vec();
        assert_eq!(
            value,
            Hasher::hash_elements_in_domain(&items[4..], MINT_ON_PAYMENT_ASSET_VALUE_DOMAIN)
        );
        assert_ne!(value, Hasher::hash_elements(&items[4..]));
        assert_eq!(storage().asset(), NonFungibleAsset::from_parts(faucet_id(), value));
    }

    /// A note with the same faucet and terms mints another asset if any of its terms commitment,
    /// payment asset, sender or serial number differs.
    #[rstest::rstest]
    #[case::other_terms_commitment(Word::from([4, 3, 2, 1u32]), 100, sender(), serial_number())]
    #[case::other_payment_asset(terms_commitment(), 99, sender(), serial_number())]
    #[case::other_sender(terms_commitment(), 100, other_account(), serial_number())]
    #[case::other_serial_number(terms_commitment(), 100, sender(), Word::empty())]
    fn other_note_mints_other_asset(
        #[case] terms_commitment: Word,
        #[case] payment_amount: u64,
        #[case] sender: AccountId,
        #[case] serial_number: Word,
    ) {
        let note = MintOnPaymentNote::builder()
            .sender(sender)
            .faucet_id(faucet_id())
            .terms_commitment(terms_commitment)
            .payment_asset(payment_asset(payment_amount))
            .serial_number(serial_number)
            .build()
            .unwrap();

        assert_ne!(note.storage().asset(), storage().asset());
    }

    // OUTPUT NOTE TESTS
    // --------------------------------------------------------------------------------------------

    /// The minted note is a private `P2ID` note of the faucet with the default tag that holds the
    /// derived asset, for the sender of the `ESCROW` note, with the delivery recipient of that
    /// note.
    #[test]
    fn minted_note_is_private_p2id_note_of_faucet_for_escrow_sender() {
        let escrow_serial_number = Word::from([5, 6, 7, 8u32]);
        let minted = storage().minted_note(other_account(), escrow_serial_number);

        assert_eq!(minted.metadata().sender(), faucet_id());
        assert_eq!(minted.metadata().note_type(), NoteType::Private);
        assert_eq!(minted.metadata().tag(), NoteTag::default());
        assert_eq!(minted.assets(), &storage().minted_assets());
        assert_eq!(minted.assets().iter().collect::<Vec<_>>(), [&Asset::from(storage().asset())]);
        assert_eq!(
            minted.recipient(),
            &EscrowNote::compute_delivery_recipient(other_account(), escrow_serial_number)
        );
        assert_eq!(minted.attachments().num_attachments(), 0);
    }

    /// The payment note is a private `P2ID` note of the faucet with the default tag that holds the
    /// payment asset, for the note's sender, whose serial number is the note's serial number with
    /// its first element incremented by one.
    #[test]
    fn payment_note_is_private_p2id_note_of_faucet_for_sender() {
        let payment =
            storage().payment_note(sender(), serial_number(), payment_asset(100)).unwrap();

        assert_eq!(payment.metadata().sender(), faucet_id());
        assert_eq!(payment.metadata().note_type(), NoteType::Private);
        assert_eq!(payment.metadata().tag(), NoteTag::default());
        assert_eq!(payment.assets().commitment(), payment_assets_commitment());
        assert_eq!(payment.script().root(), P2idNote::script_root());
        assert_eq!(payment.recipient().serial_num(), Word::from([10, 10, 11, 12u32]));
        assert_eq!(
            P2idNoteStorage::try_from(payment.storage().items()).unwrap().target(),
            sender()
        );
        assert_eq!(payment.attachments().num_attachments(), 0);
    }

    #[rstest::rstest]
    #[case::other_sender(other_account(), serial_number(), payment_asset(100), "does not commit")]
    #[case::other_serial_number(sender(), Word::empty(), payment_asset(100), "does not commit")]
    #[case::other_asset(sender(), serial_number(), payment_asset(99), "not the payment asset")]
    fn payment_note_rejects_other_payment(
        #[case] sender: AccountId,
        #[case] serial_number: Word,
        #[case] asset: Asset,
        #[case] expected_message: &str,
    ) {
        let err = storage()
            .payment_note(sender, serial_number, asset)
            .expect_err("a payment other than the agreed one must be rejected");

        assert_matches!(err, NoteError::Other { error_msg, .. } => {
            assert!(error_msg.contains(expected_message))
        });
    }
}
