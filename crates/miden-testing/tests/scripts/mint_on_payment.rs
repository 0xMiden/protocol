//! Tests for the `MINT_ON_PAYMENT` note ([`MintOnPaymentNote`]), which a faucet consumes together
//! with an `ESCROW` note ([`EscrowNote`]).

use miden_processor::ExecutionError;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::{Account, AccountBuilder, AccountId, AccountType};
use miden_protocol::asset::{Asset, FungibleAsset, NonFungibleAsset, TokenSymbol};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::errors::MasmError;
use miden_protocol::errors::protocol::ERR_NOTE_TOO_MANY_STORAGE_ITEMS;
use miden_protocol::note::{Note, NoteType};
use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;
use miden_protocol::transaction::{ExecutedTransaction, RawOutputNote};
use miden_protocol::{Felt, Word};
use miden_standards::account::access::{Authority, Pausable};
use miden_standards::account::faucets::{AssetStatus, NonFungibleFaucet, TokenName};
use miden_standards::account::policies::{BurnPolicy, MintPolicy, TokenPolicyManager};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::errors::standards::{
    ERR_ESCROW_RECLAIMED_WITH_OTHER_NOTES,
    ERR_ESCROW_SIBLING_SCRIPT_ROOT_MISMATCH,
    ERR_ESCROW_SIBLING_STORAGE_MISMATCH,
    ERR_MINT_NOTE_ASSET_NOT_FROM_THIS_FAUCET,
    ERR_MINT_ON_PAYMENT_CANCELLED_WITH_OTHER_NOTES,
    ERR_MINT_ON_PAYMENT_NOTE_HOLDS_ASSETS,
    ERR_MINT_ON_PAYMENT_PAYMENT_ASSETS_MISMATCH,
    ERR_MINT_ON_PAYMENT_PAYMENT_NOTE_NOT_SECOND_OUTPUT,
    ERR_MINT_ON_PAYMENT_SECOND_NOTE_NOT_ESCROW,
    ERR_MINT_ON_PAYMENT_SENDER_COMMITMENT_MISMATCH,
    ERR_MINT_ON_PAYMENT_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
    ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES,
};
use miden_standards::note::{EscrowNote, MintOnPaymentNote, MintOnPaymentNoteStorage};
use miden_standards::testing::note::NoteBuilder;
use miden_testing::{
    AccountState,
    Auth,
    MockChain,
    MockChainBuilder,
    assert_transaction_executor_error,
};
use miden_tx::{TransactionExecutorError, TransactionKernelError};
use rand::RngExt;
use rstest::rstest;

use super::policy_component;

const PAYMENT_AMOUNT: u64 = 100;

/// The serial number of the requester's `MINT_ON_PAYMENT` note, which the payer never learns.
const MINT_NOTE_SERIAL_NUMBER: [u32; 4] = [1, 1, 1, 1];

/// The serial number of the payer's `ESCROW` note, which the requester never learns.
const ESCROW_SERIAL_NUMBER: [u32; 4] = [2, 2, 2, 2];

/// The commitment to the terms the minted asset stands for, which the note script does not
/// interpret.
const TERMS_COMMITMENT: [u32; 4] = [3, 3, 3, 3];

// FIXTURE
// ================================================================================================

/// The accounts of every test below.
struct Parties {
    /// The non-fungible faucet of the asset to mint, which is also a basic wallet.
    faucet: Account,
    /// Another non-fungible faucet with the same components, which accepts every mint.
    other_faucet: Account,
    /// Creates the `MINT_ON_PAYMENT` note and is paid by the payment note.
    requester: Account,
    /// Creates the `ESCROW` note and receives the minted asset.
    payer: Account,
}

impl Parties {
    /// Adds the accounts to the chain. The faucet of the asset to mint has `mint_policy`.
    fn add_to(builder: &mut MockChainBuilder, mint_policy: MintPolicy) -> anyhow::Result<Self> {
        let add_wallet = |builder: &mut MockChainBuilder| {
            builder.add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })
        };

        Ok(Self {
            requester: add_wallet(builder)?,
            payer: add_wallet(builder)?,
            faucet: add_nft_faucet(builder, "NFT", mint_policy)?,
            other_faucet: add_nft_faucet(builder, "OTHER", MintPolicy::allow_all())?,
        })
    }

    /// Returns the `MINT_ON_PAYMENT` note that `sender` sends with `serial_number`, which mints
    /// the asset for `terms_commitment` once the payment asset is paid to `sender`.
    fn mint_note_of(
        &self,
        sender: AccountId,
        serial_number: [u32; 4],
        terms_commitment: [u32; 4],
    ) -> anyhow::Result<MintOnPaymentNote> {
        Ok(MintOnPaymentNote::builder()
            .sender(sender)
            .faucet_id(self.faucet.id())
            .terms_commitment(Word::from(terms_commitment))
            .payment_asset(payment_asset()?)
            .serial_number(Word::from(serial_number))
            .build()?)
    }

    /// Returns the requester's `MINT_ON_PAYMENT` note.
    fn mint_note(&self) -> anyhow::Result<Note> {
        let mint_note =
            self.mint_note_of(self.requester.id(), MINT_NOTE_SERIAL_NUMBER, TERMS_COMMITMENT)?;

        Ok(mint_note.into())
    }

    /// Returns the storage of the requester's `MINT_ON_PAYMENT` note as the payer decodes it. The
    /// payer is shown the storage, but neither the serial number nor the sender of the note.
    fn shown_storage(&self) -> anyhow::Result<MintOnPaymentNoteStorage> {
        Ok(MintOnPaymentNoteStorage::try_from(self.mint_note()?.storage().items())?)
    }

    /// Returns a builder of a note of `sender` with the script, the serial number and the storage
    /// of the requester's note. It builds notes the [`MintOnPaymentNote`] builder cannot produce.
    fn mint_note_copy(&self, sender: AccountId) -> anyhow::Result<NoteBuilder> {
        let mint_note = self.mint_note()?;

        Ok(note_builder(sender)
            .script(MintOnPaymentNote::script())
            .serial_number(mint_note.recipient().serial_num())
            .note_storage(mint_note.storage().items().to_vec())?)
    }

    /// Returns the payer's `ESCROW` note that holds the payment asset and commits to the
    /// requester's `MINT_ON_PAYMENT` note.
    fn agreed_escrow(&self) -> anyhow::Result<Note> {
        escrow_note(self.payer.id(), self.shown_storage()?, payment_asset()?, ESCROW_SERIAL_NUMBER)
    }

    /// Returns the requester's `MINT_ON_PAYMENT` note followed by the payer's `ESCROW` note.
    fn agreed_pair(&self) -> anyhow::Result<Vec<Note>> {
        Ok(vec![self.mint_note()?, self.agreed_escrow()?])
    }
}

/// Adds an existing public non-fungible faucet with a signature, the basic wallet procedures and
/// the given mint policy.
fn add_nft_faucet(
    builder: &mut MockChainBuilder,
    symbol: &str,
    mint_policy: MintPolicy,
) -> anyhow::Result<Account> {
    let faucet = NonFungibleFaucet::builder()
        .name(TokenName::new(symbol)?)
        .symbol(TokenSymbol::new(symbol)?)
        .build()?;
    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(mint_policy)
        .active_burn_policy(BurnPolicy::allow_all())
        .build();

    let account_builder = AccountBuilder::new(builder.rng_mut().random())
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(BasicWallet)
        .with_component(Authority::AuthControlled)
        .with_components(token_policy_manager)
        .with_component(Pausable::unpaused());

    builder.add_account_from_builder(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        account_builder,
        AccountState::Exists,
    )
}

/// Returns a builder of a private note of `sender` with the default script, which does nothing.
fn note_builder(sender: AccountId) -> NoteBuilder {
    NoteBuilder::new(sender, EidosRandomCoin::new(Word::from([5, 5, 5, 5u32])))
        .note_type(NoteType::Private)
}

/// Returns the asset the requester asks to be paid.
fn payment_asset() -> anyhow::Result<FungibleAsset> {
    Ok(FungibleAsset::new(FungibleAsset::mock_issuer(), PAYMENT_AMOUNT)?)
}

/// Returns an `ESCROW` note of `sender` that holds `asset`, commits to a `MINT_ON_PAYMENT` note
/// with the storage `shown_storage` and expects the asset that note mints.
fn escrow_note(
    sender: AccountId,
    shown_storage: MintOnPaymentNoteStorage,
    asset: FungibleAsset,
    serial_number: [u32; 4],
) -> anyhow::Result<Note> {
    let escrow = EscrowNote::builder()
        .sender(sender)
        .asset(asset)
        .sibling_script_root(MintOnPaymentNote::script_root())
        .sibling_storage_commitment(shown_storage.commitment())
        .delivery_assets(shown_storage.minted_assets())
        .serial_number(Word::from(serial_number))
        .build()?;

    Ok(escrow.into())
}

/// Adds the notes to the chain and builds it.
fn build_chain(
    mut builder: MockChainBuilder,
    notes: impl IntoIterator<Item = Note>,
) -> anyhow::Result<MockChain> {
    for note in notes {
        builder.add_output_note(RawOutputNote::Full(note));
    }

    builder.build()
}

/// Returns the outcome of a transaction in which `consumer` consumes `input_notes`, which are
/// committed to the chain.
async fn consume(
    builder: MockChainBuilder,
    consumer: AccountId,
    input_notes: Vec<Note>,
) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
    Ok(build_chain(builder, input_notes.clone())?
        .build_transaction(consumer)
        .authenticated_input_notes(input_notes)
        .build()?
        .execute()
        .await)
}

// TESTS
// ================================================================================================

/// The faucet consumes the requester's `MINT_ON_PAYMENT` note followed by the payer's `ESCROW`
/// note. The asset is minted into a `P2ID` note for the payer, and the payment passes through the
/// faucet's vault into a `P2ID` note for the requester.
///
/// The payer is shown the storage of the `MINT_ON_PAYMENT` note, but not its serial number: it
/// checks the storage, recomputes the asset from it and builds its `ESCROW` note from it.
#[tokio::test]
async fn mint_on_payment_mints_and_pays() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;
    let (faucet, requester, payer) =
        (parties.faucet.id(), parties.requester.id(), parties.payer.id());
    let payment = Asset::from(payment_asset()?);

    // The payer checks the storage it was shown before it commits to it. Decoding the storage
    // checked that its asset ID is the ID of the asset derived from it, which the payer pays for.
    let shown_storage = parties.shown_storage()?;
    assert_eq!(shown_storage.faucet_id(), faucet);
    assert_eq!(shown_storage.terms_commitment(), Word::from(TERMS_COMMITMENT));
    let mint_asset = shown_storage.asset();
    let escrow = parties.agreed_escrow()?;
    assert_eq!(escrow.assets().commitment(), shown_storage.payment_assets_commitment());

    // each party derives the note it receives from its own account ID and the serial number of
    // its own note
    let minted_note = shown_storage.minted_note(payer, Word::from(ESCROW_SERIAL_NUMBER));
    let payment_note =
        shown_storage.payment_note(requester, Word::from(MINT_NOTE_SERIAL_NUMBER), payment)?;

    let input_notes = [parties.mint_note()?, escrow];
    let mut mock_chain = build_chain(builder, input_notes.clone())?;
    let executed = mock_chain.consume_notes_and_commit(faucet, input_notes).await?;

    // the minted note is the first output note and the payment note the second
    assert_eq!(executed.output_notes().num_notes(), 2);
    assert_eq!(executed.output_notes().get_note(0).id(), minted_note.id());
    assert_eq!(executed.output_notes().get_note(1).id(), payment_note.id());

    // the asset is issued and the payment left the faucet's vault again
    let faucet = mock_chain.committed_account(faucet)?;
    assert!(faucet.vault().is_empty());
    assert_eq!(
        NonFungibleFaucet::get_asset_status(faucet.storage(), mint_asset.to_value_word())?,
        AssetStatus::Issued,
    );

    // each party consumes the note it receives
    for (account, note, asset) in
        [(payer, minted_note, mint_asset.into()), (requester, payment_note, payment)]
    {
        mock_chain.consume_notes_and_commit(account, [note]).await?;
        let vault = mock_chain.committed_account(account)?.vault();
        assert_eq!(vault.assets().collect::<Vec<_>>(), [asset]);
    }

    Ok(())
}

/// A `MINT_ON_PAYMENT` note with the same faucet, terms and payment as the requester's note, but
/// with another sender or another serial number, mints another asset: the asset of the requester's
/// note stays unissued.
#[rstest]
#[case::other_sender(|parties: &Parties| parties.other_faucet.id(), MINT_NOTE_SERIAL_NUMBER)]
#[case::other_serial_number(|parties: &Parties| parties.requester.id(), [8, 8, 8, 8])]
#[tokio::test]
async fn other_mint_on_payment_note_mints_other_asset(
    #[case] sender: fn(&Parties) -> AccountId,
    #[case] serial_number: [u32; 4],
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;
    let (faucet, payer) = (parties.faucet.id(), parties.payer.id());
    let shown_storage = parties.shown_storage()?;

    let other_mint_note =
        parties.mint_note_of(sender(&parties), serial_number, TERMS_COMMITMENT)?;
    let other_storage = *other_mint_note.storage();
    assert_eq!(other_storage.terms_commitment(), shown_storage.terms_commitment());
    assert_ne!(other_storage.asset(), shown_storage.asset());

    let escrow = escrow_note(payer, other_storage, payment_asset()?, ESCROW_SERIAL_NUMBER)?;
    let minted_note = other_storage.minted_note(payer, Word::from(ESCROW_SERIAL_NUMBER));

    let input_notes = [other_mint_note.into(), escrow];
    let mut mock_chain = build_chain(builder, input_notes.clone())?;
    let executed = mock_chain.consume_notes_and_commit(faucet, input_notes).await?;

    assert_eq!(executed.output_notes().get_note(0).id(), minted_note.id());

    let faucet_storage = mock_chain.committed_account(faucet)?.storage();
    for (asset, expected_status) in [
        (other_storage.asset(), AssetStatus::Issued),
        (shown_storage.asset(), AssetStatus::NotIssued),
    ] {
        assert_eq!(
            NonFungibleFaucet::get_asset_status(faucet_storage, asset.to_value_word())?,
            expected_status,
        );
    }

    Ok(())
}

/// The requester consumes its `MINT_ON_PAYMENT` note on its own, which mints nothing.
#[tokio::test]
async fn mint_on_payment_is_cancelled_by_its_sender() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;
    let requester = parties.requester.id();

    let input_notes = [parties.mint_note()?];
    let mut mock_chain = build_chain(builder, input_notes.clone())?;
    let executed = mock_chain.consume_notes_and_commit(requester, input_notes).await?;

    assert_eq!(executed.input_notes().num_notes(), 1);
    assert_eq!(executed.output_notes().num_notes(), 0);
    assert!(mock_chain.committed_account(requester)?.vault().is_empty());

    Ok(())
}

/// A transaction that must fail: the account that consumes the input notes, and the notes.
type Rejected = anyhow::Result<(AccountId, Vec<Note>)>;

fn alone(parties: &Parties) -> Rejected {
    Ok((parties.faucet.id(), vec![parties.mint_note()?]))
}

fn escrow_before_mint_note(parties: &Parties) -> Rejected {
    Ok((parties.faucet.id(), vec![parties.agreed_escrow()?, parties.mint_note()?]))
}

fn second_note_not_escrow(parties: &Parties) -> Rejected {
    let other_note =
        note_builder(parties.payer.id()).add_assets([payment_asset()?.into()]).build()?;

    Ok((parties.faucet.id(), vec![parties.mint_note()?, other_note]))
}

/// A second `ESCROW` note of the payer commits to the same `MINT_ON_PAYMENT` note.
fn two_escrows(parties: &Parties) -> Rejected {
    let second_escrow =
        escrow_note(parties.payer.id(), parties.shown_storage()?, payment_asset()?, [7, 7, 7, 7])?;
    let input_notes = vec![parties.mint_note()?, parties.agreed_escrow()?, second_escrow];

    Ok((parties.faucet.id(), input_notes))
}

/// The faucet consumes the requester's note followed by an `ESCROW` note of `sender` that holds
/// `asset` and commits to a `MINT_ON_PAYMENT` note with the storage `shown_storage`.
fn paid_by_escrow(
    parties: &Parties,
    sender: &Account,
    shown_storage: MintOnPaymentNoteStorage,
    asset: FungibleAsset,
) -> Rejected {
    let escrow = escrow_note(sender.id(), shown_storage, asset, ESCROW_SERIAL_NUMBER)?;

    Ok((parties.faucet.id(), vec![parties.mint_note()?, escrow]))
}

/// The `ESCROW` note holds one unit less than the payment amount.
fn escrow_holds_other_amount(parties: &Parties) -> Rejected {
    let underpayment = FungibleAsset::new(FungibleAsset::mock_issuer(), PAYMENT_AMOUNT - 1)?;

    paid_by_escrow(parties, &parties.payer, parties.shown_storage()?, underpayment)
}

/// The `ESCROW` note holds the payment amount of another asset.
fn escrow_holds_other_asset(parties: &Parties) -> Rejected {
    let other_asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?, PAYMENT_AMOUNT)?;

    paid_by_escrow(parties, &parties.payer, parties.shown_storage()?, other_asset)
}

/// The payer's `ESCROW` note commits to a `MINT_ON_PAYMENT` note of the requester with other
/// terms than those of the requester's note.
fn escrow_commits_to_other_terms(parties: &Parties) -> Rejected {
    let other_mint_note =
        parties.mint_note_of(parties.requester.id(), MINT_NOTE_SERIAL_NUMBER, [8, 8, 8, 8])?;

    paid_by_escrow(parties, &parties.payer, *other_mint_note.storage(), payment_asset()?)
}

/// The faucet sent the `ESCROW` note itself. It would mint the asset to itself and take its own
/// payment back.
fn escrow_sent_by_consumer(parties: &Parties) -> Rejected {
    paid_by_escrow(parties, &parties.faucet, parties.shown_storage()?, payment_asset()?)
}

/// The faucet consumes `mint_note` followed by the payer's `ESCROW` note.
fn minted_through(parties: &Parties, mint_note: Note) -> Rejected {
    Ok((parties.faucet.id(), vec![mint_note, parties.agreed_escrow()?]))
}

/// A `MINT_ON_PAYMENT` note of another account, which has the same terms and serial number as
/// the requester's note and pays that account.
fn mint_note_of_other_sender(parties: &Parties) -> Rejected {
    let sender = parties.other_faucet.id();
    let other_mint_note =
        parties.mint_note_of(sender, MINT_NOTE_SERIAL_NUMBER, TERMS_COMMITMENT)?;

    minted_through(parties, other_mint_note.into())
}

/// A note with the storage and the serial number of the requester's note, sent by the payer.
fn copy_sent_by_other_account(parties: &Parties) -> Rejected {
    minted_through(parties, parties.mint_note_copy(parties.payer.id())?.build()?)
}

/// A note with the storage and the serial number of the requester's note, sent by the faucet. It
/// would cancel that note.
fn mint_note_sent_by_consumer(parties: &Parties) -> Rejected {
    minted_through(parties, parties.mint_note_copy(parties.faucet.id())?.build()?)
}

/// A note of the requester with the storage of its note and another serial number.
fn copy_with_other_serial_number(parties: &Parties) -> Rejected {
    let copy = parties
        .mint_note_copy(parties.requester.id())?
        .serial_number(Word::from([6, 6, 6, 6u32]))
        .build()?;

    minted_through(parties, copy)
}

/// The requester's note with an asset, which is otherwise as the builder produces it.
fn mint_note_holds_asset(parties: &Parties) -> Rejected {
    let mint_note = parties
        .mint_note_copy(parties.requester.id())?
        .add_assets([payment_asset()?.into()])
        .build()?;

    minted_through(parties, mint_note)
}

/// The requester's note with the storage items that `change` turns the items of its note into.
fn mint_note_with_storage(parties: &Parties, change: impl FnOnce(&mut Vec<Felt>)) -> Rejected {
    let mut storage_items = parties.mint_note()?.storage().items().to_vec();
    change(&mut storage_items);
    let mint_note = parties
        .mint_note_copy(parties.requester.id())?
        .note_storage(storage_items)?
        .build()?;

    minted_through(parties, mint_note)
}

/// The requester's note with the ID of another asset of the faucet than the one derived from its
/// storage.
fn mint_note_with_other_asset_id(parties: &Parties) -> Rejected {
    let other_asset =
        NonFungibleAsset::from_parts(parties.faucet.id(), Word::from([8, 8, 8, 8u32]));

    mint_note_with_storage(parties, |storage_items| {
        storage_items[..4].copy_from_slice(other_asset.to_id_word().as_elements())
    })
}

fn too_few_storage_items(parties: &Parties) -> Rejected {
    mint_note_with_storage(parties, |storage_items| {
        storage_items.truncate(MintOnPaymentNote::NUM_STORAGE_ITEMS - 1)
    })
}

fn too_many_storage_items(parties: &Parties) -> Rejected {
    mint_note_with_storage(parties, |storage_items| storage_items.push(Felt::ZERO))
}

/// The requester would cancel its note.
fn pair_consumed_by_requester(parties: &Parties) -> Rejected {
    Ok((parties.requester.id(), parties.agreed_pair()?))
}

/// The requester cancels its note in a transaction that also consumes a note that does nothing.
fn cancelled_with_other_note(parties: &Parties) -> Rejected {
    let other_note = note_builder(parties.payer.id()).build()?;

    Ok((parties.requester.id(), vec![parties.mint_note()?, other_note]))
}

/// The other faucet accepts every mint, so only its `mint_and_send` rejects the asset of the
/// faucet.
fn pair_consumed_by_other_faucet(parties: &Parties) -> Rejected {
    Ok((parties.other_faucet.id(), parties.agreed_pair()?))
}

/// The asset is minted and the payment made only together: the faucet of the asset consumes the
/// requester's well-formed `MINT_ON_PAYMENT` note followed by an `ESCROW` note of another account
/// that holds exactly the payment asset and commits to the requester's note, and no other note.
/// The requester cannot cancel its note together with another note.
#[rstest]
#[case::alone(alone, ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES)]
#[case::escrow_before_mint_note(escrow_before_mint_note, ERR_ESCROW_SIBLING_SCRIPT_ROOT_MISMATCH)]
#[case::second_note_not_escrow(second_note_not_escrow, ERR_MINT_ON_PAYMENT_SECOND_NOTE_NOT_ESCROW)]
#[case::two_escrows(two_escrows, ERR_MINT_ON_PAYMENT_WRONG_NUMBER_OF_INPUT_NOTES)]
#[case::escrow_holds_other_amount(
    escrow_holds_other_amount,
    ERR_MINT_ON_PAYMENT_PAYMENT_ASSETS_MISMATCH
)]
#[case::escrow_holds_other_asset(
    escrow_holds_other_asset,
    ERR_MINT_ON_PAYMENT_PAYMENT_ASSETS_MISMATCH
)]
#[case::escrow_commits_to_other_terms(
    escrow_commits_to_other_terms,
    ERR_ESCROW_SIBLING_STORAGE_MISMATCH
)]
#[case::mint_note_of_other_sender(mint_note_of_other_sender, ERR_ESCROW_SIBLING_STORAGE_MISMATCH)]
#[case::mint_note_with_other_asset_id(
    mint_note_with_other_asset_id,
    ERR_MINT_NOTE_ASSET_NOT_FROM_THIS_FAUCET
)]
#[case::copy_sent_by_other_account(
    copy_sent_by_other_account,
    ERR_MINT_ON_PAYMENT_SENDER_COMMITMENT_MISMATCH
)]
#[case::copy_with_other_serial_number(
    copy_with_other_serial_number,
    ERR_MINT_ON_PAYMENT_SENDER_COMMITMENT_MISMATCH
)]
#[case::mint_note_sent_by_consumer(
    mint_note_sent_by_consumer,
    ERR_MINT_ON_PAYMENT_CANCELLED_WITH_OTHER_NOTES
)]
#[case::escrow_sent_by_consumer(escrow_sent_by_consumer, ERR_ESCROW_RECLAIMED_WITH_OTHER_NOTES)]
#[case::pair_consumed_by_requester(
    pair_consumed_by_requester,
    ERR_MINT_ON_PAYMENT_CANCELLED_WITH_OTHER_NOTES
)]
#[case::cancelled_with_other_note(
    cancelled_with_other_note,
    ERR_MINT_ON_PAYMENT_CANCELLED_WITH_OTHER_NOTES
)]
#[case::mint_note_holds_asset(mint_note_holds_asset, ERR_MINT_ON_PAYMENT_NOTE_HOLDS_ASSETS)]
#[case::too_few_storage_items(
    too_few_storage_items,
    ERR_MINT_ON_PAYMENT_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS
)]
#[case::too_many_storage_items(too_many_storage_items, ERR_NOTE_TOO_MANY_STORAGE_ITEMS)]
#[case::pair_consumed_by_other_faucet(
    pair_consumed_by_other_faucet,
    ERR_MINT_NOTE_ASSET_NOT_FROM_THIS_FAUCET
)]
#[tokio::test]
async fn mint_on_payment_consumption_fails(
    #[case] rejected: fn(&Parties) -> Rejected,
    #[case] expected_error: MasmError,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;
    let (consumer, input_notes) = rejected(&parties)?;

    let result = consume(builder, consumer, input_notes).await?;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// The payer consumes the pair. It is not a faucet, so it does not have the procedure that mints
/// the asset.
#[tokio::test]
async fn mint_on_payment_is_not_consumed_by_payer() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;

    let result = consume(builder, parties.payer.id(), parties.agreed_pair()?).await?;

    assert_transaction_executor_error!(
        result,
        matches ExecutionError::EventError { error: ref event_err, .. }
            if matches!(
                event_err.downcast_ref::<TransactionKernelError>(),
                Some(TransactionKernelError::UnknownAccountProcedure(_))
            )
    );

    Ok(())
}

/// The faucet's mint policy creates an output note before the asset is minted. The payment note
/// is then not the second output note, into which the `ESCROW` note pays, and the mint fails.
#[tokio::test]
async fn mint_on_payment_fails_if_payment_note_is_not_second_output() -> anyhow::Result<()> {
    let policy_code = format!(
        "
        use miden::protocol::output_note
        use {{NOTE_TYPE_PRIVATE}} from miden::protocol::note

        #! Inputs:  [ASSET_VALUE, tag, note_type, RECIPIENT, pad(6)]
        #! Outputs: [ASSET_VALUE, tag, note_type, RECIPIENT, pad(6)]
        #!
        #! Invocation: call
        @account_procedure
        pub proc check_policy
            push.{recipient} push.NOTE_TYPE_PRIVATE push.0
            # => [tag, note_type, RECIPIENT, ASSET_VALUE, tag, note_type, RECIPIENT, pad(6)]

            exec.output_note::create drop
            # => [ASSET_VALUE, tag, note_type, RECIPIENT, pad(6)]
        end
        ",
        recipient = Word::from([9, 9, 9, 9u32]),
    );
    let (root, component) =
        policy_component("note_creating_policy", "check_policy", vec![], policy_code)?;

    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::custom(root, [component])?)?;

    let result = consume(builder, parties.faucet.id(), parties.agreed_pair()?).await?;

    assert_transaction_executor_error!(result, ERR_MINT_ON_PAYMENT_PAYMENT_NOTE_NOT_SECOND_OUTPUT);

    Ok(())
}
