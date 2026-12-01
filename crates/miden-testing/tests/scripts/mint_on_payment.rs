//! Tests for the `MINT_ON_PAYMENT` note ([`MintOnPaymentNote`]), which a faucet consumes together
//! with an `ESCROW` note ([`EscrowNote`]).

use anyhow::Context;
use miden_processor::ExecutionError;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::{Account, AccountBuilder, AccountId, AccountType};
use miden_protocol::asset::{Asset, FungibleAsset, NonFungibleAsset, TokenSymbol};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::errors::MasmError;
use miden_protocol::errors::protocol::ERR_NOTE_TOO_MANY_STORAGE_ITEMS;
use miden_protocol::note::{Note, NoteType};
use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;
use miden_protocol::transaction::RawOutputNote;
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
use miden_tx::TransactionKernelError;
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
    /// the asset for the agreed terms once the payment asset is paid to `sender`.
    fn mint_note_of(&self, sender: AccountId, serial_number: Word) -> anyhow::Result<Note> {
        let mint_note = MintOnPaymentNote::builder()
            .sender(sender)
            .faucet_id(self.faucet.id())
            .terms_commitment(Word::from(TERMS_COMMITMENT))
            .payment_asset(payment_asset()?)
            .serial_number(serial_number)
            .build()?;

        Ok(mint_note.into())
    }

    /// Returns the requester's `MINT_ON_PAYMENT` note.
    fn mint_note(&self) -> anyhow::Result<Note> {
        self.mint_note_of(self.requester.id(), Word::from(MINT_NOTE_SERIAL_NUMBER))
    }

    /// Returns the storage of the requester's `MINT_ON_PAYMENT` note as the payer decodes it. The
    /// payer is shown the storage, but neither the serial number nor the sender of the note.
    fn shown_storage(&self) -> anyhow::Result<MintOnPaymentNoteStorage> {
        Ok(MintOnPaymentNoteStorage::try_from(self.mint_note()?.storage().items())?)
    }

    /// Returns the asset the requester's `MINT_ON_PAYMENT` note mints.
    fn mint_asset(&self) -> anyhow::Result<NonFungibleAsset> {
        Ok(self.shown_storage()?.asset())
    }

    /// Returns a note of `sender` with the `MINT_ON_PAYMENT` script and the given serial number,
    /// storage items and assets, which the [`MintOnPaymentNote`] builder cannot produce.
    fn malformed_mint_note(
        &self,
        sender: AccountId,
        serial_number: Word,
        storage_items: Vec<Felt>,
        assets: impl IntoIterator<Item = Asset>,
    ) -> anyhow::Result<Note> {
        Ok(note_builder(sender)
            .script(MintOnPaymentNote::script())
            .serial_number(serial_number)
            .note_storage(storage_items)?
            .add_assets(assets)
            .build()?)
    }

    /// Returns an `ESCROW` note of `sender` that holds `asset`, commits to a `MINT_ON_PAYMENT` note
    /// with the storage `shown_storage` and expects the asset that note mints.
    fn escrow(
        &self,
        sender: AccountId,
        shown_storage: MintOnPaymentNoteStorage,
        asset: FungibleAsset,
    ) -> anyhow::Result<Note> {
        let escrow = EscrowNote::builder()
            .sender(sender)
            .asset(asset)
            .sibling_script_root(MintOnPaymentNote::script_root())
            .sibling_storage_commitment(shown_storage.commitment())
            .delivery_assets(shown_storage.minted_assets())
            .serial_number(Word::from(ESCROW_SERIAL_NUMBER))
            .build()?;

        Ok(escrow.into())
    }

    /// Returns the payer's `ESCROW` note that holds the payment asset and commits to the
    /// requester's `MINT_ON_PAYMENT` note.
    fn agreed_escrow(&self) -> anyhow::Result<Note> {
        self.escrow(self.payer.id(), self.shown_storage()?, payment_asset()?)
    }

    /// Returns a transaction in which `consumer` consumes `input_notes`.
    fn consumption(&self, consumer: &Account, input_notes: Vec<Note>) -> Consumption {
        Consumption { consumer: consumer.id(), input_notes }
    }
}

/// A transaction that consumes `MINT_ON_PAYMENT` and `ESCROW` notes.
struct Consumption {
    consumer: AccountId,
    input_notes: Vec<Note>,
}

impl Consumption {
    /// Adds the input notes to the chain and builds it.
    fn build_chain(&self, mut builder: MockChainBuilder) -> anyhow::Result<MockChain> {
        for note in &self.input_notes {
            builder.add_output_note(RawOutputNote::Full(note.clone()));
        }

        builder.build()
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

// TESTS
// ================================================================================================

/// The faucet consumes the requester's `MINT_ON_PAYMENT` note followed by the payer's `ESCROW`
/// note. The asset is minted into a `P2ID` note for the payer, and the payment passes through the
/// faucet's vault into a `P2ID` note for the requester.
///
/// The payer is shown the storage of the `MINT_ON_PAYMENT` note, but not its serial number: it
/// checks the storage, recomputes the asset from it and builds its `ESCROW` note from it. Each
/// party derives the note it receives from its own account ID and the serial number of its own
/// note.
#[tokio::test]
async fn mint_on_payment_mints_and_pays() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let mut parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;
    let payment = Asset::from(payment_asset()?);

    // the requester creates the note that asks for the mint
    let mint_note = parties.mint_note()?;

    // The payer checks the storage it was shown before it commits to it. Decoding the storage
    // checked that its asset ID is the ID of the asset derived from it, which the payer pays for.
    let shown_storage = parties.shown_storage()?;
    assert_eq!(shown_storage.faucet_id(), parties.faucet.id());
    assert_eq!(shown_storage.terms_commitment(), Word::from(TERMS_COMMITMENT));
    let mint_asset = shown_storage.asset();
    let escrow = parties.agreed_escrow()?;
    assert_eq!(escrow.assets().commitment(), shown_storage.payment_assets_commitment());

    // each party derives the note it receives
    let minted_note =
        shown_storage.minted_note(parties.payer.id(), Word::from(ESCROW_SERIAL_NUMBER));
    let payment_note = MintOnPaymentNoteStorage::try_from(mint_note.storage().items())?
        .payment_note(parties.requester.id(), Word::from(MINT_NOTE_SERIAL_NUMBER), payment)?;

    let consumption = parties.consumption(&parties.faucet, vec![mint_note, escrow]);
    let mut mock_chain = consumption.build_chain(builder)?;

    let executed = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await?;

    // the minted note is the first output note and the payment note the second
    assert_eq!(executed.output_notes().num_notes(), 2);
    assert_eq!(executed.output_notes().get_note(0).id(), minted_note.id());
    assert_eq!(executed.output_notes().get_note(1).id(), payment_note.id());

    // the asset is issued and the payment left the faucet's vault again
    parties
        .faucet
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the faucet")?;
    assert!(parties.faucet.vault().is_empty());
    assert_eq!(
        NonFungibleFaucet::get_asset_status(parties.faucet.storage(), mint_asset.to_value_word())?,
        AssetStatus::Issued,
    );

    mock_chain.add_pending_executed_transaction(&executed)?;
    mock_chain.prove_next_block()?;

    // the payer consumes the minted note
    let executed = mock_chain
        .build_transaction(parties.payer.id())
        .unauthenticated_input_note(minted_note)
        .build()?
        .execute()
        .await?;
    parties
        .payer
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the payer")?;
    assert_eq!(parties.payer.vault().assets().collect::<Vec<_>>(), [Asset::from(mint_asset)]);

    // the requester consumes the payment note
    let executed = mock_chain
        .build_transaction(parties.requester.id())
        .unauthenticated_input_note(payment_note)
        .build()?
        .execute()
        .await?;
    parties
        .requester
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the requester")?;
    assert_eq!(parties.requester.vault().assets().collect::<Vec<_>>(), [payment]);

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
    let mut parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;

    let other_mint_note = parties.mint_note_of(sender(&parties), Word::from(serial_number))?;
    let other_storage = MintOnPaymentNoteStorage::try_from(other_mint_note.storage().items())?;
    assert_eq!(other_storage.terms_commitment(), parties.shown_storage()?.terms_commitment());
    assert_ne!(other_storage.asset(), parties.mint_asset()?);

    let escrow = parties.escrow(parties.payer.id(), other_storage, payment_asset()?)?;
    let minted_note =
        other_storage.minted_note(parties.payer.id(), Word::from(ESCROW_SERIAL_NUMBER));

    let consumption = parties.consumption(&parties.faucet, vec![other_mint_note, escrow]);
    let mock_chain = consumption.build_chain(builder)?;

    let executed = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await?;

    assert_eq!(executed.output_notes().get_note(0).id(), minted_note.id());

    parties
        .faucet
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the faucet")?;
    for (asset, expected_status) in [
        (other_storage.asset(), AssetStatus::Issued),
        (parties.mint_asset()?, AssetStatus::NotIssued),
    ] {
        assert_eq!(
            NonFungibleFaucet::get_asset_status(parties.faucet.storage(), asset.to_value_word())?,
            expected_status,
        );
    }

    Ok(())
}

/// The requester consumes its `MINT_ON_PAYMENT` note on its own, which mints nothing.
#[tokio::test]
async fn mint_on_payment_is_cancelled_by_its_sender() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let mut parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;

    let consumption = parties.consumption(&parties.requester, vec![parties.mint_note()?]);
    let mock_chain = consumption.build_chain(builder)?;

    let executed = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await?;

    assert_eq!(executed.input_notes().num_notes(), 1);
    assert_eq!(executed.output_notes().num_notes(), 0);

    parties
        .requester
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the requester")?;
    assert!(parties.requester.vault().is_empty());

    Ok(())
}

/// Returns a transaction that must fail.
type RejectedConsumption = fn(&Parties) -> anyhow::Result<Consumption>;

fn alone(parties: &Parties) -> anyhow::Result<Consumption> {
    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?]))
}

fn escrow_before_mint_note(parties: &Parties) -> anyhow::Result<Consumption> {
    Ok(parties.consumption(&parties.faucet, vec![parties.agreed_escrow()?, parties.mint_note()?]))
}

fn second_note_not_escrow(parties: &Parties) -> anyhow::Result<Consumption> {
    let other_note =
        note_builder(parties.payer.id()).add_assets([payment_asset()?.into()]).build()?;

    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?, other_note]))
}

/// A second `ESCROW` note of the payer commits to the same `MINT_ON_PAYMENT` note.
fn two_escrows(parties: &Parties) -> anyhow::Result<Consumption> {
    let second_escrow = Note::from(
        EscrowNote::builder()
            .sender(parties.payer.id())
            .asset(payment_asset()?)
            .sibling_script_root(MintOnPaymentNote::script_root())
            .sibling_storage_commitment(parties.shown_storage()?.commitment())
            .delivery_assets(parties.shown_storage()?.minted_assets())
            .serial_number(Word::from([7, 7, 7, 7u32]))
            .build()?,
    );

    Ok(parties.consumption(
        &parties.faucet,
        vec![parties.mint_note()?, parties.agreed_escrow()?, second_escrow],
    ))
}

/// The `ESCROW` note holds one unit less than the payment amount.
fn escrow_holds_other_amount(parties: &Parties) -> anyhow::Result<Consumption> {
    let underpayment = FungibleAsset::new(FungibleAsset::mock_issuer(), PAYMENT_AMOUNT - 1)?;
    let escrow = parties.escrow(parties.payer.id(), parties.shown_storage()?, underpayment)?;

    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?, escrow]))
}

/// The `ESCROW` note holds the payment amount of another asset.
fn escrow_holds_other_asset(parties: &Parties) -> anyhow::Result<Consumption> {
    let other_asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?, PAYMENT_AMOUNT)?;
    let escrow = parties.escrow(parties.payer.id(), parties.shown_storage()?, other_asset)?;

    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?, escrow]))
}

/// The payer's `ESCROW` note commits to a `MINT_ON_PAYMENT` note of the requester with other
/// terms than those of the requester's note.
fn escrow_commits_to_other_terms(parties: &Parties) -> anyhow::Result<Consumption> {
    let other_mint_note = MintOnPaymentNote::builder()
        .sender(parties.requester.id())
        .faucet_id(parties.faucet.id())
        .terms_commitment(Word::from([8, 8, 8, 8u32]))
        .payment_asset(payment_asset()?)
        .serial_number(Word::from(MINT_NOTE_SERIAL_NUMBER))
        .build()?;
    let escrow =
        parties.escrow(parties.payer.id(), *other_mint_note.storage(), payment_asset()?)?;

    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?, escrow]))
}

/// The faucet consumes the payer's `ESCROW` note after a `MINT_ON_PAYMENT` note of another
/// account, which has the same terms and serial number as the requester's note and pays that
/// account.
fn mint_note_of_other_sender(parties: &Parties) -> anyhow::Result<Consumption> {
    let other_mint_note =
        parties.mint_note_of(parties.other_faucet.id(), Word::from(MINT_NOTE_SERIAL_NUMBER))?;

    Ok(parties.consumption(&parties.faucet, vec![other_mint_note, parties.agreed_escrow()?]))
}

/// The requester's note with the ID of another asset of the faucet than the one derived from its
/// storage.
fn mint_note_with_other_asset_id(parties: &Parties) -> anyhow::Result<Consumption> {
    let mint_note = parties.mint_note()?;
    let other_asset =
        NonFungibleAsset::from_parts(parties.faucet.id(), Word::from([8, 8, 8, 8u32]));
    let mut storage_items = mint_note.storage().items().to_vec();
    storage_items[..4].copy_from_slice(other_asset.to_id_word().as_elements());
    let mint_note = parties.malformed_mint_note(
        parties.requester.id(),
        mint_note.recipient().serial_num(),
        storage_items,
        [],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![mint_note, parties.agreed_escrow()?]))
}

/// A note with the storage and the serial number of the requester's note, sent by the payer.
fn copy_sent_by_other_account(parties: &Parties) -> anyhow::Result<Consumption> {
    let mint_note = parties.mint_note()?;
    let copy = parties.malformed_mint_note(
        parties.payer.id(),
        mint_note.recipient().serial_num(),
        mint_note.storage().items().to_vec(),
        [],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![copy, parties.agreed_escrow()?]))
}

/// A note of the requester with the storage of its note and another serial number.
fn copy_with_other_serial_number(parties: &Parties) -> anyhow::Result<Consumption> {
    let copy = parties.malformed_mint_note(
        parties.requester.id(),
        Word::from([6, 6, 6, 6u32]),
        parties.mint_note()?.storage().items().to_vec(),
        [],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![copy, parties.agreed_escrow()?]))
}

/// The faucet consumes a note it sent itself, with the storage and the serial number of the
/// requester's note, followed by the payer's `ESCROW` note. It would cancel that note.
fn mint_note_sent_by_consumer(parties: &Parties) -> anyhow::Result<Consumption> {
    let mint_note = parties.mint_note()?;
    let copy = parties.malformed_mint_note(
        parties.faucet.id(),
        mint_note.recipient().serial_num(),
        mint_note.storage().items().to_vec(),
        [],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![copy, parties.agreed_escrow()?]))
}

/// The faucet consumes the requester's note followed by an `ESCROW` note it sent itself. It would
/// mint the asset to itself and take its own payment back.
fn escrow_sent_by_consumer(parties: &Parties) -> anyhow::Result<Consumption> {
    let escrow = parties.escrow(parties.faucet.id(), parties.shown_storage()?, payment_asset()?)?;

    Ok(parties.consumption(&parties.faucet, vec![parties.mint_note()?, escrow]))
}

/// The requester consumes its own note followed by the payer's `ESCROW` note. It would cancel its
/// note.
fn pair_consumed_by_requester(parties: &Parties) -> anyhow::Result<Consumption> {
    Ok(parties
        .consumption(&parties.requester, vec![parties.mint_note()?, parties.agreed_escrow()?]))
}

/// The requester's note with an asset, which is otherwise as the builder produces it.
fn mint_note_holds_asset(parties: &Parties) -> anyhow::Result<Consumption> {
    let mint_note = parties.mint_note()?;
    let mint_note = parties.malformed_mint_note(
        parties.requester.id(),
        mint_note.recipient().serial_num(),
        mint_note.storage().items().to_vec(),
        [payment_asset()?.into()],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![mint_note, parties.agreed_escrow()?]))
}

/// The requester's note with `num_storage_items` storage items instead of 16.
fn mint_note_with_num_storage_items(
    parties: &Parties,
    num_storage_items: usize,
) -> anyhow::Result<Consumption> {
    let mint_note = parties.mint_note()?;
    let mut storage_items = mint_note.storage().items().to_vec();
    storage_items.resize(num_storage_items, Felt::ZERO);
    let mint_note = parties.malformed_mint_note(
        parties.requester.id(),
        mint_note.recipient().serial_num(),
        storage_items,
        [],
    )?;

    Ok(parties.consumption(&parties.faucet, vec![mint_note, parties.agreed_escrow()?]))
}

fn too_few_storage_items(parties: &Parties) -> anyhow::Result<Consumption> {
    mint_note_with_num_storage_items(parties, MintOnPaymentNote::NUM_STORAGE_ITEMS - 1)
}

fn too_many_storage_items(parties: &Parties) -> anyhow::Result<Consumption> {
    mint_note_with_num_storage_items(parties, MintOnPaymentNote::NUM_STORAGE_ITEMS + 1)
}

/// The requester cancels its note in a transaction that also consumes a note that does nothing.
fn cancelled_with_other_note(parties: &Parties) -> anyhow::Result<Consumption> {
    let other_note = note_builder(parties.payer.id()).build()?;

    Ok(parties.consumption(&parties.requester, vec![parties.mint_note()?, other_note]))
}

/// Another non-fungible faucet consumes the pair. It accepts every mint, so only the faucet's
/// `mint_and_send` rejects the asset of the other faucet.
fn pair_consumed_by_other_faucet(parties: &Parties) -> anyhow::Result<Consumption> {
    Ok(parties
        .consumption(&parties.other_faucet, vec![parties.mint_note()?, parties.agreed_escrow()?]))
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
    #[case] rejected_consumption: RejectedConsumption,
    #[case] expected_error: MasmError,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;

    let consumption = rejected_consumption(&parties)?;
    let mock_chain = consumption.build_chain(builder)?;

    let result = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// The payer consumes the pair. It is not a faucet, so it does not have the procedure that mints
/// the asset.
#[tokio::test]
async fn mint_on_payment_is_not_consumed_by_payer() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder, MintPolicy::allow_all())?;

    let consumption =
        parties.consumption(&parties.payer, vec![parties.mint_note()?, parties.agreed_escrow()?]);
    let mock_chain = consumption.build_chain(builder)?;

    let result = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await;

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

    let consumption =
        parties.consumption(&parties.faucet, vec![parties.mint_note()?, parties.agreed_escrow()?]);
    let mock_chain = consumption.build_chain(builder)?;

    let result = mock_chain
        .build_transaction(consumption.consumer)
        .authenticated_input_notes(consumption.input_notes.clone())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_MINT_ON_PAYMENT_PAYMENT_NOTE_NOT_SECOND_OUTPUT);

    Ok(())
}
