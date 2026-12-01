//! Tests for the `ESCROW` note ([`EscrowNote`]) in isolation: the sibling note it commits to is a
//! note with a test-local script that delivers its asset into the first output note and creates
//! the second one.

use anyhow::Context;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::component::AccountComponentMetadata;
use miden_protocol::account::{Account, AccountBuilder, AccountComponent, AccountId, AccountType};
use miden_protocol::asset::{Asset, FungibleAsset};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::errors::MasmError;
use miden_protocol::errors::protocol::ERR_NOTE_TOO_MANY_STORAGE_ITEMS;
use miden_protocol::errors::tx_kernel::ERR_OUTPUT_NOTE_IS_SEALED;
use miden_protocol::note::{Note, NoteAssets, NoteRecipient, NoteType, PartialNoteMetadata};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_2,
};
use miden_protocol::transaction::RawOutputNote;
use miden_protocol::{Felt, Word};
use miden_standards::account::access::Authority;
use miden_standards::account::policies::{
    BurnPolicy,
    MintPolicy,
    ReceivePolicy,
    TokenPolicyManager,
};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::code_builder::CodeBuilder;
use miden_standards::errors::standards::{
    ERR_ACCOUNT_IS_BLOCKED,
    ERR_ESCROW_ASSET_ALTERED,
    ERR_ESCROW_DELIVERY_ASSETS_MISMATCH,
    ERR_ESCROW_DELIVERY_NOTE_NOT_PRIVATE,
    ERR_ESCROW_DELIVERY_NOTE_NOT_SEALED,
    ERR_ESCROW_DELIVERY_RECIPIENT_MISMATCH,
    ERR_ESCROW_RECLAIMED_WITH_OTHER_NOTES,
    ERR_ESCROW_SIBLING_SCRIPT_ROOT_MISMATCH,
    ERR_ESCROW_SIBLING_STORAGE_MISMATCH,
    ERR_ESCROW_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
    ERR_ESCROW_WRONG_NUMBER_OF_ASSETS,
    ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES,
    ERR_ESCROW_WRONG_NUMBER_OF_OUTPUT_NOTES,
};
use miden_standards::note::{EscrowNote, P2idNoteStorage};
use miden_standards::testing::note::NoteBuilder;
use miden_testing::{
    AccountState,
    Auth,
    MockChain,
    MockChainBuilder,
    assert_transaction_executor_error,
};
use rstest::rstest;

use super::fungible_faucet_account;

const ESCROW_AMOUNT: u64 = 100;
const DELIVERY_AMOUNT: u64 = 7;

/// The serial number of the creator's `ESCROW` note, from which the delivery note is derived.
const ESCROW_SERIAL_NUMBER: [u32; 4] = [3, 3, 3, 3];

const BASIC_AUTH: Auth = Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos };

/// The script of the sibling note. It adds the note's asset to the consuming account's vault and
/// moves it from the vault into the delivery note, a note of the type in the note storage for the
/// delivery recipient, which it seals if the note storage says so. It then creates the payment
/// note, an empty private note for the payment recipient, if the note storage says so, and seals
/// it if the note storage says so.
///
/// `{before_delivery}` is replaced by code that runs before any of this.
const SIBLING_SCRIPT: &str = "
    use miden::protocol::active_note
    use miden::protocol::asset
    use miden::protocol::output_note
    use {NOTE_TYPE_PRIVATE} from miden::protocol::note
    use miden::standards::wallets::basic as wallet

    const DELIVERY_RECIPIENT_PTR = 0
    const PAYMENT_RECIPIENT_PTR = 4
    const DELIVERY_NOTE_TYPE_PTR = 8
    const SEALS_DELIVERY_NOTE_PTR = 9
    const CREATES_PAYMENT_NOTE_PTR = 10
    const SEALS_PAYMENT_NOTE_PTR = 11
    const ASSET_PTR = 12

    @note_script
    pub proc main
        dropw
        # => [pad(16)]

        {before_delivery}

        push.DELIVERY_RECIPIENT_PTR exec.active_note::get_storage drop
        # => [pad(16)]

        push.ASSET_PTR exec.active_note::remove_all_assets drop
        # => [pad(16)]

        padw padw push.ASSET_PTR exec.asset::load
        # => [ASSET_ID, ASSET_VALUE, pad(8), pad(16)]

        call.wallet::receive_asset
        # => [pad(16), pad(16)]

        dropw dropw dropw dropw
        # => [pad(16)]

        padw padw push.0.0
        # => [pad(10), pad(16)]

        padw mem_loadw_le.DELIVERY_RECIPIENT_PTR
        # => [DELIVERY_RECIPIENT, pad(10), pad(16)]

        mem_load.DELIVERY_NOTE_TYPE_PTR push.0
        # => [tag, note_type, DELIVERY_RECIPIENT, pad(10), pad(16)]

        call.wallet::create_note
        # => [note_idx, pad(15), pad(16)]

        movdn.15 dropw dropw dropw drop drop drop
        # => [note_idx, pad(16)]

        dup padw push.0.0.0 movup.7
        # => [note_idx, pad(7), note_idx, pad(16)]

        push.ASSET_PTR exec.asset::load
        # => [ASSET_ID, ASSET_VALUE, note_idx, pad(7), note_idx, pad(16)]

        call.wallet::move_asset_to_note
        # => [pad(16), note_idx, pad(16)]

        dropw dropw dropw dropw
        # => [note_idx, pad(16)]

        mem_load.SEALS_DELIVERY_NOTE_PTR
        # => [seals_delivery_note, note_idx, pad(16)]

        if.true
            exec.output_note::seal
        else
            drop
        end
        # => [pad(16)]

        mem_load.CREATES_PAYMENT_NOTE_PTR
        # => [creates_payment_note, pad(16)]

        if.true
            padw padw push.0.0
            # => [pad(10), pad(16)]

            padw mem_loadw_le.PAYMENT_RECIPIENT_PTR
            # => [PAYMENT_RECIPIENT, pad(10), pad(16)]

            push.NOTE_TYPE_PRIVATE push.0
            # => [tag, note_type, PAYMENT_RECIPIENT, pad(10), pad(16)]

            call.wallet::create_note
            # => [note_idx, pad(15), pad(16)]

            mem_load.SEALS_PAYMENT_NOTE_PTR
            # => [seals_payment_note, note_idx, pad(15), pad(16)]

            if.true
                exec.output_note::seal
            else
                drop
            end
            # => [pad(15), pad(16)]

            dropw dropw dropw drop drop drop
            # => [pad(16)]
        end
        # => [pad(16)]
    end
";

/// A note script other than the sibling's, which is the default script of [`NoteBuilder`].
const OTHER_SCRIPT: &str = "
    @note_script
    pub proc main
        push.1 drop
    end
";

// FIXTURE
// ================================================================================================

/// The accounts of every test below, all of them basic wallets.
struct Parties {
    /// Creates the `ESCROW` note and is the target of the delivery note.
    creator: Account,
    /// Creates the sibling note and is the target of the payment note.
    counterparty: Account,
    /// Consumes the sibling note together with the `ESCROW` note.
    consumer: Account,
}

impl Parties {
    fn add_to(builder: &mut MockChainBuilder) -> anyhow::Result<Self> {
        Ok(Self {
            creator: builder.add_existing_wallet(BASIC_AUTH)?,
            counterparty: builder.add_existing_wallet(BASIC_AUTH)?,
            consumer: builder.add_existing_wallet(BASIC_AUTH)?,
        })
    }

    /// Returns the recipient of the delivery note the creator's `ESCROW` note expects: a `P2ID`
    /// note for the creator whose serial number is derived from the `ESCROW` note's.
    fn delivery_recipient(&self) -> NoteRecipient {
        EscrowNote::compute_delivery_recipient(self.creator.id(), Word::from(ESCROW_SERIAL_NUMBER))
    }

    /// Returns the recipient of the payment note, a `P2ID` note for the counterparty.
    fn payment_recipient(&self) -> NoteRecipient {
        P2idNoteStorage::new(self.counterparty.id()).into_recipient(Word::from([2, 2, 2, 2u32]))
    }

    /// Returns the sibling the creator and the counterparty agreed on: it delivers the delivery
    /// asset in the sealed private `P2ID` note the creator's `ESCROW` note expects and creates the
    /// payment note for the counterparty.
    fn agreed_sibling(&self) -> Sibling {
        Sibling {
            delivery_recipient: self.delivery_recipient().digest(),
            payment_recipient: self.payment_recipient().digest(),
            delivery_note_type: NoteType::Private,
            seals_delivery_note: true,
            creates_payment_note: true,
            seals_payment_note: false,
            before_delivery: String::new(),
        }
    }

    /// Returns the counterparty's note with the script and storage of `sibling`.
    fn sibling_note(&self, sibling: &Sibling) -> anyhow::Result<Note> {
        sibling.note(self.counterparty.id())
    }

    /// Returns the creator's `ESCROW` note that holds `asset`, commits to `sibling_note` and
    /// expects the delivery asset in a `P2ID` note for the creator.
    fn escrow(&self, sibling_note: &Note, asset: impl Into<Asset>) -> anyhow::Result<Note> {
        let escrow = EscrowNote::builder()
            .sender(self.creator.id())
            .asset(asset)
            .sibling_script_root(sibling_note.script().root())
            .sibling_storage_commitment(sibling_note.storage().commitment())
            .delivery_assets(delivery_assets()?)
            .serial_number(Word::from(ESCROW_SERIAL_NUMBER))
            .build()?;
        assert_eq!(escrow.delivery_recipient(), self.delivery_recipient());

        Ok(escrow.into())
    }

    /// Returns the creator's `ESCROW` note that holds the escrowed asset and commits to the
    /// agreed sibling.
    fn agreed_escrow(&self) -> anyhow::Result<Note> {
        self.escrow(&self.sibling_note(&self.agreed_sibling())?, escrow_asset()?)
    }

    /// Returns a note of the creator with the `ESCROW` script, the serial number of its `ESCROW`
    /// note and the given storage items and assets, which the [`EscrowNote`] builder cannot
    /// produce.
    fn malformed_escrow(
        &self,
        storage_items: Vec<Felt>,
        assets: impl IntoIterator<Item = Asset>,
    ) -> anyhow::Result<Note> {
        Ok(note_builder(self.creator.id())
            .script(EscrowNote::script())
            .serial_number(Word::from(ESCROW_SERIAL_NUMBER))
            .note_storage(storage_items)?
            .add_assets(assets)
            .build()?)
    }
}

/// The storage of a note with the [`SIBLING_SCRIPT`], and the code that note runs first.
struct Sibling {
    delivery_recipient: Word,
    payment_recipient: Word,
    delivery_note_type: NoteType,
    seals_delivery_note: bool,
    creates_payment_note: bool,
    seals_payment_note: bool,
    before_delivery: String,
}

impl Sibling {
    /// Returns a note of `sender` that holds the delivery asset and has this script and storage.
    fn note(&self, sender: AccountId) -> anyhow::Result<Note> {
        let mut storage_items = self.delivery_recipient.as_elements().to_vec();
        storage_items.extend_from_slice(self.payment_recipient.as_elements());
        storage_items.push(Felt::from(self.delivery_note_type as u8));
        storage_items.push(Felt::from(u8::from(self.seals_delivery_note)));
        storage_items.push(Felt::from(u8::from(self.creates_payment_note)));
        storage_items.push(Felt::from(u8::from(self.seals_payment_note)));

        Ok(note_builder(sender)
            .code(SIBLING_SCRIPT.replace("{before_delivery}", &self.before_delivery))
            .dynamically_linked_packages([asset_taker()?.component_code().as_package().clone()])
            .note_storage(storage_items)?
            .add_assets([delivery_asset()?.into()])
            .build()?)
    }
}

/// Returns a builder of a private note of `sender` with the default script, which does nothing.
fn note_builder(sender: AccountId) -> NoteBuilder {
    NoteBuilder::new(sender, EidosRandomCoin::new(Word::from([4, 4, 4, 4u32])))
        .note_type(NoteType::Private)
}

/// Returns the asset held by the `ESCROW` note.
fn escrow_asset() -> anyhow::Result<FungibleAsset> {
    Ok(FungibleAsset::new(FungibleAsset::mock_issuer(), ESCROW_AMOUNT)?)
}

/// Returns the asset held by the sibling note, which it delivers.
fn delivery_asset() -> anyhow::Result<FungibleAsset> {
    Ok(FungibleAsset::new(
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?,
        DELIVERY_AMOUNT,
    )?)
}

/// Returns the assets of the delivery note the creator expects.
fn delivery_assets() -> anyhow::Result<NoteAssets> {
    Ok(NoteAssets::new(vec![delivery_asset()?.into()])?)
}

/// Returns an account component with a procedure that removes an asset from an input note and
/// adds it to the account's vault.
fn asset_taker() -> anyhow::Result<AccountComponent> {
    let code = CodeBuilder::default().compile_component_code(
        "asset_taker",
        "
        use miden::protocol::asset
        use miden::protocol::input_note
        use miden::protocol::native_account

        #! Inputs:  [ASSET_ID, ASSET_VALUE, note_idx, pad(7)]
        #! Outputs: [pad(16)]
        @account_procedure
        @locals(8)
        pub proc take_note_asset
            dupw.1 dupw.1 locaddr.0 exec.asset::store
            # => [ASSET_ID, ASSET_VALUE, note_idx, pad(7)]

            exec.input_note::remove_asset dropw
            # => [pad(16)]

            locaddr.0 exec.asset::load exec.native_account::add_asset dropw
            # => [pad(16)]
        end
        ",
    )?;

    Ok(AccountComponent::new(
        code,
        vec![],
        AccountComponentMetadata::mock("asset_taker"),
    )?)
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

// TESTS
// ================================================================================================

/// The consumer consumes the sibling note followed by the `ESCROW` note. The sibling note
/// delivers its asset to the creator and creates the payment note, into which the escrowed asset
/// passes through the consumer's vault. The creator consumes the delivery note and the
/// counterparty the payment note.
///
/// The `ESCROW` note commits to nothing but the script and the storage of the sibling note, so a
/// copy sent by another account is accepted in its place.
#[rstest]
#[case::sibling_of_counterparty(|parties: &Parties| parties.counterparty.id())]
#[case::sibling_copy_of_consumer(|parties: &Parties| parties.consumer.id())]
#[tokio::test]
async fn escrow_pays_when_consumed_after_sibling(
    #[case] sibling_sender: fn(&Parties) -> AccountId,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let mut parties = Parties::add_to(&mut builder)?;
    let escrowed = Asset::from(escrow_asset()?);

    let escrow = parties.agreed_escrow()?;
    let sibling = parties.agreed_sibling().note(sibling_sender(&parties))?;
    let mut mock_chain = build_chain(builder, [sibling.clone(), escrow.clone()])?;

    let executed = mock_chain
        .build_transaction(parties.consumer.id())
        .authenticated_input_notes([sibling, escrow])
        .build()?
        .execute()
        .await?;

    // the delivery note is the first output note and the payment note the second
    let metadata = PartialNoteMetadata::new(parties.consumer.id(), NoteType::Private);
    let delivery_note = Note::new(delivery_assets()?, metadata, parties.delivery_recipient());
    let payment_note =
        Note::new(NoteAssets::new(vec![escrowed])?, metadata, parties.payment_recipient());

    assert_eq!(executed.output_notes().num_notes(), 2);
    assert_eq!(executed.output_notes().get_note(0).id(), delivery_note.id());
    assert_eq!(executed.output_notes().get_note(1).id(), payment_note.id());

    // both assets left the consumer's vault again
    parties
        .consumer
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the consumer")?;
    assert!(parties.consumer.vault().is_empty());

    mock_chain.add_pending_executed_transaction(&executed)?;
    mock_chain.prove_next_block()?;

    // the creator consumes the delivery note
    let executed = mock_chain
        .build_transaction(parties.creator.id())
        .unauthenticated_input_note(delivery_note)
        .build()?
        .execute()
        .await?;
    parties
        .creator
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the creator")?;
    assert_eq!(
        parties.creator.vault().assets().collect::<Vec<_>>(),
        [Asset::from(delivery_asset()?)]
    );

    // the counterparty consumes the payment note
    let executed = mock_chain
        .build_transaction(parties.counterparty.id())
        .unauthenticated_input_note(payment_note)
        .build()?
        .execute()
        .await?;
    parties
        .counterparty
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the counterparty")?;
    assert_eq!(parties.counterparty.vault().assets().collect::<Vec<_>>(), [escrowed]);

    Ok(())
}

/// The creator consumes its `ESCROW` note on its own and has the asset back. No output note is
/// created.
#[tokio::test]
async fn escrow_is_reclaimed_by_its_sender() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let mut parties = Parties::add_to(&mut builder)?;

    let escrow = parties.agreed_escrow()?;
    let mock_chain = build_chain(builder, [escrow.clone()])?;

    let executed = mock_chain
        .build_transaction(parties.creator.id())
        .authenticated_input_notes([escrow])
        .build()?
        .execute()
        .await?;

    assert_eq!(executed.output_notes().num_notes(), 0);

    parties
        .creator
        .apply_patch(executed.account_patch())
        .context("failed to apply patch to the creator")?;
    assert_eq!(
        parties.creator.vault().assets().collect::<Vec<_>>(),
        [Asset::from(escrow_asset()?)]
    );

    Ok(())
}

/// Returns the account that executes a transaction that must fail, and its input notes.
type RejectedConsumption = fn(&Parties) -> anyhow::Result<(AccountId, Vec<Note>)>;

/// The consumer consumes the note of the counterparty with the script and storage of `sibling`,
/// followed by the creator's `ESCROW` note that commits to it.
fn pair_with_sibling(
    parties: &Parties,
    sibling: Sibling,
) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&sibling)?;
    let escrow = parties.escrow(&sibling_note, escrow_asset()?)?;

    Ok((parties.consumer.id(), vec![sibling_note, escrow]))
}

fn alone(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    Ok((parties.consumer.id(), vec![parties.agreed_escrow()?]))
}

/// The creator reclaims its note in a transaction that also consumes the sibling note.
fn reclaimed_after_sibling(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;

    Ok((parties.creator.id(), vec![sibling_note, parties.agreed_escrow()?]))
}

/// The creator reclaims its note in a transaction that also consumes a note that does nothing.
fn reclaimed_with_other_note(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let other_note = note_builder(parties.counterparty.id()).build()?;

    Ok((parties.creator.id(), vec![parties.agreed_escrow()?, other_note]))
}

fn escrow_before_sibling(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;

    Ok((parties.consumer.id(), vec![parties.agreed_escrow()?, sibling_note]))
}

/// A second `ESCROW` note that commits to the same sibling note.
fn two_escrows_for_one_sibling(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let second_escrow = EscrowNote::builder()
        .sender(parties.counterparty.id())
        .asset(FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_2.try_into()?, 5)?)
        .sibling_script_root(sibling_note.script().root())
        .sibling_storage_commitment(sibling_note.storage().commitment())
        .delivery_assets(delivery_assets()?)
        .serial_number(Word::from([5, 5, 5, 5u32]))
        .build()?;

    Ok((
        parties.consumer.id(),
        vec![sibling_note, parties.agreed_escrow()?, second_escrow.into()],
    ))
}

/// The first note has the storage of the agreed sibling and another script.
fn sibling_with_other_script(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let other_note = note_builder(parties.counterparty.id())
        .code(OTHER_SCRIPT)
        .note_storage(sibling_note.storage().items().iter().copied())?
        .build()?;

    Ok((parties.consumer.id(), vec![other_note, parties.agreed_escrow()?]))
}

/// The first note has the script of the agreed sibling and pays the creator instead of the
/// counterparty.
fn sibling_with_other_storage(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let other_sibling = Sibling {
        payment_recipient: parties.delivery_recipient().digest(),
        ..parties.agreed_sibling()
    };

    Ok((
        parties.consumer.id(),
        vec![parties.sibling_note(&other_sibling)?, parties.agreed_escrow()?],
    ))
}

/// The sibling the `ESCROW` note commits to delivers in a `P2ID` note for the counterparty, with
/// the serial number the `ESCROW` note expects.
fn delivery_to_other_account(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        delivery_recipient: EscrowNote::compute_delivery_recipient(
            parties.counterparty.id(),
            Word::from(ESCROW_SERIAL_NUMBER),
        )
        .digest(),
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

/// The sibling the `ESCROW` note commits to delivers in a `P2ID` note for the creator that has the
/// serial number of the `ESCROW` note itself.
fn delivery_with_other_serial_number(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        delivery_recipient: P2idNoteStorage::new(parties.creator.id())
            .into_recipient(Word::from(ESCROW_SERIAL_NUMBER))
            .digest(),
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

/// The `ESCROW` note expects one unit more than the sibling it commits to delivers.
fn delivery_of_other_assets(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let expected_asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?, DELIVERY_AMOUNT + 1)?;
    let escrow = EscrowNote::builder()
        .sender(parties.creator.id())
        .asset(escrow_asset()?)
        .sibling_script_root(sibling_note.script().root())
        .sibling_storage_commitment(sibling_note.storage().commitment())
        .delivery_assets(NoteAssets::new(vec![expected_asset.into()])?)
        .serial_number(Word::from(ESCROW_SERIAL_NUMBER))
        .build()?;

    Ok((parties.consumer.id(), vec![sibling_note, escrow.into()]))
}

fn public_delivery_note(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        delivery_note_type: NoteType::Public,
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

fn unsealed_delivery_note(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        seals_delivery_note: false,
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

fn no_payment_note(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        creates_payment_note: false,
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

fn sealed_payment_note(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling = Sibling {
        seals_payment_note: true,
        ..parties.agreed_sibling()
    };

    pair_with_sibling(parties, sibling)
}

/// An `ESCROW` note whose storage has `num_storage_items` items instead of 12.
fn escrow_with_num_storage_items(
    parties: &Parties,
    num_storage_items: usize,
) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let mut storage_items = parties.agreed_escrow()?.storage().items().to_vec();
    storage_items.resize(num_storage_items, Felt::ZERO);
    let escrow = parties.malformed_escrow(storage_items, [escrow_asset()?.into()])?;

    Ok((parties.consumer.id(), vec![sibling_note, escrow]))
}

fn too_few_storage_items(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    escrow_with_num_storage_items(parties, EscrowNote::NUM_STORAGE_ITEMS - 1)
}

fn too_many_storage_items(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    escrow_with_num_storage_items(parties, EscrowNote::NUM_STORAGE_ITEMS + 1)
}

/// An `ESCROW` note that holds the given assets instead of exactly one.
fn escrow_with_assets(
    parties: &Parties,
    assets: impl IntoIterator<Item = Asset>,
) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let storage_items = parties.agreed_escrow()?.storage().items().to_vec();
    let escrow = parties.malformed_escrow(storage_items, assets)?;

    Ok((parties.consumer.id(), vec![sibling_note, escrow]))
}

fn no_assets(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    escrow_with_assets(parties, [])
}

fn two_assets(parties: &Parties) -> anyhow::Result<(AccountId, Vec<Note>)> {
    let other_asset = FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_2.try_into()?, 5)?;

    escrow_with_assets(parties, [escrow_asset()?.into(), other_asset.into()])
}

/// An account other than the `ESCROW` note's sender cannot consume the note unless the
/// transaction consumes exactly the sibling note it commits to followed by the well-formed
/// `ESCROW` note, and the sibling note created the delivery note the `ESCROW` note expects and an
/// unsealed second output note. The note's sender cannot consume it together with another note.
#[rstest]
#[case::alone(alone, ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES)]
#[case::reclaimed_after_sibling(reclaimed_after_sibling, ERR_ESCROW_RECLAIMED_WITH_OTHER_NOTES)]
#[case::reclaimed_with_other_note(reclaimed_with_other_note, ERR_ESCROW_RECLAIMED_WITH_OTHER_NOTES)]
#[case::escrow_before_sibling(escrow_before_sibling, ERR_ESCROW_SIBLING_SCRIPT_ROOT_MISMATCH)]
#[case::two_escrows_for_one_sibling(
    two_escrows_for_one_sibling,
    ERR_ESCROW_WRONG_NUMBER_OF_INPUT_NOTES
)]
#[case::sibling_with_other_script(
    sibling_with_other_script,
    ERR_ESCROW_SIBLING_SCRIPT_ROOT_MISMATCH
)]
#[case::sibling_with_other_storage(sibling_with_other_storage, ERR_ESCROW_SIBLING_STORAGE_MISMATCH)]
#[case::delivery_to_other_account(
    delivery_to_other_account,
    ERR_ESCROW_DELIVERY_RECIPIENT_MISMATCH
)]
#[case::delivery_with_other_serial_number(
    delivery_with_other_serial_number,
    ERR_ESCROW_DELIVERY_RECIPIENT_MISMATCH
)]
#[case::delivery_of_other_assets(delivery_of_other_assets, ERR_ESCROW_DELIVERY_ASSETS_MISMATCH)]
#[case::public_delivery_note(public_delivery_note, ERR_ESCROW_DELIVERY_NOTE_NOT_PRIVATE)]
#[case::unsealed_delivery_note(unsealed_delivery_note, ERR_ESCROW_DELIVERY_NOTE_NOT_SEALED)]
#[case::no_payment_note(no_payment_note, ERR_ESCROW_WRONG_NUMBER_OF_OUTPUT_NOTES)]
#[case::sealed_payment_note(sealed_payment_note, ERR_OUTPUT_NOTE_IS_SEALED)]
#[case::too_few_storage_items(too_few_storage_items, ERR_ESCROW_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS)]
#[case::too_many_storage_items(too_many_storage_items, ERR_NOTE_TOO_MANY_STORAGE_ITEMS)]
#[case::no_assets(no_assets, ERR_ESCROW_WRONG_NUMBER_OF_ASSETS)]
#[case::two_assets(two_assets, ERR_ESCROW_WRONG_NUMBER_OF_ASSETS)]
#[tokio::test]
async fn escrow_consumption_fails(
    #[case] rejected_consumption: RejectedConsumption,
    #[case] expected_error: MasmError,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder)?;

    let (consumer, input_notes) = rejected_consumption(&parties)?;
    let mock_chain = build_chain(builder, input_notes.clone())?;

    // a public delivery note can only be created by a transaction that knows its recipient
    let public_delivery_note = Note::new(
        delivery_assets()?,
        PartialNoteMetadata::new(consumer, NoteType::Public),
        parties.delivery_recipient(),
    );

    let result = mock_chain
        .build_transaction(consumer)
        .authenticated_input_notes(input_notes)
        .expected_output_note(RawOutputNote::Full(public_delivery_note))
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// The escrowed asset enters the consumer's vault before it is paid out: a consumer that the
/// asset's faucet blocks from receiving the asset cannot consume the `ESCROW` note. The faucet
/// has no send policy, so it only rejects the consumer as the receiver of the asset.
#[tokio::test]
async fn escrow_asset_passes_through_consumer_vault() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder)?;
    let faucet = builder.add_account_from_builder(
        Auth::IncrNonce,
        fungible_faucet_account(47)?
            .with_component(Authority::AuthControlled)
            .with_components(
                TokenPolicyManager::builder()
                    .active_mint_policy(MintPolicy::allow_all())
                    .active_burn_policy(BurnPolicy::allow_all())
                    .active_receive_policy(ReceivePolicy::with_basic_blocklist([parties
                        .consumer
                        .id()]))
                    .build(),
            ),
        AccountState::Exists,
    )?;

    let sibling_note = parties.sibling_note(&parties.agreed_sibling())?;
    let escrow = parties.escrow(&sibling_note, FungibleAsset::new(faucet.id(), ESCROW_AMOUNT)?)?;
    let mock_chain = build_chain(builder, [sibling_note.clone(), escrow.clone()])?;

    let result = mock_chain
        .build_transaction(parties.consumer.id())
        .authenticated_input_notes([sibling_note, escrow])
        .foreign_accounts([mock_chain.get_foreign_account_inputs(faucet.id())?])
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_ACCOUNT_IS_BLOCKED);

    Ok(())
}

/// Account code can remove assets from an input note before that note is executed. A consumer
/// whose code takes part of the escrowed asset while the sibling note is executed cannot consume
/// the `ESCROW` note: it pays the whole asset it was created with, or fails.
#[tokio::test]
async fn escrow_fails_if_its_asset_was_partly_removed() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let parties = Parties::add_to(&mut builder)?;
    let consumer = builder.add_account_from_builder(
        BASIC_AUTH,
        AccountBuilder::new([9; 32])
            .account_type(AccountType::Public)
            .with_component(BasicWallet)
            .with_component(asset_taker()?),
        AccountState::Exists,
    )?;

    // the sibling note first makes the consumer take one unit out of the second input note
    let taken = FungibleAsset::new(FungibleAsset::mock_issuer(), 1)?;
    let sibling = Sibling {
        before_delivery: format!(
            "
            push.0.0.0.0 push.0.0.0 push.1 push.{asset_value} push.{asset_id}
            # => [ASSET_ID, ASSET_VALUE, note_idx, pad(7), pad(16)]

            call.::asset_taker::take_note_asset
            # => [pad(16), pad(16)]

            dropw dropw dropw dropw
            # => [pad(16)]
            ",
            asset_value = taken.to_value_word(),
            asset_id = taken.to_id_word(),
        ),
        ..parties.agreed_sibling()
    };
    let sibling_note = parties.sibling_note(&sibling)?;
    let escrow = parties.escrow(&sibling_note, escrow_asset()?)?;
    let mock_chain = build_chain(builder, [sibling_note.clone(), escrow.clone()])?;

    let result = mock_chain
        .build_transaction(consumer.id())
        .authenticated_input_notes([sibling_note, escrow])
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_ESCROW_ASSET_ALTERED);

    Ok(())
}
