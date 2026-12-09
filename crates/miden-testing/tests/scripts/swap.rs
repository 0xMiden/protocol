use anyhow::Context;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::{Account, AccountId, AccountType};
use miden_protocol::asset::{Asset, FungibleAsset, NonFungibleAsset};
use miden_protocol::block::BlockNumber;
use miden_protocol::errors::tx_kernel::ERR_VAULT_NON_FUNGIBLE_ASSET_TO_REMOVE_NOT_FOUND;
use miden_protocol::note::{
    Note,
    NoteAttachment,
    NoteAttachmentScheme,
    NoteDetails,
    NoteId,
    NoteType,
};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    AccountIdBuilder,
};
use miden_protocol::transaction::RawOutputNote;
use miden_protocol::{Felt, Word};
use miden_standards::account::policies::MintPolicy;
use miden_standards::code_builder::CodeBuilder;
use miden_standards::errors::standards::ERR_RECLAIM_HEIGHT_NOT_REACHED;
use miden_standards::note::{BurnNote, NetworkNoteExt, P2idNote, SwapNote, SwapReclaim};
use miden_testing::{Auth, MockChain, assert_transaction_executor_error};
use rstest::rstest;

use crate::prove_and_verify_transaction_complete;

/// Creates a SWAP note from the transaction script and proves and verifies the transaction.
#[tokio::test]
pub async fn prove_send_swap_note() -> anyhow::Result<()> {
    let payback_note_type = NoteType::Private;
    let SwapTestSetup {
        mock_chain,
        mut sender_account,
        offered_asset,
        swap_note,
        ..
    } = setup_swap_test(payback_note_type, None)?;

    // CREATE SWAP NOTE TX
    // --------------------------------------------------------------------------------------------

    let tx_script_src = &format!(
        "
        use miden::protocol::output_note
        @transaction_script
        pub proc main
            push.{recipient}
            push.{note_type}
            push.{tag}
            call.::miden::standards::note::note_creator::create_note
            movdn.15 dropw dropw dropw drop drop drop dup

            push.{ASSET_VALUE}
            push.{ASSET_ID}
            call.::miden::standards::wallets::basic::move_asset_to_note
            exec.output_note::seal
            dropw dropw dropw drop drop drop
        end
        ",
        recipient = swap_note.recipient().digest(),
        note_type = NoteType::Public as u8,
        tag = Felt::from(swap_note.metadata().tag()),
        ASSET_ID = offered_asset.to_id_word(),
        ASSET_VALUE = offered_asset.to_value_word(),
    );

    let tx_script = CodeBuilder::default().compile_tx_script(tx_script_src)?;

    let provable_create_swap_note_tx = mock_chain
        .build_transaction(sender_account.id())
        .tx_script(tx_script)
        .expected_output_note(RawOutputNote::Full(swap_note.clone()))
        .build()?
        .execute_provable()
        .await?;
    let create_swap_note_tx = provable_create_swap_note_tx.executed_transaction();

    sender_account
        .apply_patch(create_swap_note_tx.account_patch())
        .context("failed to apply patch")?;

    assert!(
        create_swap_note_tx
            .output_notes()
            .iter()
            .any(|n| n.details_commitment() == swap_note.details_commitment())
    );
    assert_eq!(
        sender_account.vault().assets().count(),
        0,
        "offered asset should no longer be present in vault"
    );

    let swap_output_note = create_swap_note_tx.output_notes().iter().next().unwrap();
    assert_eq!(swap_output_note.assets().iter().next().unwrap(), &offered_asset);
    assert!(
        prove_and_verify_transaction_complete(provable_create_swap_note_tx)
            .await
            .is_ok()
    );

    Ok(())
}

/// Creates a SWAP note in the mock chain with a private payback note and consumes it, creating the
/// payback note. The payback note is consumed by the original sender of the SWAP note.
///
/// Both transactions are proven and verified.
#[tokio::test]
async fn consume_swap_note_private_payback_note() -> anyhow::Result<()> {
    let payback_note_type = NoteType::Private;
    let SwapTestSetup {
        mock_chain,
        mut sender_account,
        mut target_account,
        offered_asset,
        requested_asset,
        swap_note,
        payback_note,
        ..
    } = setup_swap_test(payback_note_type, None)?;

    // CONSUME CREATED NOTE
    // --------------------------------------------------------------------------------------------

    let provable_consume_swap_note_tx = mock_chain
        .build_transaction(target_account.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute_provable()
        .await?;
    let consume_swap_note_tx = provable_consume_swap_note_tx.executed_transaction();

    target_account
        .apply_patch(consume_swap_note_tx.account_patch())
        .context("failed to apply patch to target account")?;

    let output_payback_note = consume_swap_note_tx.output_notes().iter().next().unwrap().clone();
    assert_eq!(
        output_payback_note.id(),
        NoteId::new(payback_note.commitment(), output_payback_note.metadata())
    );
    assert_eq!(output_payback_note.assets().iter().next().unwrap(), &requested_asset);

    assert!(target_account.vault().assets().count() == 1);
    assert!(target_account.vault().assets().any(|asset| asset == offered_asset));

    // CONSUME PAYBACK P2ID NOTE
    // --------------------------------------------------------------------------------------------

    let full_payback_note = Note::new(
        payback_note.assets().clone(),
        *output_payback_note.metadata().partial_metadata(),
        payback_note.recipient().clone(),
    );

    let provable_consume_payback_tx = mock_chain
        .build_transaction(sender_account.id())
        .unauthenticated_input_note(full_payback_note)
        .build()?
        .execute_provable()
        .await?;
    let consume_payback_tx = provable_consume_payback_tx.executed_transaction();

    sender_account
        .apply_patch(consume_payback_tx.account_patch())
        .context("failed to apply patch to sender account")?;

    assert!(sender_account.vault().assets().any(|asset| asset == requested_asset));

    prove_and_verify_transaction_complete(provable_consume_swap_note_tx)
        .await
        .context("failed to prove/verify consume_swap_note_tx")?;

    prove_and_verify_transaction_complete(provable_consume_payback_tx)
        .await
        .context("failed to prove/verify consume_payback_tx")?;

    Ok(())
}

// Consumes a SWAP note with a public payback without any off-band advice. The executor materializes
// the payback recipient from the script root, serial number and storage embedded in SWAP storage,
// which the script registers with the advice provider via `note::compute_and_store_recipient`.
#[tokio::test]
async fn consume_swap_note_public_payback_note_no_advice() -> anyhow::Result<()> {
    let payback_note_type = NoteType::Public;
    let SwapTestSetup {
        mock_chain,
        mut sender_account,
        mut target_account,
        offered_asset,
        requested_asset,
        swap_note,
        payback_note,
        ..
    } = setup_swap_test(payback_note_type, None)?;

    let consume_swap_note_tx = mock_chain
        .build_transaction(target_account.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute()
        .await?;

    target_account.apply_patch(consume_swap_note_tx.account_patch())?;

    let output_payback_note = consume_swap_note_tx.output_notes().iter().next().unwrap().clone();
    assert_eq!(
        output_payback_note.id(),
        NoteId::new(payback_note.commitment(), output_payback_note.metadata())
    );
    assert_eq!(output_payback_note.assets().iter().next().unwrap(), &requested_asset);

    assert_eq!(target_account.vault().assets().count(), 1);
    assert!(target_account.vault().assets().any(|asset| asset == offered_asset));

    let full_payback_note = Note::new(
        payback_note.assets().clone(),
        *output_payback_note.metadata().partial_metadata(),
        payback_note.recipient().clone(),
    );

    let consume_payback_tx = mock_chain
        .build_transaction(sender_account.id())
        .unauthenticated_input_note(full_payback_note)
        .build()?
        .execute()
        .await?;

    sender_account.apply_patch(consume_payback_tx.account_patch())?;
    assert!(sender_account.vault().assets().any(|asset| asset == requested_asset));

    Ok(())
}

// Creates a swap note with a public payback note, then consumes it to complete the swap
// The target account receives the offered asset and creates a public payback note for the sender
#[tokio::test]
async fn consume_swap_note_public_payback_note() -> anyhow::Result<()> {
    let payback_note_type = NoteType::Public;
    let SwapTestSetup {
        mock_chain,
        mut sender_account,
        mut target_account,
        offered_asset,
        requested_asset,
        swap_note,
        payback_note,
        ..
    } = setup_swap_test(payback_note_type, None)?;

    // CONSUME CREATED NOTE
    // --------------------------------------------------------------------------------------------

    // When consuming a SWAP note with a public payback note output
    // it is necessary to add the details of the public note to the advice provider
    // via `.expected_output_notes()`
    let payback_p2id_note = Note::from(
        P2idNote::builder()
            .sender(target_account.id())
            .target(sender_account.id())
            .assets(vec![requested_asset])
            .note_type(payback_note_type)
            .serial_number(payback_note.serial_num())
            .build()
            .unwrap(),
    );

    let consume_swap_note_tx = mock_chain
        .build_transaction(target_account.id())
        .authenticated_input_note(swap_note.id())
        .expected_output_note(RawOutputNote::Full(payback_p2id_note))
        .build()?
        .execute()
        .await?;

    target_account.apply_patch(consume_swap_note_tx.account_patch())?;

    let output_payback_note = consume_swap_note_tx.output_notes().iter().next().unwrap().clone();
    assert_eq!(
        output_payback_note.id(),
        NoteId::new(payback_note.commitment(), output_payback_note.metadata())
    );
    assert_eq!(output_payback_note.assets().iter().next().unwrap(), &requested_asset);

    assert!(target_account.vault().assets().count() == 1);
    assert!(target_account.vault().assets().any(|asset| asset == offered_asset));

    // CONSUME PAYBACK P2ID NOTE
    // --------------------------------------------------------------------------------------------

    let full_payback_note = Note::new(
        payback_note.assets().clone(),
        *output_payback_note.metadata().partial_metadata(),
        payback_note.recipient().clone(),
    );

    let consume_payback_tx = mock_chain
        .build_transaction(sender_account.id())
        .unauthenticated_input_note(full_payback_note)
        .build()?
        .execute()
        .await?;

    sender_account.apply_patch(consume_payback_tx.account_patch())?;

    assert!(sender_account.vault().assets().any(|asset| asset == requested_asset));
    Ok(())
}

/// Consumes a private SWAP note whose public payback is a BURN note for the requested asset with
/// two attachments: the network account target that routes it to the issuing faucet, and a
/// multi-word attachment. The payback must carry both attachments, so the faucet can consume it as
/// a network note.
#[tokio::test]
async fn consume_swap_note_with_burn_payback_and_attachments() -> anyhow::Result<()> {
    let offered_asset = FungibleAsset::mock(2000);

    let mut builder = MockChain::builder();
    let sender_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![offered_asset],
    )?;

    // The wallet creating a network note asks its target faucet for the fee via FPI, so the
    // faucet must exist on chain and price BURN notes, which the network faucet helper does.
    let faucet = builder.add_existing_network_faucet(
        "BURN",
        1_000_000,
        sender_account.id(),
        Some(500),
        MintPolicy::allow_all(),
        [],
    )?;
    let requested_asset = Asset::from(FungibleAsset::new(faucet.id(), 500)?);
    let target_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![requested_asset],
    )?;

    // The BURN note gets the network account target for the asset's faucet appended to the
    // multi-word attachment. Its sender is the consumer of the SWAP note, who creates the payback.
    let multi_word_attachment = NoteAttachment::with_words(
        NoteAttachmentScheme::new(42)?,
        vec![Word::from([1, 2, 3, 4u32]), Word::from([5, 6, 7, 8u32])],
    )?;
    let expected_payback_note = Note::from(
        BurnNote::builder()
            .sender(target_account.id())
            .asset(requested_asset)
            .serial_number(Word::from([11, 12, 13, 14u32]))
            .attachment(multi_word_attachment)
            .build()?,
    );
    assert_eq!(expected_payback_note.attachments().num_attachments(), 2);

    let swap_note = SwapNote::builder()
        .sender(sender_account.id())
        .offered_asset(offered_asset)
        .requested_asset(requested_asset)
        .note_type(NoteType::Private)
        .payback_note_type(NoteType::Public)
        .payback_recipient(expected_payback_note.recipient().clone())
        .payback_tag(expected_payback_note.metadata().tag())
        .payback_attachments(expected_payback_note.attachments().iter().cloned())
        .serial_number(Word::from([21, 22, 23, 24u32]))
        .build()?;
    let mock_chain = builder.build()?;

    // The mock chain holds no details of private notes, so the consumer provides the SWAP note.
    let consume_swap_note_tx = mock_chain
        .build_transaction(target_account.id())
        .unauthenticated_input_note(Note::from(swap_note))
        .foreign_accounts(vec![mock_chain.get_foreign_account_inputs(faucet.id())?])
        .build()?
        .execute()
        .await?;

    let RawOutputNote::Full(payback_note) = consume_swap_note_tx.output_notes().get_note(0) else {
        anyhow::bail!("public payback note must be a full output note");
    };
    assert_eq!(payback_note, &expected_payback_note);
    assert!(payback_note.is_network_note());

    Ok(())
}

/// Tests that a SWAP note offering asset A and requesting asset B can be matched against a SWAP
/// note offering asset B and requesting asset A.
#[tokio::test]
async fn settle_coincidence_of_wants() -> anyhow::Result<()> {
    // Create two different assets for the swap
    let faucet0 = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET)?;
    let faucet1 = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1)?;
    let asset_a = FungibleAsset::new(faucet0, 10_777)?.into();
    let asset_b = FungibleAsset::new(faucet1, 10)?.into();

    let mut builder = MockChain::builder();

    // CREATE ACCOUNT 1: Has asset A, wants asset B
    // --------------------------------------------------------------------------------------------
    let account_1 = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![asset_a],
    )?;

    let payback_note_type = NoteType::Private;
    let (swap_note_1, payback_note_1) =
        builder.add_swap_note(account_1.id(), asset_a, asset_b, payback_note_type, None)?;

    // CREATE ACCOUNT 2: Has asset B, wants asset A
    // --------------------------------------------------------------------------------------------
    let account_2 = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![asset_b],
    )?;
    let (swap_note_2, payback_note_2) =
        builder.add_swap_note(account_2.id(), asset_b, asset_a, payback_note_type, None)?;

    // MATCHER ACCOUNT: Has both assets and will fulfill both swaps
    // --------------------------------------------------------------------------------------------

    // TODO: matcher account should be able to fill both SWAP notes without holding assets A & B
    let matcher_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![asset_a, asset_b],
    )?;
    // Initial matching account balance should have two assets.
    assert_eq!(matcher_account.vault().assets().count(), 2);

    // EXECUTE SINGLE TRANSACTION TO CONSUME BOTH SWAP NOTES
    // --------------------------------------------------------------------------------------------
    let mock_chain = builder.build()?;
    let settle_tx = mock_chain
        .build_transaction(matcher_account.id())
        .authenticated_input_notes([swap_note_1.id(), swap_note_2.id()])
        .build()?
        .execute()
        .await?;

    // VERIFY PAYBACK NOTES WERE CREATED CORRECTLY
    // --------------------------------------------------------------------------------------------
    let output_notes: Vec<_> = settle_tx.output_notes().iter().collect();
    assert_eq!(output_notes.len(), 2);

    // Find payback notes by matching their IDs
    let output_payback_1 = output_notes
        .iter()
        .find(|note| note.id() == NoteId::new(payback_note_1.commitment(), note.metadata()))
        .expect("Payback note 1 not found");
    let output_payback_2 = output_notes
        .iter()
        .find(|note| note.id() == NoteId::new(payback_note_2.commitment(), note.metadata()))
        .expect("Payback note 2 not found");

    // Verify payback note 1 contains exactly the initially requested asset B for account 1
    assert_eq!(output_payback_1.assets().iter().next().unwrap(), &asset_b);

    // Verify payback note 2 contains exactly the initially requested asset A for account 2
    assert_eq!(output_payback_2.assets().iter().next().unwrap(), &asset_a);

    Ok(())
}

/// The block height from which the reclaimer may reclaim the SWAP notes of the reclaim tests.
const RECLAIM_HEIGHT: u32 = 3;

/// The reclaimer reclaims the SWAP note at or after the reclaim height: it receives the offered
/// asset and no payback note is created.
#[rstest]
#[case::at_reclaim_height(RECLAIM_HEIGHT)]
#[case::after_reclaim_height(RECLAIM_HEIGHT + 1)]
#[tokio::test]
async fn reclaim_swap_note(#[case] block_height: u32) -> anyhow::Result<()> {
    let SwapTestSetup {
        mut mock_chain,
        mut reclaimer_account,
        offered_asset,
        swap_note,
        ..
    } = setup_swap_test(NoteType::Private, Some(BlockNumber::from(RECLAIM_HEIGHT)))?;

    mock_chain.prove_until_block(block_height)?;

    let reclaim_tx = mock_chain
        .build_transaction(reclaimer_account.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute()
        .await?;

    assert_eq!(
        reclaim_tx.output_notes().num_notes(),
        0,
        "reclaim must not create a payback note"
    );
    reclaimer_account.apply_patch(reclaim_tx.account_patch())?;
    assert_eq!(reclaimer_account.vault().assets().collect::<Vec<_>>(), vec![offered_asset]);

    Ok(())
}

/// The reclaimer cannot consume a reclaimable SWAP note before the reclaim height.
#[tokio::test]
async fn reclaim_swap_note_fails_before_reclaim_height() -> anyhow::Result<()> {
    let SwapTestSetup {
        mut mock_chain,
        reclaimer_account,
        swap_note,
        ..
    } = setup_swap_test(NoteType::Private, Some(BlockNumber::from(RECLAIM_HEIGHT)))?;

    mock_chain.prove_until_block(RECLAIM_HEIGHT - 1)?;

    let result = mock_chain
        .build_transaction(reclaimer_account.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_RECLAIM_HEIGHT_NOT_REACHED);

    Ok(())
}

/// Only the reclaimer of a reclaimable SWAP note can reclaim it: any other account, including the
/// note's sender, and the would-be reclaimer of a SWAP note without reclaim fill the note and so
/// fail without the requested asset.
#[rstest]
#[case::sender_of_reclaimable_note(Some(BlockNumber::from(RECLAIM_HEIGHT)), true)]
#[case::reclaimer_without_reclaim(None, false)]
#[tokio::test]
async fn swap_note_is_filled_unless_reclaimed_by_reclaimer(
    #[case] reclaim_height: Option<BlockNumber>,
    #[case] consumed_by_sender: bool,
) -> anyhow::Result<()> {
    let SwapTestSetup {
        mut mock_chain,
        sender_account,
        reclaimer_account,
        swap_note,
        ..
    } = setup_swap_test(NoteType::Private, reclaim_height)?;

    mock_chain.prove_until_block(RECLAIM_HEIGHT)?;

    let consumer = if consumed_by_sender {
        &sender_account
    } else {
        &reclaimer_account
    };
    let result = mock_chain
        .build_transaction(consumer.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_VAULT_NON_FUNGIBLE_ASSET_TO_REMOVE_NOT_FOUND);

    Ok(())
}

/// A reclaimable SWAP note is filled by an account other than the reclaimer before and after the
/// reclaim height, creating the payback note.
#[rstest]
#[case::before_reclaim_height(RECLAIM_HEIGHT - 1)]
#[case::at_reclaim_height(RECLAIM_HEIGHT)]
#[tokio::test]
async fn fill_reclaimable_swap_note(#[case] block_height: u32) -> anyhow::Result<()> {
    let SwapTestSetup {
        mut mock_chain,
        mut target_account,
        offered_asset,
        requested_asset,
        swap_note,
        payback_note,
        ..
    } = setup_swap_test(NoteType::Private, Some(BlockNumber::from(RECLAIM_HEIGHT)))?;

    mock_chain.prove_until_block(block_height)?;

    let fill_tx = mock_chain
        .build_transaction(target_account.id())
        .authenticated_input_note(swap_note.id())
        .build()?
        .execute()
        .await?;

    let output_payback_note = fill_tx.output_notes().iter().next().unwrap().clone();
    assert_eq!(
        output_payback_note.id(),
        NoteId::new(payback_note.commitment(), output_payback_note.metadata())
    );
    assert_eq!(output_payback_note.assets().iter().next().unwrap(), &requested_asset);

    target_account.apply_patch(fill_tx.account_patch())?;
    assert_eq!(target_account.vault().assets().collect::<Vec<_>>(), vec![offered_asset]);

    Ok(())
}

struct SwapTestSetup {
    mock_chain: MockChain,
    sender_account: Account,
    target_account: Account,
    reclaimer_account: Account,
    offered_asset: Asset,
    requested_asset: Asset,
    swap_note: Note,
    payback_note: NoteDetails,
}

/// Sets up a SWAP note from the sender, which the target account can fill, and that the reclaimer
/// account may reclaim from `reclaim_height` if one is given.
fn setup_swap_test(
    payback_note_type: NoteType,
    reclaim_height: Option<BlockNumber>,
) -> anyhow::Result<SwapTestSetup> {
    let faucet_id = AccountIdBuilder::new()
        .account_type(AccountType::Private)
        .build_with_seed([5; 32]);

    let offered_asset = FungibleAsset::new(faucet_id, 2000)?.into();
    let requested_asset = NonFungibleAsset::mock(&[1, 2, 3, 4]);

    let mut builder = MockChain::builder();
    let sender_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![offered_asset],
    )?;
    let target_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![requested_asset],
    )?;
    let reclaimer_account = builder.add_existing_wallet_with_assets(
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos },
        vec![],
    )?;
    let reclaim = reclaim_height
        .map(|height| SwapReclaim::new(reclaimer_account.id(), height))
        .transpose()?;

    let (swap_note, payback_note) = builder.add_swap_note(
        sender_account.id(),
        offered_asset,
        requested_asset,
        payback_note_type,
        reclaim,
    )?;

    let mock_chain = builder.build()?;

    Ok(SwapTestSetup {
        mock_chain,
        sender_account,
        target_account,
        reclaimer_account,
        offered_asset,
        requested_asset,
        swap_note,
        payback_note,
    })
}
