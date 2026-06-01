use alloc::sync::Arc;
use alloc::vec::Vec;
use std::collections::BTreeMap;

use anyhow::Context;
use assert_matches::assert_matches;
use miden_crypto::rand::EidosRandomCoin;
use miden_protocol::account::{Account, AccountId, AccountType};
use miden_protocol::asset::NonFungibleAsset;
use miden_protocol::batch::{BatchCodePatch, BatchNoteTree, ProposedBatch};
use miden_protocol::block::BlockNumber;
use miden_protocol::crypto::merkle::MerkleError;
use miden_protocol::errors::{BatchAccountUpdateError, ProposedBatchError, ProvenBatchError};
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteAttachments,
    NoteTag,
    NoteType,
    PartialNote,
    PartialNoteMetadata,
};
use miden_protocol::testing::account_id::AccountIdBuilder;
use miden_protocol::transaction::{
    InputNote,
    InputNoteCommitment,
    OutputNote,
    PartialBlockchain,
    ProvenTransaction,
    RawOutputNote,
    TransactionCodePatch,
};
use miden_protocol::{MAX_INPUT_NOTES_PER_BATCH, MAX_OUTPUT_NOTES_PER_BATCH, Word};
use miden_standards::note::P2idNoteStorage;
use miden_standards::testing::account_component::MockAccountComponent;
use miden_standards::testing::note::NoteBuilder;
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_tx::LocalTransactionProver;
use miden_tx_batch::{BatchExecutor, LocalBatchProver};
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

use super::proven_tx_builder::MockProvenTxBuilder;
use crate::kernel_tests::block::utils::code_patch_sharing_mock_code;
use crate::utils::create_p2any_note;
use crate::{AccountState, Auth, MockChain, MockChainBuilder};

fn mock_account_id(num: u8) -> AccountId {
    AccountIdBuilder::new().build_with_rng(&mut SmallRng::from_seed([num; 32]))
}

pub fn mock_note(num: u8) -> Note {
    let sender = mock_account_id(num);
    NoteBuilder::new(sender, SmallRng::from_seed([num; 32])).build().unwrap()
}

pub fn mock_output_note(num: u8) -> OutputNote {
    RawOutputNote::Full(mock_note(num)).into_output_note().unwrap()
}

/// Returns `count` distinct mock notes that share the script of [`mock_note`].
fn mock_notes(count: usize) -> Vec<Note> {
    let script = mock_note(0).script().clone();
    (0..count)
        .map(|seed| {
            NoteBuilder::new(mock_account_id(0), SmallRng::seed_from_u64(seed as u64))
                .script(script.clone())
                .build()
                .unwrap()
        })
        .collect()
}

pub struct TestSetup {
    pub chain: MockChain,
    pub account1: Account,
    pub account2: Account,
    pub note1: Note,
}

pub fn setup_chain() -> TestSetup {
    let mut builder = MockChain::builder();
    let account1 = generate_account(&mut builder);
    let account2 = generate_account(&mut builder);
    let note1 = builder
        .add_p2any_note(account1.id(), NoteType::Public, [])
        .expect("adding p2any note1 should work");
    let mut chain = builder.build().expect("genesis should be valid");
    chain.prove_next_block().expect("valid setup");

    TestSetup { chain, account1, account2, note1 }
}

pub fn generate_account(chain: &mut MockChainBuilder) -> Account {
    let account_builder = Account::builder(rand::rng().random())
        .account_type(AccountType::Private)
        .with_component(MockAccountComponent::with_empty_slots());
    chain
        .add_account_from_builder(Auth::IncrNonce, account_builder, AccountState::Exists)
        .expect("failed to add pending account from builder")
}

/// Instantiates a chain and sets up the following transactions:
///
/// TX 1: Inputs [X] -> Outputs [Y]
/// TX 2: Inputs [Y] -> Outputs [X]
pub async fn setup_circular_note_dependency_test()
-> anyhow::Result<(MockChain, ProvenTransaction, ProvenTransaction)> {
    // Use a non-fungible asset whose faucet is different from the executing account.
    let asset = NonFungibleAsset::mock(&[42]);

    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet_with_assets(Auth::IncrNonce, [])?;
    let chain = builder.build()?;

    // Create two distinct p2any notes carrying the same arbitrary asset.
    let mut rng = EidosRandomCoin::new(Word::from([1u32; 4]));
    let note_x = create_p2any_note(account.id(), NoteType::Public, [asset], &mut rng);
    let note_y = create_p2any_note(account.id(), NoteType::Public, [asset], &mut rng);

    // The notes share the same sender but have distinct IDs.
    assert_eq!(note_x.metadata().sender(), note_y.metadata().sender());
    assert_ne!(note_x.id(), note_y.id());

    let tx_script_y = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(note_y.clone())],
    )?;
    // TX 1: consume note_x -> create note_y.
    // The tx script creates note_y with the asset out of thin air.
    let executed_tx1 = chain
        .build_transaction(account.clone())
        .unauthenticated_input_note(note_x.clone())
        .send_notes_script(&tx_script_y)
        .expected_output_note(RawOutputNote::Full(note_y.clone()))
        .build()?
        .execute()
        .await?;
    let proven_tx1 = LocalTransactionProver::default().prove_dummy(executed_tx1.clone())?;

    // Apply the account delta from TX1 to obtain the updated account state for TX2.
    let mut updated_account = account.clone();
    updated_account.apply_patch(executed_tx1.account_patch())?;

    let tx_script_x = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(note_x.clone())],
    )?;
    // TX 2: consume note_y -> create note_x (output via tx script).
    let executed_tx2 = chain
        .build_transaction(updated_account)
        .unauthenticated_input_note(note_y)
        .send_notes_script(&tx_script_x)
        .expected_output_note(RawOutputNote::Full(note_x.clone()))
        .build()?
        .execute()
        .await?;
    let proven_tx2 = LocalTransactionProver::default().prove_dummy(executed_tx2)?;

    Ok((chain, proven_tx1, proven_tx2))
}

/// Tests that a note created and consumed in the same batch are erased from the input and
/// output note commitments.
#[test]
fn empty_transaction_batch() -> anyhow::Result<()> {
    let TestSetup { chain, .. } = setup_chain();
    let block1 = chain.block_header(1);

    let error = ProposedBatch::new_unverified(
        vec![],
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::EmptyTransactionBatch);

    Ok(())
}

/// Tests that a batch with more than [`ProposedBatch::MAX_TRANSACTIONS`] transactions is rejected.
#[test]
fn too_many_transactions() -> anyhow::Result<()> {
    let TestSetup { chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);

    // Chain the transactions against a single account: each one picks up where the previous left
    // off, so they merge into one account update and stay under `MAX_ACCOUNTS_PER_BATCH`.
    let num_transactions = ProposedBatch::MAX_TRANSACTIONS + 1;
    let mut transactions = Vec::with_capacity(num_transactions);
    let mut state_commitment = Word::empty();
    for i in 0..num_transactions {
        let next_state_commitment = Word::from([i as u32 + 1, 0, 0, 0]);
        transactions.push(Arc::new(
            MockProvenTxBuilder::with_account(
                account1.id(),
                state_commitment,
                next_state_commitment,
            )
            .reference_block(&block1)
            .build()?,
        ));
        state_commitment = next_state_commitment;
    }

    let error = ProposedBatch::new_unverified(
        transactions,
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::TooManyTransactions(count) if count == num_transactions
    );

    Ok(())
}

/// Tests that unauthenticated notes created and consumed in transactions in a batch are rejected
/// when provided in an incorrect order.
#[test]
fn incorrectly_ordered_txs_rejected() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let note = mock_note(40);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![RawOutputNote::Full(note.clone()).into_output_note().unwrap()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note.clone()])
            .build()?;

    // Provide the transactions in the wrong order, should be tx1, tx2.
    let error = ProposedBatch::new_unverified(
        [tx2.clone(), tx1.clone()].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::NoteConsumedBeforeCreated { note_id, consumed_by, created_by } => {
        assert_eq!(note_id, note.id());
        assert_eq!(consumed_by, tx2.id());
        assert_eq!(created_by, tx1.id());
    });

    Ok(())
}

/// Tests that a note created and consumed in the same batch are erased from the input and
/// output note commitments.
#[test]
fn note_created_and_consumed_in_same_batch() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let note = mock_note(40);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![RawOutputNote::Full(note.clone()).into_output_note().unwrap()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.input_notes().num_notes(), 0);
    assert_eq!(batch.output_notes().len(), 0);

    Ok(())
}

/// Tests that input notes erased within the batch count towards [`MAX_INPUT_NOTES_PER_BATCH`].
#[test]
fn too_many_input_notes_before_erasure() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    // tx1 consumes the maximum number of notes and creates a note that tx2 consumes, so the batch
    // has one input note too many before erasure, but not after.
    let mut notes = mock_notes(MAX_INPUT_NOTES_PER_BATCH + 1);
    let erased_note = notes.pop().unwrap();
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(notes)
            .output_notes(vec![RawOutputNote::Full(erased_note.clone()).into_output_note()?])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![erased_note])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::TooManyInputNotes(count) if count == MAX_INPUT_NOTES_PER_BATCH + 1
    );

    Ok(())
}

/// Tests that output notes erased within the batch count towards [`MAX_OUTPUT_NOTES_PER_BATCH`].
#[test]
fn too_many_output_notes_before_erasure() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    // tx1 creates the maximum number of notes and tx2 consumes one of them and creates another, so
    // the batch has one output note too many before erasure, but not after.
    let notes = mock_notes(MAX_OUTPUT_NOTES_PER_BATCH + 1);
    let erased_note = notes[0].clone();
    let mut notes = notes
        .into_iter()
        .map(|note| RawOutputNote::Full(note).into_output_note())
        .collect::<Result<Vec<_>, _>>()?;
    let tx2_output_note = notes.pop().unwrap();
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(notes)
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![erased_note])
            .output_notes(vec![tx2_output_note])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::TooManyOutputNotes(count) if count == MAX_OUTPUT_NOTES_PER_BATCH + 1
    );

    Ok(())
}

/// Tests that the batch note tree is built over the batch's final output notes: its root matches a
/// tree built independently from `output_notes()` and it has one leaf per output note.
#[test]
fn batch_note_tree_built_over_output_notes() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let output_notes = (40..43).map(mock_output_note).collect::<Vec<_>>();
    let tx =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(output_notes.clone())
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.output_notes().len(), output_notes.len());

    let expected_tree =
        BatchNoteTree::with_contiguous_leaves(batch.output_notes().iter().map(Into::into))?;
    assert_eq!(batch.batch_note_tree().root(), expected_tree.root());
    assert_eq!(batch.batch_note_tree().num_leaves(), output_notes.len());
    assert_ne!(
        batch.batch_note_tree().root(),
        BatchNoteTree::with_contiguous_leaves([])?.root()
    );

    Ok(())
}

/// Tests that notes erased within a batch (created and consumed in the same batch) are excluded
/// from the batch note tree, so its root matches a tree built from the post-erasure output notes.
#[test]
fn batch_note_tree_excludes_erased_notes() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    // tx1 creates an erased note (consumed by tx2) and a kept note.
    let erased_note = mock_note(40);
    let kept_note = mock_output_note(41);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![
                RawOutputNote::Full(erased_note.clone()).into_output_note().unwrap(),
                kept_note.clone(),
            ])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![erased_note.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    // Only the kept note survives erasure.
    assert_eq!(batch.output_notes(), core::slice::from_ref(&kept_note));
    assert_eq!(batch.batch_note_tree().num_leaves(), 1);

    let expected_tree = BatchNoteTree::with_contiguous_leaves(
        core::slice::from_ref(&kept_note).iter().map(Into::into),
    )?;
    assert_eq!(batch.batch_note_tree().root(), expected_tree.root());

    Ok(())
}

/// Tests that a batch without output notes has an empty batch note tree, and that the root carried
/// on the proven batch matches the proposed batch's tree root.
#[test]
fn batch_note_tree_empty_when_no_output_notes() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let tx =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .build()?;

    let proposed_batch = ProposedBatch::new_unverified(
        [tx].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(proposed_batch.output_notes().len(), 0);
    assert_eq!(proposed_batch.batch_note_tree().num_leaves(), 0);
    assert_eq!(
        proposed_batch.batch_note_tree().root(),
        BatchNoteTree::with_contiguous_leaves([])?.root(),
    );

    // The proven batch carries the same note tree root.
    let proven_batch = chain.prove_transaction_batch(proposed_batch.clone())?;
    assert_eq!(proven_batch.note_tree_root(), proposed_batch.batch_note_tree().root());

    Ok(())
}

/// Tests that proving a batch carries the proposed batch's note tree root onto the proven batch.
#[test]
fn proven_batch_carries_note_tree_root() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let output_notes = (40..43).map(mock_output_note).collect::<Vec<_>>();
    let tx =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(output_notes)
            .build()?;

    let proposed_batch = ProposedBatch::new_unverified(
        [tx].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;
    let expected_root = proposed_batch.batch_note_tree().root();
    let proven_batch = chain.prove_transaction_batch(proposed_batch)?;
    assert_eq!(proven_batch.note_tree_root(), expected_root);

    Ok(())
}

/// Notes with the same details but different metadata are not considered the same for batch
/// erasure.
#[test]
fn same_details_different_metadata_not_erased_from_batch() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    // create two notes with identical details (recipient, assets, attachments) but different
    // metadata, so they have distinct note IDs

    let output_note = NoteBuilder::new(mock_account_id(7), SmallRng::from_seed([7; 32]))
        .serial_number([1, 2, 3, 4u32].into())
        .tag(100)
        .note_type(NoteType::Public)
        .build()?;

    let input_note = Note::with_attachments(
        output_note.assets().clone(),
        output_note.metadata().partial_metadata().with_tag(NoteTag::from(200)),
        output_note.recipient().clone(),
        output_note.attachments().clone(),
    );

    let output_note_proven = RawOutputNote::Full(output_note.clone()).into_output_note().unwrap();

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![output_note_proven.clone()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![input_note.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(
        batch.input_notes().clone().into_vec(),
        vec![InputNoteCommitment::from(&InputNote::unauthenticated(input_note))],
    );
    assert_eq!(batch.output_notes()[0], output_note_proven);

    Ok(())
}

/// Two standards P2ID output notes with identical details but different metadata should both appear
/// in the batch.
#[test]
fn two_p2id_inputs_same_details_different_metadata_in_same_batch() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let serial_num = Word::from([11, 22, 33, 44u32]);
    let recipient = P2idNoteStorage::new(account2.id()).into_recipient(serial_num);

    let note_300 = Note::with_attachments(
        NoteAssets::default(),
        PartialNoteMetadata::new(account1.id(), NoteType::Public).with_tag(NoteTag::from(300)),
        recipient.clone(),
        NoteAttachments::default(),
    );
    let note_301 = Note::with_attachments(
        NoteAssets::default(),
        PartialNoteMetadata::new(account1.id(), NoteType::Public).with_tag(NoteTag::from(301)),
        recipient,
        NoteAttachments::default(),
    );

    // Only metadata should be different.
    assert_eq!(note_300.assets(), note_301.assets());
    assert_ne!(note_300.metadata(), note_301.metadata());
    assert_eq!(note_300.recipient(), note_301.recipient());
    assert_eq!(note_300.attachments(), note_301.attachments());

    let tx =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .authenticated_notes(vec![note_300.clone(), note_301.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        vec![Arc::new(tx)],
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.input_notes().num_notes(), 2);

    Ok(())
}

/// Tests that an error is returned if the same unauthenticated input note appears multiple
/// times in different transactions.
#[test]
fn duplicate_unauthenticated_input_notes() -> anyhow::Result<()> {
    let TestSetup { chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);

    let note = mock_note(50);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note.clone()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note.clone()])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::DuplicateInputNote {
        note_nullifier,
        first_transaction_id,
        second_transaction_id
      } if note_nullifier == note.nullifier() &&
        first_transaction_id == tx1.id() &&
        second_transaction_id == tx2.id()
    );

    Ok(())
}

/// Tests that an error is returned if the same authenticated input note appears multiple
/// times in different transactions.
#[test]
fn duplicate_authenticated_input_notes() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, note1 } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .authenticated_notes(vec![note1.clone()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .authenticated_notes(vec![note1.clone()])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::DuplicateInputNote {
        note_nullifier,
        first_transaction_id,
        second_transaction_id
      } if note_nullifier == note1.nullifier() &&
        first_transaction_id == tx1.id() &&
        second_transaction_id == tx2.id()
    );

    Ok(())
}

/// Tests that an error is returned if the same input note appears multiple times in different
/// transactions as an unauthenticated or authenticated note.
#[test]
fn duplicate_mixed_input_notes() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, note1 } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note1.clone()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .authenticated_notes(vec![note1.clone()])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::DuplicateInputNote {
        note_nullifier,
        first_transaction_id,
        second_transaction_id
      } if note_nullifier == note1.nullifier() &&
        first_transaction_id == tx1.id() &&
        second_transaction_id == tx2.id()
    );

    Ok(())
}

/// Tests that an error is returned if the same output note appears multiple times in different
/// transactions.
#[test]
fn duplicate_output_notes() -> anyhow::Result<()> {
    let TestSetup { chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);

    let note0 = mock_output_note(50);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![note0.clone()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![note0.clone()])
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::DuplicateOutputNote {
             note_id,
             first_transaction_id,
             second_transaction_id
           } if note_id == note0.id() &&
             first_transaction_id == tx1.id() &&
             second_transaction_id == tx2.id());

    Ok(())
}

/// Test that an unauthenticated input note for which a proof exists is converted into an
/// authenticated one and becomes part of the batch's input note commitment.
#[tokio::test]
async fn unauthenticated_note_converted_to_authenticated() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account1 = generate_account(&mut builder);
    let note1 = create_p2any_note(account1.id(), NoteType::Public, [], builder.rng_mut());
    let note2 = create_p2any_note(account1.id(), NoteType::Public, [], builder.rng_mut());
    let spawn_note = builder.add_spawn_note([&note1, &note2])?;
    let mut chain = builder.build()?;

    let tx = chain
        .build_transaction(account1.clone())
        .authenticated_input_note(spawn_note.id())
        .expected_output_notes(vec![
            RawOutputNote::Full(note1.clone()),
            RawOutputNote::Full(note2.clone()),
        ])
        .build()?
        .execute()
        .await?;
    chain.add_pending_executed_transaction(&tx)?;

    // Note1 and note2 are included and therefore provable against block1.
    let block1 = chain.prove_next_block()?;
    let block2 = chain.prove_next_block()?;
    let block3 = chain.prove_next_block()?;

    assert_eq!(
        block1.body().output_notes().count(),
        2,
        "block 1 should contain note1 and note2"
    );
    assert!(
        block1.body().output_notes().any(|(_, note)| note.id() == note1.id()),
        "block 1 should contain note1"
    );
    assert!(
        block1.body().output_notes().any(|(_, note)| note.id() == note2.id()),
        "block 1 should contain note2"
    );

    // Consume the authenticated note as an unauthenticated one in the transaction.
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(block2.header())
            .unauthenticated_notes(vec![note2.clone()])
            .build()?;

    let input_note1 = chain.get_public_note(&note1.id()).expect("note not found");
    let note_inclusion_proof1 = input_note1.proof().expect("note should be of type authenticated");

    let input_note2 = chain.get_public_note(&note2.id()).expect("note not found");
    let note_inclusion_proof2 = input_note2.proof().expect("note should be of type authenticated");

    // The partial blockchain will contain all blocks in the mock chain, in particular block2 which
    // both note inclusion proofs need for verification.
    let partial_blockchain = chain.latest_partial_blockchain();

    // Case 1: Error: A wrong proof is passed.
    // --------------------------------------------------------------------------------------------

    let error = ProposedBatch::new_unverified(
        [tx1.clone()].into_iter().map(Arc::new).collect(),
        block3.header().clone(),
        partial_blockchain.clone(),
        BTreeMap::from_iter([(input_note2.id(), note_inclusion_proof1.clone())]),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::UnauthenticatedNoteAuthenticationFailed {
        note_id,
        block_num,
        source: MerkleError::ConflictingRoots { .. },
      } => {
          assert_eq!(note_id, note2.id());
          assert_eq!(block_num, block1.header().block_num());
      }
    );

    // Case 2: Error: The block referenced by the (valid) note inclusion proof is missing.
    // --------------------------------------------------------------------------------------------

    // Make a clone of the partial blockchain where block1 is missing.
    let mut mmr = partial_blockchain.mmr().clone();
    mmr.untrack(block1.header().block_num().as_usize());
    let blocks = partial_blockchain
        .block_headers()
        .filter(|header| header.block_num() != block1.header().block_num())
        .cloned();

    let error = ProposedBatch::new_unverified(
        [tx1.clone()].into_iter().map(Arc::new).collect(),
        block3.header().clone(),
        PartialBlockchain::new(mmr, blocks)
            .context("failed to build partial blockchain with missing block")?,
        BTreeMap::from_iter([(input_note2.id(), note_inclusion_proof2.clone())]),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::UnauthenticatedInputNoteBlockNotInPartialBlockchain {
          block_number,
          note_id
        } => {
            assert_eq!(block_number, note_inclusion_proof2.location().block_num());
            assert_eq!(note_id, input_note2.id());
        }
    );

    // Case 3: Success: The correct proof is passed.
    // --------------------------------------------------------------------------------------------

    let batch = ProposedBatch::new_unverified(
        [tx1].into_iter().map(Arc::new).collect(),
        block3.header().clone(),
        partial_blockchain,
        BTreeMap::from_iter([(input_note2.id(), note_inclusion_proof2.clone())]),
    )?;

    // We expect the unauthenticated input note to have become an authenticated one,
    // meaning it is part of the input note commitment.
    assert_eq!(batch.input_notes().num_notes(), 1);
    assert!(
        batch
            .input_notes()
            .iter()
            .any(|commitment| commitment == &InputNoteCommitment::from(&input_note2))
    );
    assert_eq!(batch.output_notes().len(), 0);

    Ok(())
}

/// A note authenticated within the batch (an unauthenticated note converted to authenticated via a
/// supplied inclusion proof) is not yet supported by the batch kernel: the kernel reconstructs the
/// commitment from the per-transaction `(NULLIFIER, NOTE_ID)` tuple, while the batch commits
/// `(NULLIFIER, EMPTY)`, so the kernel's input notes commitment does not match the batch's. Proper
/// support is the note-authentication TODO in `asm/kernels/batch/src/main.masm`.
#[tokio::test]
async fn batch_kernel_rejects_in_batch_authenticated_note() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account1 = generate_account(&mut builder);
    let note1 = create_p2any_note(account1.id(), NoteType::Public, [], builder.rng_mut());
    let note2 = create_p2any_note(account1.id(), NoteType::Public, [], builder.rng_mut());
    let spawn_note = builder.add_spawn_note([&note1, &note2])?;
    let mut chain = builder.build()?;

    let tx = chain
        .build_transaction(account1.clone())
        .authenticated_input_note(spawn_note.id())
        .expected_output_notes(vec![
            RawOutputNote::Full(note1.clone()),
            RawOutputNote::Full(note2.clone()),
        ])
        .build()?
        .execute()
        .await?;
    chain.add_pending_executed_transaction(&tx)?;

    // Note2 is created in block1 and therefore provable against it.
    let _block1 = chain.prove_next_block()?;
    let block2 = chain.prove_next_block()?;
    let block3 = chain.prove_next_block()?;

    // Consume the note as unauthenticated, then supply its inclusion proof so the batch
    // authenticates it (rewriting `(NULLIFIER, NOTE_ID)` to `(NULLIFIER, EMPTY)`).
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(block2.header())
            .unauthenticated_notes(vec![note2.clone()])
            .build()?;

    let input_note2 = chain.get_public_note(&note2.id()).expect("note not found");
    let note_inclusion_proof2 = input_note2.proof().expect("note should be of type authenticated");

    let batch = ProposedBatch::new_unverified(
        [tx1].into_iter().map(Arc::new).collect(),
        block3.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::from_iter([(input_note2.id(), note_inclusion_proof2.clone())]),
    )?;
    // The unauthenticated input note became authenticated at the batch level.
    assert_eq!(batch.input_notes().num_notes(), 1);

    let err = BatchExecutor::new()
        .execute(batch)
        .expect_err("expected the batch execution to reject the in-batch authenticated note");
    assert_matches!(err, ProvenBatchError::BatchKernelOutputMismatch { expected, actual } => {
        assert_ne!(expected.input_notes_commitment(), actual.input_notes_commitment());
    });

    Ok(())
}

/// Test that an authenticated input note that is also created in the same batch does not error
/// and instead is marked as consumed.
/// - This requires a nullifier collision on the input and output note which is very unlikely in
///   practice.
/// - This makes the created note unspendable as its nullifier is added to the nullifier tree.
/// - The batch kernel cannot return an error in this case as it can't detect this condition due to
///   only having the nullifier for authenticated input notes _but_ not having the nullifier for
///   private output notes.
/// - We test this to ensure the kernel does something reasonable in this case and it is not an
///   attack vector.
#[test]
fn authenticated_note_created_in_same_batch() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, note1 } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let note0 = mock_note(50);
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .output_notes(vec![RawOutputNote::Full(note0.clone()).into_output_note().unwrap()])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .authenticated_notes(vec![note1.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.input_notes().num_notes(), 1);
    assert_eq!(batch.output_notes().len(), 1);

    Ok(())
}

/// Test that multiple transactions against the same account
/// 1) can be correctly executed when in the right order,
/// 2) and that an error is returned if they are incorrectly ordered.
#[test]
fn multiple_transactions_against_same_account() -> anyhow::Result<()> {
    let TestSetup { chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);

    // Use some random hash as the initial state commitment of tx1.
    let initial_state_commitment = Word::empty();
    let tx1 = MockProvenTxBuilder::with_account(
        account1.id(),
        initial_state_commitment,
        account1.to_commitment(),
    )
    .reference_block(&block1)
    .output_notes(vec![mock_output_note(0)])
    .build()?;

    // Use some random hash as the final state commitment of tx2.
    let final_state_commitment = mock_note(10).id().as_word();
    let tx2 = MockProvenTxBuilder::with_account(
        account1.id(),
        account1.to_commitment(),
        final_state_commitment,
    )
    .reference_block(&block1)
    .build()?;

    // Success: Transactions are correctly ordered.
    let batch = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block1.clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.account_updates().len(), 1);
    // Assert that the initial state commitment from tx1 is used and the final state commitment
    // from tx2.
    assert_eq!(
        batch.account_updates().get(&account1.id()).unwrap().initial_state_commitment(),
        initial_state_commitment
    );
    assert_eq!(
        batch.account_updates().get(&account1.id()).unwrap().final_state_commitment(),
        final_state_commitment
    );

    // Error: Transactions are incorrectly ordered.
    let error = ProposedBatch::new_unverified(
        [tx2.clone(), tx1.clone()].into_iter().map(Arc::new).collect(),
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::AccountUpdateError {
            source: BatchAccountUpdateError::AccountUpdateInitialStateMismatch(tx_id),
            ..
        } if tx_id == tx1.id()
    );

    Ok(())
}

/// Tests that the input and outputs notes commitment is correctly computed.
/// - Notes created and consumed in the same batch are erased from these commitments.
/// - The input note commitment is sorted by [`Nullifier`].
/// - The output note commitment is sorted by [`NoteId`].
#[test]
fn input_and_output_notes_commitment() -> anyhow::Result<()> {
    let TestSetup { chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);

    // Randomize the note IDs and nullifiers on each test run to make sure the sorting property
    // is tested with various inputs.
    let mut rng = rand::rng();
    // Generate a single random number and derive other unique numbers from it to avoid collisions.
    let note_num = rng.random();

    let note0 = mock_output_note(note_num);
    let note1 = mock_note(note_num.wrapping_add(1));
    let note2 = mock_output_note(note_num.wrapping_add(2));
    let note3 = mock_output_note(note_num.wrapping_add(3));
    let note4 = mock_note(note_num.wrapping_add(4));
    let note5 = mock_note(note_num.wrapping_add(5));
    let note6 = mock_note(note_num.wrapping_add(6));

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note5.clone()])
            .output_notes(vec![
                RawOutputNote::Full(note1.clone()).into_output_note().unwrap(),
                note0.clone(),
            ])
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .unauthenticated_notes(vec![note1, note4.clone(), note6.clone()])
            .output_notes(vec![note2.clone(), note3.clone()])
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1.clone(), tx2.clone()].into_iter().map(Arc::new).collect(),
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    // We expect note1 to be erased from the input/output notes as it is created and consumed
    // in the batch.
    let mut expected_output_notes = [note0, note2, note3];
    // We expect a vector sorted by NoteId.
    expected_output_notes.sort_unstable_by_key(OutputNote::id);

    assert_eq!(batch.output_notes().len(), 3);
    assert_eq!(batch.output_notes(), expected_output_notes);

    let mut expected_input_notes = [
        InputNoteCommitment::from(&InputNote::unauthenticated(note4)),
        InputNoteCommitment::from(&InputNote::unauthenticated(note5)),
        InputNoteCommitment::from(&InputNote::unauthenticated(note6)),
    ];
    // We expect a vector sorted by Nullifier (since input_output_note_tracker is set up that way).
    expected_input_notes.sort_unstable_by_key(InputNoteCommitment::nullifier);

    assert_eq!(batch.input_notes().num_notes(), 3);
    assert_eq!(batch.input_notes().clone().into_vec(), &expected_input_notes);

    Ok(())
}

/// Tests that the expiration block number of a batch is the minimum of all contained transactions.
#[test]
fn batch_expiration() -> anyhow::Result<()> {
    let TestSetup { chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .expiration_block_num(BlockNumber::from(35))
            .build()?;
    // This transaction has the smallest valid expiration block num that allows it to still be
    // included in the batch.
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .expiration_block_num(block1.block_num() + 1)
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block1.clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    assert_eq!(batch.batch_expiration_block_num(), block1.block_num() + 1);

    Ok(())
}

/// Tests that passing duplicate transactions in a batch returns an error.
#[test]
fn duplicate_transaction() -> anyhow::Result<()> {
    let TestSetup { chain, account1, .. } = setup_chain();
    let block1 = chain.block_header(1);

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .expiration_block_num(BlockNumber::from(35))
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx1.clone()].into_iter().map(Arc::new).collect(),
        block1,
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(error, ProposedBatchError::DuplicateTransaction { transaction_id } if transaction_id == tx1.id());

    Ok(())
}

/// Tests that transactions with a circular dependency between notes are rejected.
///
/// Both transactions execute against the same account. The two p2any notes share the same
/// sender (the executing account) and carry the same asset, but have different serial numbers
/// so that they are distinct notes with different IDs.
///
/// TX 1: Inputs [X] -> Outputs [Y]
/// TX 2: Inputs [Y] -> Outputs [X]
#[tokio::test]
async fn cross_tx_circular_note_dependency_is_rejected() -> anyhow::Result<()> {
    let (chain, proven_tx1, proven_tx2) = setup_circular_note_dependency_test().await?;

    let error = ProposedBatch::new_unverified(
        [proven_tx1, proven_tx2].into_iter().map(Arc::new).collect(),
        chain.latest_block_header(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    // A circular dependency is detected as consumption-before-creation.
    assert_matches!(error, ProposedBatchError::NoteConsumedBeforeCreated { .. });

    Ok(())
}

/// Tests that a non-fungible asset minted out of thin air cannot be used by an account in valid
/// ways.
///
/// TX 1: Inputs [X] -> Outputs [ ]
/// TX 2: Inputs [ ] -> Outputs [X]
#[tokio::test]
async fn cross_tx_circular_note_dependency_is_rejected_2() -> anyhow::Result<()> {
    // Use a non-fungible asset whose faucet is different from the executing account.
    let asset = NonFungibleAsset::mock(&[42]);

    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet_with_assets(Auth::IncrNonce, [])?;
    let chain = builder.build()?;

    // Create two distinct p2any notes carrying the same arbitrary asset.
    let mut rng = EidosRandomCoin::new(Word::from([1u32; 4]));
    let note_x = create_p2any_note(account.id(), NoteType::Public, [asset], &mut rng);

    // TX 1: consume note_x to move the asset to the vault.
    let executed_tx1 = chain
        .build_transaction(account.clone())
        .unauthenticated_input_note(note_x.clone())
        .build()?
        .execute()
        .await?;
    let proven_tx1 = LocalTransactionProver::default().prove_dummy(executed_tx1.clone())?;

    // Apply the account delta from TX1 to obtain the updated account state for TX2.
    let mut updated_account = account.clone();
    updated_account.apply_patch(executed_tx1.account_patch())?;

    assert_eq!(updated_account.vault().get(asset.id()).unwrap(), asset);

    let tx_script_x = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(note_x.clone())],
    )?;
    // TX 2: create note_x with the asset from the account vault.
    let executed_tx2 = chain
        .build_transaction(updated_account)
        .send_notes_script(&tx_script_x)
        .expected_output_note(RawOutputNote::Full(note_x.clone()))
        .build()?
        .execute()
        .await?;
    assert_eq!(
        executed_tx2.output_notes().get_note(0).assets().iter().next().unwrap(),
        &asset,
        "asset should have been moved to the note"
    );
    let proven_tx2 = LocalTransactionProver::default().prove_dummy(executed_tx2)?;

    let error = ProposedBatch::new_unverified(
        [proven_tx1, proven_tx2].into_iter().map(Arc::new).collect(),
        chain.latest_block_header(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    // Tx1 cannot depend on an input note that is created by transaction 2. This circular dependency
    // is detected as consumption-before-creation.
    assert_matches!(error, ProposedBatchError::NoteConsumedBeforeCreated { .. });

    Ok(())
}

/// Tests that expired transactions cannot be included in a batch.
#[test]
fn expired_transaction() -> anyhow::Result<()> {
    let TestSetup { chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);

    // This transaction expired at the batch's reference block.
    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .expiration_block_num(block1.block_num())
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .expiration_block_num(block1.block_num() + 3)
            .build()?;

    let error = ProposedBatch::new_unverified(
        [tx1.clone(), tx2].into_iter().map(Arc::new).collect(),
        block1.clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        error,
        ProposedBatchError::ExpiredTransaction {
            transaction_id,
            transaction_expiration_num,
            reference_block_num
        }  if transaction_id == tx1.id() &&
            transaction_expiration_num == block1.block_num() &&
            reference_block_num == block1.block_num()
    );

    Ok(())
}

/// Tests that a NOOP transaction with state commitments X -> X against account A can appear
/// _before_ a state-updating transaction with state commitments X -> Y against account A.
#[test]
fn noop_tx_before_state_updating_tx_against_same_account() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, note1, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let random_final_state_commitment = Word::from([1, 2, 3, 4u32]);

    let note = mock_note(40);
    // consume a random note to make the transaction non-empty
    let noop_tx1 = MockProvenTxBuilder::with_account(
        account1.id(),
        account1.to_commitment(),
        account1.to_commitment(),
    )
    .reference_block(&block1)
    .authenticated_notes(vec![note1])
    .output_notes(vec![RawOutputNote::Full(note.clone()).into_output_note().unwrap()])
    .build()?;

    // sanity check
    assert_eq!(
        noop_tx1.account_update().initial_state_commitment(),
        noop_tx1.account_update().final_state_commitment()
    );

    let tx2 = MockProvenTxBuilder::with_account(
        account1.id(),
        account1.to_commitment(),
        random_final_state_commitment,
    )
    .reference_block(&block1)
    .unauthenticated_notes(vec![note.clone()])
    .build()?;

    let batch = ProposedBatch::new_unverified(
        [noop_tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    let update = batch.account_updates().get(&account1.id()).unwrap();
    assert_eq!(update.initial_state_commitment(), account1.to_commitment());
    assert_eq!(update.final_state_commitment(), random_final_state_commitment);

    Ok(())
}

/// Tests that the proposed and the proven batch carry the merged code patch of their transactions.
#[test]
fn batch_carries_merged_code_patch() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, account2, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let first_patch = TransactionCodePatch::mock();
    let second_patch = code_patch_sharing_mock_code()?;

    let tx1 =
        MockProvenTxBuilder::with_account(account1.id(), Word::empty(), account1.to_commitment())
            .reference_block(&block1)
            .code_patch(first_patch.clone())
            .build()?;
    let tx2 =
        MockProvenTxBuilder::with_account(account2.id(), Word::empty(), account2.to_commitment())
            .reference_block(&block1)
            .code_patch(second_patch.clone())
            .build()?;

    let batch = ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    let expected_patch = BatchCodePatch::merge([&first_patch, &second_patch])?;
    assert_eq!(expected_patch.created_procedures().len(), 3);
    assert_eq!(batch.code_patch(), &expected_patch);

    let proven_batch = LocalBatchProver::default().prove_dummy(batch)?;
    assert_eq!(proven_batch.code_patch(), &expected_patch);

    Ok(())
}

/// Tests that a transaction with a ref_block_commitment that does not match the commitment of the
/// block at the declared ref_block_num in the partial blockchain is rejected.
///
/// The test uses two independent MockChain instances so that the same block 1 has different block
/// commitments on each chain. A transaction built against chain_a's block 1 is then included in a
/// batch whose partial blockchain comes from chain_b, which has a different commitment for block 1.
#[test]
fn mismatched_ref_block_commitment_rejected() -> anyhow::Result<()> {
    let account_builder = Account::builder([42; 32])
        .account_type(AccountType::Private)
        .with_component(MockAccountComponent::with_empty_slots());

    // Build chain_a with the account.
    let mut builder1 = MockChain::builder();
    let account_a = builder1.add_account_from_builder(
        Auth::IncrNonce,
        account_builder.clone(),
        AccountState::Exists,
    )?;
    let mut chain_a = builder1.build()?;
    let chain_a_block1 = chain_a.prove_next_block()?;

    // Build chain_b with the exact same account.
    let mut builder2 = MockChain::builder();
    let account_b = builder2.add_account_from_builder(
        Auth::IncrNonce,
        account_builder,
        AccountState::Exists,
    )?;
    let mut chain_b = builder2.build()?;
    let chain_b_block1 = chain_b.prove_next_block()?;
    let chain_b_block2 = chain_b.prove_next_block()?;

    // Sanity checks: same account, different block commitments at block 1.
    assert_eq!(
        account_a.to_commitment(),
        account_b.to_commitment(),
        "accounts should have the same commitment"
    );
    assert_ne!(
        chain_a_block1.header().commitment(),
        chain_b_block1.header().commitment(),
        "block 1 should have different commitments on the two chains"
    );

    // Build a transaction that references chain_a's block 1. This means the transaction was
    // executed against a chain state that is incompatible with chain_b.
    let tx =
        MockProvenTxBuilder::with_account(account_a.id(), Word::empty(), account_a.to_commitment())
            .reference_block(chain_a_block1.header())
            .build()?;

    // chain_b's partial blockchain contains block 1, but with chain_b's commitment - not chain_a's.
    // ProposedBatch::new should reject this transaction because its ref_block_commitment doesn't
    // match the commitment of block 1 in the partial blockchain.
    let result = ProposedBatch::new_unverified(
        vec![Arc::new(tx.clone())],
        chain_b_block2.header().clone(),
        chain_b.latest_partial_blockchain(),
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        result,
        ProposedBatchError::TransactionReferenceBlockCommitmentMismatch {
              transaction_id, block_num, expected_block_commitment, actual_block_commitment
          } => {
            assert_eq!(transaction_id, tx.id());
            assert_eq!(block_num, tx.ref_block_num());
            assert_eq!(actual_block_commitment, tx.ref_block_commitment());
            assert_eq!(expected_block_commitment, chain_b_block1.header().commitment());
        }
    );

    // Make sure the same error occurs when the block referenced by the transaction is the same as
    // the batch reference block.
    let (ref_block, partial_blockchain) = chain_b.selective_partial_blockchain(
        chain_b_block1.header().block_num(),
        [BlockNumber::GENESIS],
    )?;
    assert_eq!(
        ref_block.block_num(),
        tx.ref_block_num(),
        "tx and batch ref block num should match"
    );

    let result = ProposedBatch::new_unverified(
        vec![Arc::new(tx.clone())],
        ref_block.clone(),
        partial_blockchain,
        BTreeMap::default(),
    )
    .unwrap_err();

    assert_matches!(
        result,
        ProposedBatchError::TransactionReferenceBlockCommitmentMismatch {
            transaction_id, block_num, expected_block_commitment, actual_block_commitment
          } => {
            assert_eq!(transaction_id, tx.id());
            assert_eq!(block_num, tx.ref_block_num());
            assert_eq!(actual_block_commitment, tx.ref_block_commitment());
            assert_eq!(expected_block_commitment, ref_block.commitment());
        }
    );

    Ok(())
}

/// Tests that a NOOP transaction with state commitments X -> X against account A can appear
/// _after_ a state-updating transaction with state commitments X -> Y against account A.
#[test]
fn noop_tx_after_state_updating_tx_against_same_account() -> anyhow::Result<()> {
    let TestSetup { mut chain, account1, note1, .. } = setup_chain();
    let block1 = chain.block_header(1);
    let block2 = chain.prove_next_block()?;

    let random_final_state_commitment = Word::from([1, 2, 3, 4u32]);

    let note = mock_note(40);

    let tx1 = MockProvenTxBuilder::with_account(
        account1.id(),
        account1.to_commitment(),
        random_final_state_commitment,
    )
    .reference_block(&block1)
    .output_notes(vec![RawOutputNote::Full(note.clone()).into_output_note().unwrap()])
    .build()?;

    // consume random notes to make the transaction non-empty
    let noop_tx2 = MockProvenTxBuilder::with_account(
        account1.id(),
        random_final_state_commitment,
        random_final_state_commitment,
    )
    .reference_block(&block1)
    .authenticated_notes(vec![note1])
    .unauthenticated_notes(vec![note.clone()])
    .build()?;

    // sanity check
    assert_eq!(
        noop_tx2.account_update().initial_state_commitment(),
        noop_tx2.account_update().final_state_commitment()
    );

    let batch = ProposedBatch::new_unverified(
        [tx1, noop_tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?;

    let update = batch.account_updates().get(&account1.id()).unwrap();
    assert_eq!(update.initial_state_commitment(), account1.to_commitment());
    assert_eq!(update.final_state_commitment(), random_final_state_commitment);

    Ok(())
}
