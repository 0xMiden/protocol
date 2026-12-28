use core::slice;
use std::collections::BTreeMap;
use std::vec::Vec;

use assert_matches::assert_matches;
use miden_processor::crypto::merkle::MerklePath;
use miden_protocol::asset::FungibleAsset;
use miden_protocol::batch::ProvenBatch;
use miden_protocol::block::code_tree::{CodeTreeRoot, PartialCodeTree};
use miden_protocol::block::{BlockInputs, BlockNumber, ProposedBlock};
use miden_protocol::crypto::merkle::SparseMerklePath;
use miden_protocol::errors::ProposedBlockError;
use miden_protocol::note::{NoteInclusionProof, NoteType};
use miden_protocol::transaction::TransactionCodePatch;
use miden_protocol::{MAX_BATCHES_PER_BLOCK, Word};
use miden_tx::LocalTransactionProver;
use rstest::rstest;

use crate::kernel_tests::batch::proposed_batch::{
    generate_account,
    setup_circular_note_dependency_test,
};
use crate::kernel_tests::block::utils::{
    MockChainBlockExt,
    create_code_patch_batch,
    setup_noop_and_update,
};
use crate::utils::create_p2any_note;
use crate::{Auth, MockChain};

fn with_reference_block_commitment(batch: &ProvenBatch, commitment: Word) -> ProvenBatch {
    ProvenBatch::new_unchecked(
        batch.id(),
        commitment,
        batch.reference_block_num(),
        batch.account_updates().clone(),
        batch.input_notes().clone(),
        batch.output_notes().to_vec(),
        batch.batch_expiration_block_num(),
        batch.transactions().clone(),
        batch.transaction_logs().clone(),
        batch.code_patch().clone(),
        batch.proof().clone(),
    )
    .expect("batch expiration block number should remain valid")
}

/// Tests that too many batches produce an error.
#[tokio::test]
async fn proposed_block_fails_on_too_many_batches() -> anyhow::Result<()> {
    let count = MAX_BATCHES_PER_BLOCK + 1;

    let (chain, batches) = {
        let mut builder = MockChain::builder();
        let mut accounts = Vec::new();
        let mut notes = Vec::new();
        for _ in 0..count {
            let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
            let note = builder.add_p2any_note(
                account.id(),
                NoteType::Public,
                [FungibleAsset::mock(42)],
            )?;

            accounts.push(account);
            notes.push(note);
        }

        let chain = builder.build()?;

        let mut batches = Vec::with_capacity(count);
        for i in 0..count {
            let proven_tx = chain
                .create_authenticated_notes_proven_tx(accounts[i].id(), [notes[i].id()])
                .await?;
            batches.push(chain.create_batch(vec![proven_tx])?);
        }

        (chain, batches)
    };

    let block_inputs = BlockInputs::new(
        chain.latest_block_header(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();

    assert_matches!(error, ProposedBlockError::TooManyBatches);

    Ok(())
}

/// Tests that duplicate batches produce an error.
#[tokio::test]
async fn proposed_block_fails_on_duplicate_batches() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let sender_account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let note =
        builder.add_p2any_note(sender_account.id(), NoteType::Public, [FungibleAsset::mock(42)])?;
    let chain = builder.build()?;

    let proven_tx0 = chain
        .create_authenticated_notes_proven_tx(sender_account.id(), [note.id()])
        .await?;
    let batch0 = chain.create_batch(vec![proven_tx0])?;

    let batches = vec![batch0.clone(), batch0.clone()];

    let block_inputs = BlockInputs::new(
        chain.latest_block_header(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();

    assert_matches!(error, ProposedBlockError::DuplicateBatch { batch_id } if batch_id == batch0.id());

    Ok(())
}

/// Tests that an expired batch produces an error.
#[tokio::test]
async fn proposed_block_fails_on_expired_batches() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let mut chain = builder.build()?;

    chain.prove_next_block()?;
    let block1_num = chain.block_header(1).block_num();

    let tx0 = chain.create_expiring_proven_tx(account0.id(), block1_num + 5).await?;
    let tx1 = chain.create_expiring_proven_tx(account1.id(), block1_num + 1).await?;

    let batch0 = chain.create_batch(vec![tx0])?;
    let batch1 = chain.create_batch(vec![tx1])?;

    let _block2 = chain.prove_next_block()?;

    let batches = vec![batch0.clone(), batch1.clone()];

    // This block's number is 3 (the previous block is block 2), which means batch 1, which expires
    // at block 2 (due to tx1), will be flagged as expired.
    let block_inputs = chain.get_block_inputs(&batches).expect("failed to get block inputs");
    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();

    assert_matches!(
        error,
        ProposedBlockError::ExpiredBatch {
            batch_id,
            batch_expiration_block_num,
            current_block_num
        } if batch_id == batch1.id() &&
          batch_expiration_block_num.as_u32() == 2 &&
          current_block_num.as_u32() == 3
    );

    Ok(())
}

/// Tests that a timestamp at or before the previous block header produces an error.
#[tokio::test]
async fn proposed_block_fails_on_timestamp_not_increasing_monotonically() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let chain = builder.build()?;
    let proven_tx0 = chain.create_authenticated_notes_proven_tx(account, []).await?;

    let batch0 = chain.create_batch(vec![proven_tx0])?;
    let batches = vec![batch0];
    // Mock BlockInputs.
    let block_inputs = BlockInputs::new(
        chain.latest_block_header(),
        chain.latest_partial_blockchain(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let prev_block_timestamp = block_inputs.prev_block_header().timestamp();

    let error =
        ProposedBlock::new_at(block_inputs.clone(), batches.clone(), prev_block_timestamp - 1)
            .unwrap_err();
    assert_matches!(error, ProposedBlockError::TimestampDoesNotIncreaseMonotonically { .. });

    let error = ProposedBlock::new_at(block_inputs, batches, prev_block_timestamp).unwrap_err();
    assert_matches!(error, ProposedBlockError::TimestampDoesNotIncreaseMonotonically { .. });

    Ok(())
}

/// Tests that a partial blockchain that is not at the state of the previous block header produces
/// an error.
#[tokio::test]
async fn proposed_block_fails_on_partial_blockchain_and_prev_block_inconsistency()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let chain = builder.build()?;
    let proven_tx0 = chain.create_authenticated_notes_proven_tx(account, []).await?;

    let batch0 = chain.create_batch(vec![proven_tx0])?;
    let batches = vec![batch0];

    // Select the partial blockchain which is valid for the current block but pass the next block in
    // the chain, which is an inconsistent combination.
    let mut partial_blockchain = chain.latest_partial_blockchain();
    let block2 = chain.clone().prove_next_block()?;

    let block_inputs = BlockInputs::new(
        block2.header().clone(),
        partial_blockchain.clone(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();
    assert_matches!(
        error,
        ProposedBlockError::ChainLengthNotEqualToPreviousBlockNumber {
            chain_length,
            prev_block_num
        } if chain_length == partial_blockchain.chain_length() &&
          prev_block_num == block2.header().block_num()
    );

    // Add an invalid value making the chain length equal to block2's number, but resulting in a
    // different chain commitment.
    partial_blockchain
        .partial_mmr_mut()
        .add(block2.header().nullifier_root(), true)
        .expect("partial mmr leaf count exceeds forest leaf bound");

    let block_inputs = BlockInputs::new(
        block2.header().clone(),
        partial_blockchain.clone(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();
    assert_matches!(
        error,
        ProposedBlockError::ChainRootNotEqualToPreviousBlockChainCommitment { .. }
    );

    Ok(())
}

/// Tests that a partial blockchain that does not contain all reference blocks of the batches
/// produces an error.
#[tokio::test]
async fn proposed_block_fails_on_missing_batch_reference_block() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let mut chain = builder.build()?;
    chain.prove_next_block()?;

    let proven_tx0 = chain.create_authenticated_notes_proven_tx(account, []).await?;

    // This batch will reference the latest block with number 1.
    let batch0 = chain.create_batch(vec![proven_tx0.clone()])?;
    let batches = vec![batch0.clone()];

    let block2 = chain.prove_next_block()?;

    let (_, partial_blockchain) =
        chain.latest_selective_partial_blockchain([BlockNumber::GENESIS])?;

    // The proposed block references block 2 but the partial blockchain only contains block 0 but
    // not block 1 which is referenced by the batch.
    let block_inputs = BlockInputs::new(
        block2.header().clone(),
        partial_blockchain.clone(),
        BTreeMap::default(),
        BTreeMap::default(),
        BTreeMap::default(),
        Default::default(),
    );

    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();
    assert_matches!(
        error,
        ProposedBlockError::BatchReferenceBlockMissingFromChain {
          reference_block_num,
          batch_id
        } if reference_block_num == batch0.reference_block_num() &&
          batch_id == batch0.id()
    );

    Ok(())
}

/// Tests that a batch whose reference commitment does not match the immediate parent produces an
/// error.
#[tokio::test]
async fn proposed_block_fails_on_immediate_parent_batch_reference_commitment_mismatch()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let chain = builder.build()?;

    let proven_tx = chain.create_authenticated_notes_proven_tx(account, []).await?;
    let batch = chain.create_batch(vec![proven_tx])?;
    let forged_commitment = Word::from([1_u32, 2, 3, 4]);
    assert_ne!(forged_commitment, batch.reference_block_commitment());

    let batch = with_reference_block_commitment(&batch, forged_commitment);
    let block_inputs = chain.get_block_inputs([&batch])?;
    let error = ProposedBlock::new(block_inputs, vec![batch.clone()]).unwrap_err();

    assert_matches!(
        error,
        ProposedBlockError::BatchReferenceBlockCommitmentMismatch {
            reference_block_num,
            batch_id,
            actual_block_commitment,
            expected_block_commitment,
        } if reference_block_num == batch.reference_block_num()
            && batch_id == batch.id()
            && actual_block_commitment == forged_commitment
            && expected_block_commitment == chain.latest_block_header().commitment()
    );

    Ok(())
}

/// Tests that a batch whose reference commitment does not match an older authenticated block
/// produces an error.
#[tokio::test]
async fn proposed_block_fails_on_historical_batch_reference_commitment_mismatch()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let mut chain = builder.build()?;

    let proven_tx = chain.create_authenticated_notes_proven_tx(account, []).await?;
    let batch = chain.create_batch(vec![proven_tx])?;

    // Advance the chain so that the batch's reference block is authenticated by the partial
    // blockchain instead of being the immediate parent.
    chain.prove_next_block()?;
    assert_ne!(batch.reference_block_num(), chain.latest_block_header().block_num());

    let forged_commitment = Word::from([1_u32, 2, 3, 4]);
    assert_ne!(forged_commitment, batch.reference_block_commitment());

    let batch = with_reference_block_commitment(&batch, forged_commitment);
    let block_inputs = chain.get_block_inputs([&batch])?;
    let error = ProposedBlock::new(block_inputs, vec![batch.clone()]).unwrap_err();

    assert_matches!(
        error,
        ProposedBlockError::BatchReferenceBlockCommitmentMismatch {
            reference_block_num,
            batch_id,
            actual_block_commitment,
            expected_block_commitment,
        } if reference_block_num == batch.reference_block_num()
            && batch_id == batch.id()
            && actual_block_commitment == forged_commitment
            && expected_block_commitment == chain.block_header(0).commitment()
    );

    Ok(())
}

/// Tests that duplicate input notes across batches produce an error.
#[tokio::test]
async fn proposed_block_fails_on_duplicate_input_note() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let note0 = builder.add_p2any_note(account0.id(), NoteType::Public, [])?;
    let note1 = builder.add_p2any_note(account0.id(), NoteType::Public, [])?;
    let mut chain = builder.build()?;

    // These notes should have different IDs.
    assert_ne!(note0.id(), note1.id());

    // Add notes to the chain.
    chain.prove_next_block()?;

    // Create two different transactions against the same account consuming the same note.
    let tx0 = chain
        .create_authenticated_notes_proven_tx(account1.id(), [note0.id(), note1.id()])
        .await?;
    let tx1 = chain.create_authenticated_notes_proven_tx(account1.id(), [note0.id()]).await?;

    let batch0 = chain.create_batch(vec![tx0])?;
    let batch1 = chain.create_batch(vec![tx1])?;

    let batches = vec![batch0.clone(), batch1.clone()];

    let block_inputs = chain.get_block_inputs(&batches).expect("failed to get block inputs");

    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::DuplicateInputNote { .. });

    Ok(())
}

/// Tests that duplicate output notes across batches produce an error.
#[tokio::test]
async fn proposed_block_fails_on_duplicate_output_note() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let output_note = create_p2any_note(account.id(), NoteType::Private, [], builder.rng_mut());

    // Create two different notes that will create the same output note. Their IDs will be different
    // due to having a different serial number generated from contained RNG.
    let note0 = builder.add_spawn_note([&output_note])?;
    let note1 = builder.add_spawn_note([&output_note])?;

    let mut chain = builder.build()?;
    chain.prove_next_block()?;

    // Create two different transactions against the same account creating the same note.
    // We use the same account because the sender of the created output note is set to the account
    // of the transaction, so it is essential we use the same account to produce a duplicate output
    // note.
    let tx0 = chain.create_authenticated_notes_proven_tx(account.id(), [note0.id()]).await?;
    let tx1 = chain.create_authenticated_notes_proven_tx(account.id(), [note1.id()]).await?;

    let batch0 = chain.create_batch(vec![tx0])?;
    let batch1 = chain.create_batch(vec![tx1])?;

    let batches = vec![batch0.clone(), batch1.clone()];

    let block_inputs = chain.get_block_inputs(&batches)?;

    let error = ProposedBlock::new(block_inputs.clone(), batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::DuplicateOutputNote { .. });

    Ok(())
}

/// Tests that a missing note inclusion proof produces an error.
/// Also tests that an error is produced if the block that the note inclusion proof references is
/// not in the partial blockchain.
#[tokio::test]
async fn proposed_block_fails_on_invalid_proof_or_missing_note_inclusion_reference_block()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let p2id_note = create_p2any_note(account0.id(), NoteType::Private, [], builder.rng_mut());
    let spawn_note = builder.add_spawn_note([&p2id_note])?;
    let mut chain = builder.build()?;

    // This tx will use block1 as the reference block.
    let tx0 = chain
        .create_unauthenticated_notes_proven_tx(account1.id(), slice::from_ref(&p2id_note))
        .await?;

    // This batch will use block1 as the reference block.
    // With this setup, the block inputs need to contain a reference to block2 in order to prove
    // inclusion of the unauthenticated note.
    let batch0 = chain.create_batch(vec![tx0])?;

    // Add the note to the chain by consuming the SPAWN note. The note will hence be created as
    // part of block 2 and the note inclusion proof references that block.
    let tx = chain
        .build_transaction(account0.id())
        .authenticated_input_note(spawn_note.id())
        .build()?
        .execute()
        .await?;
    chain.add_pending_executed_transaction(&tx)?;
    let block2 = chain.prove_next_block()?;

    // Seal another block so that the next block will use this one as the reference block and block2
    // is only needed for the note inclusion proof so we can safely remove it to only trigger the
    // error condition we want to trigger.
    let _block3 = chain.prove_next_block()?;

    let batches = vec![batch0.clone()];

    let original_block_inputs = chain.get_block_inputs(&batches)?;

    // Error: Block referenced by note inclusion proof is not in partial blockchain.
    // --------------------------------------------------------------------------------------------

    let mut invalid_block_inputs = original_block_inputs.clone();
    invalid_block_inputs
        .partial_blockchain_mut()
        .partial_mmr_mut()
        .untrack(block2.header().block_num().as_usize());
    invalid_block_inputs
        .partial_blockchain_mut()
        .block_headers_mut()
        .remove(&block2.header().block_num())
        .expect("block2 should have been fetched");

    let error = ProposedBlock::new(invalid_block_inputs, batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::UnauthenticatedInputNoteBlockNotInPartialBlockchain {
      block_number, note_id
    } => {
        assert_eq!(block_number, block2.header().block_num());
        assert_eq!(note_id, p2id_note.id());
    });

    // Error: Invalid note inclusion proof.
    // --------------------------------------------------------------------------------------------

    let original_note_proof = original_block_inputs
        .unauthenticated_note_proofs()
        .get(&p2id_note.id())
        .expect("note proof should have been fetched")
        .clone();
    let original_merkle_path = MerklePath::from(original_note_proof.note_path().clone());
    let mut path_nodes = Vec::from(original_merkle_path);
    path_nodes.push(block2.header().commitment());
    // Add a random hash to the path to make it invalid.
    let invalid_note_path = SparseMerklePath::try_from(MerklePath::new(path_nodes)).unwrap();
    let invalid_note_proof = NoteInclusionProof::new(
        original_note_proof.location().block_num(),
        original_note_proof.location().block_note_tree_index(),
        invalid_note_path,
    )
    .unwrap();
    let mut invalid_block_inputs = original_block_inputs.clone();
    invalid_block_inputs
        .unauthenticated_note_proofs_mut()
        .insert(p2id_note.id(), invalid_note_proof);

    let error = ProposedBlock::new(invalid_block_inputs, batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::UnauthenticatedNoteAuthenticationFailed { block_num, note_id, .. } if block_num == block2.header().block_num() && note_id == p2id_note.id());

    Ok(())
}

/// Tests that a missing note inclusion proof produces an error.
#[tokio::test]
async fn proposed_block_fails_on_missing_note_inclusion_proof() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    // Note that this note is not added to the chain state.
    let note0 = create_p2any_note(account0.id(), NoteType::Private, [], builder.rng_mut());
    let chain = builder.build()?;

    let tx0 = chain
        .create_unauthenticated_notes_proven_tx(account1.id(), slice::from_ref(&note0))
        .await?;

    let batch0 = chain.create_batch(vec![tx0])?;

    let batches = vec![batch0.clone()];

    // This will not include the note inclusion proof for note0, because the note has not been added
    // to the chain.
    let block_inputs = chain.get_block_inputs(&batches)?;

    let error = ProposedBlock::new(block_inputs, batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::UnauthenticatedNoteConsumed { nullifier } if nullifier == note0.nullifier());

    Ok(())
}

/// Tests that a missing nullifier witness produces an error.
#[tokio::test]
async fn proposed_block_fails_on_missing_nullifier_witness() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let p2id_note =
        builder.add_p2any_note(account.id(), NoteType::Public, [FungibleAsset::mock(50)])?;
    let mut chain = builder.build()?;
    chain.prove_next_block()?;

    // This tx will use block1 as the reference block.
    let tx0 = chain
        .create_unauthenticated_notes_proven_tx(account.id(), slice::from_ref(&p2id_note))
        .await?;

    // This batch will use block1 as the reference block.
    let batch0 = chain.create_batch(vec![tx0])?;

    let batches = vec![batch0.clone()];

    let block_inputs = chain.get_block_inputs(&batches)?;

    // Error: Missing nullifier witness.
    // --------------------------------------------------------------------------------------------

    let mut invalid_block_inputs = block_inputs.clone();
    invalid_block_inputs
        .nullifier_witnesses_mut()
        .remove(&p2id_note.nullifier())
        .expect("nullifier should have been fetched");

    let error = ProposedBlock::new(invalid_block_inputs, batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::NullifierProofMissing(nullifier) => {
        assert_eq!(nullifier, p2id_note.nullifier());
    });

    Ok(())
}

/// Tests that witnesses unrelated to the block's input notes are rejected, even if already spent.
#[rstest]
#[tokio::test]
async fn proposed_block_fails_on_surplus_nullifier_witness(
    #[values(false, true)] include_batch: bool,
    #[values(false, true)] surplus_spent: bool,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let note0 =
        builder.add_p2any_note(account0.id(), NoteType::Public, [FungibleAsset::mock(42)])?;
    let note1 =
        builder.add_p2any_note(account1.id(), NoteType::Public, [FungibleAsset::mock(50)])?;
    let mut chain = builder.build()?;

    let surplus_tx =
        chain.create_authenticated_notes_proven_tx(account0.id(), [note0.id()]).await?;
    let surplus_batch = chain.create_batch(vec![surplus_tx.clone()])?;
    if surplus_spent {
        chain.add_pending_proven_transaction(surplus_tx);
        chain.prove_next_block()?;
    }
    let surplus_inputs = chain.get_block_inputs([&surplus_batch])?;
    let surplus_witness = surplus_inputs.nullifier_witnesses()[&note0.nullifier()].clone();

    let batches = if include_batch {
        let tx = chain.create_authenticated_notes_proven_tx(account1.id(), [note1.id()]).await?;
        vec![chain.create_batch(vec![tx])?]
    } else {
        Vec::new()
    };
    let mut block_inputs = chain.get_block_inputs(&batches)?;
    assert_eq!(block_inputs.nullifier_witnesses().len(), usize::from(include_batch));
    block_inputs
        .nullifier_witnesses_mut()
        .insert(note0.nullifier(), surplus_witness);

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();
    assert_matches!(error, ProposedBlockError::UnexpectedNullifierWitness(nullifier) => {
        assert_eq!(nullifier, note0.nullifier());
    });

    Ok(())
}

/// Tests that a nullifier witness pointing to a spent nullifier produces an error.
#[tokio::test]
async fn proposed_block_fails_on_spent_nullifier_witness() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account0 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let p2any_note =
        builder.add_p2any_note(account0.id(), NoteType::Public, [FungibleAsset::mock(50)])?;
    let mut chain = builder.build()?;
    chain.prove_next_block()?;

    // Consume the note with account 0 and add the transaction to a block.
    let tx0 = chain
        .create_authenticated_notes_proven_tx(account0.id(), [p2any_note.id()])
        .await?;
    chain.add_pending_proven_transaction(tx0);
    chain.prove_next_block()?;

    // Consume the (already consumed) note with account 1 and build a batch from it.
    let tx1 = chain
        .create_authenticated_notes_proven_tx(account1.id(), [p2any_note.id()])
        .await?;
    let batch1 = chain.create_batch(vec![tx1])?;
    let batches = vec![batch1];
    let block_inputs = chain.get_block_inputs(&batches)?;

    // The block inputs should contain a nullifier witness for the P2ANY note.
    assert!(block_inputs.nullifier_witnesses().contains_key(&p2any_note.nullifier()));

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();
    assert_matches!(error, ProposedBlockError::NullifierSpent(nullifier) => {
        assert_eq!(nullifier, p2any_note.nullifier())
    });

    Ok(())
}

/// Tests that multiple transactions against the same account that start from the same initial state
/// commitment but produce different final state commitments produce an error.
#[tokio::test]
async fn proposed_block_fails_on_conflicting_transactions_updating_same_account()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account1 = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let note0 =
        builder.add_p2any_note(account1.id(), NoteType::Public, [FungibleAsset::mock(100)])?;
    let note1 =
        builder.add_p2any_note(account1.id(), NoteType::Public, [FungibleAsset::mock(200)])?;
    let chain = builder.build()?;

    // These notes should have different IDs.
    assert_ne!(note0.id(), note1.id());

    // Create two different transactions against the same account consuming a different note so they
    // result in a different final state commitment for the account.
    let tx0 = chain.create_authenticated_notes_proven_tx(account1.id(), [note0.id()]).await?;
    let tx1 = chain.create_authenticated_notes_proven_tx(account1.id(), [note1.id()]).await?;

    let batch0 = chain.create_batch(vec![tx0])?;
    let batch1 = chain.create_batch(vec![tx1])?;

    let batches = vec![batch0.clone(), batch1.clone()];
    let block_inputs = chain.get_block_inputs(&batches).expect("failed to get block inputs");

    let error = ProposedBlock::new(block_inputs.clone(), batches).unwrap_err();
    assert_matches!(error, ProposedBlockError::ConflictingBatchesUpdateSameAccount {
      account_id,
      initial_state_commitment,
      first_batch_id,
      second_batch_id
    } if account_id == account1.id() &&
      initial_state_commitment == account1.initial_commitment() &&
      first_batch_id == batch0.id() &&
      second_batch_id == batch1.id()
    );

    Ok(())
}

/// Tests that a missing account witness produces an error.
#[tokio::test]
async fn proposed_block_fails_on_missing_account_witness() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let chain = builder.build()?;
    let tx0 = chain.create_authenticated_notes_proven_tx(account.id(), []).await?;

    let batch0 = chain.create_batch(vec![tx0])?;

    let batches = vec![batch0.clone()];

    // This will not include the note inclusion proof for note0, because the note has not been added
    // to the chain.
    let mut block_inputs = chain.get_block_inputs(&batches)?;
    block_inputs
        .account_witnesses_mut()
        .remove(&account.id())
        .expect("account witness should have been fetched");

    let error = ProposedBlock::new(block_inputs, batches.clone()).unwrap_err();
    assert_matches!(error, ProposedBlockError::MissingAccountWitness(account_id) if account_id == account.id());

    Ok(())
}

/// Tests that, given three transactions 0 -> 1 -> 2 which are executed against the same account and
/// build on top of each other produce an error when tx 1 is missing from the block.
#[tokio::test]
async fn proposed_block_fails_on_inconsistent_account_state_transition() -> anyhow::Result<()> {
    let asset = FungibleAsset::mock(200);

    let mut builder = MockChain::builder();
    let mut account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    let note0 = builder.add_p2any_note(account.id(), NoteType::Public, [asset])?;
    let note1 = builder.add_p2any_note(account.id(), NoteType::Public, [asset])?;
    let note2 = builder.add_p2any_note(account.id(), NoteType::Public, [asset])?;
    let chain = builder.build()?;

    // Create three transactions on the same account that build on top of each other.
    let executed_tx0 = chain.create_authenticated_notes_tx(account.clone(), [note0.id()]).await?;

    account.apply_patch(executed_tx0.account_patch())?;
    // Builds a tx on top of the account state from tx0.
    let executed_tx1 = chain.create_authenticated_notes_tx(account.clone(), [note1.id()]).await?;

    account.apply_patch(executed_tx1.account_patch())?;
    // Builds a tx on top of the account state from tx1.
    let executed_tx2 = chain.create_authenticated_notes_tx(account.clone(), [note2.id()]).await?;

    // We will only include tx0 and tx2 and leave out tx1, which will trigger the error condition
    // that there is no transition from tx0 -> tx2.
    let tx0 = LocalTransactionProver::default().prove_dummy(executed_tx0.clone())?;
    let tx2 = LocalTransactionProver::default().prove_dummy(executed_tx2.clone())?;

    let batch0 = chain.create_batch(vec![tx0])?;
    let batch1 = chain.create_batch(vec![tx2])?;

    let batches = vec![batch0.clone(), batch1.clone()];
    let block_inputs = chain.get_block_inputs(&batches)?;

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();
    assert_matches!(error, ProposedBlockError::InconsistentAccountStateTransition {
      account_id,
      state_commitment,
      remaining_state_commitments
    } if account_id == account.id() &&
      state_commitment == executed_tx0.final_account().to_commitment() &&
      remaining_state_commitments == [executed_tx2.initial_account().to_commitment()]
    );

    Ok(())
}

/// Tests that batches with a circular dependency between notes are rejected at the block level.
///
/// Both transactions execute against the same account but are placed into separate batches. The
/// two p2any notes share the same sender (the executing account) and carry the same asset, but
/// have different serial numbers so that they are distinct notes with different IDs.
///
/// Batch 0 (TX 1): Inputs [X] -> Outputs [Y]
/// Batch 1 (TX 2): Inputs [Y] -> Outputs [X]
#[tokio::test]
async fn proposed_block_fails_on_cross_batch_circular_note_dependency() -> anyhow::Result<()> {
    let (chain, proven_tx1, proven_tx2) = setup_circular_note_dependency_test().await?;

    // Place each transaction into its own batch so the cycle spans across batches.
    let batch0 = chain.create_batch(vec![proven_tx1])?;
    let batch1 = chain.create_batch(vec![proven_tx2])?;
    let batches = vec![batch0, batch1];

    let block_inputs = chain.get_block_inputs(&batches)?;

    let error = ProposedBlock::new(block_inputs, batches).unwrap_err();

    // A circular dependency is detected as consumption-before-creation.
    assert_matches!(error, ProposedBlockError::NoteConsumedBeforeCreated { .. });

    Ok(())
}

/// Tests that the block fails if the partial code tree does not track a created procedure.
#[test]
fn proposed_block_fails_on_missing_code_witness() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = generate_account(&mut builder);
    let chain = builder.build()?;

    let batch = create_code_patch_batch(&chain, &account, TransactionCodePatch::mock())?;
    let mut block_inputs = chain.get_block_inputs(slice::from_ref(&batch))?;
    *block_inputs.partial_code_tree_mut() = PartialCodeTree::new(chain.code_tree().root());

    let proposed_block = ProposedBlock::new(block_inputs, vec![batch])?;

    assert_matches!(
        proposed_block.into_header_and_body(),
        Err(ProposedBlockError::CodeTreeUpdate(_))
    );

    Ok(())
}

/// Tests that the block fails if the partial code tree has a different root than the code tree of
/// the previous block.
#[test]
fn proposed_block_fails_on_stale_code_tree_root() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = generate_account(&mut builder);
    let chain = builder.build()?;

    let batch = create_code_patch_batch(&chain, &account, TransactionCodePatch::mock())?;
    let mut block_inputs = chain.get_block_inputs(slice::from_ref(&batch))?;
    let stale_code_tree_root = CodeTreeRoot::from_raw(Word::from([1, 2, 3, 4u32]));
    *block_inputs.partial_code_tree_mut() = PartialCodeTree::new(stale_code_tree_root);

    let proposed_block = ProposedBlock::new(block_inputs, vec![batch])?;

    assert_matches!(
        proposed_block.into_header_and_body(),
        Err(ProposedBlockError::StaleCodeTreeRoot { stale_code_tree_root: root, .. })
            if root == stale_code_tree_root
    );

    Ok(())
}

/// Tests that a NOOP transaction is rejected if the account does not have its initial state in the
/// block.
///
/// Case `stale`: the NOOP transaction starts from a state that the chain already replaced.
/// Case `never_committed`: the NOOP transaction starts from a state that is not on chain.
#[rstest]
#[case::stale(true)]
#[case::never_committed(false)]
#[tokio::test]
async fn proposed_block_fails_on_noop_tx_with_wrong_initial_state(
    #[case] commit_update: bool,
) -> anyhow::Result<()> {
    let (mut chain, noop_tx, update_tx) = setup_noop_and_update(!commit_update).await?;
    let id = noop_tx.account_id();
    let noop_state = noop_tx.account_update().initial_state_commitment();
    if commit_update {
        chain.add_pending_proven_transaction(update_tx);
        chain.prove_next_block()?;
    }
    let chain_state = chain.account_tree().get(id);

    let batches = vec![chain.create_batch(vec![noop_tx])?];
    let block_inputs = chain.get_block_inputs(&batches)?;

    assert_matches!(
        ProposedBlock::new(block_inputs, batches),
        Err(ProposedBlockError::InconsistentAccountStateTransition {
            account_id,
            state_commitment,
            remaining_state_commitments,
        }) if account_id == id
            && state_commitment == chain_state
            && remaining_state_commitments == vec![noop_state]
    );

    Ok(())
}

#[tokio::test]
async fn proposed_block_rejects_stale_witness_for_noop_only_account() -> anyhow::Result<()> {
    let (mut chain, noop_tx, update_tx) = setup_noop_and_update(false).await?;
    let id = noop_tx.account_id();
    let stale_witness = chain.account_tree().open(id);
    chain.add_pending_proven_transaction(update_tx);
    chain.prove_next_block()?;

    let batches = vec![chain.create_batch(vec![noop_tx])?];
    let mut inputs = chain.get_block_inputs(&batches)?;
    inputs.account_witnesses_mut().insert(id, stale_witness);
    assert_matches!(
        ProposedBlock::new(inputs, batches),
        Err(ProposedBlockError::StaleAccountTreeRoot { .. })
    );

    Ok(())
}
