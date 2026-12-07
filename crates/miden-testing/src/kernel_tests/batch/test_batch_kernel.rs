use alloc::sync::Arc;
use alloc::vec::Vec;
use std::collections::BTreeMap;
use std::iter;

use anyhow::Context;
use assert_matches::assert_matches;
use miden_core::deferred::PrecompileLimits;
use miden_protocol::batch::ProposedBatch;
use miden_protocol::block::BlockNumber;
use miden_protocol::errors::{ProposedBatchError, ProvenBatchError, TransactionVerifierError};
use miden_protocol::note::NoteType;
use miden_protocol::transaction::ProvenTransaction;
use miden_protocol::vm::{ExecutionProof, PrecompileStatus};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, PROTOCOL_PROOF_HASH, Word};
use miden_tx::{LocalTransactionProver, PrecompileHandling, Prover};
use miden_tx_batch::{BatchExecutor, LocalBatchProver};
use miden_verifier::VerificationError;

use super::proposed_batch::{TestSetup, mock_note, mock_output_note, setup_chain};
use super::proven_tx_builder::MockProvenTxBuilder;
use crate::{Auth, MockChain};

// SETUP HELPERS
// ================================================================================================

/// Builds a two-transaction batch with realistic inputs and outputs. The skeleton kernel does not
/// inspect any of this data, but the batch is built end-to-end so the smoke test exercises the
/// real `prepare_inputs` path that the verification PR will eventually consume.
pub(super) fn two_tx_batch(setup: &mut TestSetup) -> anyhow::Result<ProposedBatch> {
    let block1 = setup.chain.block_header(1);
    let block2 = setup.chain.prove_next_block()?;

    let tx1 = MockProvenTxBuilder::with_account(
        setup.account1.id(),
        Word::empty(),
        setup.account1.to_commitment(),
    )
    .reference_block(&block1)
    .authenticated_notes(vec![setup.note1.clone()])
    .output_notes(vec![mock_output_note(80)])
    .expiration_block_num(BlockNumber::from(1234u32))
    .build()?;

    let tx2_input = mock_note(81);
    let tx2 = MockProvenTxBuilder::with_account(
        setup.account2.id(),
        Word::empty(),
        setup.account2.to_commitment(),
    )
    .reference_block(&block1)
    .unauthenticated_notes(vec![tx2_input])
    .output_notes(vec![mock_output_note(82), mock_output_note(83)])
    .expiration_block_num(BlockNumber::from(800u32))
    .build()?;

    Ok(ProposedBatch::new_unverified(
        [tx1, tx2].into_iter().map(Arc::new).collect(),
        block2.header().clone(),
        setup.chain.latest_partial_blockchain(),
        BTreeMap::default(),
    )?)
}

/// Proves one transaction per account, selecting settlement independently at proving time.
async fn proven_transactions(
    cases: Vec<(Auth, PrecompileHandling)>,
) -> anyhow::Result<(MockChain, Vec<Arc<ProvenTransaction>>)> {
    let mut builder = MockChain::builder();
    let mut accounts_with_notes = Vec::with_capacity(cases.len());
    for (auth, handling) in cases {
        let account = builder.add_existing_wallet(auth)?;
        let note = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
        accounts_with_notes.push((account, note, handling));
    }
    let chain = builder.build()?;

    let mut transactions = Vec::with_capacity(accounts_with_notes.len());
    for (account, note, handling) in accounts_with_notes {
        let executed = chain
            .build_transaction(account.id())
            .authenticated_input_note(note.id())
            .build()?
            .execute()
            .await?;
        let proven = LocalTransactionProver::default()
            .with_precompile_handling(handling)
            .prove(executed)
            .context("failed to prove transaction")?;
        transactions.push(Arc::new(proven));
    }

    Ok((chain, transactions))
}

/// Builds a batch over the given proven transactions, verifying each of their proofs.
fn propose_batch(
    chain: &MockChain,
    transactions: Vec<Arc<ProvenTransaction>>,
) -> anyhow::Result<ProposedBatch> {
    let (reference_block, partial_blockchain, unauthenticated_note_proofs) =
        chain.get_batch_inputs(transactions.iter().map(|tx| tx.ref_block_num()), iter::empty())?;

    ProposedBatch::new(
        transactions,
        reference_block,
        partial_blockchain,
        unauthenticated_note_proofs,
        MIN_PROOF_SECURITY_LEVEL,
    )
    .context("failed to propose batch")
}

// TESTS
// ================================================================================================

/// The skeleton batch kernel drops its public inputs and exits, leaving the all-zero word output
/// region. This test exercises the full plumbing path (build a realistic `ProposedBatch`, execute
/// the batch kernel via `BatchExecutor`, parse the outputs) and asserts that the contract holds:
/// the kernel runs to completion and emits the empty word shape.
#[test]
fn batch_kernel_skeleton_emits_empty_outputs() -> anyhow::Result<()> {
    let mut setup = setup_chain();
    let batch = two_tx_batch(&mut setup)?;

    let executed = BatchExecutor::new().execute(batch).context("batch execution failed")?;
    let output = executed.batch_outputs();

    assert_eq!(output.input_notes_commitment(), Word::empty());
    assert_eq!(output.batch_note_tree_root(), Word::empty());
    assert_eq!(output.batch_expiration_block_num(), BlockNumber::from(0u32));

    Ok(())
}

/// Executing a batch and then proving it produces a [`ProvenBatch`] carrying the kernel's proof.
#[test]
fn batch_executor_then_prover_produces_proven_batch() -> anyhow::Result<()> {
    let mut setup = setup_chain();
    let batch = two_tx_batch(&mut setup)?;
    let expected_id = batch.id();

    let executed = BatchExecutor::new().execute(batch).context("batch execution failed")?;
    let proven = LocalBatchProver::default().prove(executed).context("batch proving failed")?;

    assert_eq!(proven.id(), expected_id);
    assert_eq!(proven.proof().vm().proof.hash_fn(), PROTOCOL_PROOF_HASH);

    Ok(())
}

/// Only transactions with outstanding claims contribute to the aggregate proof. Reuse the
/// transaction proofs for a second batch in which all claims have already been settled.
#[tokio::test]
async fn prove_batch_with_mixed_precompile_settlement() -> anyhow::Result<()> {
    use PrecompileHandling::{Deferred, Recursive};

    let (chain, transactions) = proven_transactions(vec![
        (Auth::basic_ecdsa(), Deferred),
        (Auth::basic_ecdsa(), Recursive),
        (Auth::IncrNonce, Deferred),
        (Auth::basic_ecdsa(), Deferred),
    ])
    .await?;
    let [first, local, no_claim, last] = transactions.as_slice() else {
        unreachable!()
    };
    assert_matches!(local.proof().precompile(), PrecompileStatus::Empty);
    assert_matches!(no_claim.proof().precompile(), PrecompileStatus::Empty);
    let first_witness = first.precompile_witness().context("missing first deferred witness")?;
    let last_witness = last.precompile_witness().context("missing last deferred witness")?;
    assert_ne!(first_witness, last_witness);

    // Reverse the deferred transactions to check that collection follows batch order.
    let shapes = [
        (
            "mixed settlement",
            vec![last.clone(), local.clone(), no_claim.clone(), first.clone()],
            vec![last_witness.clone(), first_witness.clone()],
        ),
        ("no outstanding claims", vec![local.clone(), no_claim.clone()], vec![]),
    ];

    // The batch prover currently discards the aggregate proof. A prover that admits no
    // precompile work makes the attempt to generate that proof observable.
    let restricted = LocalBatchProver::new(
        Prover::new().with_verification_precompile_limits(PrecompileLimits::new(0)),
    );
    for (shape, transactions, expected_witnesses) in shapes {
        let batch = propose_batch(&chain, transactions).context(shape)?;
        let executed = BatchExecutor::new().execute(batch.clone()).context(shape)?;
        assert_eq!(executed.precompile_witnesses(), expected_witnesses.as_slice(), "{shape}");
        let proven = LocalBatchProver::default().prove(executed).context(shape)?;
        assert_matches!(proven.proof().precompile(), PrecompileStatus::Empty);

        let result = restricted.prove(BatchExecutor::new().execute(batch)?);
        if expected_witnesses.is_empty() {
            result.context(shape)?;
        } else {
            assert_matches!(result, Err(ProvenBatchError::PrecompileProvingFailed(_)));
        }
    }

    Ok(())
}

/// Batch admission checks deferred witnesses against the root in the transaction's VM proof.
#[tokio::test]
async fn propose_batch_rejects_invalid_precompile_work() -> anyhow::Result<()> {
    let (chain, transactions) = proven_transactions(vec![
        (Auth::basic_ecdsa(), PrecompileHandling::Deferred),
        (Auth::basic_ecdsa(), PrecompileHandling::Deferred),
    ])
    .await?;
    let original = transactions[0].as_ref();
    let foreign_witness =
        transactions[1].precompile_witness().context("missing foreign witness")?;
    let reject = |precompile| -> anyhow::Result<TransactionVerifierError> {
        let tampered = ProvenTransaction::new(
            original.account_update().clone(),
            original.input_notes().iter().cloned(),
            original.output_notes().iter().cloned(),
            original.ref_block_num(),
            original.ref_block_commitment(),
            original.expiration_block_num(),
            ExecutionProof::from_parts(
                original.proof().compatibility().clone(),
                original.proof().vm().clone(),
                precompile,
            ),
            original.log_details().clone(),
            original.code_patch().clone(),
        )?;

        let error = propose_batch(&chain, vec![Arc::new(tampered)])
            .expect_err("batch accepted invalid precompile work")
            .downcast::<ProposedBatchError>()?;
        let ProposedBatchError::TransactionVerificationFailed { source, .. } = error else {
            panic!("unexpected batch error: {error}");
        };
        Ok(source)
    };

    assert_matches!(
        reject(PrecompileStatus::Deferred(foreign_witness.clone()))?,
        TransactionVerifierError::TransactionVerificationFailed(
            VerificationError::DeferredWitnessRootMismatch
        )
    );
    assert_matches!(
        reject(PrecompileStatus::Empty)?,
        TransactionVerifierError::TransactionVerificationFailed(
            VerificationError::MissingPrecompileProof
        )
    );
    let (_, _, separate_proof) =
        miden_protocol::testing::dummy_precompile_execution_proof().into_parts();
    assert_matches!(
        reject(separate_proof)?,
        TransactionVerifierError::TransactionProofContainsPrecompiles
    );

    Ok(())
}
