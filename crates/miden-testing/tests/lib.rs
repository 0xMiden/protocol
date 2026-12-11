extern crate alloc;

mod agglayer;
mod auth;
mod oracle;
mod scripts;
mod standards;
mod usdcx;
mod wallet;

use std::iter;
use std::sync::Arc;

use miden_objects::prost::Message;
use miden_objects::{BuildUnchecked, DecodeMessage, Verify, proto};
use miden_processor::advice::AdviceError;
use miden_protocol::account::AccountId;
use miden_protocol::asset::FungibleAsset;
use miden_protocol::batch::ProposedBatch;
use miden_protocol::errors::{TransactionVerifierError, TransactionWitnessError};
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteRecipient,
    NoteStorage,
    NoteType,
    PartialNoteMetadata,
};
use miden_protocol::testing::account_id::ACCOUNT_ID_SENDER;
use miden_protocol::transaction::{
    ProvableTransaction,
    ProvenTransaction,
    TransactionEffects,
    TransactionHeader,
    TransactionVerifier,
    TransactionWitness,
};
use miden_protocol::vm::{HashFunction, PrecompileStatus, VerificationOutcome};
use miden_protocol::{
    MAX_TX_EXECUTION_CYCLES,
    MIN_PROOF_SECURITY_LEVEL,
    MIN_TX_EXECUTION_CYCLES,
    PROTOCOL_PROOF_HASH,
    Word,
};
use miden_standards::code_builder::CodeBuilder;
use miden_testing::{Auth, MockChain};
use miden_tx::auth::BasicAuthenticator;
use miden_tx::{
    ExecutionOptions,
    LocalTransactionProver,
    Prover,
    TransactionExecutor,
    TransactionExecutorError,
};
use rstest::rstest;

// HELPER FUNCTIONS
// ================================================================================================

pub async fn prove_and_verify_transaction_deferred(
    provable_transaction: ProvableTransaction,
) -> anyhow::Result<()> {
    let (_, outcome) = prove_and_verify_transaction(provable_transaction).await?;
    assert!(!outcome.is_complete());
    Ok(())
}

/// Proves `provable_transaction` locally, round-trips it and verifies it.
pub async fn prove_and_verify_transaction_complete(
    provable_transaction: ProvableTransaction,
) -> anyhow::Result<()> {
    let (_, outcome) = prove_and_verify_transaction(provable_transaction).await?;
    assert!(outcome.is_complete());
    Ok(())
}

/// Round-trips the witness of `provable_transaction` through its transport encoding, proves it
/// locally, round-trips the proven transaction and verifies it, returning the proven transaction
/// together with its verification outcome.
pub async fn prove_and_verify_transaction(
    provable_transaction: ProvableTransaction,
) -> anyhow::Result<(ProvenTransaction, VerificationOutcome)> {
    let executed_transaction = provable_transaction.executed_transaction();
    let executed_transaction_id = executed_transaction.id();
    let executed_tx_header = TransactionHeader::from(executed_transaction);

    // Round-trip the witness through its transport encoding, as a remote prover receives it.
    let tx_witness = TransactionWitness::from(provable_transaction);
    let encoded = proto::transaction::TransactionWitness::from(&tx_witness).encode_to_vec();
    let tx_witness = proto::transaction::TransactionWitness::decode(encoded.as_slice())?
        .decode_fields()?
        .verify()?;

    // Supply a different hash to verify that the protocol wrapper selects Eidos.
    let prover = LocalTransactionProver::new(Prover::new().with_hash_fn(HashFunction::Blake3_256));
    let proven_transaction = prover.prove(tx_witness)?;
    let proven_tx_header = TransactionHeader::from(&proven_transaction);

    assert_eq!(proven_transaction.proof().vm().proof.hash_fn(), PROTOCOL_PROOF_HASH);
    assert!(!matches!(proven_transaction.proof().precompile(), PrecompileStatus::Proven(_)));

    assert_eq!(proven_transaction.id(), executed_transaction_id);
    assert_eq!(proven_tx_header, executed_tx_header);

    // Round-trip the transaction through its transport encoding.
    let encoded = proto::transaction::ProvenTransaction::from(&proven_transaction).encode_to_vec();
    let proven_transaction = proto::transaction::ProvenTransaction::decode(encoded.as_slice())?
        .decode_fields()?
        .build_unchecked()?;

    // Verify that the generated proof is valid
    let verifier = TransactionVerifier::new(miden_protocol::MIN_PROOF_SECURITY_LEVEL);

    let outcome = verifier.verify(&proven_transaction)?;

    Ok((proven_transaction, outcome))
}

/// The local prover leaves precompile claims for the batch prover, so a transaction that
/// authenticates with ECDSA verifies while its precompile obligation is still outstanding. Falcon
/// is the control: it verifies in-circuit and uses no precompile, so its proof is complete.
///
/// Both must also pass `ProposedBatch::new`, which verifies the proof of every transaction it
/// batches.
#[rstest]
#[case::ecdsa(Auth::basic_ecdsa(), false)]
#[case::falcon(Auth::basic_falcon(), true)]
#[tokio::test]
async fn prove_and_verify_defers_precompile_claims(
    #[case] auth: Auth,
    #[case] is_complete: bool,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(auth)?;
    let note = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let mock_chain = builder.build()?;

    let provable = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()?
        .execute_provable()
        .await?;

    let (proven_transaction, outcome) = prove_and_verify_transaction(provable).await?;
    assert_eq!(outcome.is_complete(), is_complete);

    let transactions = vec![Arc::new(proven_transaction)];
    let (batch_reference_block, partial_blockchain, unauthenticated_note_proofs) = mock_chain
        .get_batch_inputs(transactions.iter().map(|tx| tx.ref_block_num()), iter::empty())?;

    let batch = ProposedBatch::new(
        transactions,
        batch_reference_block,
        partial_blockchain,
        unauthenticated_note_proofs,
        MIN_PROOF_SECURITY_LEVEL,
    )?;
    assert_eq!(batch.transactions().len(), 1);

    Ok(())
}

/// Deferred transaction proofs are validated by the VM verifier rather than rejected by their
/// lifecycle state alone.
#[tokio::test]
async fn transaction_verifier_delegates_deferred_proof_validation() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa())?;
    let note = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()?
        .execute()
        .await?;
    let proven = LocalTransactionProver::default().prove_dummy_deferred(executed)?;

    let err = TransactionVerifier::new(0).verify(&proven).unwrap_err();
    assert_matches::assert_matches!(
        err,
        TransactionVerifierError::TransactionVerificationFailed(_)
    );

    Ok(())
}

#[tokio::test]
async fn transaction_verifier_rejects_settled_precompile_proofs() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa())?;
    let note = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()?
        .execute()
        .await?;
    let proven = LocalTransactionProver::default().prove_dummy_precompile(executed)?;

    let error = TransactionVerifier::new(0).verify(&proven).unwrap_err();
    assert_matches::assert_matches!(
        error,
        TransactionVerifierError::TransactionProofContainsPrecompiles
    );

    Ok(())
}

/// A witness is rejected when its execution claim does not belong to the transaction it is paired
/// with, so a prover never proves an execution that differs from the effects it publishes.
#[tokio::test]
async fn witness_of_another_transaction_is_rejected() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa())?;
    let note_a = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let note_b = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let mock_chain = builder.build()?;

    let (executed_a, _) = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note_a.id())
        .build()?
        .execute_provable()
        .await?
        .into_parts();
    let (_, witness_b) = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note_b.id())
        .build()?
        .execute_provable()
        .await?
        .into_parts();

    let error =
        TransactionWitness::new(TransactionEffects::from(executed_a), witness_b).unwrap_err();
    assert_matches::assert_matches!(error, TransactionWitnessError::ExecutionClaimMismatch);

    Ok(())
}

/// The executor's [`ExecutionOptions`] reach the VM when recording the execution witness: an advice
/// size limit far below what the kernel needs makes execution fail while the initial advice inputs
/// are loaded.
#[tokio::test]
async fn custom_execution_options_reach_the_vm() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa())?;
    let note = builder.add_p2any_note(account.id(), NoteType::Public, [])?;
    let mock_chain = builder.build()?;

    let mock_tx = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()?;

    let options = ExecutionOptions::new(
        Some(MAX_TX_EXECUTION_CYCLES),
        MIN_TX_EXECUTION_CYCLES,
        ExecutionOptions::DEFAULT_CORE_TRACE_FRAGMENT_SIZE,
    )?
    .with_max_advice_size_bytes(1);
    let error = TransactionExecutor::<'_, '_, _, BasicAuthenticator>::new(&mock_tx)
        .with_options(options)?
        .execute_provable_transaction(
            account.id(),
            mock_tx.tx_inputs().ref_block(),
            mock_tx.input_notes().clone(),
            mock_tx.tx_args().clone(),
        )
        .await
        .unwrap_err();
    assert_matches::assert_matches!(
        error,
        TransactionExecutorError::TransactionProgramExecutionFailed(error)
            if matches!(error.kind(), miden_processor::ProcessorError::Advice(AdviceError::SizeBudgetExceeded { .. }))
    );

    Ok(())
}

pub fn get_note_with_fungible_asset_and_script(
    fungible_asset: FungibleAsset,
    note_script: &str,
) -> Note {
    let note_script = CodeBuilder::default().compile_note_script(note_script).unwrap();
    let serial_num = Word::from([1, 2, 3, 4u32]);
    let sender_id = AccountId::try_from(ACCOUNT_ID_SENDER).unwrap();

    let vault = NoteAssets::new(vec![fungible_asset.into()]).unwrap();
    let metadata = PartialNoteMetadata::new(sender_id, NoteType::Public).with_tag(1.into());
    let inputs = NoteStorage::new(vec![]).unwrap();
    let recipient = NoteRecipient::new(serial_num, note_script, inputs);

    Note::new(vault, metadata, recipient)
}

/// Consumes a single authenticated input note against `account_id` in its own transaction and
/// commits the resulting block, so the note's effects are visible to subsequent transactions.
pub async fn consume_note(
    mock_chain: &mut MockChain,
    account_id: AccountId,
    note: &Note,
) -> anyhow::Result<()> {
    let executed = mock_chain
        .build_transaction(account_id)
        .authenticated_input_note(note.clone())
        .build()?
        .execute()
        .await?;
    mock_chain.add_pending_executed_transaction(&executed)?;
    mock_chain.prove_next_block()?;
    Ok(())
}

/// Rebuilds `note` as a private note, keeping its script, storage, assets and attachments.
///
/// The typed note builders of the standard config notes fix the note type to
/// [`NoteType::Public`], so this is how a sender would hand-craft a private note that is
/// otherwise indistinguishable from a legitimate config note.
pub fn into_private_note(note: Note) -> Note {
    let metadata = PartialNoteMetadata::new(note.metadata().sender(), NoteType::Private)
        .with_tag(note.metadata().tag());

    Note::with_attachments(
        note.assets().clone(),
        metadata,
        note.recipient().clone(),
        note.attachments().clone(),
    )
}
