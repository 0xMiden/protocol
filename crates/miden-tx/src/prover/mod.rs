use alloc::vec::Vec;

use miden_protocol::PROTOCOL_PROOF_HASH;
use miden_protocol::account::AccountUpdateDetails;
use miden_protocol::transaction::{
    ProvenTransaction,
    RawOutputNote,
    TransactionEffects,
    TransactionLogDetails,
    TransactionWitness,
    TxAccountUpdate,
};
pub use miden_prover::Prover;
use miden_prover::{ExecutionProof, Word};

use super::TransactionProverError;

mod mast_store;
pub use mast_store::TransactionMastStore;

// LOCAL TRANSACTION PROVER
// ------------------------------------------------------------------------------------------------

/// The [`LocalTransactionProver`] is a stateless component that proves a transaction from its
/// [`TransactionWitness`].
///
/// The produced proof covers the VM execution only. Precompile claims are left deferred, because a
/// batch settles the claims of all its transactions with a single precompile proof.
#[derive(Debug, Clone)]
pub struct LocalTransactionProver {
    prover: Prover,
}

impl Default for LocalTransactionProver {
    fn default() -> Self {
        Self::new(Prover::new())
    }
}

impl LocalTransactionProver {
    /// Creates a new [LocalTransactionProver] instance.
    ///
    /// Uses the protocol proof hash and preserves the supplied prover's other settings.
    pub fn new(prover: Prover) -> Self {
        Self {
            prover: prover.with_hash_fn(PROTOCOL_PROOF_HASH),
        }
    }

    /// Proves the transaction described by the provided witness.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Proof generation fails.
    /// - The output notes of the transaction are invalid.
    pub fn prove(
        &self,
        tx_witness: impl Into<TransactionWitness>,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        let (effects, witness) = tx_witness.into().into_parts();

        let proof = self
            .prover
            .prove(witness)
            .map_err(TransactionProverError::TransactionProofGenerationFailed)?;

        build_proven_transaction(effects, proof)
    }
}

#[cfg(any(feature = "testing", test))]
impl LocalTransactionProver {
    pub fn prove_dummy(
        &self,
        executed_transaction: miden_protocol::transaction::ExecutedTransaction,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        self.prove_with_dummy(
            executed_transaction,
            miden_protocol::testing::dummy_execution_proof(),
        )
    }

    /// Returns a proven transaction carrying a structurally incomplete proof for verifier tests.
    pub fn prove_dummy_deferred(
        &self,
        executed_transaction: miden_protocol::transaction::ExecutedTransaction,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        self.prove_with_dummy(
            executed_transaction,
            miden_protocol::testing::dummy_deferred_execution_proof(),
        )
    }

    /// Returns a proven transaction carrying a complete proof with precompile work for verifier
    /// tests.
    pub fn prove_dummy_precompile(
        &self,
        executed_transaction: miden_protocol::transaction::ExecutedTransaction,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        self.prove_with_dummy(
            executed_transaction,
            miden_protocol::testing::dummy_precompile_execution_proof(),
        )
    }

    fn prove_with_dummy(
        &self,
        executed_transaction: miden_protocol::transaction::ExecutedTransaction,
        proof: ExecutionProof,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        build_proven_transaction(TransactionEffects::from(executed_transaction), proof)
    }
}

// HELPER FUNCTIONS
// ================================================================================================

/// Builds the proven transaction from the effects of the transaction and its proof.
fn build_proven_transaction(
    effects: TransactionEffects,
    proof: ExecutionProof,
) -> Result<ProvenTransaction, TransactionProverError> {
    let (
        initial_state_commitment,
        final_state_commitment,
        account_patch,
        input_notes,
        output_notes,
        ref_block_number,
        ref_block_commitment,
        expiration_block_num,
        logs,
        code_patch,
    ) = effects.into_parts();
    let account_id = account_patch.id();

    // erase private note information (convert private full notes to just headers)
    let output_notes: Vec<_> = output_notes
        .into_iter()
        .map(RawOutputNote::into_output_note)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TransactionProverError::OutputNoteShrinkFailed)?;

    // Compute the commitment of the patch, which goes into the proven transaction since it is
    // the output of the transaction and so is needed for proof verification.
    let patch_commitment: Word = account_patch.to_commitment();

    let account_update_details = if account_id.is_public() {
        AccountUpdateDetails::Public(account_patch)
    } else {
        AccountUpdateDetails::Private
    };

    let account_update = TxAccountUpdate::new(
        account_id,
        initial_state_commitment,
        final_state_commitment,
        patch_commitment,
        account_update_details,
    )
    .map_err(TransactionProverError::ProvenTransactionBuildFailed)?;

    ProvenTransaction::new(
        account_update,
        input_notes,
        output_notes,
        ref_block_number,
        ref_block_commitment,
        expiration_block_num,
        proof,
        TransactionLogDetails::new(account_id, logs),
        code_patch,
    )
    .map_err(TransactionProverError::ProvenTransactionBuildFailed)
}
