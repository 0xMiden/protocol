use alloc::boxed::Box;
use alloc::vec::Vec;

use miden_processor::{ExecutionOptions, Processor};
use miden_protocol::PROTOCOL_PROOF_HASH;
use miden_protocol::account::{AccountPatch, AccountUpdateDetails, PartialAccount};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::CodePatch;
use miden_protocol::transaction::{
    AccountInputs,
    InputNote,
    InputNotes,
    ProvenTransaction,
    RawOutputNotes,
    TransactionKernel,
    TransactionOutputs,
    TransactionWitness,
    TxAccountUpdate,
};
pub use miden_prover::Prover;
use miden_prover::{ExecutionProof, Word};

use super::TransactionProverError;
use crate::PrecompileHandling;
use crate::host::{AccountProcedureIndexMap, ScriptMastForestStore};

mod prover_host;
pub use prover_host::TransactionProverHost;

mod mast_store;
pub use mast_store::TransactionMastStore;

// LOCAL TRANSACTION PROVER
// ------------------------------------------------------------------------------------------------

/// Local Transaction prover is a stateless component which is responsible for proving transactions.
///
/// By default the transaction epilogue recursively verifies its precompile proof, and the resulting
/// transaction proof carries no outstanding precompile work. [`PrecompileHandling::Deferred`]
/// leaves that work in a portable witness for subsequent settlement; strict protocol transaction
/// verification and batch admission reject such incomplete proofs.
///
/// Each `prove()` call creates a fresh [`TransactionMastStore`] loaded with only the current
/// transaction's account code, ensuring no state accumulates across calls. This is important
/// in WASM environments where accumulated MAST forests fragment the linear memory.
#[derive(Debug, Clone)]
pub struct LocalTransactionProver {
    prover: Prover,
    execution_options: ExecutionOptions,
    precompile_handling: PrecompileHandling,
}

impl Default for LocalTransactionProver {
    fn default() -> Self {
        Self::new(Prover::new())
    }
}

impl LocalTransactionProver {
    /// Creates a new [LocalTransactionProver] instance with the default [`ExecutionOptions`].
    ///
    /// Uses the protocol proof hash and preserves the supplied prover's other settings.
    pub fn new(prover: Prover) -> Self {
        Self {
            prover: prover.with_hash_fn(PROTOCOL_PROOF_HASH),
            execution_options: ExecutionOptions::default(),
            precompile_handling: PrecompileHandling::default(),
        }
    }

    /// Sets the [`ExecutionOptions`] used while proving and returns the resulting prover.
    ///
    /// This lets a caller tune the VM limits enforced during proving, so that proving can use the
    /// same options as execution.
    ///
    /// This will overwrite any previously set options.
    #[must_use]
    pub fn with_execution_options(mut self, execution_options: ExecutionOptions) -> Self {
        self.execution_options = execution_options;
        self
    }

    /// Selects how the transaction epilogue handles precompile work during proving.
    ///
    /// The default is [`PrecompileHandling::Recursive`], independently of the mode used for the
    /// initial transaction execution. [`PrecompileHandling::Deferred`] produces a VM proof with
    /// an outstanding precompile witness when work exists. That witness can disclose precompile
    /// inputs, and the resulting proof is rejected by strict transaction verification and batch
    /// admission until the work is settled in a recursive proving run.
    #[must_use]
    pub fn with_precompile_handling(mut self, precompile_handling: PrecompileHandling) -> Self {
        self.precompile_handling = precompile_handling;
        self
    }

    /// Returns the [`ExecutionOptions`] this prover uses.
    pub fn execution_options(&self) -> ExecutionOptions {
        self.execution_options.clone()
    }

    fn build_proven_transaction(
        &self,
        input_notes: &InputNotes<InputNote>,
        tx_outputs: TransactionOutputs,
        account_patch: AccountPatch,
        account: PartialAccount,
        ref_block_num: BlockNumber,
        ref_block_commitment: Word,
        proof: ExecutionProof,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        let expiration_block_num = tx_outputs.expiration_block_num();
        let (account_header, output_notes, log_details, code_patch) = tx_outputs.into_parts();

        // erase private note information (convert private full notes to just headers)
        let output_notes: Vec<_> = output_notes
            .into_iter()
            .map(|note| note.into_output_note())
            .collect::<Result<Vec<_>, _>>()
            .map_err(TransactionProverError::OutputNoteShrinkFailed)?;

        // Compute the commitment of the patch, which goes into the proven transaction since it is
        // the output of the transaction and so is needed for proof verification.
        let patch_commitment: Word = account_patch.to_commitment();

        let account_update_details = if account.id().is_public() {
            AccountUpdateDetails::Public(account_patch)
        } else {
            AccountUpdateDetails::Private
        };

        let account_update = TxAccountUpdate::new(
            account.id(),
            account.initial_commitment(),
            account_header.to_commitment(),
            patch_commitment,
            account_update_details,
        )
        .map_err(TransactionProverError::ProvenTransactionBuildFailed)?;

        ProvenTransaction::new(
            account_update,
            input_notes.iter(),
            output_notes,
            ref_block_num,
            ref_block_commitment,
            expiration_block_num,
            proof,
            log_details,
            code_patch,
        )
        .map_err(TransactionProverError::ProvenTransactionBuildFailed)
    }

    /// Proves the transaction described by the provided witness.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The execution of the transaction fails.
    /// - Recursive handling was selected but the epilogue leaves outstanding precompile work.
    /// - The output notes of the execution are invalid.
    /// - The stack outputs of the execution do not match the outputs built from the witness and the
    ///   execution.
    /// - Proof generation fails.
    pub fn prove(
        &self,
        tx_witness: impl Into<TransactionWitness>,
    ) -> Result<ProvenTransaction, TransactionProverError> {
        let (tx_inputs, final_account, expiration_block_num) = tx_witness.into().into_parts();
        let (stack_inputs, advice_inputs) = TransactionKernel::prepare_inputs(&tx_inputs);

        // Create a per-call MAST store to avoid accumulating forests across prove
        // calls. Using the shared self.mast_store would grow monotonically (each
        // call adds account code that is never removed), fragmenting WASM linear
        // memory and eventually causing capacity_overflow panics. A per-call store
        // also avoids races: prove() takes &self, so concurrent calls would
        // conflict on a shared mutable store.
        let mast_store = TransactionMastStore::new();
        mast_store.load_account_code(tx_inputs.account().code());
        for foreign_account in tx_inputs.foreign_accounts().values() {
            mast_store.load_account_code(foreign_account.code());
        }

        let script_mast_store = ScriptMastForestStore::new(
            tx_inputs.tx_script(),
            tx_inputs.input_notes().iter().map(|n| n.note().script()),
        );

        let account_procedure_index_map = AccountProcedureIndexMap::new(
            tx_inputs
                .foreign_accounts()
                .values()
                .map(AccountInputs::code)
                .chain([tx_inputs.account().code()]),
        );

        let block_commitments = tx_inputs.collect_block_commitments();

        let (partial_account, ref_block, _, input_notes, tx_args) = tx_inputs.into_parts();
        let mut host = TransactionProverHost::new(
            &partial_account,
            input_notes,
            block_commitments,
            &mast_store,
            script_mast_store,
            account_procedure_index_map,
            tx_args.ies_seal_seed().cloned(),
        )
        .map_err(|err| TransactionProverError::TransactionHostCreationFailed(Box::new(err)))?
        .with_precompile_handling(self.precompile_handling);

        let program = TransactionKernel::main();
        // Keep only the witness. Final advice is not needed for proving.
        let witness = Processor::new(&program)
            .with_stack_inputs(stack_inputs)
            .with_advice(advice_inputs.into_advice_inputs())
            .with_options(self.execution_options.clone())
            .record_witness()
            .run_sync(&mut host)
            .map_err(TransactionProverError::TransactionProgramExecutionFailed)?
            .witness;

        if self.precompile_handling == PrecompileHandling::Recursive && witness.has_precompiles() {
            return Err(TransactionProverError::TransactionProofContainsPrecompiles);
        }

        let (account_patch, input_notes, output_notes, logs) = host.into_parts();
        let output_notes = RawOutputNotes::new(output_notes)
            .map_err(TransactionProverError::TransactionOutputConstructionFailed)?;
        let tx_outputs = TransactionOutputs::new(
            final_account,
            account_patch.to_commitment(),
            output_notes,
            expiration_block_num,
            logs,
            // TODO(#4006): take the code patch from the host once the transaction kernel builds
            // it.
            CodePatch::default(),
        );

        // The proof commits to the stack outputs, so checking them against the outputs binds the
        // witness data and the host-tracked patch and notes to the proof. Check before proving to
        // fail early.
        if *witness.claim().stack_outputs() != tx_outputs.to_stack_outputs() {
            return Err(TransactionProverError::StackOutputsMismatch);
        }

        let proof = self
            .prover
            .prove(witness)
            .map_err(TransactionProverError::TransactionProofGenerationFailed)?;

        self.build_proven_transaction(
            &input_notes,
            tx_outputs,
            account_patch,
            partial_account,
            ref_block.block_num(),
            ref_block.commitment(),
            proof,
        )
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
        let (tx_inputs, tx_outputs, account_patch, _) = executed_transaction.into_parts();

        let (partial_account, ref_block, _, input_notes, _) = tx_inputs.into_parts();

        self.build_proven_transaction(
            &input_notes,
            tx_outputs,
            account_patch,
            partial_account,
            ref_block.block_num(),
            ref_block.commitment(),
            proof,
        )
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_execution_options_are_used_unless_replaced() {
        let prover = LocalTransactionProver::default();
        assert_eq!(prover.execution_options(), ExecutionOptions::default());

        let custom_options = ExecutionOptions::default().with_max_advice_size_bytes(1);
        let prover = prover.with_execution_options(custom_options.clone());
        assert_eq!(prover.execution_options(), custom_options);
    }
}
