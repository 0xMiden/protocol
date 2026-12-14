use super::{ExecutedTransaction, TransactionEffects};
use crate::errors::TransactionWitnessError;
use crate::vm::ExecutionWitness;

// PROVABLE TRANSACTION
// ================================================================================================

/// An [`ExecutedTransaction`] together with the execution witness recorded while executing it.
///
/// The execution witness lets a prover prove the transaction without re-executing it. Convert it
/// into a [`TransactionWitness`](super::TransactionWitness) to send it to a prover.
#[derive(Debug)]
pub struct ProvableTransaction {
    executed_transaction: ExecutedTransaction,
    witness: ExecutionWitness,
}

impl ProvableTransaction {
    // CONSTRUCTOR
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`ProvableTransaction`] instantiated from the provided parts.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim of the execution witness does not match the transaction kernel
    /// claim built from the executed transaction.
    pub fn new(
        executed_transaction: ExecutedTransaction,
        witness: ExecutionWitness,
    ) -> Result<Self, TransactionWitnessError> {
        let effects = TransactionEffects::from(executed_transaction.clone());
        if witness.claim() != effects.to_execution_claim() {
            return Err(TransactionWitnessError::ExecutionClaimMismatch);
        }

        Ok(Self::new_unchecked(executed_transaction, witness))
    }

    /// Returns a new [`ProvableTransaction`] instantiated from the provided parts, without checking
    /// that the claim of the execution witness matches the executed transaction.
    ///
    /// Only use this when the witness was recorded by the execution that produced the executed
    /// transaction, which makes the claim match by construction.
    pub fn new_unchecked(
        executed_transaction: ExecutedTransaction,
        witness: ExecutionWitness,
    ) -> Self {
        Self { executed_transaction, witness }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the executed transaction.
    pub fn executed_transaction(&self) -> &ExecutedTransaction {
        &self.executed_transaction
    }

    /// Returns the execution witness of the transaction.
    pub fn witness(&self) -> &ExecutionWitness {
        &self.witness
    }

    // CONVERSIONS
    // --------------------------------------------------------------------------------------------

    /// Consumes self and returns the executed transaction and its execution witness.
    pub fn into_parts(self) -> (ExecutedTransaction, ExecutionWitness) {
        (self.executed_transaction, self.witness)
    }
}
