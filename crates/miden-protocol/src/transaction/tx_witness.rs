use super::{ProvableTransaction, TransactionEffects};
use crate::errors::TransactionWitnessError;
use crate::vm::ExecutionWitness;

// TRANSACTION WITNESS
// ================================================================================================

/// The data required to prove a transaction without re-executing it.
///
/// The witness contains the effects of the transaction and the execution witness recorded while
/// executing it. The prover builds the proof from the execution witness and the proven transaction
/// from the effects.
#[derive(Debug)]
pub struct TransactionWitness {
    effects: TransactionEffects,
    witness: ExecutionWitness,
}

impl TransactionWitness {
    // CONSTRUCTOR
    // --------------------------------------------------------------------------------------------

    /// Returns a new [`TransactionWitness`] instantiated from the provided parts.
    ///
    /// # Errors
    ///
    /// Returns an error if the claim of the execution witness does not match the transaction kernel
    /// claim built from the effects.
    pub fn new(
        effects: TransactionEffects,
        witness: ExecutionWitness,
    ) -> Result<Self, TransactionWitnessError> {
        if witness.claim() != effects.to_execution_claim() {
            return Err(TransactionWitnessError::ExecutionClaimMismatch);
        }

        Ok(Self { effects, witness })
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the effects of the transaction.
    pub fn effects(&self) -> &TransactionEffects {
        &self.effects
    }

    /// Returns the execution witness of the transaction.
    pub fn witness(&self) -> &ExecutionWitness {
        &self.witness
    }

    // CONVERSIONS
    // --------------------------------------------------------------------------------------------

    /// Consumes self and returns the effects and the execution witness of the transaction.
    pub fn into_parts(self) -> (TransactionEffects, ExecutionWitness) {
        (self.effects, self.witness)
    }
}

impl From<ProvableTransaction> for TransactionWitness {
    fn from(tx: ProvableTransaction) -> Self {
        let (executed_tx, witness) = tx.into_parts();
        // The provable transaction has already checked the claim against the executed transaction,
        // from which the effects are derived.
        Self {
            effects: TransactionEffects::from(executed_tx),
            witness,
        }
    }
}
