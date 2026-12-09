use miden_protocol::transaction::TransactionWitness;

use crate::proto;

// TRANSACTION WITNESS
// ================================================================================================

impl From<&TransactionWitness> for proto::transaction::TransactionWitnessV1 {
    fn from(witness: &TransactionWitness) -> Self {
        Self {
            effects: Some(witness.effects().into()),
            witness: Some(witness.witness().into()),
        }
    }
}

impl From<&TransactionWitness> for proto::transaction::TransactionWitness {
    fn from(witness: &TransactionWitness) -> Self {
        use proto::transaction::transaction_witness::Version;

        Self {
            version: Some(Version::V1(witness.into())),
        }
    }
}

impl From<TransactionWitness> for proto::transaction::TransactionWitness {
    fn from(witness: TransactionWitness) -> Self {
        Self::from(&witness)
    }
}
