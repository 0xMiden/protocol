pub use proto::transaction::DecodedTransactionWitnessV1 as TransactionWitnessV1;

use crate::decoded::VerificationError;
use crate::{Verify, proto};

/// Verifies the effects and checks that the claim of the execution witness matches them. The
/// limits of [`super::TransactionEffectsV1`] apply.
impl Verify for TransactionWitnessV1 {
    type Verified = miden_protocol::transaction::TransactionWitness;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        Ok(Self::Verified::new(self.effects.verify()?, self.witness)?)
    }
}

pub use proto::transaction::DecodedTransactionWitness as TransactionWitness;

/// Dispatches the decoded version.
impl Verify for TransactionWitness {
    type Verified = miden_protocol::transaction::TransactionWitness;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        let proto::transaction::transaction_witness::DecodedVersion::V1(witness) = self.version;
        witness.verify()
    }
}
