use miden_verifier::{
    ExecutionClaim,
    ExecutionProof,
    VerificationError,
    VerificationOutcome,
    Verifier,
};

use crate::PROTOCOL_PROOF_HASH;
use crate::errors::ProofVerificationError;

// EXECUTION PROOF VERIFIER
// ================================================================================================

/// Verifies execution proofs against claims built by the caller, under the protocol's proof rules.
///
/// The VM proof must use [`PROTOCOL_PROOF_HASH`] for its transcript, and each verified STARK must
/// have at least the verifier's minimum conjectured security level, in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionProofVerifier {
    min_security_level: u32,
}

impl ExecutionProofVerifier {
    /// Returns a verifier that requires `min_security_level` bits of conjectured security.
    pub fn new(min_security_level: u32) -> Self {
        Self { min_security_level }
    }

    /// Verifies the proof against the claim.
    ///
    /// The returned outcome can still carry an outstanding precompile obligation; each caller
    /// applies its own precompile rules.
    pub fn verify(
        &self,
        claim: &ExecutionClaim,
        proof: &ExecutionProof,
    ) -> Result<VerificationOutcome, ProofVerificationError> {
        let vm_hash = proof.vm().proof.hash_fn();
        if vm_hash != PROTOCOL_PROOF_HASH {
            return Err(ProofVerificationError::UnsupportedVmProofHash {
                actual: vm_hash,
                expected: PROTOCOL_PROOF_HASH,
            });
        }

        Verifier::new()
            .with_min_conjectured_security_level_per_stark(self.min_security_level)
            .verify(claim, proof)
            .map_err(|error| match error {
                VerificationError::InsufficientSecurityLevel { actual, required } => {
                    ProofVerificationError::InsufficientSecurityLevel { actual, required }
                },
                error => ProofVerificationError::VerificationFailed(error),
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use assert_matches::assert_matches;
    use miden_verifier::{HashFunction, KernelDescriptor, StarkProof};

    use super::*;
    use crate::Word;
    use crate::testing::dummy_execution_proof;
    use crate::vm::{StackInputs, StackOutputs};

    #[test]
    fn requires_the_protocol_transcript_hash() {
        let (compatibility, mut vm, precompile) = dummy_execution_proof().into_parts();
        vm.proof = StarkProof::new(Vec::new(), HashFunction::Blake3_256);
        let proof = ExecutionProof::from_parts(compatibility, vm, precompile);
        let claim = ExecutionClaim::new(
            Word::empty(),
            KernelDescriptor::default(),
            StackInputs::default(),
            StackOutputs::default(),
        );
        assert_matches!(
            ExecutionProofVerifier::new(0).verify(&claim, &proof),
            Err(ProofVerificationError::UnsupportedVmProofHash {
                actual: HashFunction::Blake3_256,
                expected: PROTOCOL_PROOF_HASH,
            })
        );
    }
}
