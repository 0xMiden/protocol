use miden_protocol::PROTOCOL_PROOF_HASH;
use miden_protocol::vm::ExecutionProof;
use miden_prover::Prover;

use crate::{BlockProverError, ProvableBlock};

// LOCAL BLOCK PROVER
// ================================================================================================

/// A local prover for blocks in the chain.
///
/// Proves an [`ProvableBlock`] produced by [`BlockExecutor`](crate::BlockExecutor) into an
/// [`ExecutionProof`] over the block's public commitments.
///
/// # Warning
///
/// The current block kernel is a skeleton that drops its inputs and emits an all-zero output
/// region, so the produced proof attests only that the kernel program ran over the block's
/// `[PREV_BLOCK_COMMITMENT, BATCHES_COMMITMENT]` public inputs. It does **not** yet bind the
/// block's account updates, notes or nullifiers, so a block whose contents were mutated would
/// still carry a valid proof. This must therefore not be relied on at a trust boundary until the
/// kernel verification logic that emits and binds the real commitments lands.
#[derive(Clone)]
pub struct LocalBlockProver {
    prover: Prover,
}

impl Default for LocalBlockProver {
    fn default() -> Self {
        Self::new(Prover::new())
    }
}

impl LocalBlockProver {
    /// Creates a new [`LocalBlockProver`] while preserving the supplied prover settings and using
    /// the protocol proof hash.
    pub fn new(prover: Prover) -> Self {
        Self {
            prover: prover.with_hash_fn(PROTOCOL_PROOF_HASH),
        }
    }

    /// Proves the [`ProvableBlock`] into an [`ExecutionProof`].
    ///
    /// Builds the execution trace from the provable block and generates the proof.
    ///
    /// # Errors
    ///
    /// Returns an error if proof generation fails or the block execution used a precompile.
    pub fn prove(&self, provable_block: ProvableBlock) -> Result<ExecutionProof, BlockProverError> {
        let witness = provable_block.into_witness();
        if witness.has_precompiles() {
            return Err(BlockProverError::BlockProofContainsPrecompiles);
        }

        let proof =
            self.prover.prove(witness).map_err(BlockProverError::BlockKernelProvingFailed)?;

        Ok(proof)
    }

    /// Returns a dummy [`ExecutionProof`], without running the block kernel.
    #[cfg(feature = "testing")]
    pub fn prove_dummy(&self) -> ExecutionProof {
        miden_protocol::testing::dummy_execution_proof()
    }
}
