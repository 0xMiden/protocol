#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub use miden_processor::ExecutionOptions;

mod batch_executor;
pub use batch_executor::BatchExecutor;

mod errors;
pub use errors::BatchVerifierError;

mod provable_batch;
pub use provable_batch::ProvableBatch;

mod local_batch_prover;
pub use local_batch_prover::LocalBatchProver;

mod verifier;
pub use verifier::BatchVerifier;
