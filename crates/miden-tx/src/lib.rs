#![no_std]

#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod executor;
pub use executor::{
    DataStore,
    DefaultProgramExecutor,
    ExecutionOptions,
    FailedNote,
    FeeError,
    MAX_NUM_CHECKER_NOTES,
    MastForestStore,
    NoteConsumptionChecker,
    NoteConsumptionInfo,
    NoteFailure,
    ProgramExecutor,
    SponsorshipRejectionError,
    SuccessfulNote,
    TransactionExecutor,
    TransactionExecutorHost,
};

mod host;
pub use host::{AccountProcedureIndexMap, LinkMap, MemoryViewer, ScriptMastForestStore};

mod prover;
pub use prover::{LocalTransactionProver, Prover, TransactionMastStore, TransactionProverHost};

mod precompile_handling;
pub use precompile_handling::PrecompileHandling;

mod pricer;
pub use pricer::{NetworkNotePricer, NotePricingError};

mod errors;
pub use errors::{
    AuthenticationError,
    DataStoreError,
    NoteCheckerError,
    TransactionExecutorError,
    TransactionKernelError,
    TransactionProverError,
};

pub mod auth;

// RE-EXPORTS
// ================================================================================================
pub use miden_processor::LoadedMastForest;
pub use miden_protocol::utils;
