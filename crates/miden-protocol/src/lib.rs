#![no_std]

#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod account;
pub mod address;
pub mod asset;
pub mod batch;
pub mod block;
pub mod code;
mod domain_registry;
pub mod errors;
pub mod note;
pub mod package;
mod protocol;
pub mod protocol_config;
pub(crate) mod script;
pub mod transaction;
pub mod types;

#[cfg(any(feature = "testing", test))]
pub mod testing;

mod constants;
mod proof;

// RE-EXPORTS
// ================================================================================================

pub use constants::*;
pub use domain_registry::*;
pub use miden_core::mast::{MastForest, MastNodeId};
pub use miden_core::prettier::PrettyPrint;
pub use miden_core::{EMPTY_WORD, Felt, ONE, WORD_SIZE, ZERO, field};
pub use miden_core_lib::CoreLibrary;
/// The protocol's Eidos hash function.
///
/// Digests contain four 63-bit elements, giving 252 bits of support and a 126-bit generic
/// collision-resistance ceiling. Their 32-byte encoding is not a uniform 256-bit string, and
/// digest elements are not uniform samples of the full field.
pub use miden_crypto::hash::eidos::Eidos as Hasher;
pub use miden_crypto::word;
pub use miden_crypto::word::{Word, WordError};
pub use proof::ExecutionProofVerifier;
pub use protocol::ProtocolLib;
pub use script::MastForestScriptError;
pub use types::DoubleWord;

pub mod assembly {
    pub use miden_assembly::ast::{Module, ModuleKind, ProcedureName, QualifiedProcedureName};
    pub use miden_assembly::debuginfo::SourceManagerSync;
    pub use miden_assembly::{
        Assembler,
        DefaultSourceManager,
        Linkage,
        ModuleParser,
        Path,
        SourceFile,
        SourceId,
        SourceManager,
        SourceSpan,
        debuginfo,
        diagnostics,
        mast,
    };
    pub use miden_assembly_syntax::Parse;
    pub use miden_mast_package::{Package, ProcedureExport};
}

pub mod crypto {
    pub use miden_crypto::{SequentialCommit, dsa, ecdh, hash, ies, merkle, rand, utils};
}

pub mod utils;

pub mod vm {
    pub use miden_assembly_syntax::ast::{AttributeSet, QualifiedProcedureName};
    pub use miden_core::advice::{AdviceInputs, AdviceMap, AdviceStack};
    pub use miden_core::deferred::MAX_PRECOMPILE_ROOTS;
    pub use miden_core::events::{EventId, EventName, SystemEvent};
    pub use miden_core::program::{Program, ProgramInfo};
    pub use miden_mast_package::debug_info::{DebugSourceNodeId, PackageDebugInfo};
    pub use miden_mast_package::{
        Package,
        PackageDebugInfoError,
        PackageExport,
        PackageManifest,
        ProcedureExport,
        Section,
        SectionId,
        TargetType,
    };
    pub use miden_processor::trace::RowIndex;
    pub use miden_processor::{
        ExecutionWitness,
        FutureMaybeSend,
        MIN_STACK_DEPTH,
        StackInputs,
        StackOutputs,
    };
    pub use miden_verifier::{
        ExecutionProof,
        ExecutionProofCompatibility,
        HashFunction,
        PrecompileStatus,
        ProofSecurityParameters,
        VerificationOutcome,
    };
}
