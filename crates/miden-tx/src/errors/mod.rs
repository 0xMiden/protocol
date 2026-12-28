use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;

use miden_processor::ExecutionError;
use miden_processor::mast::MastForestError;
use miden_processor::serde::DeserializationError;
use miden_protocol::account::auth::{PublicKeyCommitment, Signature};
use miden_protocol::account::{
    AccountId,
    AccountProcedureRoot,
    StorageMapKey,
    StorageSlotId,
    StorageSlotName,
};
use miden_protocol::assembly::diagnostics::reporting::PrintDiagnostic;
use miden_protocol::asset::AssetId;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::ecdh::ecgfp5::InvalidPublicKey;
use miden_protocol::crypto::merkle::smt::SmtProofError;
use miden_protocol::errors::{
    AccountCodeUpgradeError,
    AccountDeltaError,
    AccountPatchError,
    AssetError,
    BoundSignatureError,
    CodePatchError,
    CodeTreeError,
    NoteError,
    OutputNoteError,
    ProvenTransactionError,
    TransactionInputError,
    TransactionOutputError,
};
use miden_protocol::note::{NoteId, PartialNoteMetadata};
use miden_protocol::transaction::{TransactionEventId, TransactionSummary};
use miden_protocol::{Felt, MAX_IES_SEAL_REQUESTS_PER_TX, Word};
use miden_prover::ProverError;
use thiserror::Error;

// NOTE EXECUTION ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum NoteCheckerError {
    #[error("invalid input note count ({0} is out of range)")]
    InputNoteCountOutOfRange(usize),
    #[error("transaction preparation failed: {0}")]
    TransactionPreparation(#[source] TransactionExecutorError),
    #[error("transaction execution prologue failed: {0}")]
    PrologueExecution(#[source] TransactionExecutorError),
    /// The transaction script failed, which no choice of input notes changes.
    #[error("transaction script execution failed: {0}")]
    TransactionScriptExecution(#[source] TransactionExecutorError),
    #[error("transaction inputs creation failed: {0}")]
    TransactionInputs(#[source] TransactionInputError),
}

// TRANSACTION CHECKER ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub(crate) enum TransactionCheckerError {
    #[error("transaction preparation failed: {0}")]
    TransactionPreparation(#[source] TransactionExecutorError),
    #[error("transaction execution prologue failed: {0}")]
    PrologueExecution(#[source] TransactionExecutorError),
    /// The transaction script failed, after every note executed.
    #[error("transaction script execution failed: {0}")]
    TransactionScriptExecution(#[source] TransactionExecutorError),
    #[error("transaction execution epilogue failed: {error}")]
    EpilogueExecution {
        error: TransactionExecutorError,
        /// Cycle counts for notes that executed successfully before the epilogue failed.
        successful_notes_cycle_counts: Vec<usize>,
    },
    /// The account's authentication requested a signature the executor could not provide, after
    /// every note and the transaction script executed.
    #[error("transaction execution stopped at the account's authentication: {error}")]
    AuthorizationRequired {
        error: TransactionExecutorError,
        /// Cycle counts of the notes, all of which executed.
        successful_notes_cycle_counts: Vec<usize>,
    },
    #[error("transaction note execution failed on note index {failed_note_index}: {error}")]
    NoteExecution {
        failed_note_index: usize,
        error: TransactionExecutorError,
        /// Cycle counts for notes that executed successfully before the failed note.
        successful_notes_cycle_counts: Vec<usize>,
        /// The number of cycles consumed by the failed note before it errored.
        ///
        /// This is `Some` when the failure was due to exceeding the cycle limit, and `None`
        /// for other error types where the cycle count is not meaningful.
        failed_note_cycle_count: Option<usize>,
    },
}

impl From<TransactionCheckerError> for TransactionExecutorError {
    fn from(error: TransactionCheckerError) -> Self {
        match error {
            TransactionCheckerError::TransactionPreparation(error) => error,
            TransactionCheckerError::PrologueExecution(error) => error,
            TransactionCheckerError::TransactionScriptExecution(error) => error,
            TransactionCheckerError::EpilogueExecution { error, .. } => error,
            TransactionCheckerError::AuthorizationRequired { error, .. } => error,
            TransactionCheckerError::NoteExecution { error, .. } => error,
        }
    }
}

// TRANSACTION EXECUTOR ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionExecutorError {
    #[error("failed to fetch transaction inputs from the data store")]
    FetchTransactionInputsFailed(#[source] DataStoreError),
    #[error("failed to fetch asset witnesses from the data store")]
    FetchAssetWitnessFailed(#[source] DataStoreError),
    #[error("foreign account inputs for ID {0} are not anchored on reference block")]
    ForeignAccountNotAnchoredInReference(AccountId),
    #[error(
        "execution options' cycles must be between {min_cycles} and {max_cycles}, but found {actual}"
    )]
    InvalidExecutionOptionsCycles {
        min_cycles: u32,
        max_cycles: u32,
        actual: u32,
    },
    #[error("failed to create transaction inputs")]
    InvalidTransactionInputs(#[source] TransactionInputError),
    // It is boxed to avoid triggering clippy::result_large_err for functions that return this
    // type.
    #[error("failed to create transaction host")]
    TransactionHostCreationFailed(#[source] Box<TransactionKernelError>),
    #[error("failed to process account update commitment: {0}")]
    AccountUpdateCommitment(&'static str),
    #[error(
        "account patch commitment computed in transaction kernel ({in_kernel_commitment}) does not match account patch computed via the host ({host_commitment})"
    )]
    InconsistentAccountPatchCommitment {
        in_kernel_commitment: Word,
        host_commitment: Word,
    },
    #[error("input account ID {input_id} does not match output account ID {output_id}")]
    InconsistentAccountId {
        input_id: AccountId,
        output_id: AccountId,
    },
    #[error("account witness provided for account ID {0} is invalid")]
    InvalidAccountWitness(AccountId, #[source] SmtProofError),
    #[error(
        "input note {0} was created in a block past the transaction reference block number ({1})"
    )]
    NoteBlockPastReferenceBlock(NoteId, BlockNumber),
    #[error("failed to construct transaction outputs")]
    TransactionOutputConstructionFailed(#[source] TransactionOutputError),
    // Print the diagnostic directly instead of returning the source error. In the source error
    // case, the diagnostic is lost if the execution error is not explicitly unwrapped.
    #[error("failed to execute transaction kernel program:\n{}", PrintDiagnostic::new(.0))]
    TransactionProgramExecutionFailed(ExecutionError),
    /// This variant can be matched on to get the summary of a transaction for signing purposes.
    // It is boxed to avoid triggering clippy::result_large_err for functions that return this type.
    #[error("transaction is unauthorized with summary {0:?}")]
    Unauthorized(Box<TransactionSummary>),
    #[error(
        "failed to respond to signature requested since no authenticator is assigned to the host"
    )]
    MissingAuthenticator,
    #[error("received an auth request event emitted outside the authentication procedure")]
    AuthRequestOutsideAuthProcedure,
    #[error("received privileged event {0} emitted outside the tx kernel context")]
    PrivilegedEventFromOutsideTransactionKernelContext(TransactionEventId),
}

#[cfg(any(test, feature = "testing"))]
impl TransactionExecutorError {
    pub fn unwrap_unauthorized_err(self) -> Box<TransactionSummary> {
        match self {
            TransactionExecutorError::Unauthorized(transaction_summary) => transaction_summary,
            other => panic!("expected TransactionExecutorError::Unauthorized, got {other}"),
        }
    }
}

// TRANSACTION PROVER ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionProverError {
    #[error("failed to shrink output note")]
    OutputNoteShrinkFailed(#[source] OutputNoteError),
    #[error("failed to build proven transaction")]
    ProvenTransactionBuildFailed(#[source] ProvenTransactionError),
    #[error("failed to generate transaction proof")]
    TransactionProofGenerationFailed(#[source] ProverError),
    /// Custom error variant for errors not covered by the other variants.
    #[error("{error_msg}")]
    Other {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on DataStoreError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl TransactionProverError {
    /// Creates a custom error using the [`TransactionProverError::Other`] variant from an error
    /// message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { error_msg: message.into(), source: None }
    }

    /// Creates a custom error using the [`TransactionProverError::Other`] variant from an error
    /// message and a source error.
    pub fn other_with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        let message: String = message.into();
        Self::Other {
            error_msg: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

// TRANSACTION KERNEL ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionKernelError {
    #[error("failed to add asset to account delta")]
    AccountDeltaAddAssetFailed(#[source] AccountDeltaError),
    #[error("failed to remove asset from account delta")]
    AccountDeltaRemoveAssetFailed(#[source] AccountDeltaError),
    #[error("account patch of the transaction is invalid")]
    InvalidAccountPatch(#[source] AccountPatchError),
    #[error("failed to add asset to note")]
    FailedToAddAssetToNote(#[source] NoteError),
    #[error(
        "transaction initialized account code upgrade {0} but the advice map does not provide the upgrade"
    )]
    AccountCodeUpgradeMissing(Word),
    #[error(
        "transaction initialized account code upgrade {code_upgrade_commitment} but the advice map provides an invalid upgrade"
    )]
    AccountCodeUpgradeInvalid {
        code_upgrade_commitment: Word,
        source: AccountCodeUpgradeError,
    },
    #[error(
        "failed to get the code of procedure {procedure_root} added by the account code upgrade from data store"
    )]
    GetUpgradeProcedureCode {
        procedure_root: AccountProcedureRoot,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: DataStoreError,
    },
    #[error(
        "data store does not provide the code of procedure {0} added by the account code upgrade"
    )]
    UpgradeProcedureCodeMissing(AccountProcedureRoot),
    #[error("account code upgrade cannot be applied to the account code")]
    AccountCodeUpgradeFailed(#[source] AccountCodeUpgradeError),
    #[error("account code upgrade is not allowed for new accounts")]
    AccountCodeUpgradeNotAllowedForNewAccount,
    #[error(
        "transaction created storage slot {0} in an account upgrade but the advice map did not provide its name"
    )]
    AccountStorageUpgradeSlotNameMissing(StorageSlotId),
    #[error(
        "transaction created storage slot {slot_id} in an account upgrade but the advice map provides an invalid name"
    )]
    AccountStorageUpgradeSlotNameInvalid {
        slot_id: StorageSlotId,
        source: DeserializationError,
    },
    #[error(
        "transaction created storage slot {expected} in an account upgrade but the advice map provides the name of slot {actual}"
    )]
    AccountStorageUpgradeSlotNameMismatch {
        expected: StorageSlotId,
        actual: StorageSlotId,
    },
    #[error("note storage has commitment {actual} but expected commitment {expected}")]
    InvalidNoteStorage { expected: Word, actual: Word },
    #[error(
        "failed to respond to signature requested since no authenticator is assigned to the host"
    )]
    MissingAuthenticator,
    #[error("received an auth request event emitted outside the authentication procedure")]
    AuthRequestOutsideAuthProcedure,
    #[error("received privileged event {0} emitted outside the tx kernel context")]
    PrivilegedEventFromOutsideTransactionKernelContext(TransactionEventId),
    #[error("failed to generate signature")]
    SignatureGenerationFailed(#[source] AuthenticationError),
    #[error("signature returned by the authenticator does not belong to the requested key")]
    InvalidAuthenticatorSignature(#[source] BoundSignatureError),
    #[error("transaction returned unauthorized event but a commitment did not match: {0}")]
    TransactionSummaryCommitmentMismatch(#[source] Box<dyn Error + Send + Sync + 'static>),
    #[error(
        "transaction summary binds expiration delta {actual} but the transaction's expiration delta is {expected}"
    )]
    TransactionSummaryExpirationDeltaMismatch { expected: u16, actual: u16 },
    #[error("transaction summary binds block {0}, which the transaction does not authenticate")]
    TransactionSummaryUnknownBlockNumber(BlockNumber),
    #[error("failed to construct transaction summary")]
    TransactionSummaryConstructionFailed(#[source] Box<dyn Error + Send + Sync + 'static>),
    #[error("asset data extracted from the stack by event handler `{handler}` is not well formed")]
    MalformedAssetInEventHandler {
        handler: &'static str,
        source: AssetError,
    },
    #[error(
        "note storage data extracted from the advice map by the event handler is not well formed"
    )]
    MalformedNoteStorage(#[source] NoteError),
    #[error(
        "encoded signature under advice map key {signature_key} has {actual} elements, but a valid encoded signature has between 1 and {max} elements",
        max = Signature::MAX_NUM_ENCODED_SIGNATURE_FELTS
    )]
    InvalidEncodedSignatureLength { signature_key: Word, actual: usize },
    #[error("IES seal request has an invalid EcGFp5 public key")]
    IesPublicKeyInvalid(#[source] InvalidPublicKey),
    #[error("transaction arguments provide no IES seal seed for an IES seal request")]
    IesSealSeedMissing,
    #[error("transaction makes more than {max} IES seal requests", max = MAX_IES_SEAL_REQUESTS_PER_TX)]
    TooManyIesSealRequests,
    #[error("recipient data `{0:?}` in the advice provider is not well formed")]
    MalformedRecipientData(Vec<Felt>),
    #[error("cannot add asset to note with index {0}, note does not exist in the advice provider")]
    MissingNote(usize),
    #[error(
        "public note with metadata {0:?} and recipient digest {1} is missing details in the advice provider"
    )]
    PublicNoteMissingDetails(PartialNoteMetadata, Word),
    #[error(
        "commitment of note attachment advice data is {actual} which does not match commitment {provided} provided to add_attachment"
    )]
    NoteAttachmentCommitmentMismatch { actual: Word, provided: Word },
    #[error(
        "note storage in advice provider contains fewer items ({actual}) than specified ({specified}) by its number of storage items"
    )]
    TooFewElementsForNoteStorage { specified: u64, actual: u64 },
    #[error("account procedure with procedure root {0} is not in the account procedure index map")]
    UnknownAccountProcedure(Word),
    #[error("code commitment {0} is not in the account procedure index map")]
    UnknownCodeCommitment(Word),
    #[error("account storage slots number is missing in memory at address {0}")]
    AccountStorageSlotsNumMissing(u32),
    #[error("account nonce can only be incremented once")]
    NonceCanOnlyIncrementOnce,
    #[error("partial storage of a new account is missing the storage map of slot {0}")]
    NewAccountMissingStorageMap(StorageSlotName),
    #[error(
        "failed to get inputs for foreign account {foreign_account_id} from data store at reference block {ref_block}"
    )]
    GetForeignAccountInputs {
        foreign_account_id: AccountId,
        ref_block: BlockNumber,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: DataStoreError,
    },
    #[error(
        "failed to get vault asset witness from data store for vault root {vault_root} and asset_id {asset_id}"
    )]
    GetVaultAssetWitness {
        vault_root: Word,
        asset_id: AssetId,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: DataStoreError,
    },
    #[error(
        "failed to get storage map witness from data store for map root {map_root} and map_key {map_key}"
    )]
    GetStorageMapWitness {
        map_root: Word,
        map_key: StorageMapKey,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: DataStoreError,
    },
    #[error("failed to get code witnesses from data store for code tree root {code_tree_root}")]
    GetCodeWitnesses {
        code_tree_root: CodeTreeRoot,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: DataStoreError,
    },
    #[error("failed to get code to register from data store")]
    GetCodeToRegister(#[source] DataStoreError),
    #[error("code witness does not fit the code tree of the reference block")]
    InvalidCodeWitness(#[source] CodeTreeError),
    #[error("code witness is not available")]
    MissingCodeWitness {
        procedure_root: ProcedureRoot,
        source: CodeTreeError,
    },
    #[error("MAST of procedure root {0} is not available")]
    MissingProcedureMast(ProcedureRoot),
    #[error("code to register must not have advice map entries")]
    CodePatchAdvice,
    #[error("failed to build the MAST forest of the code patch")]
    CodePatchMastForest(#[source] MastForestError),
    #[error("code patch is invalid")]
    InvalidCodePatch(#[source] CodePatchError),
    /// This variant signals that a signature over the contained commitments is required, but
    /// missing.
    #[error("transaction requires a signature")]
    Unauthorized(Box<TransactionSummary>),
    /// A generic error returned when the transaction kernel did not behave as expected.
    #[error("{message}")]
    Other {
        message: Box<str>,
        // thiserror will return this when calling Error::source on TransactionKernelError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl TransactionKernelError {
    /// Creates a custom error using the [`TransactionKernelError::Other`] variant from an error
    /// message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { message: message.into(), source: None }
    }

    /// Creates a custom error using the [`TransactionKernelError::Other`] variant from an error
    /// message and a source error.
    pub fn other_with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        let message: String = message.into();
        Self::Other {
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

// DATA STORE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum DataStoreError {
    #[error("account with id {0} not found in data store")]
    AccountNotFound(AccountId),
    #[error("block with number {0} not found in data store")]
    BlockNotFound(BlockNumber),
    /// Custom error variant for implementors of the [`DataStore`](crate::executor::DataStore)
    /// trait.
    #[error("{error_msg}")]
    Other {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on DataStoreError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl DataStoreError {
    /// Creates a custom error using the [`DataStoreError::Other`] variant from an error message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { error_msg: message.into(), source: None }
    }

    /// Creates a custom error using the [`DataStoreError::Other`] variant from an error message and
    /// a source error.
    pub fn other_with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        let message: String = message.into();
        Self::Other {
            error_msg: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

// AUTHENTICATION ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AuthenticationError {
    #[error("signature rejected: {0}")]
    RejectedSignature(String),
    #[error("public key `{0}` is not contained in the authenticator's keys")]
    UnknownPublicKey(PublicKeyCommitment),
    /// Custom error variant for implementors of the
    /// [`TransactionAuthenticator`](crate::auth::TransactionAuthenticator) trait.
    #[error("{error_msg}")]
    Other {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on DataStoreError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl AuthenticationError {
    /// Creates a custom error using the [`AuthenticationError::Other`] variant from an error
    /// message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { error_msg: message.into(), source: None }
    }

    /// Creates a custom error using the [`AuthenticationError::Other`] variant from an error
    /// message and a source error.
    pub fn other_with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        let message: String = message.into();
        Self::Other {
            error_msg: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

#[cfg(test)]
mod error_assertions {
    use super::*;

    /// Asserts at compile time that the passed error has Send + Sync + 'static bounds.
    fn _assert_error_is_send_sync_static<E: core::error::Error + Send + Sync + 'static>(_: E) {}

    fn _assert_data_store_error_bounds(err: DataStoreError) {
        _assert_error_is_send_sync_static(err);
    }

    fn _assert_authentication_error_bounds(err: AuthenticationError) {
        _assert_error_is_send_sync_static(err);
    }

    fn _assert_transaction_kernel_error_bounds(err: TransactionKernelError) {
        _assert_error_is_send_sync_static(err);
    }
}
