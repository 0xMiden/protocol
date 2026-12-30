use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;

use miden_assembly::Report;
use miden_assembly::diagnostics::reporting::PrintDiagnostic;
use miden_core::mast::MastForestError;
use miden_crypto::merkle::mmr::MmrError;
use miden_crypto::utils::HexParseError;
use miden_processor::ExecutionError;
use miden_verifier::{HashFunction, VerificationError};
use thiserror::Error;

use super::account::{AccountId, RoleSymbol};
use super::asset::{Asset, AssetComposition, AssetId, FungibleAsset, TokenSymbol};
use super::crypto::dsa::ecdsa_k256_keccak;
use super::crypto::merkle::MerkleError;
use super::note::NoteId;
use super::{
    MAX_ACCOUNTS_PER_BLOCK,
    MAX_BATCHES_PER_BLOCK,
    MAX_INPUT_NOTES_PER_BLOCK,
    MAX_OUTPUT_NOTES_PER_BATCH,
    Word,
};
use crate::account::auth::{PublicKeyCommitment, SignatureKey};
use crate::account::component::{SchemaTypeError, StorageValueName, StorageValueNameError};
use crate::account::delta::AssetDeltaOperation;
use crate::account::{
    AccountCode,
    AccountCodeUpgrade,
    AccountHeader,
    AccountIdPrefix,
    AccountProcedureRoot,
    AccountStorage,
    AccountStoragePatch,
    AccountVaultDelta,
    AccountVaultPatch,
    StorageMapKey,
    StorageSlotId,
    StorageSlotName,
    StorageSlotType,
};
use crate::address::AddressType;
use crate::asset::AssetClass;
use crate::batch::{BatchId, BatchOutputs, ProposedBatch};
use crate::block::code_tree::CodeTreeRoot;
use crate::block::{BlockNumber, ValidatorConfig};
use crate::code::ProcedureRoot;
use crate::note::{
    NoteAssets,
    NoteAttachment,
    NoteAttachmentScheme,
    NoteAttachments,
    NoteTag,
    NoteType,
    Nullifier,
};
use crate::protocol_config::KernelConfig;
use crate::script::MastForestScriptError;
use crate::transaction::{TransactionCodePatchCommitment, TransactionId, TransactionLogError};
use crate::utils::serde::DeserializationError;
use crate::vm::EventId;
use crate::{
    Felt,
    MAX_ACCOUNTS_PER_BATCH,
    MAX_INPUT_NOTES_PER_BATCH,
    MAX_INPUT_NOTES_PER_TX,
    MAX_NOTE_STORAGE_ITEMS,
    MAX_OUTPUT_NOTES_PER_TX,
};

mod masm_error;
pub use masm_error::MasmError;

/// The errors from the MASM code of the transaction kernel.
#[cfg(any(feature = "testing", test))]
pub mod tx_kernel {
    include!(concat!(env!("OUT_DIR"), "/tx_kernel_errors.rs"));
}

/// The errors from the MASM code of the Miden protocol library.
#[cfg(any(feature = "testing", test))]
pub mod protocol {
    include!(concat!(env!("OUT_DIR"), "/protocol_errors.rs"));
}

/// The errors from the MASM code of the batch kernel.
#[cfg(any(feature = "testing", test))]
pub mod batch_kernel {
    include!(concat!(env!("OUT_DIR"), "/batch_kernel_errors.rs"));
}

// ACCOUNT COMPONENT TEMPLATE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum ComponentMetadataError {
    #[error("storage slot name `{0}` is duplicate")]
    DuplicateSlotName(StorageSlotName),
    #[error("storage init value name `{0}` is duplicate")]
    DuplicateInitValueName(StorageValueName),
    #[error("storage value name is incorrect: {0}")]
    IncorrectStorageValueName(#[source] StorageValueNameError),
    #[error("invalid storage schema: {0}")]
    InvalidSchema(String),
    #[error("type `{0}` is not valid for `{1}` slots")]
    InvalidType(String, String),
    #[error("error deserializing component metadata: {0}")]
    MetadataDeserializationError(String),
    #[error("init storage value `{0}` was not provided")]
    InitValueNotProvided(StorageValueName),
    #[error("invalid init storage value for `{0}`: {1}")]
    InvalidInitStorageValue(StorageValueName, String),
    #[error("error converting value into expected type: {0}")]
    StorageValueParsingError(#[source] SchemaTypeError),
    #[error("storage map contains duplicate keys")]
    StorageMapHasDuplicateKeys(#[source] Box<dyn Error + Send + Sync + 'static>),
    #[cfg(feature = "std")]
    #[error("error trying to deserialize from toml")]
    TomlDeserializationError(#[source] toml::de::Error),
    #[cfg(feature = "std")]
    #[error("error trying to deserialize from toml")]
    TomlSerializationError(#[source] toml::ser::Error),
}

// ACCOUNT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountError {
    #[error("account code does not contain an auth component")]
    AccountCodeNoAuthComponent,
    #[error("account code contains multiple auth components")]
    AccountCodeMultipleAuthComponents,
    #[error("account code must contain at least one non-auth procedure")]
    AccountCodeNoProcedures,
    #[error("account procedure {0} is not contained in the provided mast forest")]
    AccountCodeProcedureNotInMastForest(AccountProcedureRoot),
    #[error("account code contains {0} procedures but it may contain at most {max} procedures", max = AccountCode::MAX_NUM_PROCEDURES)]
    AccountCodeTooManyProcedures(usize),
    #[error("account code contains a duplicate procedure with root {0}")]
    AccountCodeDuplicateProcedureRoot(AccountProcedureRoot),
    #[error(
        "account code procedures following the authentication procedure are not sorted in ascending order"
    )]
    AccountCodeProceduresUnsorted,
    #[error("failed to build account code mast forest from procedure roots")]
    AccountCodeMastForest(#[source] MastForestError),
    #[error("failed to assemble account component:\n{}", PrintDiagnostic::new(.0))]
    AccountComponentAssemblyError(Report),
    #[error("failed to merge components into one account code mast forest")]
    AccountComponentMastForestMergeError(#[source] MastForestError),
    #[error("account component contains multiple authentication procedures")]
    AccountComponentMultipleAuthProcedures,
    #[error(
        "storage of account {0} contains an asset callback slot but its asset callback flag is disabled, so the callback would never be invoked"
    )]
    AssetCallbackSlotWithDisabledFlag(AccountId),
    #[error("failed to update asset vault")]
    AssetVaultUpdateError(#[source] AssetVaultError),
    #[error("account build error: {0}")]
    BuildError(String, #[source] Option<Box<AccountError>>),
    #[error("failed to parse account ID from final account header")]
    FinalAccountHeaderIdParsingFailed(#[source] AccountIdError),
    #[error("account header data has length {actual} but it must be of length {expected}",
        expected = AccountHeader::NUM_ELEMENTS
    )]
    UnexpectedHeaderLength { actual: usize },
    #[error("account has an unsupported version {0}")]
    UnsupportedAccountVersion(u64),
    #[error("final nonce {new} is not strictly greater than current account nonce {current}")]
    NonceMustIncrease { current: Felt, new: Felt },
    #[error(
        "digest of the seed has {actual} trailing zeroes but must have at least {expected} trailing zeroes"
    )]
    SeedDigestTooFewTrailingZeros { expected: u32, actual: u32 },
    #[error("account ID {actual} computed from seed does not match ID {expected} on account")]
    AccountIdSeedMismatch { actual: AccountId, expected: AccountId },
    #[error("account ID seed was provided for an existing account")]
    ExistingAccountWithSeed,
    #[error("account ID seed was not provided for a new account")]
    NewAccountMissingSeed,
    #[error(
        "an account with a seed cannot be converted into a delta since it represents an unregistered account"
    )]
    DeltaFromAccountWithSeed,
    #[error("failed to convert the account into a delta")]
    DeltaFromAccount(#[source] AccountPatchError),
    #[error(
        "an account with a seed cannot be converted into a patch since it represents an unregistered account"
    )]
    PatchFromAccountWithSeed,
    #[error("failed to convert the account into a patch")]
    PatchFromAccount(#[source] AccountPatchError),
    #[error("seed converts to an invalid account ID")]
    SeedConvertsToInvalidAccountId(#[source] AccountIdError),
    #[error("storage map root {0} not found in the account storage")]
    StorageMapRootNotFound(Word),
    #[error("failed to add storage map witness")]
    FailedToAddStorageMapWitness(#[source] MerkleError),
    #[error("storage slot {0} is not of type map")]
    StorageSlotNotMap(StorageSlotName),
    #[error("storage slot {0} is not of type value")]
    StorageSlotNotValue(StorageSlotName),
    #[error("storage slot name {0} is assigned to more than one slot")]
    DuplicateStorageSlotName(StorageSlotName),
    #[error("storage does not contain a slot with name {slot_name}")]
    StorageSlotNameNotFound { slot_name: StorageSlotName },
    #[error("storage does not contain a slot with ID {slot_id}")]
    StorageSlotIdNotFound { slot_id: StorageSlotId },
    #[error("storage slots must be sorted by slot ID")]
    UnsortedStorageSlots,
    #[error("reserved element of a storage slot must be zero but was {0}")]
    StorageSlotReservedElementNotZero(Felt),
    #[error("number of storage slots is {0} but max possible number is {max}", max = AccountStorage::MAX_NUM_STORAGE_SLOTS)]
    StorageTooManySlots(u64),
    #[error("patch is for account ID {patch_id} but is being applied to account {account_id}")]
    PatchAccountIdMismatch {
        account_id: AccountId,
        patch_id: AccountId,
    },
    #[error("a new account must have code and a nonce")]
    NewAccountRequiresCodeAndNonce,
    #[error("the storage of a new account must only contain storage create operations")]
    NewAccountStorageRequiresCreateOps,
    #[error("assets cannot be removed from a new account with an empty asset vault")]
    AssetsRemovedFromNewAccount,
    #[error("maximum number of storage map leaves exceeded")]
    MaxNumStorageMapLeavesExceeded(#[source] MerkleError),
    #[error("unknown storage patch operation tag {0}")]
    UnknownStoragePatchOperation(u8),
    /// This variant can be used by methods that are not inherent to the account but want to return
    /// this error type.
    #[error("{error_msg}")]
    Other {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on AccountError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl AccountError {
    /// Creates a custom error using the [`AccountError::Other`] variant from an error message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { error_msg: message.into(), source: None }
    }

    /// Creates a custom error using the [`AccountError::Other`] variant from an error message and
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

/// Error returned when account update details are incompatible with an account ID.
#[derive(Debug)]
pub(crate) enum AccountUpdateDetailsValidationError {
    PrivateAccountWithDetails(AccountId),
    PublicStateAccountMissingDetails(AccountId),
    AccountIdMismatch {
        account_id: AccountId,
        patch_account_id: AccountId,
    },
}

/// Error returned when a new public account cannot be reconstructed from its update details.
#[derive(Debug)]
pub(crate) enum NewPublicAccountValidationError {
    NotACreationPatch {
        id: AccountId,
        source: AccountError,
    },
    FinalCommitmentMismatch {
        final_state_commitment: Word,
        account_commitment: Word,
    },
}

// ACCOUNT ID ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountIdError {
    #[error("failed to convert bytes into account ID prefix field element")]
    AccountIdInvalidPrefixFieldElement(#[source] DeserializationError),
    #[error("failed to convert bytes into account ID suffix field element")]
    AccountIdInvalidSuffixFieldElement(#[source] DeserializationError),
    #[error("`{0}` is not a known account type")]
    UnknownAccountType(Box<str>),
    #[error("failed to parse hex string into account ID")]
    AccountIdHexParseError(#[source] HexParseError),
    #[error("`{0}` is not a known account ID version")]
    UnknownAccountIdVersion(u8),
    #[error("most significant bit of account ID suffix must be zero")]
    AccountIdSuffixMostSignificantBitMustBeZero,
    #[error("least significant byte of account ID suffix must be zero")]
    AccountIdSuffixLeastSignificantByteMustBeZero,
    #[error("failed to decode bech32 string into account ID")]
    Bech32DecodeError(#[source] Bech32Error),
}

// SLOT NAME ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum StorageSlotNameError {
    #[error("slot name must only contain characters a..z, A..Z, 0..9, double colon or underscore")]
    InvalidCharacter,
    #[error("slot names must be separated by double colons")]
    UnexpectedColon,
    #[error("slot name components must not start with an underscore")]
    UnexpectedUnderscore,
    #[error(
        "slot names must contain at least {} components separated by double colons",
        StorageSlotName::MIN_NUM_COMPONENTS
    )]
    TooShort,
    #[error("slot names must contain at most {} characters", StorageSlotName::MAX_LENGTH)]
    TooLong,
}

// ACCOUNT CODE INTERFACE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountCodeInterfaceError {
    #[error(
        "account code interface must contain at least {} procedures, but only {actual} were given",
        AccountCode::MIN_NUM_PROCEDURES
    )]
    TooFewProcedures { actual: usize },
    #[error(
        "account code interface contains {actual} procedures but it may contain at most {} procedures",
        AccountCode::MAX_NUM_PROCEDURES
    )]
    TooManyProcedures { actual: usize },
}

// ACCOUNT CODE UPGRADE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountCodeUpgradeError {
    #[error(
        "account code upgrade removes {0} procedures but it may remove at most {max}",
        max = AccountCodeUpgrade::MAX_NUM_PROCEDURE_ROOTS
    )]
    TooManyRemovedProcedures(usize),
    #[error(
        "account code upgrade adds {0} procedures but it may add at most {max}",
        max = AccountCodeUpgrade::MAX_NUM_PROCEDURE_ROOTS
    )]
    TooManyAddedProcedures(usize),
    #[error("procedure {0} is both removed and added by the account code upgrade")]
    ProcedureRemovedAndAdded(AccountProcedureRoot),
    #[error(
        "new auth procedure {0} is also added as a regular procedure by the account code upgrade"
    )]
    NewAuthProcedureAdded(AccountProcedureRoot),
    #[error("new auth procedure of the account code upgrade is the empty word")]
    EmptyNewAuthProcedure,
    #[error("procedure {0} removed by the account code upgrade is not part of the account code")]
    RemovedProcedureNotInCode(AccountProcedureRoot),
    #[error("procedure {0} added by the account code upgrade is already part of the account code")]
    AddedProcedureAlreadyInCode(AccountProcedureRoot),
    #[error("failed to build the code of the procedures of the upgraded account code")]
    MastForest(#[source] MastForestError),
    #[error("account code upgrade results in invalid account code")]
    InvalidUpgradedCode(#[source] AccountError),
    #[error("encoded account code upgrade is shorter than its header")]
    EncodedHeaderMissing,
    #[error("padding of the encoded account code upgrade header must be zero")]
    EncodedHeaderPaddingNotZero,
    #[error("encoded account code upgrade must consist of whole words")]
    EncodingNotWordAligned,
    #[error("number of roots of the encoded account code upgrade does not match its header")]
    EncodedRootCountMismatch,
    #[error("procedure roots of the encoded account code upgrade must be sorted and unique")]
    EncodedRootsNotSorted,
}

// ACCOUNT STORAGE UPGRADE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountStorageUpgradeError {
    #[error(
        "account storage upgrade creates {0} slots but it may create at most {max}",
        max = AccountStorage::MAX_NUM_STORAGE_SLOTS
    )]
    TooManyCreatedSlots(usize),
    #[error("account storage upgrade creates slot {0} multiple times")]
    DuplicateCreatedSlot(StorageSlotName),
    #[error("account storage upgrade cannot remove slot {0} because slot removal is not supported")]
    SlotRemovalUnsupported(StorageSlotName),
    #[error(
        "account storage upgrade cannot change the type of slot {slot_name} from {old_type} to {new_type}"
    )]
    SlotTypeChanged {
        slot_name: StorageSlotName,
        old_type: StorageSlotType,
        new_type: StorageSlotType,
    },
}

// ACCOUNT COMPONENT NAME ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountComponentNameError {
    #[error(
        "account component name must only contain characters a..z, A..Z, 0..9, double colon or underscore"
    )]
    InvalidCharacter,
    #[error("account component names must be separated by double colons")]
    UnexpectedColon,
    #[error("account component name components must not start with an underscore")]
    UnexpectedUnderscore,
    #[error(
        "account component names must contain at least {} components separated by double colons",
        StorageSlotName::MIN_NUM_COMPONENTS
    )]
    TooShort,
    #[error(
        "account component names must contain at most {} characters",
        StorageSlotName::MAX_LENGTH
    )]
    TooLong,
}

// ACCOUNT TREE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountTreeError {
    #[error(
        "account tree contains multiple account IDs that share the same prefix {duplicate_prefix}"
    )]
    DuplicateIdPrefix { duplicate_prefix: AccountIdPrefix },
    #[error(
        "entries passed to account tree contain multiple state commitments for the same account ID prefix {prefix}"
    )]
    DuplicateStateCommitments { prefix: AccountIdPrefix },
    #[error("untracked account ID {id} used in partial account tree")]
    UntrackedAccountId { id: AccountId, source: MerkleError },
    #[error("new tree root after account witness insertion does not match previous tree root")]
    TreeRootConflict(#[source] MerkleError),
    #[error("failed to apply mutations to account tree")]
    ApplyMutations(#[source] MerkleError),
    #[error("failed to compute account tree mutations")]
    ComputeMutations(#[source] MerkleError),
    #[error("provided smt contains an invalid account ID in key {key}")]
    InvalidAccountIdKey { key: Word, source: AccountIdError },
    #[error("smt leaf's index is not a valid account ID prefix")]
    InvalidAccountIdPrefix(#[source] AccountIdError),
    #[error("account witness merkle path depth {0} does not match AccountTree::DEPTH")]
    WitnessMerklePathDepthDoesNotMatchAccountTreeDepth(usize),
}

// ADDRESS ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AddressError {
    #[error("tag length {0} is too large, must be less than or equal to {max}",
        max = NoteTag::MAX_ACCOUNT_TARGET_TAG_LENGTH
    )]
    TagLengthTooLarge(u8),
    #[error("unknown address interface `{0}`")]
    UnknownAddressInterface(u16),
    #[error("failed to decode account ID")]
    AccountIdDecodeError(#[source] AccountIdError),
    #[error("address separator must not be included without routing parameters")]
    TrailingSeparator,
    #[error("failed to decode bech32 string into an address")]
    Bech32DecodeError(#[source] Bech32Error),
    #[error("{error_msg}")]
    DecodeError {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on AddressError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
    #[error("found unknown routing parameter key {0}")]
    UnknownRoutingParameterKey(u8),
}

impl AddressError {
    /// Creates an [`AddressError::DecodeError`] variant from an error message.
    pub fn decode_error(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::DecodeError { error_msg: message.into(), source: None }
    }

    /// Creates an [`AddressError::DecodeError`] variant from an error message and
    /// a source error.
    pub fn decode_error_with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        let message: String = message.into();
        Self::DecodeError {
            error_msg: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

// BECH32 ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum Bech32Error {
    #[error(transparent)]
    DecodeError(Box<dyn Error + Send + Sync + 'static>),
    #[error("found unknown address type {0} which is not the expected {account_addr} account ID address type",
      account_addr = AddressType::AccountId as u8
    )]
    UnknownAddressType(u8),
    #[error("expected bech32 data to be of length {expected} but it was of length {actual}")]
    InvalidDataLength { expected: usize, actual: usize },
}

// NETWORK ID ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum NetworkIdError {
    #[error("failed to parse string into a network ID")]
    NetworkIdParseError(#[source] Box<dyn Error + Send + Sync + 'static>),
}

// ACCOUNT DELTA ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AccountDeltaError {
    #[error("storage slot {0} was used as different slot types")]
    StorageSlotUsedAsDifferentTypes(StorageSlotName),
    #[error("asset {0} is changed by more than one asset delta")]
    DuplicateAssetDelta(AssetId),
    #[error(
        "number of {delta_op} operations in account vault delta is {num_ops} but max is {max}",
        max = AccountVaultDelta::MAX_ASSETS_PER_DELTA_OP
    )]
    TooManyVaultAssetDeltas {
        delta_op: AssetDeltaOperation,
        num_ops: usize,
    },
    #[error(
        "account update of type `{left_update_type}` cannot be merged with account update of type `{right_update_type}`"
    )]
    IncompatibleAccountUpdates {
        left_update_type: &'static str,
        right_update_type: &'static str,
    },
    #[error("account delta could not be applied to account {account_id}")]
    AccountDeltaApplicationFailed {
        account_id: AccountId,
        source: AccountError,
    },
    #[error("non-empty account storage, vault or code delta with zero nonce delta is not allowed")]
    NonEmptyDeltaWithZeroNonceDelta,
}

#[derive(Debug, Error)]
pub enum AccountPatchError {
    #[error("final nonce can never be set to zero")]
    FinalNonceIsZero,

    #[error(
        "state change to an account (store, vault or code) require that the final nonce is incremented"
    )]
    StateChangeRequiresNonceUpdate,

    #[error("account code must be provided for new accounts (with nonce = 1)")]
    CodeMustBeProvidedForNewAccounts,

    #[error("storage slot {0} was used as different slot types")]
    StorageSlotUsedAsDifferentTypes(StorageSlotName),

    #[error("storage slot name {0} is assigned to more than one slot patch")]
    DuplicateStorageSlotName(StorageSlotName),

    #[error("number of storage slot patches is {0} but max possible number is {max}", max = AccountStorage::MAX_NUM_STORAGE_SLOTS)]
    TooManyStorageSlotPatches(usize),

    #[error("number of storage updates is {0} but max possible number is {max}", max = AccountStoragePatch::MAX_NUM_UPDATES)]
    TooManyStorageUpdates(usize),

    #[error("number of vault updates is {0} but max possible number is {max}", max = AccountVaultPatch::MAX_NUM_UPDATES)]
    TooManyVaultUpdates(usize),

    #[error("vault patch contains an invalid asset")]
    InvalidVaultAsset(#[source] AssetError),

    #[error("failed to merge storage patch for slot {0}: cannot create a slot twice")]
    StoragePatchMergeDoubleCreate(StorageSlotName),

    #[error(
        "failed to merge storage patch for slot {0}: cannot create a slot after it was updated, which indicates it already exists"
    )]
    StoragePatchMergeCreateAfterUpdate(StorageSlotName),

    #[error("failed to merge storage patch for slot {0}: cannot update slot after it was removed")]
    StoragePatchMergeUpdateAfterRemove(StorageSlotName),

    #[error("failed to merge storage patch for slot {0}: cannot remove a slot twice")]
    StoragePatchMergeDoubleRemove(StorageSlotName),

    #[error(
        "nonce in the patch being merged is {new} which is not greater than current patch nonce {current}"
    )]
    NonceMustIncrease { current: Felt, new: Felt },

    #[error(
        "patch is for account ID {actual} but is being merged into patch for account {expected}"
    )]
    AccountIdMismatch { expected: AccountId, actual: AccountId },

    #[error(
        "account update of type `{left_update_type}` cannot be merged with account update of type `{right_update_type}`"
    )]
    IncompatibleAccountUpdates {
        left_update_type: &'static str,
        right_update_type: &'static str,
    },
}

// STORAGE MAP ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum StorageMapError {
    #[error("map entries contain key {key} twice with values {value0} and {value1}")]
    DuplicateKey {
        key: StorageMapKey,
        value0: Word,
        value1: Word,
    },
    #[error("map key {key} is not present in provided SMT proof")]
    MissingKey { key: StorageMapKey },
    #[error("maximum number of storage map leaf entries exceeded")]
    MaxLeafEntriesExceeded(#[source] MerkleError),
}

// BATCH ACCOUNT UPDATE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BatchAccountUpdateError {
    #[error("private account {0} should not have account details")]
    PrivateAccountWithDetails(AccountId),
    #[error("account {0} with public state is missing its account details")]
    PublicStateAccountMissingDetails(AccountId),
    #[error(
        "batch account update's account ID {account_id} and account patch ID {patch_account_id} must match"
    )]
    AccountIdMismatch {
        account_id: AccountId,
        patch_account_id: AccountId,
    },
    #[error("new account {id} with public state must be accompanied by a creation patch")]
    NewPublicStateAccountRequiresCreationPatch { id: AccountId, source: AccountError },
    #[error(
        "batch account update's final commitment {final_state_commitment} and reconstructed account commitment {account_commitment} must match"
    )]
    AccountFinalCommitmentMismatch {
        final_state_commitment: Word,
        account_commitment: Word,
    },
    #[error(
        "account update for account {expected_account_id} cannot be merged with update from transaction {transaction} which was executed against account {actual_account_id}"
    )]
    AccountUpdateIdMismatch {
        transaction: TransactionId,
        expected_account_id: AccountId,
        actual_account_id: AccountId,
    },
    #[error(
        "final state commitment in account update from transaction {0} does not match initial state of current update"
    )]
    AccountUpdateInitialStateMismatch(TransactionId),
    #[error("failed to merge account patch from transaction {0}")]
    TransactionUpdateMergeError(TransactionId, #[source] Box<AccountPatchError>),
}

// BLOCK ACCOUNT UPDATE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BlockAccountUpdateError {
    #[error("private account {0} should not have account details")]
    PrivateAccountWithDetails(AccountId),
    #[error("account {0} with public state is missing its account details")]
    PublicStateAccountMissingDetails(AccountId),
    #[error(
        "block account update's account ID {account_id} and account patch ID {patch_account_id} must match"
    )]
    AccountIdMismatch {
        account_id: AccountId,
        patch_account_id: AccountId,
    },
    #[error("new account {id} with public state must be accompanied by a creation patch")]
    NewPublicStateAccountRequiresCreationPatch { id: AccountId, source: AccountError },
    #[error(
        "block account update's final commitment {final_state_commitment} and reconstructed account commitment {account_commitment} must match"
    )]
    AccountFinalCommitmentMismatch {
        final_state_commitment: Word,
        account_commitment: Word,
    },
}

// BLOCK BODY ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BlockBodyError {
    /// Transaction logs do not match the block's transaction headers.
    #[error("invalid transaction logs")]
    TransactionLogs(#[from] TransactionLogError),
    #[error("block has {0} account updates but at most {MAX_ACCOUNTS_PER_BLOCK} are allowed")]
    TooManyAccountUpdates(usize),
    #[error("block has {0} nullifiers but at most {MAX_INPUT_NOTES_PER_BLOCK} are allowed")]
    TooManyNullifiers(usize),
    #[error("block has {0} output note batches but at most {MAX_BATCHES_PER_BLOCK} are allowed")]
    TooManyOutputNoteBatches(usize),
    #[error("block has {0} transaction batches but at most {MAX_BATCHES_PER_BLOCK} are allowed")]
    TooManyTransactionBatches(usize),
    #[error("transaction batch {batch_index} contains no transactions")]
    EmptyTransactionBatch { batch_index: usize },
    #[error(
        "output note batch {batch_index} has {note_count} notes but at most {MAX_OUTPUT_NOTES_PER_BATCH} are allowed"
    )]
    TooManyOutputNotes { batch_index: usize, note_count: usize },
    #[error("output note batch {batch_index} contains invalid note index {note_index}")]
    InvalidOutputNoteIndex { batch_index: usize, note_index: usize },
    #[error("output note batch {batch_index} contains note index {note_index} twice")]
    DuplicateOutputNoteIndex { batch_index: usize, note_index: usize },
    #[error("output note {0} appears twice in the block body")]
    DuplicateOutputNote(NoteId),
    #[error("account update for {0} appears twice in the block body")]
    DuplicateAccountUpdate(AccountId),
    #[error("account update for new account {account_id} is invalid")]
    InvalidNewAccountUpdate {
        account_id: AccountId,
        source: BlockAccountUpdateError,
    },
    #[error("nullifier {0} appears twice in the block body")]
    DuplicateNullifier(Nullifier),
    #[error("transaction {0} appears twice in the block body")]
    DuplicateTransaction(TransactionId),
}

// ASSET ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AssetError {
    #[error(
      "fungible asset amount {0} exceeds the max allowed amount of {max_amount}",
      max_amount = FungibleAsset::MAX_AMOUNT
    )]
    FungibleAssetAmountTooBig(u64),
    #[error("subtracting {subtrahend} from fungible asset amount {minuend} would underflow")]
    FungibleAssetAmountNotSufficient { minuend: u64, subtrahend: u64 },
    #[error(
        "cannot combine fungible assets with different asset IDs: {original_id} and {other_id}"
    )]
    FungibleAssetInconsistentIds { original_id: AssetId, other_id: AssetId },
    #[error("faucet account ID in asset is invalid")]
    InvalidFaucetAccountId(#[source] Box<dyn Error + Send + Sync + 'static>),
    #[error(
        "asset class prefix and suffix in a non-fungible asset ID must match indices 0 and 1 in the value, but asset class was {asset_class} and value was {value}"
    )]
    NonFungibleAssetClassMustMatchValue { asset_class: AssetClass, value: Word },
    #[error("asset class prefix and suffix in a fungible asset ID must be zero but was {0}")]
    FungibleAssetClassMustBeZero(AssetClass),
    #[error(
        "the three most significant elements in a fungible asset's value must be zero but provided value was {0}"
    )]
    FungibleAssetValueMostSignificantElementsMustBeZero(Word),
    #[error("smt proof in asset witness contains invalid ID or value")]
    AssetWitnessInvalid(#[source] Box<AssetError>),
    #[error("asset ID {id} is not present in the provided asset witness SMT proof")]
    AssetWitnessMissingId { id: AssetId },
    #[error("unknown asset composition encoding: {0}")]
    UnknownAssetComposition(u8),
    #[error("unknown asset delta operation encoding: {0}")]
    UnknownAssetDeltaOperation(u8),
    #[error("asset composition {0:?} is not supported at this operational site")]
    UnsupportedAssetComposition(AssetComposition),
    #[error(
        "asset composition mismatch for faucet {faucet_id}: expected {expected:?}, found {actual:?}"
    )]
    AssetCompositionMismatch {
        faucet_id: AccountId,
        expected: AssetComposition,
        actual: AssetComposition,
    },
    #[error("asset metadata byte 0x{0:02x} has reserved bits set to non-zero values")]
    ReservedAssetMetadata(u8),
    #[error("unknown asset ID version: {0}")]
    UnknownAssetIdVersion(u8),
}

// TOKEN SYMBOL ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TokenSymbolError {
    #[error("token symbol value {0} cannot exceed {max}", max = TokenSymbol::MAX_ENCODED_VALUE)]
    ValueTooLarge(u64),
    #[error(
        "token symbol value {0} cannot be less than {min}",
        min = TokenSymbol::MIN_ENCODED_VALUE
    )]
    ValueTooSmall(u64),
    #[error("token symbol should have length between 1 and 12 characters, but {0} was provided")]
    InvalidLength(usize),
    #[error("token symbol contains a character that is not uppercase ASCII")]
    InvalidCharacter,
    #[error("token symbol data left after decoding the specified number of characters")]
    DataNotFullyDecoded,
}

impl From<ShortCapitalStringError> for TokenSymbolError {
    fn from(value: ShortCapitalStringError) -> Self {
        match value {
            ShortCapitalStringError::ValueTooLarge(v) => Self::ValueTooLarge(v),
            ShortCapitalStringError::ValueTooSmall(v) => Self::ValueTooSmall(v),
            ShortCapitalStringError::InvalidLength(v) => Self::InvalidLength(v),
            ShortCapitalStringError::InvalidCharacter => Self::InvalidCharacter,
            ShortCapitalStringError::DataNotFullyDecoded => Self::DataNotFullyDecoded,
        }
    }
}

// ROLE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum RoleSymbolError {
    #[error("role symbol value {0} cannot exceed {max}", max = RoleSymbol::MAX_ENCODED_VALUE)]
    ValueTooLarge(u64),
    #[error("role symbol value {0} cannot be less than {min}", min = RoleSymbol::MIN_ENCODED_VALUE)]
    ValueTooSmall(u64),
    #[error("role symbol should have length between 1 and 12 characters, but {0} was provided")]
    InvalidLength(usize),
    #[error("role symbol contains a character that is not uppercase ASCII or underscore")]
    InvalidCharacter,
    #[error("role symbol data left after decoding the specified number of characters")]
    DataNotFullyDecoded,
}

impl From<ShortCapitalStringError> for RoleSymbolError {
    fn from(value: ShortCapitalStringError) -> Self {
        match value {
            ShortCapitalStringError::ValueTooLarge(v) => Self::ValueTooLarge(v),
            ShortCapitalStringError::ValueTooSmall(v) => Self::ValueTooSmall(v),
            ShortCapitalStringError::InvalidLength(v) => Self::InvalidLength(v),
            ShortCapitalStringError::InvalidCharacter => Self::InvalidCharacter,
            ShortCapitalStringError::DataNotFullyDecoded => Self::DataNotFullyDecoded,
        }
    }
}

// SHORT CAPITAL STRING ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub(crate) enum ShortCapitalStringError {
    #[error("short capital string value {0} is too large")]
    ValueTooLarge(u64),
    #[error("short capital string value {0} is too small")]
    ValueTooSmall(u64),
    #[error(
        "short capital string should have length between 1 and 12 characters, but {0} was provided"
    )]
    InvalidLength(usize),
    #[error("short capital string contains an invalid character")]
    InvalidCharacter,
    #[error("short capital string data left after decoding the specified number of characters")]
    DataNotFullyDecoded,
}

// ASSET VAULT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AssetVaultError {
    #[error("adding fungible asset amounts would exceed maximum allowed amount")]
    AddFungibleAssetBalanceError(#[source] AssetError),
    #[error("provided assets contain duplicates")]
    DuplicateAsset(#[source] MerkleError),
    #[error("non fungible asset {0} already exists in the vault")]
    DuplicateNonFungibleAsset(Asset),
    #[error("fungible asset {0} does not exist in the vault")]
    FungibleAssetNotFound(FungibleAsset),
    #[error("non fungible asset {0} does not exist in the vault")]
    NonFungibleAssetNotFound(Asset),
    #[error("subtracting fungible asset amounts would underflow")]
    SubtractFungibleAssetBalanceError(#[source] AssetError),
    #[error("maximum number of asset vault leaves exceeded")]
    MaxLeafEntriesExceeded(#[source] MerkleError),
}

// PARTIAL ASSET VAULT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum PartialAssetVaultError {
    #[error("duplicate asset ID {0} in partial vault")]
    DuplicateAssetId(AssetId),
    #[error("partial vault contains invalid asset value {value} at ID {id}")]
    InvalidAssetForId {
        id: AssetId,
        value: Word,
        #[source]
        source: AssetError,
    },
    #[error("failed to add asset proof")]
    FailedToAddProof(#[source] MerkleError),
    #[error("asset is not tracked in the partial vault")]
    UntrackedAsset(#[source] MerkleError),
}

// NOTE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum NoteError {
    #[error("error while creating note script: {0}")]
    MastForestScript(#[source] MastForestScriptError),
    #[error("note tag length {0} exceeds the maximum of {max}", max = NoteTag::MAX_ACCOUNT_TARGET_TAG_LENGTH)]
    NoteTagLengthTooLarge(u8),
    #[error("duplicate fungible asset from issuer {0} in note")]
    DuplicateFungibleAsset(AccountId),
    #[error("duplicate non fungible asset {0} in note")]
    DuplicateNonFungibleAsset(Asset),
    #[error("note type {0} is inconsistent with note tag {1}")]
    InconsistentNoteTag(NoteType, u64),
    #[error("adding fungible asset amounts would exceed maximum allowed amount")]
    AddFungibleAssetBalanceError(#[source] AssetError),
    #[error("note sender is not a valid account ID")]
    NoteSenderInvalidAccountId(#[source] AccountIdError),
    #[error("note execution hint after block variant cannot contain u32::MAX")]
    NoteExecutionHintAfterBlockCannotBeU32Max,
    #[error("invalid note execution hint payload {1} for tag {0}")]
    InvalidNoteExecutionHintPayload(u8, u32),
    #[error(
    "note type {0} does not match any of the valid note types {public} or {private}",
    public = NoteType::Public,
    private = NoteType::Private,
    )]
    UnknownNoteType(Box<str>),
    #[error("block note tree index {block_note_tree_index} is out of bounds 0..={highest_index}")]
    BlockNoteTreeIndexOutOfBounds {
        block_note_tree_index: u16,
        highest_index: usize,
    },
    #[error("note network execution requires a public note but note is of type {0}")]
    NetworkExecutionRequiresPublicNote(NoteType),
    #[error("failed to assemble note script:\n{}", PrintDiagnostic::new(.0))]
    NoteScriptAssemblyError(Report),
    #[error("note contains {0} assets which exceeds the maximum of {max}", max = NoteAssets::MAX_NUM_ASSETS)]
    TooManyAssets(usize),
    #[error("note contains {0} storage items which exceeds the maximum of {max}", max = MAX_NOTE_STORAGE_ITEMS)]
    TooManyStorageItems(usize),
    #[error("invalid note storage length: expected {expected} items, got {actual}")]
    InvalidNoteStorageLength { expected: usize, actual: usize },
    #[error("note tag requires a public note but the note is of type {0}")]
    PublicNoteRequired(NoteType),
    #[error("note attachment content must have at least one word")]
    NoteAttachmentContentEmpty,
    #[error(
        "note attachment content contains {0} words, but the maximum is {max} words",
        max = NoteAttachment::MAX_NUM_WORDS
    )]
    NoteAttachmentContentTooManyWords(usize),
    #[error(
        "note attachments contain a total of {0} words, but the maximum allowed is {max} words",
        max = NoteAttachments::MAX_NUM_WORDS
    )]
    NoteAttachmentsTooManyWords(usize),
    #[error(
        "attachment size {0} exceeds maximum {max}",
        max = NoteAttachment::MAX_NUM_WORDS
    )]
    NoteAttachmentHeaderSizeExceeded(u8),
    #[error("{0} attachments were provided but maximum is {max}", max = NoteAttachments::MAX_COUNT)]
    TooManyAttachments(usize),
    #[error("attachment scheme {0} exceeds maximum value of {max}", max = NoteAttachmentScheme::MAX)]
    NoteAttachmentSchemeExceeded(u32),
    #[error("attachment scheme value 0 is reserved")]
    NoteAttachmentSchemeZeroReserved,
    #[error("{error_msg}")]
    Other {
        error_msg: Box<str>,
        // thiserror will return this when calling Error::source on NoteError.
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    },
}

impl NoteError {
    /// Creates a custom error using the [`NoteError::Other`] variant from an error message.
    pub fn other(message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Other { error_msg: message.into(), source: None }
    }

    /// Creates a custom error using the [`NoteError::Other`] variant from an error message and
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

// PARTIAL BLOCKCHAIN ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum PartialBlockchainError {
    #[error(
        "block num {block_num} exceeds chain length {chain_length} implied by the partial blockchain"
    )]
    BlockNumTooBig {
        chain_length: usize,
        block_num: BlockNumber,
    },

    #[error("duplicate block {block_num} in partial blockchain")]
    DuplicateBlock { block_num: BlockNumber },

    #[error("partial blockchain does not track authentication paths for block {block_num}")]
    UntrackedBlock { block_num: BlockNumber },

    #[error(
        "provided block header with number {block_num} and commitment {block_commitment} is not tracked by partial MMR"
    )]
    BlockHeaderCommitmentMismatch {
        block_num: BlockNumber,
        block_commitment: Word,
        source: MmrError,
    },
}

impl PartialBlockchainError {
    pub fn block_num_too_big(chain_length: usize, block_num: BlockNumber) -> Self {
        Self::BlockNumTooBig { chain_length, block_num }
    }

    pub fn duplicate_block(block_num: BlockNumber) -> Self {
        Self::DuplicateBlock { block_num }
    }

    pub fn untracked_block(block_num: BlockNumber) -> Self {
        Self::UntrackedBlock { block_num }
    }
}

// TRANSACTION INPUT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionInputError {
    #[error("transaction input note with nullifier {0} is a duplicate")]
    DuplicateInputNote(Nullifier),
    #[error("foreign account {0} is a duplicate")]
    DuplicateForeignAccount(AccountId),
    #[error("foreign account {0} is the native account of the transaction")]
    ForeignAccountIsNativeAccount(AccountId),
    #[error(
        "signature for public key commitment {} and message {} is a duplicate",
        .0.pub_key_commitment(),
        .0.message()
    )]
    DuplicateSignature(SignatureKey),
    #[error("asset witness does not fit the vault of account {account_id}")]
    InvalidAssetWitness {
        account_id: AccountId,
        #[source]
        source: Box<PartialAssetVaultError>,
    },
    #[error("storage map witness does not fit the storage of account {account_id}")]
    InvalidStorageMapWitness {
        account_id: AccountId,
        #[source]
        source: Box<AccountError>,
    },
    #[error("transaction inputs contain no account {0} to add a witness to")]
    WitnessForUnknownAccount(AccountId),
    #[error("code witness does not fit the code tree of the reference block")]
    InvalidCodeWitness(#[source] Box<CodeTreeError>),
    #[error(
        "code tree has root {actual} which does not match the block header's code tree root {expected}"
    )]
    InconsistentCodeTreeRoot {
        expected: CodeTreeRoot,
        actual: CodeTreeRoot,
    },
    #[error("partial blockchain has length {actual} which does not match block number {expected}")]
    InconsistentChainLength {
        expected: BlockNumber,
        actual: BlockNumber,
    },
    #[error(
        "partial blockchain has commitment {actual} which does not match the block header's chain commitment {expected}"
    )]
    InconsistentChainCommitment { expected: Word, actual: Word },
    #[error(
        "protocol config has commitment {actual} which does not match the block header's protocol config commitment {expected}"
    )]
    InconsistentProtocolConfig { expected: Word, actual: Word },
    #[error("block in which input note with id {0} was created is not in partial blockchain")]
    InputNoteBlockNotInPartialBlockchain(NoteId),
    #[error("input note with id {0} was not created in block {1}")]
    InputNoteNotInBlock(NoteId, BlockNumber),
    #[error(
        "total number of input notes is {0} which exceeds the maximum of {MAX_INPUT_NOTES_PER_TX}"
    )]
    TooManyInputNotes(usize),
}

// TRANSACTION OUTPUT ERROR
// ===============================================================================================

#[derive(Debug, Error)]
pub enum TransactionOutputError {
    #[error("transaction log records do not match the kernel output")]
    LogsCommitmentInconsistent,
    #[error("transaction output note with id {0} is a duplicate")]
    DuplicateOutputNote(NoteId),
    #[error("final account commitment is not in the advice map")]
    FinalAccountCommitmentMissingInAdviceMap,
    #[error("failed to parse final account header")]
    FinalAccountHeaderParseFailure(#[source] AccountError),
    #[error(
        "output notes commitment {expected} from kernel does not match computed commitment {actual}"
    )]
    OutputNotesCommitmentInconsistent { expected: Word, actual: Word },
    #[error(
        "code patch commitment {expected} from kernel does not match computed commitment {actual}"
    )]
    CodePatchCommitmentInconsistent {
        expected: TransactionCodePatchCommitment,
        actual: TransactionCodePatchCommitment,
    },
    #[error(
        "total number of output notes is {0} which exceeds the maximum of {MAX_OUTPUT_NOTES_PER_TX}"
    )]
    TooManyOutputNotes(usize),
    #[error("failed to process account update commitment: {0}")]
    AccountUpdateCommitment(Box<str>),
    #[error("failed to process logs expiration commitment: {0}")]
    LogsExpirationCommitment(Box<str>),
}

// OUTPUT NOTE ERROR
// ================================================================================================

/// Errors that can occur when creating a
/// [`PublicOutputNote`](crate::transaction::PublicOutputNote) or
/// [`PrivateOutputNote`](crate::transaction::PrivateOutputNote).
#[derive(Debug, Error)]
pub enum OutputNoteError {
    #[error("attachment headers do not match attachments for private note with id {0}")]
    AttachmentHeadersMismatch(NoteId),
    #[error("attachments commitment does not match attachments for private note with id {0}")]
    AttachmentsCommitmentMismatch(NoteId),
    #[error("note with id {0} is private but expected a public note")]
    NoteIsPrivate(NoteId),
    #[error("note with id {0} is public but expected a private note")]
    NoteIsPublic(NoteId),
}

// TRANSACTION SUMMARY ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionSummaryError {
    #[error(
        "transaction summary preimage contains {actual} elements but expected {expected} elements"
    )]
    InvalidPreimageLength { actual: usize, expected: usize },
    #[error(
        "transaction summary user parameters contain {actual} elements but expected {expected} elements"
    )]
    InvalidUserParamsLength { actual: usize, expected: usize },
    #[error("transaction summary metadata element {0} sets bits above the packed fields")]
    MetadataOutOfRange(Felt),
    #[error(
        "transaction summary layout version is {actual} but only version {expected} is supported"
    )]
    UnsupportedVersion { actual: Felt, expected: u8 },
}

// TRANSACTION EVENT PARSING ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionEventError {
    #[error("event id {0} is not a valid transaction event")]
    InvalidTransactionEvent(EventId),
}

// TRANSACTION TRACE PARSING ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionTraceParsingError {
    #[error("trace id {0} is an unknown transaction kernel trace")]
    UnknownTransactionTrace(u32),
}

// PROVEN TRANSACTION ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum ProvenTransactionError {
    #[error(
        "proven transaction's final account commitment {tx_final_commitment} and account details commitment {details_commitment} must match"
    )]
    AccountFinalCommitmentMismatch {
        tx_final_commitment: Word,
        details_commitment: Word,
    },
    #[error(
        "proven transaction's final account ID {tx_account_id} and account details id {details_account_id} must match"
    )]
    AccountIdMismatch {
        tx_account_id: AccountId,
        details_account_id: AccountId,
    },
    #[error("failed to construct input notes for proven transaction")]
    InputNotesError(TransactionInputError),
    #[error("private account {0} should not have account details")]
    PrivateAccountWithDetails(AccountId),
    #[error("account {0} with public state is missing its account details")]
    PublicStateAccountMissingDetails(AccountId),
    #[error("new account {id} with public state must be accompanied by a creation patch")]
    NewPublicStateAccountRequiresCreationPatch { id: AccountId, source: AccountError },
    #[error(
        "existing account {0} with public state should only provide delta updates instead of full details"
    )]
    ExistingPublicStateAccountRequiresDeltaDetails(AccountId),
    #[error("failed to construct output notes for proven transaction")]
    OutputNotesError(#[source] TransactionOutputError),
    #[error("proven transaction neither changed the account state, nor consumed any notes")]
    EmptyTransaction,
    #[error(
        "expected account patch commitment {expected_patch_commitment} but found {actual_patch_commitment}"
    )]
    AccountPatchCommitmentMismatch {
        expected_patch_commitment: Word,
        actual_patch_commitment: Word,
    },
    #[error("note with id {0} is both created and consumed by the transaction")]
    NoteCreatedAndConsumed(NoteId),
}

// TRANSACTION HEADER ERROR
// ================================================================================================

/// Error returned when constructing an invalid transaction header.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TransactionHeaderError {
    #[error("input note with nullifier {0} appears twice in the transaction header")]
    DuplicateInputNote(Nullifier),
    #[error("output note {0} appears twice in the transaction header")]
    DuplicateOutputNote(NoteId),
    #[error("note with id {0} is both created and consumed by the transaction header")]
    NoteCreatedAndConsumed(NoteId),
}

impl From<AccountUpdateDetailsValidationError> for ProvenTransactionError {
    fn from(error: AccountUpdateDetailsValidationError) -> Self {
        match error {
            AccountUpdateDetailsValidationError::PrivateAccountWithDetails(account_id) => {
                Self::PrivateAccountWithDetails(account_id)
            },
            AccountUpdateDetailsValidationError::PublicStateAccountMissingDetails(account_id) => {
                Self::PublicStateAccountMissingDetails(account_id)
            },
            AccountUpdateDetailsValidationError::AccountIdMismatch {
                account_id,
                patch_account_id,
            } => Self::AccountIdMismatch {
                tx_account_id: account_id,
                details_account_id: patch_account_id,
            },
        }
    }
}

impl From<AccountUpdateDetailsValidationError> for BatchAccountUpdateError {
    fn from(error: AccountUpdateDetailsValidationError) -> Self {
        match error {
            AccountUpdateDetailsValidationError::PrivateAccountWithDetails(account_id) => {
                Self::PrivateAccountWithDetails(account_id)
            },
            AccountUpdateDetailsValidationError::PublicStateAccountMissingDetails(account_id) => {
                Self::PublicStateAccountMissingDetails(account_id)
            },
            AccountUpdateDetailsValidationError::AccountIdMismatch {
                account_id,
                patch_account_id,
            } => Self::AccountIdMismatch { account_id, patch_account_id },
        }
    }
}

impl From<AccountUpdateDetailsValidationError> for BlockAccountUpdateError {
    fn from(error: AccountUpdateDetailsValidationError) -> Self {
        match error {
            AccountUpdateDetailsValidationError::PrivateAccountWithDetails(account_id) => {
                Self::PrivateAccountWithDetails(account_id)
            },
            AccountUpdateDetailsValidationError::PublicStateAccountMissingDetails(account_id) => {
                Self::PublicStateAccountMissingDetails(account_id)
            },
            AccountUpdateDetailsValidationError::AccountIdMismatch {
                account_id,
                patch_account_id,
            } => Self::AccountIdMismatch { account_id, patch_account_id },
        }
    }
}

impl From<NewPublicAccountValidationError> for ProvenTransactionError {
    fn from(error: NewPublicAccountValidationError) -> Self {
        match error {
            NewPublicAccountValidationError::NotACreationPatch { id, source } => {
                Self::NewPublicStateAccountRequiresCreationPatch { id, source }
            },
            NewPublicAccountValidationError::FinalCommitmentMismatch {
                final_state_commitment,
                account_commitment,
            } => Self::AccountFinalCommitmentMismatch {
                tx_final_commitment: final_state_commitment,
                details_commitment: account_commitment,
            },
        }
    }
}

impl From<NewPublicAccountValidationError> for BatchAccountUpdateError {
    fn from(error: NewPublicAccountValidationError) -> Self {
        match error {
            NewPublicAccountValidationError::NotACreationPatch { id, source } => {
                Self::NewPublicStateAccountRequiresCreationPatch { id, source }
            },
            NewPublicAccountValidationError::FinalCommitmentMismatch {
                final_state_commitment,
                account_commitment,
            } => Self::AccountFinalCommitmentMismatch {
                final_state_commitment,
                account_commitment,
            },
        }
    }
}

impl From<NewPublicAccountValidationError> for BlockAccountUpdateError {
    fn from(error: NewPublicAccountValidationError) -> Self {
        match error {
            NewPublicAccountValidationError::NotACreationPatch { id, source } => {
                Self::NewPublicStateAccountRequiresCreationPatch { id, source }
            },
            NewPublicAccountValidationError::FinalCommitmentMismatch {
                final_state_commitment,
                account_commitment,
            } => Self::AccountFinalCommitmentMismatch {
                final_state_commitment,
                account_commitment,
            },
        }
    }
}

// PROPOSED BATCH ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum ProposedBatchError {
    /// Transaction logs exceed the aggregate content word limit.
    #[error("invalid transaction logs")]
    TransactionLogs(#[from] TransactionLogError),
    #[error("failed to merge the code patches of the transactions")]
    CodePatchMerge(#[source] CodePatchError),
    #[error("failed to verify transaction {transaction_id} in transaction batch")]
    TransactionVerificationFailed {
        transaction_id: TransactionId,
        source: TransactionVerifierError,
    },

    #[error(
        "transaction batch has {0} input notes but at most {MAX_INPUT_NOTES_PER_BATCH} are allowed"
    )]
    TooManyInputNotes(usize),

    #[error(
        "transaction batch has {0} output notes but at most {MAX_OUTPUT_NOTES_PER_BATCH} are allowed"
    )]
    TooManyOutputNotes(usize),

    #[error(
        "transaction batch has {0} account updates but at most {MAX_ACCOUNTS_PER_BATCH} are allowed"
    )]
    TooManyAccountUpdates(usize),

    #[error(
        "transaction batch has {0} transactions but at most {max} are allowed",
        max = ProposedBatch::MAX_TRANSACTIONS
    )]
    TooManyTransactions(usize),

    #[error(
        "transaction {transaction_id} expires at block number {transaction_expiration_num} which is not greater than the number of the batch's reference block {reference_block_num}"
    )]
    ExpiredTransaction {
        transaction_id: TransactionId,
        transaction_expiration_num: BlockNumber,
        reference_block_num: BlockNumber,
    },

    #[error("transaction batch must contain at least one transaction")]
    EmptyTransactionBatch,

    #[error("transaction {transaction_id} appears twice in the proposed batch input")]
    DuplicateTransaction { transaction_id: TransactionId },

    #[error(
        "transaction {second_transaction_id} consumes the note with nullifier {note_nullifier} that is also consumed by another transaction {first_transaction_id} in the batch"
    )]
    DuplicateInputNote {
        note_nullifier: Nullifier,
        first_transaction_id: TransactionId,
        second_transaction_id: TransactionId,
    },

    #[error(
        "transaction {second_transaction_id} creates the note with id {note_id} that is also created by another transaction {first_transaction_id} in the batch"
    )]
    DuplicateOutputNote {
        note_id: NoteId,
        first_transaction_id: TransactionId,
        second_transaction_id: TransactionId,
    },

    #[error(
        "transaction {consumed_by} that consumes the note with ID {note_id} must be ordered before transaction {created_by} that creates the note"
    )]
    NoteConsumedBeforeCreated {
        note_id: NoteId,
        consumed_by: TransactionId,
        created_by: TransactionId,
    },

    #[error("failed to merge transaction patch into account {account_id}")]
    AccountUpdateError {
        account_id: AccountId,
        source: BatchAccountUpdateError,
    },

    #[error(
        "unable to prove unauthenticated note inclusion because block {block_number} in which note with id {note_id} was created is not in partial blockchain"
    )]
    UnauthenticatedInputNoteBlockNotInPartialBlockchain {
        block_number: BlockNumber,
        note_id: NoteId,
    },

    #[error(
        "unable to prove unauthenticated note inclusion of note {note_id} in block {block_num}"
    )]
    UnauthenticatedNoteAuthenticationFailed {
        note_id: NoteId,
        block_num: BlockNumber,
        source: MerkleError,
    },

    #[error("partial blockchain has length {actual} which does not match block number {expected}")]
    InconsistentChainLength {
        expected: BlockNumber,
        actual: BlockNumber,
    },

    #[error(
        "partial blockchain has root {actual} which does not match block header's root {expected}"
    )]
    InconsistentChainRoot { expected: Word, actual: Word },

    #[error(
        "block {block_num} referenced by transaction {transaction_id} is not in the partial blockchain"
    )]
    MissingTransactionReferenceBlock {
        transaction_id: TransactionId,
        block_num: BlockNumber,
    },

    #[error(
        "transaction {transaction_id} references block {block_num} with commitment {actual_block_commitment}, but the block in the chain with the same number has commitment {expected_block_commitment}"
    )]
    TransactionReferenceBlockCommitmentMismatch {
        transaction_id: TransactionId,
        block_num: BlockNumber,
        expected_block_commitment: Word,
        actual_block_commitment: Word,
    },
}

// PROVEN BATCH ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum ProvenBatchError {
    #[error("invalid transaction logs")]
    TransactionLogs(#[from] TransactionLogError),
    #[error("transaction batch must contain at least one transaction")]
    EmptyTransactionBatch,
    #[error("transaction {0} appears twice in the proven batch")]
    DuplicateTransaction(TransactionId),
    #[error(
        "transaction batch has {0} input notes but at most {MAX_INPUT_NOTES_PER_BATCH} are allowed"
    )]
    TooManyInputNotes(usize),
    #[error("input note with nullifier {0} appears twice in the proven batch")]
    DuplicateInputNote(Nullifier),
    #[error(
        "transaction batch has {0} output notes but at most {MAX_OUTPUT_NOTES_PER_BATCH} are allowed"
    )]
    TooManyOutputNotes(usize),
    #[error(
        "transaction batch has at least {0} account updates but at most {MAX_ACCOUNTS_PER_BATCH} are allowed"
    )]
    TooManyAccountUpdates(usize),
    #[error("output note {0} appears twice in the proven batch")]
    DuplicateOutputNote(NoteId),
    #[error("note with id {0} is both created and consumed by the proven batch")]
    NoteCreatedAndConsumed(NoteId),
    #[error("account {0} is updated more than once in the proven batch")]
    DuplicateAccountUpdate(AccountId),
    #[error("account update for {0} is missing from the proven batch")]
    MissingAccountUpdate(AccountId),
    #[error("account update for {0} has no corresponding transaction in the proven batch")]
    UnexpectedAccountUpdate(AccountId),
    #[error(
        "transaction {transaction_id} for account {account_id} starts from state {actual_initial_state_commitment}, but the previous transaction ends at state {expected_initial_state_commitment}"
    )]
    TransactionAccountStateMismatch {
        account_id: AccountId,
        transaction_id: TransactionId,
        expected_initial_state_commitment: Word,
        actual_initial_state_commitment: Word,
    },
    #[error(
        "account update for {account_id} starts from state {actual}, but its first transaction starts from state {expected}"
    )]
    AccountUpdateInitialStateMismatch {
        account_id: AccountId,
        expected: Word,
        actual: Word,
    },
    #[error(
        "account update for {account_id} ends at state {actual}, but its last transaction ends at state {expected}"
    )]
    AccountUpdateFinalStateMismatch {
        account_id: AccountId,
        expected: Word,
        actual: Word,
    },
    #[error(
        "batch expiration block number {batch_expiration_block_num} is not greater than the reference block number {reference_block_num}"
    )]
    InvalidBatchExpirationBlockNum {
        batch_expiration_block_num: BlockNumber,
        reference_block_num: BlockNumber,
    },
    #[error("batch kernel execution failed")]
    BatchKernelExecutionFailed(#[source] ExecutionError),
    #[error("batch kernel proving failed")]
    BatchKernelProvingFailed(#[source] Box<dyn core::error::Error + Send + Sync>),
    #[error("precompile proving failed")]
    PrecompileProvingFailed(#[source] Box<dyn core::error::Error + Send + Sync>),
    #[error("batch proof contains precompiles")]
    BatchProofContainsPrecompiles,
    #[error("batch kernel produced an invalid output stack")]
    BatchKernelOutputInvalid(#[source] BatchOutputError),
    #[error(
        "batch kernel outputs do not match the outputs expected for the proposed batch (expected {expected:?}, actual {actual:?})"
    )]
    BatchKernelOutputMismatch {
        expected: Box<BatchOutputs>,
        actual: Box<BatchOutputs>,
    },
}

// BATCH OUTPUT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BatchOutputError {
    #[error("batch kernel output stack is invalid: {0}")]
    OutputStackInvalid(String),
    #[error("batch expiration block number {0} does not fit into a u32")]
    ExpirationBlockNumberTooLarge(Felt),
}

// BLOCK OUTPUT ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BlockOutputError {
    #[error(
        "block kernel output stack has a non-zero element at index {index}, but everything past the nullifier commitment must be zero padding"
    )]
    PaddingNotZero { index: usize },
}

// PROPOSED BLOCK ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum ProposedBlockError {
    #[error("invalid transaction logs")]
    TransactionLogs(#[from] TransactionLogError),
    #[error("block must contain at least one transaction batch")]
    EmptyBlock,

    #[error("block must contain at most {MAX_BATCHES_PER_BLOCK} transaction batches")]
    TooManyBatches,

    #[error(
        "batch {batch_id} expired at block {batch_expiration_block_num} but the current block number is {current_block_num}"
    )]
    ExpiredBatch {
        batch_id: BatchId,
        batch_expiration_block_num: BlockNumber,
        current_block_num: BlockNumber,
    },

    #[error("batch {batch_id} appears twice in the block inputs")]
    DuplicateBatch { batch_id: BatchId },

    #[error("transaction {0} appears in more than one batch")]
    DuplicateTransaction(TransactionId),

    #[error(
        "batch {second_batch_id} consumes the note with nullifier {note_nullifier} that is also consumed by another batch {first_batch_id} in the block"
    )]
    DuplicateInputNote {
        note_nullifier: Nullifier,
        first_batch_id: BatchId,
        second_batch_id: BatchId,
    },

    #[error(
        "batch {second_batch_id} creates the note with ID {note_id} that is also created by another batch {first_batch_id} in the block"
    )]
    DuplicateOutputNote {
        note_id: NoteId,
        first_batch_id: BatchId,
        second_batch_id: BatchId,
    },

    #[error(
        "batch {consumed_by} that consumes the note with ID {note_id} must be ordered before batch {created_by} that creates the note"
    )]
    NoteConsumedBeforeCreated {
        note_id: NoteId,
        consumed_by: BatchId,
        created_by: BatchId,
    },

    #[error(
        "timestamp {provided_timestamp} does not increase monotonically compared to timestamp {previous_timestamp} from the previous block header"
    )]
    TimestampDoesNotIncreaseMonotonically {
        provided_timestamp: u32,
        previous_timestamp: u32,
    },

    #[error(
        "account {account_id} is updated from the same initial state commitment {initial_state_commitment} by multiple conflicting batches with IDs {first_batch_id} and {second_batch_id}"
    )]
    ConflictingBatchesUpdateSameAccount {
        account_id: AccountId,
        initial_state_commitment: Word,
        first_batch_id: BatchId,
        second_batch_id: BatchId,
    },

    #[error(
        "partial blockchain has length {chain_length} which does not match the block number {prev_block_num} of the previous block referenced by the to-be-built block"
    )]
    ChainLengthNotEqualToPreviousBlockNumber {
        chain_length: BlockNumber,
        prev_block_num: BlockNumber,
    },

    #[error(
        "partial blockchain has commitment {chain_commitment} which does not match the chain commitment {prev_block_chain_commitment} of the previous block {prev_block_num}"
    )]
    ChainRootNotEqualToPreviousBlockChainCommitment {
        chain_commitment: Word,
        prev_block_chain_commitment: Word,
        prev_block_num: BlockNumber,
    },

    #[error(
        "partial blockchain is missing block {reference_block_num} referenced by batch {batch_id} in the block"
    )]
    BatchReferenceBlockMissingFromChain {
        reference_block_num: BlockNumber,
        batch_id: BatchId,
    },

    #[error(
        "batch {batch_id} reference block commitment {actual_block_commitment} does not match the commitment {expected_block_commitment} of block {reference_block_num}"
    )]
    BatchReferenceBlockCommitmentMismatch {
        reference_block_num: BlockNumber,
        batch_id: BatchId,
        actual_block_commitment: Word,
        expected_block_commitment: Word,
    },

    #[error(
        "failed to prove unauthenticated note inclusion because block {block_number} in which note with id {note_id} was created is not in partial blockchain"
    )]
    UnauthenticatedInputNoteBlockNotInPartialBlockchain {
        block_number: BlockNumber,
        note_id: NoteId,
    },

    #[error(
        "failed to prove unauthenticated note inclusion of note {note_id} in block {block_num}"
    )]
    UnauthenticatedNoteAuthenticationFailed {
        note_id: NoteId,
        block_num: BlockNumber,
        source: MerkleError,
    },

    #[error(
        "unauthenticated note with nullifier {nullifier} was not created in the same block and no inclusion proof to authenticate it was provided"
    )]
    UnauthenticatedNoteConsumed { nullifier: Nullifier },

    #[error("block inputs do not contain a proof of inclusion for account {0}")]
    MissingAccountWitness(AccountId),

    #[error(
        "account {account_id} with state {state_commitment} cannot transition to any of the remaining states {}",
        remaining_state_commitments.iter().map(Word::to_hex).collect::<Vec<_>>().join(", ")
    )]
    InconsistentAccountStateTransition {
        account_id: AccountId,
        state_commitment: Word,
        remaining_state_commitments: Vec<Word>,
    },

    #[error("no proof for nullifier {0} was provided")]
    NullifierProofMissing(Nullifier),

    #[error("witness for nullifier {0} does not correspond to an input note of the block")]
    UnexpectedNullifierWitness(Nullifier),

    #[error("note with nullifier {0} is already spent")]
    NullifierSpent(Nullifier),

    #[error("failed to merge transaction patch into account {account_id}")]
    AccountUpdateError {
        account_id: AccountId,
        source: Box<AccountPatchError>,
    },

    #[error("failed to track account witness")]
    AccountWitnessTracking { source: AccountTreeError },

    #[error(
        "account tree root of the previous block header is {prev_block_account_root} but the root of the partial tree computed from account witnesses is {stale_account_root}, indicating that the witnesses are stale"
    )]
    StaleAccountTreeRoot {
        prev_block_account_root: Word,
        stale_account_root: Word,
    },

    #[error("account ID prefix already exists in the tree")]
    AccountIdPrefixDuplicate { source: AccountTreeError },

    #[error(
        "nullifier tree root of the previous block header is {prev_block_nullifier_root} but the root of the partial tree computed from nullifier witnesses is {stale_nullifier_root}, indicating that the witnesses are stale"
    )]
    StaleNullifierTreeRoot {
        prev_block_nullifier_root: Word,
        stale_nullifier_root: Word,
    },

    #[error("nullifier witness has a different root than the current nullifier tree root")]
    NullifierWitnessRootMismatch(NullifierTreeError),

    #[error("failed to merge the code patches of the batches")]
    CodePatchMerge(#[source] CodePatchError),

    #[error(
        "code tree root of the previous block header is {prev_block_code_tree_root} but the root of the partial tree computed from code witnesses is {stale_code_tree_root}, indicating that the witnesses are stale"
    )]
    StaleCodeTreeRoot {
        prev_block_code_tree_root: CodeTreeRoot,
        stale_code_tree_root: CodeTreeRoot,
    },

    #[error("failed to insert the created procedures into the code tree")]
    CodeTreeUpdate(#[source] CodeTreeError),
}

// PROTOCOL CONFIG ERROR
// ================================================================================================

/// Error returned when constructing an invalid protocol configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolConfigError {
    #[error("fee asset composition {0:?} is not supported, it must be fungible")]
    FeeAssetMustBeFungible(AssetComposition),
    #[error("minimum proof security must be at least one bit")]
    MinimumSecurityBitsMustBeNonZero,
    #[error("next protocol config cannot become effective at the genesis block")]
    NextConfigEffectiveAtGenesis,
    #[error(
        "kernel config contains {count} procedures but must contain at most {max}",
        max = KernelConfig::MAX_NUM_KERNEL_PROCEDURES,
    )]
    TooManyKernelProcedures { count: usize },
}

// VALIDATOR CONFIG ERROR
// ================================================================================================

/// Error returned when constructing an invalid [`ValidatorConfig`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ValidatorConfigError {
    #[error("validator set must contain at least one key")]
    EmptySet,
    #[error(
        "validator set contains {count} keys but must contain at most {max}",
        max = ValidatorConfig::MAX_VALIDATORS,
    )]
    TooManyKeys { count: usize },
    #[error("validator set contains duplicate public keys")]
    DuplicateKey,
    #[error("quorum is {quorum} but must be between 1 and the validator count of {count}")]
    QuorumOutOfRange { quorum: u16, count: usize },
}

// NULLIFIER TREE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum NullifierTreeError {
    #[error(
        "entries passed to nullifier tree contain multiple block numbers for the same nullifier"
    )]
    DuplicateNullifierBlockNumbers(#[source] MerkleError),

    #[error("attempt to mark nullifier {0} as spent but it is already spent")]
    NullifierAlreadySpent(Nullifier),

    #[error("maximum number of nullifier tree leaves exceeded")]
    MaxLeafEntriesExceeded(#[source] MerkleError),

    #[error("nullifier {nullifier} is not tracked by the partial nullifier tree")]
    UntrackedNullifier {
        nullifier: Nullifier,
        source: MerkleError,
    },

    #[error("new tree root after nullifier witness insertion does not match previous tree root")]
    TreeRootConflict(#[source] MerkleError),

    #[error("failed to compute nullifier tree mutations")]
    ComputeMutations(#[source] MerkleError),

    #[error("invalid nullifier block number")]
    InvalidNullifierBlockNumber(Word),
}

// CODE TREE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum CodeTreeError {
    #[error("entries passed to code tree contain duplicate procedure roots")]
    DuplicateProcedureRoots(#[source] MerkleError),

    #[error("code tree contains invalid value {value} for procedure root {procedure_root}")]
    InvalidLeafValue {
        procedure_root: ProcedureRoot,
        value: Word,
    },

    #[error("maximum number of code tree leaf entries exceeded")]
    MaxLeafEntriesExceeded(#[source] MerkleError),

    #[error("procedure root {procedure_root} is not tracked by the partial code tree")]
    UntrackedProcedure {
        procedure_root: ProcedureRoot,
        source: MerkleError,
    },

    #[error("code witness root does not match the partial code tree root")]
    TreeRootConflict(#[source] MerkleError),

    #[error("failed to compute code tree mutations")]
    ComputeMutations(#[source] MerkleError),
}

// CODE PATCH ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum CodePatchError {
    #[error("code patch has {count} created procedures, which exceeds the maximum of {max}")]
    TooManyCreatedProcedures { count: usize, max: usize },

    #[error("code patch has {count} dependencies, which exceeds the maximum of {max}")]
    TooManyDependencies { count: usize, max: usize },

    #[error("created procedure {0} of code patch is duplicated")]
    DuplicateCreatedProcedure(ProcedureRoot),

    #[error("dependency {0} of code patch is duplicated")]
    DuplicateDependency(ProcedureRoot),

    #[error("dependency {0} of code patch is also a created procedure")]
    DependencyIsCreatedProcedure(ProcedureRoot),

    #[error("contained dependency {0} of code patch is not a node of its MAST forest")]
    ContainedDependencyNotInForest(ProcedureRoot),

    #[error("node {0} of the code patch MAST forest is not reachable from a created procedure")]
    UnreachableMastNode(Word),

    #[error("code patch of size {size} bytes exceeds maximum patch size of {max_size} bytes")]
    SizeLimitExceeded { size: usize, max_size: u32 },

    #[error("advice map of the code patch MAST forest is not empty")]
    AdviceMapNotEmpty,

    #[error("failed to merge the MAST forests of the code patches")]
    MastForestMerge(#[source] MastForestError),
}

// CODE REGISTRY ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum CodeRegistryError {
    #[error("failed to merge the MAST forest of the code patch into the code registry")]
    MastForestMerge(#[source] MastForestError),
}

// AUTH SCHEME ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum AuthSchemeError {
    #[error("auth scheme identifier `{0}` is not valid")]
    InvalidAuthSchemeIdentifier(String),
}

// BOUND SIGNATURE ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum BoundSignatureError {
    #[error("failed to recover the ECDSA public key from the signature and message {message}")]
    EcdsaPublicKeyRecoveryFailed {
        message: Word,
        #[source]
        source: ecdsa_k256_keccak::PublicKeyError,
    },
    #[error(
        "signer's public key commitment {actual} does not match the expected public key commitment {expected}"
    )]
    PublicKeyCommitmentMismatch {
        expected: PublicKeyCommitment,
        actual: PublicKeyCommitment,
    },
}

// TRANSACTION WITNESS ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionWitnessError {
    #[error(
        "execution witness claim does not match the transaction kernel claim of the transaction"
    )]
    ExecutionClaimMismatch,
}

// TRANSACTION VERIFIER ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum TransactionVerifierError {
    #[error("transaction VM proof uses {actual:?}, but the protocol requires {expected:?}")]
    UnsupportedVmProofHash {
        actual: HashFunction,
        expected: HashFunction,
    },
    #[error("failed to verify transaction")]
    TransactionVerificationFailed(#[source] VerificationError),
    #[error("transaction proof contains settled precompile work")]
    TransactionProofContainsPrecompiles,
    #[error("transaction proof security level is {actual} but must be at least {expected_minimum}")]
    InsufficientProofSecurityLevel { actual: u32, expected_minimum: u32 },
}
