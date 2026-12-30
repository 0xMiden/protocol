use alloc::boxed::Box;
use core::error::Error;

#[cfg(test)]
mod tests;

/// A verification failure from a composite object, preserving its concrete domain source.
///
/// Nested verifiers propagate this wrapper unchanged instead of introducing an error enum at
/// every layer. Walk the [`Error::source`] chain to distinguish domain failures or the invariant
/// errors defined alongside individual verifiers. Generated collection wrappers attach field
/// and index context when verified; other checks provide their own context.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct VerificationError(#[source] Box<dyn Error + Send + Sync>);

impl VerificationError {
    pub fn new(source: impl Error + Send + Sync + 'static) -> Self {
        let source: Box<dyn Error + Send + Sync> = Box::new(source);
        match source.downcast::<Self>() {
            Ok(error) => *error,
            Err(source) => Self(source),
        }
    }
}

macro_rules! impl_verification_error_from {
    ($($ty:ty),* $(,)?) => {$(
        impl From<$ty> for VerificationError {
            fn from(error: $ty) -> Self {
                Self::new(error)
            }
        }
    )*};
}

impl_verification_error_from!(
    core::num::TryFromIntError,
    miden_protobuf::ConversionError,
    miden_protocol::assembly::mast::MastForestError,
    miden_protocol::block::SignedBlockError,
    miden_protocol::crypto::merkle::MerkleError,
    miden_protocol::crypto::merkle::mmr::MmrError,
    miden_protocol::crypto::merkle::smt::SmtLeafError,
    miden_protocol::crypto::merkle::smt::SmtProofError,
    miden_protocol::errors::AccountCodeUpgradeError,
    miden_protocol::errors::AccountDeltaError,
    miden_protocol::errors::AccountError,
    miden_protocol::errors::AccountIdError,
    miden_protocol::errors::AccountPatchError,
    miden_protocol::errors::AccountStorageUpgradeError,
    miden_protocol::errors::AccountTreeError,
    miden_protocol::errors::AssetError,
    miden_protocol::errors::AssetVaultError,
    miden_protocol::errors::BatchAccountUpdateError,
    miden_protocol::errors::BlockAccountUpdateError,
    miden_protocol::errors::BlockBodyError,
    miden_protocol::errors::BoundSignatureError,
    miden_protocol::errors::CodePatchError,
    miden_protocol::errors::CodeTreeError,
    miden_protocol::errors::NoteError,
    miden_protocol::errors::OutputNoteError,
    miden_protocol::errors::PartialAssetVaultError,
    miden_protocol::errors::PartialBlockchainError,
    miden_protocol::errors::ProposedBatchError,
    miden_protocol::errors::ProtocolConfigError,
    miden_protocol::errors::ProvenBatchError,
    miden_protocol::errors::ProvenTransactionError,
    miden_protocol::errors::StorageMapError,
    miden_protocol::errors::StorageSlotNameError,
    miden_protocol::errors::TransactionHeaderError,
    miden_protocol::errors::TransactionInputError,
    miden_protocol::errors::TransactionOutputError,
    miden_protocol::errors::TransactionSummaryError,
    miden_protocol::errors::TransactionWitnessError,
    miden_protocol::errors::ValidatorConfigError,
    miden_protocol::utils::serde::DeserializationError,
    miden_protocol::transaction::TransactionLogError,
    super::account::AccountDeltaError,
    super::account::AccountHeaderError,
    super::account::AccountPatchError,
    super::account::AccountVersionError,
    super::account::PartialStorageError,
    super::account::StorageMapEntryError,
    super::account::StorageMapPatchError,
    super::account::VaultPatchError,
    super::asset::AssetIdError,
    super::asset::AssetVaultEntryError,
    super::blockchain::BlockHeaderError,
    super::blockchain::PartialBlockchainError,
    super::note::NoteMetadataError,
    super::note_file::CommittedNoteError,
    super::primitives::AdviceError,
    super::primitives::PartialMmrError,
    super::primitives::PartialSmtError,
    super::transaction::InputNoteError,
    super::transaction::ProposedBatchError,
    super::transaction::ProvenBatchError,
    super::transaction::TransactionArgsError,
    super::transaction::TransactionHeaderBuildError,
);
