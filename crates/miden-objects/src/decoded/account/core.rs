pub use proto::account::{DecodedAccountId as AccountId, DecodedAccountIdV1 as AccountIdV1};

use crate::decoded::VerificationError;
use crate::{Verify, proto};

#[cfg(test)]
mod tests;

impl Verify for AccountId {
    type Verified = miden_protocol::account::AccountId;
    type Error = miden_protocol::errors::AccountIdError;

    fn verify(self) -> Result<Self::Verified, Self::Error> {
        match self.version {
            proto::account::account_id::DecodedVersion::V1(id) => {
                Ok(Self::Verified::V1(id.verify()?))
            },
        }
    }
}

impl Verify for AccountIdV1 {
    type Verified = miden_protocol::account::AccountIdV1;
    type Error = miden_protocol::errors::AccountIdError;

    fn verify(self) -> Result<Self::Verified, Self::Error> {
        Self::Verified::try_from_elements(self.suffix, self.prefix)
    }
}

pub use proto::account::DecodedAccountCode as AccountCode;

impl Verify for AccountCode {
    type Verified = miden_protocol::account::AccountCode;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        let roots = self
            .procedure_roots
            .map(miden_protocol::account::AccountProcedureRoot::from_raw);
        Ok(Self::Verified::from_parts(alloc::sync::Arc::new(self.mast.verify()?), roots)?)
    }
}

pub use proto::account::DecodedAccountCodeUpgrade as AccountCodeUpgrade;

impl Verify for AccountCodeUpgrade {
    type Verified = miden_protocol::account::AccountCodeUpgrade;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        use miden_protocol::account::AccountProcedureRoot;

        Ok(Self::Verified::new(
            self.removed_procedures
                .map(AccountProcedureRoot::from_raw)
                .into_iter()
                .collect(),
            self.added_procedures.map(AccountProcedureRoot::from_raw).into_iter().collect(),
            self.new_auth_procedure.into_inner().map(AccountProcedureRoot::from_raw),
        )?)
    }
}

pub use proto::account::DecodedAccountStorageUpgrade as AccountStorageUpgrade;

impl Verify for AccountStorageUpgrade {
    type Verified = miden_protocol::account::AccountStorageUpgrade;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        // Check the slot count before verifying the slots, so an oversized message is rejected
        // without first building a tree for each of its map slots.
        let num_slots = self.created_slots.as_slice().len();
        if num_slots > miden_protocol::account::AccountStorage::MAX_NUM_STORAGE_SLOTS {
            return Err(miden_protocol::errors::AccountStorageUpgradeError::TooManyCreatedSlots(
                num_slots,
            )
            .into());
        }
        Ok(Self::Verified::new(self.created_slots.verify()?)?)
    }
}

pub use proto::account::DecodedAccountUpgrade as AccountUpgrade;

impl Verify for AccountUpgrade {
    type Verified = miden_protocol::account::AccountUpgrade;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        Ok(Self::Verified::new(self.code.verify()?, self.storage.verify()?))
    }
}

pub use proto::account::DecodedAccountWitness as AccountWitness;

impl Verify for AccountWitness {
    type Verified = miden_protocol::block::account_tree::AccountWitness;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        Ok(Self::Verified::new(
            self.witness_id.verify()?,
            self.commitment,
            self.path.verify()?,
        )?)
    }
}

pub use proto::account::DecodedAccountHeader as AccountHeader;

impl Verify for AccountHeader {
    type Verified = miden_protocol::account::AccountHeader;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        match self.version {
            proto::account::AccountVersion::V1 => {},
            proto::account::AccountVersion::Unspecified => {
                return Err(AccountHeaderError::UnspecifiedVersion.into());
            },
        }
        Ok(Self::Verified::new(
            self.account_id.verify()?,
            self.nonce.try_into().map_err(AccountHeaderError::Nonce)?,
            self.vault_root,
            self.storage_commitment,
            self.code_commitment,
        ))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccountHeaderError {
    #[error("account header version is unspecified")]
    UnspecifiedVersion,
    #[error("invalid account nonce: {0}")]
    Nonce(#[source] <miden_protocol::Felt as TryFrom<u64>>::Error),
}

pub use proto::account::DecodedAccount as Account;

impl Verify for Account {
    type Verified = miden_protocol::account::Account;
    type Error = VerificationError;
    fn verify(self) -> Result<Self::Verified, Self::Error> {
        self.version.ensure_specified()?;
        Ok(Self::Verified::new(
            self.account_id.verify()?,
            self.vault.verify()?,
            self.storage.verify()?,
            self.code.verify()?,
            self.nonce,
            self.seed.into_inner(),
        )?)
    }
}

impl proto::account::AccountVersion {
    pub(super) fn ensure_specified(self) -> Result<(), AccountVersionError> {
        match self {
            Self::V1 => Ok(()),
            Self::Unspecified => Err(AccountVersionError::Unspecified),
        }
    }
}

/// The message format version of an [`Account`] or [`PartialAccount`](super::PartialAccount),
/// distinct from the domain's `AccountIdVersion`.
#[derive(Debug, thiserror::Error)]
pub enum AccountVersionError {
    #[error("account version is unspecified")]
    Unspecified,
}
