use alloc::vec::Vec;
use core::fmt::{Debug, Display};

use miden_crypto_derive::WordWrapper;

use super::{ExecutedTransaction, Felt, ProvenTransaction, Word};
use crate::WORD_SIZE;
use crate::crypto::SequentialCommit;
use crate::transaction::TransactionCodePatchCommitment;

// TRANSACTION COMMITMENTS
// ================================================================================================

/// The six commitments that make up the preimage of the corresponding [`TransactionId`].
#[derive(Clone, Copy)]
pub struct TransactionCommitments {
    init_account_commitment: Word,
    final_account_commitment: Word,
    input_notes_commitment: Word,
    output_notes_commitment: Word,
    logs_commitment: Word,
    code_patch_commitment: TransactionCodePatchCommitment,
}

impl TransactionCommitments {
    /// The number of field elements returned by [`SequentialCommit::to_elements`].
    pub const NUM_ELEMENTS: usize = 6 * WORD_SIZE;

    /// Returns a new [`TransactionCommitments`] from the six commitment words.
    pub fn new(
        init_account_commitment: Word,
        final_account_commitment: Word,
        input_notes_commitment: Word,
        output_notes_commitment: Word,
        logs_commitment: Word,
        code_patch_commitment: TransactionCodePatchCommitment,
    ) -> Self {
        Self {
            init_account_commitment,
            final_account_commitment,
            input_notes_commitment,
            output_notes_commitment,
            logs_commitment,
            code_patch_commitment,
        }
    }

    /// Returns the initial account commitment.
    pub fn init_account_commitment(&self) -> Word {
        self.init_account_commitment
    }

    /// Returns the final account commitment.
    pub fn final_account_commitment(&self) -> Word {
        self.final_account_commitment
    }

    /// Returns the input notes commitment.
    pub fn input_notes_commitment(&self) -> Word {
        self.input_notes_commitment
    }

    /// Returns the output notes commitment.
    pub fn output_notes_commitment(&self) -> Word {
        self.output_notes_commitment
    }

    /// Returns the transaction logs commitment.
    pub fn logs_commitment(&self) -> Word {
        self.logs_commitment
    }

    /// Returns the code patch commitment.
    pub fn code_patch_commitment(&self) -> TransactionCodePatchCommitment {
        self.code_patch_commitment
    }
}

impl SequentialCommit for TransactionCommitments {
    type Commitment = Word;

    /// Returns the transaction commitments as field elements, laid out as:
    ///
    /// `[INIT_ACCOUNT_COMMITMENT, FINAL_ACCOUNT_COMMITMENT, INPUT_NOTES_COMMITMENT,
    /// OUTPUT_NOTES_COMMITMENT, LOGS_COMMITMENT, CODE_PATCH_COMMITMENT]`
    fn to_elements(&self) -> Vec<Felt> {
        [
            self.init_account_commitment.as_elements(),
            self.final_account_commitment.as_elements(),
            self.input_notes_commitment.as_elements(),
            self.output_notes_commitment.as_elements(),
            self.logs_commitment.as_elements(),
            self.code_patch_commitment.as_elements(),
        ]
        .concat()
    }
}

impl From<&ProvenTransaction> for TransactionCommitments {
    fn from(tx: &ProvenTransaction) -> Self {
        Self {
            init_account_commitment: tx.account_update().initial_state_commitment(),
            final_account_commitment: tx.account_update().final_state_commitment(),
            input_notes_commitment: tx.input_notes().commitment(),
            output_notes_commitment: tx.output_notes().commitment(),
            logs_commitment: tx.logs().commitment(),
            code_patch_commitment: tx.code_patch().commitment(),
        }
    }
}

impl From<&ExecutedTransaction> for TransactionCommitments {
    fn from(tx: &ExecutedTransaction) -> Self {
        Self {
            init_account_commitment: tx.initial_account().initial_commitment(),
            final_account_commitment: tx.final_account().to_commitment(),
            input_notes_commitment: tx.input_notes().commitment(),
            output_notes_commitment: tx.output_notes().commitment(),
            logs_commitment: tx.logs_commitment(),
            code_patch_commitment: tx.code_patch().commitment(),
        }
    }
}

// TRANSACTION ID
// ================================================================================================

/// A unique identifier of a transaction.
///
/// Transaction ID is computed as:
///
/// hash(
///     INIT_ACCOUNT_COMMITMENT,
///     FINAL_ACCOUNT_COMMITMENT,
///     INPUT_NOTES_COMMITMENT,
///     OUTPUT_NOTES_COMMITMENT,
///     LOGS_COMMITMENT,
///     CODE_PATCH_COMMITMENT,
/// )
///
/// This achieves the following properties:
/// - Transactions are identical if and only if they have the same ID.
/// - Computing transaction ID can be done solely from public transaction data.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, WordWrapper)]
pub struct TransactionId(Word);

impl TransactionId {
    /// Returns a new [TransactionId] from the given [`TransactionCommitments`].
    pub fn new(commitments: TransactionCommitments) -> Self {
        Self(commitments.to_commitment())
    }
}

impl Debug for TransactionId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Display for TransactionId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

// CONVERSIONS INTO TRANSACTION ID
// ================================================================================================

impl From<&ProvenTransaction> for TransactionId {
    fn from(tx: &ProvenTransaction) -> Self {
        Self::new(TransactionCommitments::from(tx))
    }
}
