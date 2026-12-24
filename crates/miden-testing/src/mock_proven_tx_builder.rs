use alloc::vec::Vec;

use anyhow::Context;
use miden_protocol::Word;
use miden_protocol::account::{AccountId, AccountUpdateDetails};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::crypto::merkle::SparseMerklePath;
use miden_protocol::note::{Note, NoteInclusionProof, Nullifier};
use miden_protocol::transaction::{
    InputNote,
    InputNoteCommitment,
    OutputNote,
    ProvenTransaction,
    TransactionCodePatch,
    TransactionLogs,
    TxAccountUpdate,
};
use miden_protocol::vm::ExecutionProof;

/// A builder for mock [`ProvenTransaction`]s that carry a dummy proof.
///
/// It builds transactions without executing or proving them, for tests and benchmarks that need
/// batches of transactions with a given shape.
pub struct MockProvenTxBuilder {
    account_id: AccountId,
    initial_account_commitment: Word,
    final_account_commitment: Word,
    reference_block: Option<(BlockNumber, Word)>,
    expiration_block_num: BlockNumber,
    output_notes: Option<Vec<OutputNote>>,
    input_notes: Option<Vec<InputNote>>,
    nullifiers: Option<Vec<Nullifier>>,
    code_patch: TransactionCodePatch,
    proof: ExecutionProof,
}

impl MockProvenTxBuilder {
    /// Creates a new builder for a transaction executed against the given account with its initial
    /// and final state commitment.
    pub fn with_account(
        account_id: AccountId,
        initial_account_commitment: Word,
        final_account_commitment: Word,
    ) -> Self {
        Self {
            account_id,
            initial_account_commitment,
            final_account_commitment,
            reference_block: None,
            expiration_block_num: BlockNumber::from(u32::MAX),
            output_notes: None,
            input_notes: None,
            nullifiers: None,
            code_patch: TransactionCodePatch::default(),
            proof: miden_protocol::testing::dummy_execution_proof(),
        }
    }

    /// Adds unauthenticated notes to the transaction.
    #[must_use]
    pub fn authenticated_notes(mut self, notes: Vec<Note>) -> Self {
        let mock_proof = NoteInclusionProof::new(
            BlockNumber::from(0),
            0,
            SparseMerklePath::from_sized_iter(vec![]).unwrap(),
        )
        .unwrap();
        self.input_notes = Some(
            notes
                .into_iter()
                .map(|note| InputNote::authenticated(note, mock_proof.clone()))
                .collect(),
        );

        self
    }

    /// Adds unauthenticated notes to the transaction.
    #[must_use]
    pub fn unauthenticated_notes(mut self, notes: Vec<Note>) -> Self {
        self.input_notes = Some(notes.into_iter().map(InputNote::unauthenticated).collect());

        self
    }

    /// Sets the transaction's expiration block number.
    #[must_use]
    pub fn expiration_block_num(mut self, expiration_block_num: BlockNumber) -> Self {
        self.expiration_block_num = expiration_block_num;

        self
    }

    /// Adds notes to the transaction's output notes.
    #[must_use]
    pub fn output_notes(mut self, notes: Vec<OutputNote>) -> Self {
        self.output_notes = Some(notes);

        self
    }

    /// Sets the transaction's block reference.
    #[must_use]
    pub fn reference_block(mut self, ref_block: &BlockHeader) -> Self {
        self.reference_block = Some((ref_block.block_num(), ref_block.commitment()));

        self
    }

    /// Sets the transaction's code patch.
    #[must_use]
    pub fn code_patch(mut self, code_patch: TransactionCodePatch) -> Self {
        self.code_patch = code_patch;

        self
    }

    /// Builds the [`ProvenTransaction`] and returns potential errors.
    pub fn build(self) -> anyhow::Result<ProvenTransaction> {
        let mut input_note_commitments: Vec<InputNoteCommitment> = self
            .input_notes
            .unwrap_or_default()
            .into_iter()
            .map(InputNoteCommitment::from)
            .collect();

        // Add nullifiers as input note commitments
        input_note_commitments
            .extend(self.nullifiers.unwrap_or_default().into_iter().map(InputNoteCommitment::from));

        let account_update = TxAccountUpdate::new(
            self.account_id,
            self.initial_account_commitment,
            self.final_account_commitment,
            Word::empty(),
            AccountUpdateDetails::Private,
        )
        .context("failed to build account update")?;

        let (ref_block_num, ref_block_commitment) =
            self.reference_block.unwrap_or((BlockNumber::GENESIS, Word::empty()));

        ProvenTransaction::new(
            account_update,
            input_note_commitments,
            self.output_notes.unwrap_or_default(),
            ref_block_num,
            ref_block_commitment,
            self.expiration_block_num,
            self.proof,
            TransactionLogs::default(),
            self.code_patch,
        )
        .context("failed to build proven transaction")
    }
}
