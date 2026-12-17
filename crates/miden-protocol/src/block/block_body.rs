use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use miden_core::Word;

use crate::batch::{BatchId, BatchesCommitment};
use crate::block::{
    BlockAccountUpdate,
    BlockCodePatch,
    BlockNoteIndex,
    BlockNoteTree,
    OutputNoteBatch,
    ProposedBlock,
};
use crate::errors::BlockBodyError;
use crate::note::Nullifier;
use crate::transaction::{
    OrderedTransactionHeaders,
    OutputNote,
    TransactionHeader,
    TransactionLogsCollection,
};
use crate::{
    MAX_ACCOUNTS_PER_BLOCK,
    MAX_BATCHES_PER_BLOCK,
    MAX_INPUT_NOTES_PER_BLOCK,
    MAX_OUTPUT_NOTES_PER_BATCH,
};

// BLOCK BODY
// ================================================================================================

/// Body of a block in the chain which contains data pertaining to all relevant state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBody {
    /// Account updates for the block.
    updated_accounts: Vec<BlockAccountUpdate>,

    /// Note batches created by the transactions in this block.
    output_note_batches: Vec<OutputNoteBatch>,

    /// Nullifiers created by the transactions in this block through the consumption of notes.
    created_nullifiers: Vec<Nullifier>,

    /// The transaction headers of each batch, in the order in which the batches appeared in the
    /// proposed block.
    transactions: Vec<OrderedTransactionHeaders>,

    /// The complete logs of each transaction, in the order of the transactions across batches.
    transaction_logs: TransactionLogsCollection,

    /// The merged code patch of the batches in this block.
    code_patch: BlockCodePatch,
}

impl BlockBody {
    // CONSTRUCTOR
    // --------------------------------------------------------------------------------------------

    /// Creates a new [`BlockBody`] and validates its local structural constraints.
    ///
    /// This constructor does not verify that the created nullifiers and output notes correspond to
    /// the ordered transaction headers. It also does not authenticate input notes, verify note
    /// inclusion proofs, or verify that the account updates represent the transactions' state
    /// transitions. It also does not verify that the code patch is the merge of the transaction
    /// patches, because the transaction headers contain only the patch commitments. Those checks
    /// must be performed while constructing the proposed block or by a block verifier.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - a size, index, or uniqueness constraint is violated.
    /// - the update of a new public account does not reconstruct to its final state commitment.
    pub fn new(
        updated_accounts: Vec<BlockAccountUpdate>,
        output_note_batches: Vec<OutputNoteBatch>,
        created_nullifiers: Vec<Nullifier>,
        transactions: Vec<OrderedTransactionHeaders>,
        transaction_logs: TransactionLogsCollection,
        code_patch: BlockCodePatch,
    ) -> Result<Self, BlockBodyError> {
        if transactions.len() > MAX_BATCHES_PER_BLOCK {
            return Err(BlockBodyError::TooManyTransactionBatches(transactions.len()));
        }
        if let Some(batch_index) = transactions.iter().position(|batch| batch.as_slice().is_empty())
        {
            return Err(BlockBodyError::EmptyTransactionBatch { batch_index });
        }
        if output_note_batches.len() > MAX_BATCHES_PER_BLOCK {
            return Err(BlockBodyError::TooManyOutputNoteBatches(output_note_batches.len()));
        }
        if updated_accounts.len() > MAX_ACCOUNTS_PER_BLOCK {
            return Err(BlockBodyError::TooManyAccountUpdates(updated_accounts.len()));
        }
        if created_nullifiers.len() > MAX_INPUT_NOTES_PER_BLOCK {
            return Err(BlockBodyError::TooManyNullifiers(created_nullifiers.len()));
        }

        let new_account_ids: BTreeSet<_> = transactions
            .iter()
            .flat_map(OrderedTransactionHeaders::created_account_ids)
            .collect();

        let mut account_ids = BTreeSet::new();
        for update in &updated_accounts {
            if !account_ids.insert(update.account_id()) {
                return Err(BlockBodyError::DuplicateAccountUpdate(update.account_id()));
            }
            if new_account_ids.contains(&update.account_id()) {
                update.validate_new_account_patch().map_err(|source| {
                    BlockBodyError::InvalidNewAccountUpdate {
                        account_id: update.account_id(),
                        source,
                    }
                })?;
            }
        }

        let mut output_note_ids = BTreeSet::new();
        for (batch_index, batch) in output_note_batches.iter().enumerate() {
            if batch.len() > MAX_OUTPUT_NOTES_PER_BATCH {
                return Err(BlockBodyError::TooManyOutputNotes {
                    batch_index,
                    note_count: batch.len(),
                });
            }
            let mut note_indices = BTreeSet::new();
            for (note_index, note) in batch {
                if BlockNoteIndex::new(batch_index, *note_index).is_none() {
                    return Err(BlockBodyError::InvalidOutputNoteIndex {
                        batch_index,
                        note_index: *note_index,
                    });
                }
                if !note_indices.insert(*note_index) {
                    return Err(BlockBodyError::DuplicateOutputNoteIndex {
                        batch_index,
                        note_index: *note_index,
                    });
                }
                if !output_note_ids.insert(note.id()) {
                    return Err(BlockBodyError::DuplicateOutputNote(note.id()));
                }
            }
        }

        let mut nullifiers = BTreeSet::new();
        for nullifier in &created_nullifiers {
            if !nullifiers.insert(*nullifier) {
                return Err(BlockBodyError::DuplicateNullifier(*nullifier));
            }
        }

        let mut transaction_ids = BTreeSet::new();
        for transaction in transactions.iter().flat_map(OrderedTransactionHeaders::as_slice) {
            if !transaction_ids.insert(transaction.id()) {
                return Err(BlockBodyError::DuplicateTransaction(transaction.id()));
            }
        }

        transaction_logs.validate_against_headers(
            transactions.iter().flat_map(OrderedTransactionHeaders::as_slice),
        )?;

        Ok(Self::new_unchecked(
            updated_accounts,
            output_note_batches,
            created_nullifiers,
            transactions,
            transaction_logs,
            code_patch,
        ))
    }

    /// Creates a new [`BlockBody`] without performing any validation.
    ///
    /// # Warning
    ///
    /// Callers must ensure that the block body satisfies all invariants checked by
    /// [`BlockBody::new`].
    pub fn new_unchecked(
        updated_accounts: Vec<BlockAccountUpdate>,
        output_note_batches: Vec<OutputNoteBatch>,
        created_nullifiers: Vec<Nullifier>,
        transactions: Vec<OrderedTransactionHeaders>,
        transaction_logs: TransactionLogsCollection,
        code_patch: BlockCodePatch,
    ) -> Self {
        Self {
            updated_accounts,
            output_note_batches,
            created_nullifiers,
            transactions,
            transaction_logs,
            code_patch,
        }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the slice of [`BlockAccountUpdate`]s for all accounts updated in the block.
    pub fn updated_accounts(&self) -> &[BlockAccountUpdate] {
        &self.updated_accounts
    }

    /// Returns the slice of [`OutputNoteBatch`]es for all output notes created in the block.
    pub fn output_note_batches(&self) -> &[OutputNoteBatch] {
        &self.output_note_batches
    }

    /// Returns a reference to the slice of nullifiers for all notes consumed in the block.
    pub fn created_nullifiers(&self) -> &[Nullifier] {
        &self.created_nullifiers
    }

    /// Returns the [`OrderedTransactionHeaders`] of each batch included in this block, in the
    /// order in which the batches appear in the block.
    pub fn transactions(&self) -> &[OrderedTransactionHeaders] {
        &self.transactions
    }

    /// Returns the complete logs of each transaction, including empty collections, in the order
    /// of the transactions across batches.
    pub fn transaction_logs(&self) -> &TransactionLogsCollection {
        &self.transaction_logs
    }

    /// Returns the merged code patch of the batches in this block.
    pub fn code_patch(&self) -> &BlockCodePatch {
        &self.code_patch
    }

    /// Returns an iterator over the transaction headers of all batches in this block, in block
    /// order.
    fn transaction_headers(&self) -> impl Iterator<Item = &TransactionHeader> {
        self.transactions.iter().flat_map(OrderedTransactionHeaders::as_slice)
    }

    /// Computes the commitment of all transactions included in this block.
    ///
    /// This is a sequential hash over the tx ID and account ID of all transactions in block order.
    pub fn compute_transactions_commitment(&self) -> Word {
        OrderedTransactionHeaders::compute_commitment(
            self.transaction_headers().map(|tx| (tx.id(), tx.account_id())),
        )
    }

    /// Returns an iterator over the [`BatchId`]s of the batches in this block, in block order.
    pub fn batch_ids(&self) -> impl Iterator<Item = BatchId> + '_ {
        self.transactions.iter().map(|batch| {
            BatchId::from_ids(batch.as_slice().iter().map(|tx| (tx.id(), tx.account_id())))
        })
    }

    /// Computes the [`BatchesCommitment`] of this block, i.e. the commitment to its batch IDs.
    pub fn compute_batches_commitment(&self) -> BatchesCommitment {
        BatchesCommitment::new(self.batch_ids())
    }

    /// Returns an iterator over all [`OutputNote`]s created in this block.
    ///
    /// Each note is accompanied by a corresponding index specifying where the note is located
    /// in the block's [`BlockNoteTree`].
    pub fn output_notes(&self) -> impl Iterator<Item = (BlockNoteIndex, &OutputNote)> {
        self.output_note_batches.iter().enumerate().flat_map(|(batch_idx, notes)| {
            notes.iter().map(move |(note_idx_in_batch, note)| {
                (
                    // SAFETY: The block body contains at most the max allowed number of
                    // batches and each batch is guaranteed to contain
                    // at most the max allowed number of output notes.
                    BlockNoteIndex::new(batch_idx, *note_idx_in_batch)
                        .expect("max batches in block and max notes in batches should be enforced"),
                    note,
                )
            })
        })
    }

    /// Computes the [`BlockNoteTree`] containing all [`OutputNote`]s created in this block.
    pub fn compute_block_note_tree(&self) -> BlockNoteTree {
        let entries = self.output_notes().map(|(note_index, note)| (note_index, note.into()));

        // SAFETY: We only construct block bodies that:
        // - do not contain duplicates
        // - contain at most the max allowed number of batches and each batch is guaranteed to
        //   contain at most the max allowed number of output notes.
        BlockNoteTree::with_entries(entries)
                .expect("the output notes of the block should not contain duplicates and contain at most the allowed maximum")
    }

    // DESTRUCTURING
    // --------------------------------------------------------------------------------------------

    /// Consumes the block body and returns its parts.
    pub fn into_parts(
        self,
    ) -> (
        Vec<BlockAccountUpdate>,
        Vec<OutputNoteBatch>,
        Vec<Nullifier>,
        Vec<OrderedTransactionHeaders>,
        TransactionLogsCollection,
        BlockCodePatch,
    ) {
        (
            self.updated_accounts,
            self.output_note_batches,
            self.created_nullifiers,
            self.transactions,
            self.transaction_logs,
            self.code_patch,
        )
    }
}

impl Default for BlockBody {
    fn default() -> Self {
        BlockBody::new_unchecked(
            vec![],
            vec![],
            vec![],
            vec![],
            TransactionLogsCollection::default(),
            BlockCodePatch::default(),
        )
    }
}

impl From<ProposedBlock> for BlockBody {
    fn from(block: ProposedBlock) -> Self {
        // Split the proposed block into its constituent parts.
        let (
            batches,
            account_updated_witnesses,
            output_note_batches,
            created_nullifiers,
            transaction_logs,
            code_patch,
            ..,
        ) = block.into_parts();

        // Transform the account update witnesses into block account updates.
        let updated_accounts = account_updated_witnesses
            .into_iter()
            .map(|(account_id, update_witness)| {
                let (
                    _initial_state_commitment,
                    final_state_commitment,
                    // Note that compute_account_root took out this value so it should not be used.
                    _initial_state_proof,
                    details,
                ) = update_witness.into_parts();
                // The proposed block's account update witnesses were validated while the block
                // was assembled.
                BlockAccountUpdate::new_unchecked(account_id, final_state_commitment, details)
            })
            .collect();
        let created_nullifiers = created_nullifiers.keys().copied().collect::<Vec<_>>();
        // Keep the verified transactions of each batch.
        let transactions = batches.into_transactions();
        Self {
            updated_accounts,
            output_note_batches,
            created_nullifiers,
            transactions,
            transaction_logs,
            code_patch,
        }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::BlockBody;
    use crate::account::{Account, AccountId, AccountPatch, AccountType, AccountUpdateDetails};
    use crate::batch::{BatchId, BatchesCommitment};
    use crate::block::{BlockAccountUpdate, BlockCodePatch};
    use crate::errors::{BlockAccountUpdateError, BlockBodyError, TransactionHeaderError};
    use crate::note::{Note, NoteHeader};
    use crate::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
    use crate::testing::add_component::AddComponent;
    use crate::testing::noop_auth_component::NoopAuthComponent;
    use crate::transaction::{
        InputNoteCommitment,
        InputNotes,
        OrderedTransactionHeaders,
        OutputNote,
        RawOutputNote,
        TransactionCodePatch,
        TransactionHeader,
        TransactionLogsCollection,
    };
    use crate::{MAX_BATCHES_PER_BLOCK, Word};

    fn account_id() -> AccountId {
        AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap()
    }

    fn transaction_header(
        initial_state_commitment: Word,
        final_state_commitment: Word,
        input_notes: InputNotes<InputNoteCommitment>,
        output_notes: Vec<NoteHeader>,
    ) -> Result<TransactionHeader, TransactionHeaderError> {
        TransactionHeader::new(
            account_id(),
            initial_state_commitment,
            final_state_commitment,
            input_notes,
            output_notes,
            Default::default(),
            TransactionCodePatch::default().commitment(),
        )
    }

    fn into_output_note(note: Note) -> OutputNote {
        RawOutputNote::Full(note).into_output_note().unwrap()
    }

    fn public_account() -> anyhow::Result<Account> {
        Ok(Account::builder([9; 32])
            .account_type(AccountType::Public)
            .with_component(NoopAuthComponent)
            .with_component(AddComponent)
            .build_existing()?)
    }

    /// Returns the body parts of a block with a single transaction against `account`, whose update
    /// reconstructs `account` but claims `final_state_commitment`.
    fn public_account_body_parts(
        account: &Account,
        initial_state_commitment: Word,
        final_state_commitment: Word,
    ) -> anyhow::Result<(Vec<BlockAccountUpdate>, Vec<OrderedTransactionHeaders>)> {
        let update = BlockAccountUpdate::new(
            account.id(),
            final_state_commitment,
            AccountUpdateDetails::Public(AccountPatch::try_from(account.clone())?),
        )?;
        let transactions =
            vec![OrderedTransactionHeaders::new_unchecked(vec![TransactionHeader::new(
                account.id(),
                initial_state_commitment,
                final_state_commitment,
                InputNotes::default(),
                vec![],
                Word::empty(),
                TransactionCodePatch::default().commitment(),
            )?])];

        Ok((vec![update], transactions))
    }

    /// Groups mock transaction headers with the given seeds into batches.
    fn batches(seeds_by_batch: &[&[u32]]) -> Vec<OrderedTransactionHeaders> {
        seeds_by_batch
            .iter()
            .map(|seeds| {
                OrderedTransactionHeaders::new_unchecked(
                    seeds.iter().copied().map(TransactionHeader::mock).collect(),
                )
            })
            .collect()
    }

    #[rstest]
    #[case::new_account_matching_commitment(true, true)]
    #[case::existing_account_matching_commitment(false, true)]
    #[case::existing_account_mismatching_commitment(false, false)]
    fn accepts_public_account_update(
        #[case] is_new_account: bool,
        #[case] is_final_commitment_matching: bool,
    ) -> anyhow::Result<()> {
        let initial_state_commitment = if is_new_account {
            Word::empty()
        } else {
            Word::from([1_u32, 2, 3, 4])
        };
        let account = public_account()?;
        let final_state_commitment = if is_final_commitment_matching {
            account.to_commitment()
        } else {
            Word::from([5_u32, 6, 7, 8])
        };
        let (updated_accounts, transactions) =
            public_account_body_parts(&account, initial_state_commitment, final_state_commitment)?;

        {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                updated_accounts,
                vec![],
                vec![],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        }?;

        Ok(())
    }

    #[test]
    fn rejects_new_public_account_final_commitment_mismatch() -> anyhow::Result<()> {
        let account = public_account()?;
        let final_state_commitment = Word::from([5_u32, 6, 7, 8]);
        let (updated_accounts, transactions) =
            public_account_body_parts(&account, Word::empty(), final_state_commitment)?;
        let account_commitment = account.to_commitment();

        let result = {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                updated_accounts,
                vec![],
                vec![],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        };

        assert_matches!(
            result,
            Err(BlockBodyError::InvalidNewAccountUpdate {
                account_id,
                source: BlockAccountUpdateError::AccountFinalCommitmentMismatch {
                    final_state_commitment: actual_final_state_commitment,
                    account_commitment: actual_account_commitment,
                },
            }) if account_id == account.id()
                && actual_final_state_commitment == final_state_commitment
                && actual_account_commitment == account_commitment
        );

        Ok(())
    }

    #[rstest]
    #[case::missing_from_body(true)]
    #[case::unexpected_in_body(false)]
    fn accepts_created_nullifiers_mismatch(#[case] transaction_has_input: bool) {
        let note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let input =
            InputNoteCommitment::from_parts_unchecked(note.nullifier(), Some(*note.header()));
        let input_notes = if transaction_has_input {
            InputNotes::new(vec![input]).unwrap()
        } else {
            InputNotes::default()
        };
        let created_nullifiers = if transaction_has_input {
            vec![]
        } else {
            vec![note.nullifier()]
        };
        let transactions = vec![OrderedTransactionHeaders::new_unchecked(vec![
            transaction_header(
                Word::from([1_u32, 2, 3, 4]),
                Word::from([5_u32, 6, 7, 8]),
                input_notes,
                vec![],
            )
            .unwrap(),
        ])];

        {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                vec![],
                created_nullifiers,
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        }
        .unwrap();
    }

    #[rstest]
    #[case::missing_from_body(true)]
    #[case::unexpected_in_body(false)]
    fn accepts_output_notes_mismatch(#[case] transaction_has_output: bool) {
        let note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let output_notes = if transaction_has_output {
            vec![]
        } else {
            vec![vec![(0, into_output_note(note.clone()))]]
        };
        let transaction_output_notes = if transaction_has_output {
            vec![*note.header()]
        } else {
            vec![]
        };
        let transactions = vec![OrderedTransactionHeaders::new_unchecked(vec![
            transaction_header(
                Word::from([1_u32, 2, 3, 4]),
                Word::from([5_u32, 6, 7, 8]),
                InputNotes::default(),
                transaction_output_notes,
            )
            .unwrap(),
        ])];

        {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                output_notes,
                vec![],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        }
        .unwrap();
    }

    #[test]
    fn accepts_matching_transaction_notes() {
        let input_note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let output_note = Note::mock_noop(Word::from([5_u32, 6, 7, 8]));
        let input = InputNoteCommitment::from_parts_unchecked(
            input_note.nullifier(),
            Some(*input_note.header()),
        );
        let transactions = vec![OrderedTransactionHeaders::new_unchecked(vec![
            transaction_header(
                Word::from([1_u32, 2, 3, 4]),
                Word::from([5_u32, 6, 7, 8]),
                InputNotes::new(vec![input]).unwrap(),
                vec![*output_note.header()],
            )
            .unwrap(),
        ])];

        {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                vec![vec![(0, into_output_note(output_note))]],
                vec![input_note.nullifier()],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        }
        .unwrap();
    }

    #[test]
    fn rejects_duplicate_supplied_nullifier() {
        let note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let nullifier = note.nullifier();
        let transactions = vec![];

        let result = {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                vec![],
                vec![nullifier, nullifier],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        };

        assert_matches!(
            result,
            Err(BlockBodyError::DuplicateNullifier(nullifier)) if nullifier == note.nullifier()
        );
    }

    #[test]
    fn rejects_duplicate_supplied_output_note() {
        let note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let output_note = into_output_note(note.clone());
        let transactions = vec![];

        let result = {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                vec![vec![(0, output_note.clone()), (1, output_note)]],
                vec![],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        };

        assert_matches!(
            result,
            Err(BlockBodyError::DuplicateOutputNote(note_id)) if note_id == note.id()
        );
    }

    #[test]
    fn accepts_note_consumed_before_created_in_transaction_headers() {
        let note = Note::mock_noop(Word::from([1_u32, 2, 3, 4]));
        let input =
            InputNoteCommitment::from_parts_unchecked(note.nullifier(), Some(*note.header()));
        let transactions = vec![OrderedTransactionHeaders::new_unchecked(vec![
            transaction_header(
                Word::from([1_u32, 2, 3, 4]),
                Word::from([5_u32, 6, 7, 8]),
                InputNotes::new(vec![input]).unwrap(),
                vec![],
            )
            .unwrap(),
            transaction_header(
                Word::from([5_u32, 6, 7, 8]),
                Word::from([9_u32, 10, 11, 12]),
                InputNotes::default(),
                vec![*note.header()],
            )
            .unwrap(),
        ])];

        {
            let (embedded_headers, embedded_logs) =
                TransactionLogsCollection::mock_for_block(transactions);
            BlockBody::new(
                vec![],
                vec![vec![(0, into_output_note(note.clone()))]],
                vec![note.nullifier()],
                embedded_headers,
                embedded_logs,
                BlockCodePatch::default(),
            )
        }
        .unwrap();
    }

    #[test]
    fn rejects_empty_transaction_batch() {
        let mut transactions = batches(&[&[1]]);
        transactions.push(OrderedTransactionHeaders::new_unchecked(vec![]));

        let result = BlockBody::new(
            vec![],
            vec![],
            vec![],
            transactions,
            Default::default(),
            BlockCodePatch::default(),
        );

        assert_matches!(result, Err(BlockBodyError::EmptyTransactionBatch { batch_index: 1 }));
    }

    #[test]
    fn rejects_too_many_transaction_batches() {
        let transactions =
            vec![OrderedTransactionHeaders::new_unchecked(vec![]); MAX_BATCHES_PER_BLOCK + 1];

        let result = BlockBody::new(
            vec![],
            vec![],
            vec![],
            transactions,
            Default::default(),
            BlockCodePatch::default(),
        );

        assert_matches!(
            result,
            Err(BlockBodyError::TooManyTransactionBatches(count))
                if count == MAX_BATCHES_PER_BLOCK + 1
        );
    }

    #[test]
    fn rejects_duplicate_transaction_across_batches() {
        let transactions = batches(&[&[1], &[1]]);

        let result = BlockBody::new(
            vec![],
            vec![],
            vec![],
            transactions,
            Default::default(),
            BlockCodePatch::default(),
        );

        assert_matches!(
            result,
            Err(BlockBodyError::DuplicateTransaction(transaction_id))
                if transaction_id == TransactionHeader::mock(1).id()
        );
    }

    fn body_with_batches(transactions: Vec<OrderedTransactionHeaders>) -> BlockBody {
        let (transactions, logs) = TransactionLogsCollection::mock_for_block(transactions);
        BlockBody::new(vec![], vec![], vec![], transactions, logs, BlockCodePatch::default())
            .unwrap()
    }

    /// Regrouping the same transactions into different batches keeps the transaction commitment
    /// but changes the batches commitment.
    #[test]
    fn batch_grouping_determines_batches_commitment() {
        let body_a = body_with_batches(batches(&[&[1, 3], &[5]]));
        let body_b = body_with_batches(batches(&[&[1], &[3, 5]]));

        assert_eq!(
            body_a.compute_transactions_commitment(),
            body_b.compute_transactions_commitment()
        );
        assert_ne!(body_a.compute_batches_commitment(), body_b.compute_batches_commitment());

        let expected_batch_ids = body_a
            .transactions()
            .iter()
            .map(|batch| {
                BatchId::from_ids(batch.as_slice().iter().map(|tx| (tx.id(), tx.account_id())))
            })
            .collect::<Vec<_>>();
        assert_eq!(body_a.batch_ids().collect::<Vec<_>>(), expected_batch_ids);
        assert_eq!(body_a.compute_batches_commitment(), BatchesCommitment::new(expected_batch_ids));
    }
}
