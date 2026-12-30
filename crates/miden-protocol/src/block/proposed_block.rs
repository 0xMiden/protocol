use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, btree_map};
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::account::{AccountId, AccountUpdateDetails};
use crate::batch::note_tracker::{NoteTracker, TrackerOutput};
use crate::batch::{BatchAccountUpdate, BatchId, OrderedBatches, ProvenBatch};
use crate::block::account_tree::{AccountWitness, PartialAccountTree};
use crate::block::block_inputs::BlockInputs;
use crate::block::code_tree::{CodeTreeRoot, PartialCodeTree};
use crate::block::nullifier_tree::{NullifierWitness, PartialNullifierTree};
use crate::block::{
    AccountUpdateWitness,
    BlockBody,
    BlockCodePatch,
    BlockHeader,
    BlockNoteIndex,
    BlockNoteTree,
    BlockNumber,
    OutputNoteBatch,
    ValidatorConfig,
};
use crate::errors::ProposedBlockError;
use crate::note::{NoteId, Nullifier};
use crate::protocol_config::NextProtocolConfig;
use crate::transaction::{
    OutputNote,
    PartialBlockchain,
    TransactionHeader,
    TransactionLogsCollection,
};
use crate::{EMPTY_WORD, MAX_BATCHES_PER_BLOCK, Word};

// PROPOSED BLOCK
// =================================================================================================

/// A proposed block with many, but not all constraints of a
/// [`ProvenBlock`](crate::block::ProvenBlock) enforced.
///
/// See [`ProposedBlock::new_at`] for details on the checks.
#[derive(Debug, Clone)]
pub struct ProposedBlock {
    /// The transaction batches in this block.
    batches: OrderedBatches,
    /// The unix timestamp of the block in seconds.
    timestamp: u32,
    /// All account's [`AccountUpdateWitness`] that were updated in this block. See its docs for
    /// details.
    account_updated_witnesses: Vec<(AccountId, AccountUpdateWitness)>,
    /// Note batches created by the transactions in this block.
    ///
    /// These are the output notes after note erasure has been done, so they represent the actual
    /// output notes of the block.
    ///
    /// The length of this vector is guaranteed to be equal to the length of `batches` and the
    /// inner batch of output notes may be empty if a batch did not create any notes.
    output_note_batches: Vec<OutputNoteBatch>,
    /// The nullifiers created by this block.
    ///
    /// These are the nullifiers of all input notes after note erasure has been done, so these are
    /// the nullifiers of all _authenticated_ notes consumed in the block.
    created_nullifiers: BTreeMap<Nullifier, NullifierWitness>,
    /// The logs of each transaction, in the order of the transactions across `batches`.
    transaction_logs: TransactionLogsCollection,
    /// The merged code patch of the batches in this block.
    code_patch: BlockCodePatch,
    /// The code tree at the state of the previous block header with the witnesses of the created
    /// procedures of the code patch.
    partial_code_tree: PartialCodeTree,
    /// The [`PartialBlockchain`] at the state of the previous block header. It is used to:
    /// - authenticate unauthenticated notes whose note inclusion proof references a block.
    /// - authenticate all reference blocks of the batches in this block.
    partial_blockchain: PartialBlockchain,
    /// The previous block's header which this block builds on top of.
    ///
    /// As part of proving the block, this header will be added to the next partial blockchain.
    prev_block_header: BlockHeader,
    /// The validator public key set authorized to sign the *next* block, which is committed to in
    /// this block's header.
    ///
    /// Defaults to the previous block's `validator_config` (i.e. no rotation). Set a different set
    /// via [`ProposedBlock::with_next_validator_config`] to rotate the validator keys.
    next_validator_config: ValidatorConfig,
    /// The protocol upgrade this block schedules, which is committed to in this block's header.
    ///
    /// Defaults to the previous block's `next_protocol_config` (i.e. no change). Set a different
    /// value via [`ProposedBlock::with_next_protocol_config`] to schedule an upgrade.
    next_protocol_config: Option<NextProtocolConfig>,
}

impl ProposedBlock {
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates a new proposed block from the provided [`BlockInputs`], transaction batches and
    /// timestamp.
    ///
    /// This checks most of the constraints of a block and computes most of the data structure
    /// updates except for the more expensive tree updates (nullifier, account and chain
    /// commitment).
    ///
    /// # Errors
    ///
    /// Returns an error if any of the following conditions are met.
    ///
    /// ## Batches
    ///
    /// - The number of batches exceeds [`MAX_BATCHES_PER_BLOCK`].
    /// - There are duplicate batches, i.e. they have the same [`BatchId`].
    /// - A transaction appears in more than one batch.
    /// - The expiration block number of any batch is less than the block number of the currently
    ///   proposed block.
    ///
    /// ## Chain
    ///
    /// - The length of the [`PartialBlockchain`] in the block inputs is not equal to the previous
    ///   block header in the block inputs.
    /// - The [`PartialBlockchain`]'s chain commitment is not equal to the
    ///   [`BlockHeader::chain_commitment`] of the previous block header.
    /// - A batch's reference block commitment does not match the canonical block commitment at its
    ///   reference block number.
    ///
    /// ## Notes
    ///
    /// Note that, in the following, the set of authenticated notes includes unauthenticated notes
    /// that have been authenticated.
    ///
    /// - The union of all input notes across all batches contain duplicates.
    /// - The union of all output notes across all batches contain duplicates.
    /// - An unauthenticated note is consumed before it is created (as determined by the order in
    ///   which batches are given).
    /// - There is a note inclusion proof for an unauthenticated note whose referenced block is not
    ///   in the [`PartialBlockchain`].
    /// - The note inclusion proof for an unauthenticated is invalid.
    /// - There are any unauthenticated notes for which no note inclusion proof is provided.
    /// - A [`NullifierWitness`] is missing for an authenticated note.
    /// - A [`NullifierWitness`] is provided for a note that is neither consumed nor erased in the
    ///   block.
    /// - If the [`NullifierWitness`] for an authenticated note proves that the note was already
    ///   consumed.
    ///
    /// ## Accounts
    ///
    /// - An [`AccountWitness`] is missing for an account updated by a batch.
    /// - Any two batches update the same account from the same state. For example, if batch 1
    ///   updates some account from state A to B and batch 2 updates it from A to F, then those
    ///   batches conflict as they both start from the same initial state but produce a fork in the
    ///   account's state.
    /// - Account updates from different batches cannot be brought in a contiguous order. For
    ///   example, if a batch 1 updates an account from state A to C, and a batch 2 updates it from
    ///   D to F, then the state transition from C to D is missing. Note that this does not mean,
    ///   that batches must be provided in an order where account updates chain together in the
    ///   order of the batches, which would generally be an impossible requirement to fulfill.
    /// - A NOOP starts from a state the account never reaches in the block.
    /// - The witness for an account with only NOOPs does not match the previous account root.
    /// - Account updates cannot be merged, i.e. if [`AccountUpdateDetails::merge`] fails on the
    ///   updates from two batches.
    ///
    /// ## Code
    ///
    /// - The code patches of the batches cannot be merged (see [`BlockCodePatch::merge`]).
    ///
    /// ## Time
    ///
    /// - The given `timestamp` does not increase monotonically compared to the previous block
    ///   header' timestamp.
    pub fn new_at(
        block_inputs: BlockInputs,
        batches: Vec<ProvenBatch>,
        timestamp: u32,
    ) -> Result<Self, ProposedBlockError> {
        // Check for duplicate and max number of batches.
        // --------------------------------------------------------------------------------------------

        if batches.len() > MAX_BATCHES_PER_BLOCK {
            return Err(ProposedBlockError::TooManyBatches);
        }

        check_duplicate_batches(&batches)?;
        check_duplicate_transactions(&batches)?;

        // Check timestamp increases monotonically.
        // --------------------------------------------------------------------------------------------

        check_timestamp_increases_monotonically(timestamp, block_inputs.prev_block_header())?;

        // Check for batch expiration.
        // --------------------------------------------------------------------------------------------

        check_batch_expiration(&batches, block_inputs.prev_block_header())?;

        // Check for consistency between the partial blockchain and the referenced previous block.
        // --------------------------------------------------------------------------------------------

        check_reference_block_partial_blockchain_consistency(
            block_inputs.partial_blockchain(),
            block_inputs.prev_block_header(),
        )?;

        // Check that each batch's reference commitment matches the previous block header or an
        // authenticated historical header.
        // --------------------------------------------------------------------------------------------

        check_batch_reference_blocks(
            block_inputs.partial_blockchain(),
            block_inputs.prev_block_header(),
            &batches,
        )?;

        // Check for duplicates in the input and output notes and compute the input and output notes
        // of the block by erasing notes that are created and consumed within this block as well as
        // authenticating unauthenticated notes.
        // --------------------------------------------------------------------------------------------

        let mut tracker = NoteTracker::new(
            block_inputs.partial_blockchain(),
            block_inputs.prev_block_header(),
            block_inputs.unauthenticated_note_proofs(),
        );
        for batch in batches.iter() {
            tracker.push(batch)?;
        }
        let TrackerOutput {
            input_notes: block_input_notes,
            erased_notes: block_erased_notes,
            output_notes: block_output_notes,
        } = tracker.finalize()?;

        // All unauthenticated notes must be erased or authenticated by now.
        if let Some(nullifier) = block_input_notes
            .values()
            .find_map(|(_, note)| (!note.is_authenticated()).then_some(note.nullifier()))
        {
            return Err(ProposedBlockError::UnauthenticatedNoteConsumed { nullifier });
        }

        // Check for nullifiers proofs and unspent nullifiers.
        // --------------------------------------------------------------------------------------------

        let (
            prev_block_header,
            partial_blockchain,
            account_witnesses,
            mut nullifier_witnesses,
            _,
            partial_code_tree,
        ) = block_inputs.into_parts();

        // Remove nullifiers of erased notes, so we only add the nullifiers of actual input notes to
        // the proposed block.
        remove_erased_nullifiers(&mut nullifier_witnesses, block_erased_notes.into_iter());

        // Check against computed block_input_notes which also contain unauthenticated notes that
        // have been authenticated.
        let created_nullifiers = check_nullifiers(nullifier_witnesses, block_input_notes.keys())?;

        // Aggregate account updates across batches.
        // --------------------------------------------------------------------------------------------

        let aggregator = AccountUpdateAggregator::from_batches(&batches)?;
        let account_updated_witnesses = aggregator
            .into_update_witnesses(account_witnesses, prev_block_header.account_root())?;

        // Compute the block's output note batches from the individual batch output notes.
        // --------------------------------------------------------------------------------------------

        let output_note_batches = compute_block_output_notes(&batches, block_output_notes);

        // Collect the transaction logs of the batches.
        // --------------------------------------------------------------------------------------------

        let transaction_logs = TransactionLogsCollection::new(
            batches
                .iter()
                .flat_map(|batch| batch.transaction_logs().as_slice())
                .cloned()
                .collect(),
        )?;

        // Merge the code patches of the batches.
        // --------------------------------------------------------------------------------------------

        let code_patch = BlockCodePatch::merge(batches.iter().map(ProvenBatch::code_patch))
            .map_err(ProposedBlockError::CodePatchMerge)?;

        // Build proposed blocks from parts.
        // --------------------------------------------------------------------------------------------

        let next_validator_config = prev_block_header.validator_config().clone();
        let next_protocol_config = prev_block_header.next_protocol_config().cloned();

        Ok(Self {
            batches: OrderedBatches::new(batches),
            timestamp,
            account_updated_witnesses,
            output_note_batches,
            created_nullifiers,
            transaction_logs,
            code_patch,
            partial_code_tree,
            partial_blockchain,
            prev_block_header,
            next_validator_config,
            next_protocol_config,
        })
    }

    /// Creates a new proposed block from the provided [`BlockInputs`] and transaction batches.
    ///
    /// Equivalent to [`ProposedBlock::new_at`] except that the timestamp of the proposed block is
    /// set to the current system time, or to one second after the previous block header's
    /// timestamp if the system time is not later than it.
    ///
    /// See the [`ProposedBlock::new_at`] for details on errors and other constraints.
    #[cfg(feature = "std")]
    pub fn new(
        block_inputs: BlockInputs,
        batches: Vec<ProvenBatch>,
    ) -> Result<Self, ProposedBlockError> {
        let timestamp_now: u32 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("now should be after 1970")
            .as_secs()
            .try_into()
            .expect("timestamp should fit in a u32 before the year 2106");

        let previous_timestamp = block_inputs.prev_block_header().timestamp();
        let timestamp = select_block_timestamp(timestamp_now, previous_timestamp)?;

        Self::new_at(block_inputs, batches, timestamp)
    }

    // BUILDERS
    // --------------------------------------------------------------------------------------------

    /// Sets the validator key set that this block commits to as the signer of the *next* block,
    /// rotating away from the previous block's validator keys.
    ///
    /// The block this proposed block produces is still signed by the current validators (the keys
    /// committed to by the previous block); the provided set only takes effect for the following
    /// block.
    #[must_use]
    pub fn with_next_validator_config(mut self, next_validator_config: ValidatorConfig) -> Self {
        self.next_validator_config = next_validator_config;
        self
    }

    /// Sets the protocol upgrade that this block schedules.
    #[must_use]
    pub fn with_next_protocol_config(
        mut self,
        next_protocol_config: Option<NextProtocolConfig>,
    ) -> Self {
        self.next_protocol_config = next_protocol_config;
        self
    }

    // ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the block number of this proposed block.
    pub fn block_num(&self) -> BlockNumber {
        // The chain length is the length at the state of the previous block header, so we have to
        // add one.
        self.partial_blockchain().chain_length() + 1
    }

    /// Returns a reference to the previous block header that this block builds on top of.
    pub fn prev_block_header(&self) -> &BlockHeader {
        &self.prev_block_header
    }

    /// Returns the [`PartialBlockchain`] that this block contains.
    pub fn partial_blockchain(&self) -> &PartialBlockchain {
        &self.partial_blockchain
    }

    /// Returns a reference to the slice of transaction batches in this block.
    pub fn batches(&self) -> &OrderedBatches {
        &self.batches
    }

    /// Returns an iterator over all transactions in the block.
    pub fn transactions(&self) -> impl Iterator<Item = &TransactionHeader> {
        self.batches
            .as_slice()
            .iter()
            .flat_map(|batch| batch.transactions().as_slice().iter())
    }

    /// Returns the map of nullifiers to their proofs from the proposed block.
    pub fn created_nullifiers(&self) -> &BTreeMap<Nullifier, NullifierWitness> {
        &self.created_nullifiers
    }

    /// Returns a reference to the slice of accounts updated in this block.
    pub fn updated_accounts(&self) -> &[(AccountId, AccountUpdateWitness)] {
        &self.account_updated_witnesses
    }

    /// Returns a slice of the [`OutputNoteBatch`] of each batch in this block.
    pub fn output_note_batches(&self) -> &[OutputNoteBatch] {
        &self.output_note_batches
    }

    /// Returns the timestamp of this block.
    pub fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Returns the validator key set committed to by this block as the signer of the next block.
    pub fn next_validator_config(&self) -> &ValidatorConfig {
        &self.next_validator_config
    }

    /// Returns the protocol upgrade scheduled by this block, if any.
    pub fn next_protocol_config(&self) -> Option<&NextProtocolConfig> {
        self.next_protocol_config.as_ref()
    }

    /// Returns the logs of each transaction, including empty ones, in the order of
    /// [`Self::transactions`].
    pub fn transaction_logs(&self) -> &TransactionLogsCollection {
        &self.transaction_logs
    }

    /// Returns the merged code patch of the batches in this block.
    pub fn code_patch(&self) -> &BlockCodePatch {
        &self.code_patch
    }

    // COMMITMENT COMPUTATIONS
    // --------------------------------------------------------------------------------------------

    /// Computes the new account tree root after the given updates.
    pub fn compute_account_root(&self) -> Result<Word, ProposedBlockError> {
        // If no accounts were updated, the account tree root is unchanged.
        if self.account_updated_witnesses.is_empty() {
            return Ok(self.prev_block_header.account_root());
        }

        // First reconstruct the current account tree from the provided merkle paths.
        // If a witness points to a leaf where multiple account IDs share the same prefix, this will
        // return an error.
        let mut partial_account_tree = PartialAccountTree::with_witnesses(
            self.account_updated_witnesses
                .iter()
                .map(|(_, update_witness)| update_witness.to_witness()),
        )
        .map_err(|source| ProposedBlockError::AccountWitnessTracking { source })?;

        // Check the account tree root in the previous block header matches the reconstructed tree's
        // root.
        if self.prev_block_header.account_root() != partial_account_tree.root() {
            return Err(ProposedBlockError::StaleAccountTreeRoot {
                prev_block_account_root: self.prev_block_header.account_root(),
                stale_account_root: partial_account_tree.root(),
            });
        }

        // Second, update the account tree by inserting the new final account state commitments to
        // compute the new root of the account tree.
        // If an account ID's prefix already exists in the tree, this will return an error.
        // Note that we have inserted all witnesses that we want to update into the partial account
        // tree, so we should not run into the untracked key error.
        partial_account_tree
            .upsert_state_commitments(self.account_updated_witnesses.iter().map(
                |(account_id, update_witness)| {
                    (*account_id, update_witness.final_state_commitment())
                },
            ))
            .map_err(|source| ProposedBlockError::AccountIdPrefixDuplicate { source })?;

        Ok(partial_account_tree.root())
    }

    /// Computes the new nullifier root by inserting the nullifier witnesses into a partial
    /// nullifier tree and marking each nullifier as spent in the given block number.
    pub fn compute_nullifier_root(&self) -> Result<Word, ProposedBlockError> {
        // If no nullifiers were created, the nullifier tree root is unchanged.
        if self.created_nullifiers.is_empty() {
            return Ok(self.prev_block_header.nullifier_root());
        }

        // First, reconstruct the current nullifier tree with the merkle paths of the nullifiers we
        // want to update.
        // Due to the guarantees of ProposedBlock we can safely assume that each nullifier is mapped
        // to its corresponding nullifier witness, so we don't have to check again whether
        // they match.
        let mut partial_nullifier_tree =
            PartialNullifierTree::with_witnesses(self.created_nullifiers().values().cloned())
                .map_err(ProposedBlockError::NullifierWitnessRootMismatch)?;

        // Check the nullifier tree root in the previous block header matches the reconstructed
        // tree's root.
        if self.prev_block_header.nullifier_root() != partial_nullifier_tree.root() {
            return Err(ProposedBlockError::StaleNullifierTreeRoot {
                prev_block_nullifier_root: self.prev_block_header.nullifier_root(),
                stale_nullifier_root: partial_nullifier_tree.root(),
            });
        }

        // Second, mark each nullifier as spent in the tree. Note that checking whether each
        // nullifier is unspent is checked as part of constructing the proposed block.

        // SAFETY: As mentioned above, we can safely assume that each nullifier's witness was
        // added and every nullifier should be tracked by the partial tree and
        // therefore updatable.
        partial_nullifier_tree
            .mark_spent_all(self.created_nullifiers.keys().copied(), self.block_num())
            .expect("nullifiers' merkle path should have been added to the partial tree and the nullifiers should be unspent");

        Ok(partial_nullifier_tree.root())
    }

    /// Computes the new code tree root by inserting the created procedures of the code patch into
    /// the partial code tree.
    ///
    /// A created procedure that is already present stays unchanged, because a transaction can prove
    /// its absence against an older code tree root.
    pub fn compute_code_tree_root(&self) -> Result<CodeTreeRoot, ProposedBlockError> {
        let prev_block_code_tree_root = self.prev_block_header.code_tree_root();

        // If no procedures were created, the code tree root is unchanged.
        if self.code_patch.is_empty() {
            return Ok(prev_block_code_tree_root);
        }

        if prev_block_code_tree_root != self.partial_code_tree.root() {
            return Err(ProposedBlockError::StaleCodeTreeRoot {
                prev_block_code_tree_root,
                stale_code_tree_root: self.partial_code_tree.root(),
            });
        }

        let mut partial_code_tree = self.partial_code_tree.clone();
        for procedure_root in self.code_patch.created_procedures() {
            partial_code_tree
                .insert(procedure_root)
                .map_err(ProposedBlockError::CodeTreeUpdate)?;
        }

        Ok(partial_code_tree.root())
    }

    /// Compute the block note tree from the output note batches.
    pub fn compute_block_note_tree(&self) -> BlockNoteTree {
        let output_notes_iter =
            self.output_note_batches.iter().enumerate().flat_map(|(batch_idx, notes)| {
                notes.iter().map(move |(note_idx_in_batch, note)| {
                    (
                        // SAFETY: The proposed block contains at most the max allowed number of
                        // batches and each batch is guaranteed to contain at most
                        // the max allowed number of output notes.
                        BlockNoteIndex::new(batch_idx, *note_idx_in_batch).expect(
                            "max batches in block and max notes in batches should be enforced",
                        ),
                        note.into(),
                    )
                })
            });

        // SAFETY: We only construct proposed blocks that:
        // - do not contain duplicates
        // - contain at most the max allowed number of batches and each batch is guaranteed to
        //   contain at most the max allowed number of output notes.
        BlockNoteTree::with_entries(output_notes_iter)
            .expect("the output notes of the block should not contain duplicates and contain at most the allowed maximum")
    }

    /// Adds the commitment of the previous block header to the partial blockchain to compute the
    /// new chain commitment.
    pub fn compute_chain_commitment(&self) -> Word {
        let mut partial_blockchain = self.partial_blockchain.clone();
        // SAFETY: This does not panic as long as the block header we're adding is the next one in
        // the chain which is validated as part of constructing a `ProposedBlock`.
        partial_blockchain.add_block(&self.prev_block_header, true);
        partial_blockchain.peaks().hash_peaks()
    }

    // STATE MUTATORS
    // --------------------------------------------------------------------------------------------

    /// Builds a [`BlockHeader`] and [`BlockBody`] by computing the following from the state
    /// updates encapsulated by the provided [`ProposedBlock`]:
    /// - the account root;
    /// - the nullifier root;
    /// - the code tree root;
    /// - the note root;
    /// - the transaction commitment; and
    /// - the chain commitment.
    ///
    /// # Errors
    ///
    /// Returns an error if any of the following conditions are met.
    ///
    /// ## Account Tree
    ///
    /// - An account witness cannot be used to reconstruct the partial account tree (e.g. it points
    ///   to a leaf where multiple account IDs share the same prefix).
    /// - The account root in the previous block header does not match the root of the reconstructed
    ///   partial account tree (stale account tree root).
    /// - An account ID's prefix already exists in the tree when inserting the new state commitments
    ///   (duplicate account ID prefix).
    ///
    /// ## Nullifier Tree
    ///
    /// - The nullifier witnesses cannot be used to reconstruct the partial nullifier tree (root
    ///   mismatch between witnesses).
    /// - The nullifier root in the previous block header does not match the root of the
    ///   reconstructed partial nullifier tree (stale nullifier tree root).
    ///
    /// ## Code Tree
    ///
    /// - The code tree root in the previous block header does not match the root of the partial
    ///   code tree (stale code tree root).
    /// - The partial code tree does not track a created procedure.
    pub fn into_header_and_body(self) -> Result<(BlockHeader, BlockBody), ProposedBlockError> {
        // Get fields from the proposed block before it is consumed.
        let block_num = self.block_num();
        let timestamp = self.timestamp();
        let prev_block_header = self.prev_block_header().clone();
        let next_validator_config = self.next_validator_config.clone();
        let next_protocol_config = self.next_protocol_config.clone();

        // Insert the state commitments of updated accounts into the account tree to compute its new
        // root.
        let new_account_root = self.compute_account_root()?;

        // Insert the created nullifiers into the nullifier tree to compute its new root.
        let new_nullifier_root = self.compute_nullifier_root()?;

        // Insert the created procedures into the code tree to compute its new root.
        let new_code_tree_root = self.compute_code_tree_root()?;

        // Compute the root of the block note tree.
        let note_tree = self.compute_block_note_tree();
        let note_root = note_tree.root();

        // Insert the previous block header into the block partial blockchain to get the new chain
        // commitment.
        // TODO: Consider avoiding the partial blockchain clone by constructing `BlockBody` from its
        // raw parts, which does not require the partial blockchain.
        let new_chain_commitment = self.compute_chain_commitment();

        // Construct the block body from the proposed block.
        let body = BlockBody::from(self);

        // Construct the header.
        let tx_commitment = body.compute_transactions_commitment();
        let prev_block_commitment = prev_block_header.commitment();

        // For now we copy the parameters of the previous header, which means the parameters set on
        // the genesis block will be passed through. Eventually, the contained base fees will be
        // updated based on the demand in the currently proposed block.
        let fee_parameters = prev_block_header.fee_parameters().clone();
        let protocol_config_commitment = prev_block_header.protocol_config_commitment();

        let header = BlockHeader::new(
            prev_block_commitment,
            block_num,
            new_chain_commitment,
            new_account_root,
            new_nullifier_root,
            new_code_tree_root,
            note_root,
            tx_commitment,
            next_validator_config,
            fee_parameters,
            protocol_config_commitment,
            next_protocol_config,
            timestamp,
        );

        Ok((header, body))
    }

    /// Consumes self and returns the non-[`Copy`] parts of the block.
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        OrderedBatches,
        Vec<(AccountId, AccountUpdateWitness)>,
        Vec<OutputNoteBatch>,
        BTreeMap<Nullifier, NullifierWitness>,
        TransactionLogsCollection,
        BlockCodePatch,
        PartialCodeTree,
        PartialBlockchain,
        BlockHeader,
    ) {
        (
            self.batches,
            self.account_updated_witnesses,
            self.output_note_batches,
            self.created_nullifiers,
            self.transaction_logs,
            self.code_patch,
            self.partial_code_tree,
            self.partial_blockchain,
            self.prev_block_header,
        )
    }
}

// HELPER FUNCTIONS
// ================================================================================================

fn check_duplicate_batches(batches: &[ProvenBatch]) -> Result<(), ProposedBlockError> {
    let mut input_note_set = BTreeSet::new();

    for batch in batches {
        if !input_note_set.insert(batch.id()) {
            return Err(ProposedBlockError::DuplicateBatch { batch_id: batch.id() });
        }
    }

    Ok(())
}

fn check_duplicate_transactions(batches: &[ProvenBatch]) -> Result<(), ProposedBlockError> {
    let mut transaction_ids = BTreeSet::new();
    for transaction in batches.iter().flat_map(|batch| batch.transactions().as_slice()) {
        if !transaction_ids.insert(transaction.id()) {
            return Err(ProposedBlockError::DuplicateTransaction(transaction.id()));
        }
    }
    Ok(())
}

fn check_timestamp_increases_monotonically(
    provided_timestamp: u32,
    prev_block_header: &BlockHeader,
) -> Result<(), ProposedBlockError> {
    if provided_timestamp <= prev_block_header.timestamp() {
        Err(ProposedBlockError::TimestampDoesNotIncreaseMonotonically {
            provided_timestamp,
            previous_timestamp: prev_block_header.timestamp(),
        })
    } else {
        Ok(())
    }
}

#[cfg(feature = "std")]
fn select_block_timestamp(
    timestamp_now: u32,
    previous_timestamp: u32,
) -> Result<u32, ProposedBlockError> {
    let min_timestamp = previous_timestamp.checked_add(1).ok_or(
        ProposedBlockError::TimestampDoesNotIncreaseMonotonically {
            provided_timestamp: previous_timestamp,
            previous_timestamp,
        },
    )?;

    Ok(timestamp_now.max(min_timestamp))
}

/// Checks whether any of the batches is expired and can no longer be included in this block.
///
/// To illustrate, a batch which expired at block 4 cannot be included in block 5, but if it
/// expires at block 5 then it can still be included in block 5.
fn check_batch_expiration(
    batches: &[ProvenBatch],
    prev_block_header: &BlockHeader,
) -> Result<(), ProposedBlockError> {
    let current_block_num = prev_block_header.block_num() + 1;

    for batch in batches {
        if batch.batch_expiration_block_num() < current_block_num {
            return Err(ProposedBlockError::ExpiredBatch {
                batch_id: batch.id(),
                batch_expiration_block_num: batch.batch_expiration_block_num(),
                current_block_num,
            });
        }
    }

    Ok(())
}

/// Checks that the witnesses match exactly the block's input nullifiers and prove they are unspent.
/// Returns the validated witnesses used to update the nullifier tree.
///
/// The map keys in `block_input_notes` guarantee strictly ascending nullifiers.
fn check_nullifiers<T>(
    nullifier_witnesses: BTreeMap<Nullifier, NullifierWitness>,
    block_input_notes: btree_map::Keys<'_, Nullifier, T>,
) -> Result<BTreeMap<Nullifier, NullifierWitness>, ProposedBlockError> {
    let mut witnesses = nullifier_witnesses.iter();
    for &block_input_note in block_input_notes {
        let (nullifier, witness) = witnesses
            .next()
            .ok_or(ProposedBlockError::NullifierProofMissing(block_input_note))?;
        match nullifier.cmp(&block_input_note) {
            Ordering::Less => {
                return Err(ProposedBlockError::UnexpectedNullifierWitness(*nullifier));
            },
            Ordering::Greater => {
                return Err(ProposedBlockError::NullifierProofMissing(block_input_note));
            },
            Ordering::Equal => {},
        }
        match witness.proof().get(&block_input_note.as_word()) {
            Some(nullifier_value) => {
                if nullifier_value != EMPTY_WORD {
                    return Err(ProposedBlockError::NullifierSpent(block_input_note));
                }
            },
            // The provided proof must be for this nullifier.
            None => return Err(ProposedBlockError::NullifierProofMissing(block_input_note)),
        }
    }

    if let Some((nullifier, _)) = witnesses.next() {
        return Err(ProposedBlockError::UnexpectedNullifierWitness(*nullifier));
    }

    Ok(nullifier_witnesses)
}

/// Removes the nullifiers from the nullifier witnesses that were erased (i.e. created and consumed
/// within the block).
fn remove_erased_nullifiers(
    nullifier_witnesses: &mut BTreeMap<Nullifier, NullifierWitness>,
    block_erased_notes: impl Iterator<Item = Nullifier>,
) {
    for erased_note in block_erased_notes {
        // We do not check that the nullifier was actually present to allow the block inputs to
        // not include a nullifier that is known to belong to an erased note.
        let _ = nullifier_witnesses.remove(&erased_note);
    }
}

/// Checks consistency between the previous block header and the provided partial blockchain.
///
/// This checks that:
/// - the chain length of the partial blockchain is equal to the block number of the previous block
///   header, i.e. the partial blockchain's latest block is the previous' blocks reference block.
///   The previous block header will be added to the partial blockchain as part of constructing the
///   current block.
/// - the root of the partial blockchain is equivalent to the chain commitment of the previous block
///   header.
fn check_reference_block_partial_blockchain_consistency(
    partial_blockchain: &PartialBlockchain,
    prev_block_header: &BlockHeader,
) -> Result<(), ProposedBlockError> {
    // Make sure that the current partial blockchain has blocks up to prev_block_header - 1, i.e.
    // its chain length is equal to the block number of the previous block header.
    if partial_blockchain.chain_length() != prev_block_header.block_num() {
        return Err(ProposedBlockError::ChainLengthNotEqualToPreviousBlockNumber {
            chain_length: partial_blockchain.chain_length(),
            prev_block_num: prev_block_header.block_num(),
        });
    }

    let chain_commitment = partial_blockchain.peaks().hash_peaks();
    if chain_commitment != prev_block_header.chain_commitment() {
        return Err(ProposedBlockError::ChainRootNotEqualToPreviousBlockChainCommitment {
            chain_commitment,
            prev_block_chain_commitment: prev_block_header.chain_commitment(),
            prev_block_num: prev_block_header.block_num(),
        });
    }

    Ok(())
}

/// Check that each block referenced by a batch matches the canonical block commitment from either
/// the previous block header or the partial blockchain.
fn check_batch_reference_blocks(
    partial_blockchain: &PartialBlockchain,
    prev_block_header: &BlockHeader,
    batches: &[ProvenBatch],
) -> Result<(), ProposedBlockError> {
    for batch in batches {
        let batch_reference_block_num = batch.reference_block_num();

        let expected_block_commitment =
            if batch_reference_block_num == prev_block_header.block_num() {
                prev_block_header.commitment()
            } else {
                partial_blockchain
                    .get_block(batch_reference_block_num)
                    .ok_or(ProposedBlockError::BatchReferenceBlockMissingFromChain {
                        reference_block_num: batch_reference_block_num,
                        batch_id: batch.id(),
                    })?
                    .commitment()
            };

        if batch.reference_block_commitment() != expected_block_commitment {
            return Err(ProposedBlockError::BatchReferenceBlockCommitmentMismatch {
                reference_block_num: batch_reference_block_num,
                batch_id: batch.id(),
                actual_block_commitment: batch.reference_block_commitment(),
                expected_block_commitment,
            });
        }
    }

    Ok(())
}

/// Computes the block's output notes from the batches of notes of each batch in the block.
///
/// We pass in `block_output_notes` which is the full set of output notes of the block, with output
/// notes erased that are consumed by some batch in the block.
///
/// The batch output notes of each proven batch however contain all the notes that it creates,
/// including ones that were potentially erased in `block_output_notes`. This means we have to
/// make the batch output notes consistent with `block_output_notes` by removing the erased notes.
/// Then it accurately represents what output notes the batch actually creates as part of the block.
///
/// Returns the set of [`OutputNoteBatch`]es that each batch creates.
fn compute_block_output_notes(
    batches: &[ProvenBatch],
    mut block_output_notes: BTreeMap<NoteId, (BatchId, OutputNote)>,
) -> Vec<OutputNoteBatch> {
    let mut block_output_note_batches = Vec::with_capacity(batches.len());

    for batch in batches.iter() {
        let batch_output_notes = compute_batch_output_notes(batch, &mut block_output_notes);
        block_output_note_batches.push(batch_output_notes);
    }

    block_output_note_batches
}

/// Computes the output note of the given batch. This is essentially the batch's output notes minus
/// all erased notes.
///
/// If a note in the batch's output notes is not present in the block output notes map it means it
/// was erased and should therefore not be added to the batch's output notes. If it is present, it
/// is added to the set of output notes of this batch.
///
/// The output note set is returned.
fn compute_batch_output_notes(
    batch: &ProvenBatch,
    block_output_notes: &mut BTreeMap<NoteId, (BatchId, OutputNote)>,
) -> OutputNoteBatch {
    // The len of the batch output notes is an upper bound of how many notes the batch could've
    // produced so we reserve that much space to avoid reallocation.
    let mut batch_output_notes = Vec::with_capacity(batch.output_notes().len());

    for (note_idx, original_output_note) in batch.output_notes().iter().enumerate() {
        // If block_output_notes no longer contains a note it means it was erased and we do not
        // include it in the output notes of the current batch. We include the original index of the
        // note in the batch so we can later correctly construct the block note tree. This index is
        // needed because we want to be able to construct the block note tree in two ways: 1) By
        // inserting the individual batch note trees (with erased notes removed) as subtrees into an
        // empty block note tree or 2) by iterating the set `OutputNoteBatch`es. If we did not store
        // the index, then the second method would assume a contiguous layout of output notes and
        // result in a different tree than the first method.
        //
        // Note that because we disallow duplicate output notes, if this map contains the
        // original note id, then we can be certain it was created by this batch and should stay
        // in the tree. In other words, there is no ambiguity where a note originated from.
        if let Some((_batch_id, output_note)) =
            block_output_notes.remove(&original_output_note.id())
        {
            debug_assert_eq!(
                _batch_id,
                batch.id(),
                "batch that contained the note originally is no longer the batch that contains it according to the provided map"
            );
            batch_output_notes.push((note_idx, output_note));
        }
    }

    batch_output_notes
}

// ACCOUNT UPDATE AGGREGATOR
// ================================================================================================

/// A key with no outgoing update represents one or more NOOPs at that state.
type AccountTransitions = BTreeMap<Word, Option<(BatchAccountUpdate, BatchId)>>;

struct AccountUpdateAggregator {
    /// The map from each account to the map of each of its updates, where the digest is the state
    /// commitment from which the contained update starts.
    /// An invariant of this field is that if the outer map has an entry for some account, the
    /// inner update map is guaranteed to not be empty as well.
    updates: BTreeMap<AccountId, AccountTransitions>,
}

impl AccountUpdateAggregator {
    fn new() -> Self {
        Self { updates: BTreeMap::new() }
    }

    /// Aggregates all updates for the same account and stores each update indexed by its initial
    /// state commitment so we can easily retrieve them in the next step. This lets us
    /// chronologically order the updates per account across batches.
    fn from_batches(batches: &[ProvenBatch]) -> Result<Self, ProposedBlockError> {
        let mut update_aggregator = AccountUpdateAggregator::new();

        for batch in batches {
            for (account_id, update) in batch.account_updates() {
                update_aggregator.insert_update(*account_id, batch.id(), update.clone())?;
            }
        }

        Ok(update_aggregator)
    }

    /// Inserts the update from one batch for a specific account into the map of updates.
    fn insert_update(
        &mut self,
        account_id: AccountId,
        batch_id: BatchId,
        update: BatchAccountUpdate,
    ) -> Result<(), ProposedBlockError> {
        // A NOOP requires its initial state to be reached, but can share that state with an
        // outgoing update. Keep the key even when there is no outgoing update.
        let initial_state_commitment = update.initial_state_commitment();
        let updates = self.updates.entry(account_id).or_default();
        let transition = updates.entry(initial_state_commitment).or_default();
        if initial_state_commitment == update.final_state_commitment() {
            return Ok(());
        }

        if let Some((_, conflicting_batch_id)) = transition.replace((update, batch_id)) {
            return Err(ProposedBlockError::ConflictingBatchesUpdateSameAccount {
                account_id,
                initial_state_commitment,
                first_batch_id: conflicting_batch_id,
                second_batch_id: batch_id,
            });
        }

        Ok(())
    }

    /// Consumes self and aggregates the account updates from all contained accounts.
    /// For each updated account an entry in `account_witnesses` must be present.
    fn into_update_witnesses(
        self,
        mut account_witnesses: BTreeMap<AccountId, AccountWitness>,
        prev_account_root: Word,
    ) -> Result<Vec<(AccountId, AccountUpdateWitness)>, ProposedBlockError> {
        let mut account_update_witnesses = Vec::with_capacity(self.updates.len());

        for (account_id, updates_map) in self.updates {
            let witness = account_witnesses
                .remove(&account_id)
                .ok_or(ProposedBlockError::MissingAccountWitness(account_id))?;

            if let Some(update) =
                Self::aggregate_account(account_id, witness, updates_map, prev_account_root)?
            {
                account_update_witnesses.push((account_id, update));
            }
        }

        Ok(account_update_witnesses)
    }

    /// Build the update for a single account from the provided map of updates, where each entry is
    /// the state from which the update starts. This chains updates for this account together in a
    /// chronological order using the state commitments to link them.
    fn aggregate_account(
        account_id: AccountId,
        initial_state_proof: AccountWitness,
        mut updates: AccountTransitions,
        prev_account_root: Word,
    ) -> Result<Option<AccountUpdateWitness>, ProposedBlockError> {
        // The account witness could prove inclusion of a different ID in which case the initial
        // state commitment of the current ID is the empty word.
        let initial_state_commitment = if account_id == initial_state_proof.id() {
            initial_state_proof.state_commitment()
        } else {
            Word::empty()
        };

        let mut details: Option<AccountUpdateDetails> = None;

        let mut current_commitment = initial_state_commitment;
        while !updates.is_empty() {
            let transition = updates.remove(&current_commitment).ok_or_else(|| {
                ProposedBlockError::InconsistentAccountStateTransition {
                    account_id,
                    state_commitment: current_commitment,
                    remaining_state_commitments: updates.keys().copied().collect(),
                }
            })?;

            let Some((update, _)) = transition else {
                continue;
            };
            current_commitment = update.final_state_commitment();
            let update_details = update.into_update();

            details = Some(match details {
                None => update_details,
                Some(details) => details.merge(update_details).map_err(|source| {
                    ProposedBlockError::AccountUpdateError { account_id, source: Box::new(source) }
                })?,
            });
        }

        let Some(details) = details else {
            // NOOP-only accounts are omitted from compute_account_root, so verify their proof here.
            let witness_root = initial_state_proof.into_proof().compute_root();
            if witness_root != prev_account_root {
                return Err(ProposedBlockError::StaleAccountTreeRoot {
                    prev_block_account_root: prev_account_root,
                    stale_account_root: witness_root,
                });
            }
            return Ok(None);
        };

        Ok(Some(AccountUpdateWitness::new(
            initial_state_commitment,
            current_commitment,
            initial_state_proof,
            details,
        )))
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rstest::rstest;

    use super::*;
    use crate::block::nullifier_tree::NullifierTree;

    #[cfg(feature = "std")]
    #[rstest]
    #[case::before_previous_timestamp(50, 100, 101)]
    #[case::equal_to_previous_timestamp(100, 100, 101)]
    #[case::after_previous_timestamp(150, 100, 150)]
    #[case::long_after_previous_timestamp(100 + 365 * 24 * 60 * 60, 100, 100 + 365 * 24 * 60 * 60)]
    #[case::near_u32_max(u32::MAX, u32::MAX - 100, u32::MAX)]
    fn block_timestamp_is_at_least_one_after_previous_timestamp(
        #[case] timestamp_now: u32,
        #[case] previous_timestamp: u32,
        #[case] expected_timestamp: u32,
    ) {
        assert_eq!(
            select_block_timestamp(timestamp_now, previous_timestamp).unwrap(),
            expected_timestamp
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn block_timestamp_is_rejected_when_no_later_timestamp_exists() {
        let error = select_block_timestamp(u32::MAX, u32::MAX).unwrap_err();

        assert_matches!(
            error,
            ProposedBlockError::TimestampDoesNotIncreaseMonotonically {
                provided_timestamp: u32::MAX,
                previous_timestamp: u32::MAX,
            }
        );
    }

    #[rstest]
    #[case::before_inputs(1)]
    #[case::between_inputs(2)]
    #[case::after_inputs(3)]
    fn check_nullifiers_rejects_surplus_witness(#[case] surplus: u64) {
        let tree: NullifierTree = NullifierTree::default();
        let nullifiers = [1, 2, 3].map(Nullifier::dummy);
        let surplus = Nullifier::dummy(surplus);
        let witnesses = nullifiers
            .into_iter()
            .map(|nullifier| (nullifier, tree.open(&nullifier)))
            .collect();
        let inputs: BTreeMap<_, _> = nullifiers
            .into_iter()
            .filter(|nullifier| *nullifier != surplus)
            .map(|nullifier| (nullifier, ()))
            .collect();

        let error = check_nullifiers(witnesses, inputs.keys()).unwrap_err();
        assert_matches!(error, ProposedBlockError::UnexpectedNullifierWitness(nullifier) if nullifier == surplus);
    }

    #[rstest]
    #[case::before_witnesses(1)]
    #[case::between_witnesses(2)]
    #[case::after_witnesses(3)]
    fn check_nullifiers_rejects_missing_witness(#[case] missing: u64) {
        let tree: NullifierTree = NullifierTree::default();
        let nullifiers = [1, 2, 3].map(Nullifier::dummy);
        let missing = Nullifier::dummy(missing);
        let witnesses = nullifiers
            .into_iter()
            .filter(|nullifier| *nullifier != missing)
            .map(|nullifier| (nullifier, tree.open(&nullifier)))
            .collect();

        let inputs: BTreeMap<_, _> =
            nullifiers.into_iter().map(|nullifier| (nullifier, ())).collect();
        let error = check_nullifiers(witnesses, inputs.keys()).unwrap_err();
        assert_matches!(error, ProposedBlockError::NullifierProofMissing(nullifier) if nullifier == missing);
    }
}
