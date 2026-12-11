mod account_update_tracker;
use account_update_tracker::AccountUpdateTracker;

mod storage_patch_tracker;

mod vault_update_tracker;

mod link_map;
pub use link_map::{LinkMap, MemoryViewer};

mod account_procedures;
pub use account_procedures::AccountProcedureIndexMap;

mod code_patch;
pub(crate) use code_patch::code_patch_advice;
use code_patch::{CodePatchSource, code_witness_advice};

pub(crate) mod note_builder;
use miden_core_lib::handlers::ecgfp5_eidos::{
    ECGFP5_EIDOS_SEAL_EVENT_NAME,
    ECGFP5_EIDOS_SEAL_PREPROCESSED_EVENT_NAME,
};
use miden_protocol::CoreLibrary;
use miden_protocol::transaction::{
    TransactionEventId,
    TransactionLog,
    TransactionLogError,
    TransactionLogs,
};
use miden_protocol::vm::{AdviceMap, EventId, EventName};
use note_builder::OutputNoteBuilder;

mod kernel_process;
use kernel_process::TransactionKernelProcess;

mod script_mast_forest_store;
pub use script_mast_forest_store::ScriptMastForestStore;

mod tx_progress;

mod tx_event;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use miden_processor::advice::AdviceMutation;
use miden_processor::event::{EventError, EventHandlerRegistry, NoopEventHandler};
use miden_processor::mast::MastForest;
use miden_processor::trace::RowIndex;
use miden_processor::{Felt, ProcessorState};
use miden_protocol::account::{
    AccountCode,
    AccountCodeUpgrade,
    AccountDelta,
    AccountHeader,
    AccountId,
    AccountPatch,
    AccountStorageHeader,
    AssetDelta,
    PartialAccount,
    StorageMapKey,
    StorageSlotHeader,
    StorageSlotId,
    StorageSlotName,
};
use miden_protocol::asset::Asset;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodeWitness, PartialCodeTree};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::ecdh::ecgfp5::{
    AgreementAdvice,
    PreparedPublicKey,
    PublicKey,
    SecretKey,
};
use miden_protocol::note::{
    NoteAttachment,
    NoteId,
    NoteRecipient,
    NoteScript,
    NoteScriptRoot,
    PartialNoteMetadata,
};
use miden_protocol::transaction::{
    IesSealSeed,
    InputNote,
    InputNotes,
    RawOutputNote,
    RawOutputNotes,
    TransactionCodePatch,
    TransactionMeasurements,
    TransactionSummary,
    TransactionSummaryMetadata,
    TransactionSummaryUserParams,
};
use miden_protocol::{MAX_IES_SEAL_REQUESTS_PER_TX, Word};
pub(crate) use tx_event::{
    IesSealPreprocessedRequest,
    IesSealRequest,
    RecipientData,
    TransactionEvent,
    TransactionProgressEvent,
    TxSummaryOrSignature,
};
pub use tx_progress::TransactionProgress;

use crate::errors::TransactionKernelError;
use crate::host::tx_event::AssetPatch;

// TRANSACTION BASE HOST
// ================================================================================================

/// The base transaction host that implements shared behavior of all transaction host
/// implementations.
pub struct TransactionBaseHost<'store, STORE> {
    /// MAST store which contains the code required to execute account code functions.
    mast_store: &'store STORE,

    /// MAST store which contains the forests of all scripts involved in the transaction. These
    /// include input note scripts and the transaction script, but not account code.
    scripts_mast_store: ScriptMastForestStore,

    /// The header of the account at the beginning of transaction execution.
    initial_account_header: AccountHeader,

    /// The storage header of the native account at the beginning of transaction execution.
    initial_account_storage_header: AccountStorageHeader,

    /// Account state changes accumulated during transaction execution.
    ///
    /// The tracker is updated by event handlers.
    update_tracker: AccountUpdateTracker,

    /// A map of the procedure MAST roots to the corresponding procedure indices for all the
    /// account codes involved in the transaction (for native and foreign accounts alike).
    acct_procedure_index_map: AccountProcedureIndexMap,

    /// Input notes consumed by the transaction.
    input_notes: InputNotes<InputNote>,

    /// The commitments of the blocks the transaction authenticates, keyed by block number.
    block_commitments: BTreeMap<BlockNumber, Word>,

    /// The list of notes created while executing a transaction stored as note_ptr |-> note_builder
    /// map.
    output_notes: BTreeMap<usize, OutputNoteBuilder>,
    logs: Vec<TransactionLog>,

    /// The code of the native account if it is new and public. Its procedures are top-level
    /// procedure roots of the code patch.
    new_public_account_code: Option<AccountCode>,

    /// The code tree of the reference block that tracks the available code witnesses.
    code_tree: PartialCodeTree,

    /// The code patch that the kernel loads, or `None` before it is known.
    code_patch: Option<TransactionCodePatch>,

    /// The recipients of the output notes the transaction is expected to create.
    ///
    /// Their scripts provide the full scripts of private output notes and the code of public
    /// output notes for the code patch.
    expected_output_note_recipients: Vec<NoteRecipient>,

    /// Handle the VM default events _before_ passing it to user defined ones.
    core_lib_handlers: EventHandlerRegistry,

    /// The seed from which the ephemeral secrets of the IES `seal` requests are derived.
    ies_seal_seed: Option<IesSealSeed>,

    /// The prepared public keys of the recipients of the IES `seal_preprocessed` requests, keyed
    /// by their commitment.
    ies_prepared_public_keys: BTreeMap<Word, Arc<PreparedPublicKey>>,

    /// The number of IES `seal` requests answered so far.
    num_ies_seal_requests: u32,
}

impl<'store, STORE> TransactionBaseHost<'store, STORE> {
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates a new [`TransactionBaseHost`] instance from the provided inputs.
    ///
    /// # Errors
    ///
    /// Returns an error if the [`AccountUpdateTracker`] cannot be created for the account.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account: &PartialAccount,
        input_notes: InputNotes<InputNote>,
        block_commitments: BTreeMap<BlockNumber, Word>,
        mast_store: &'store STORE,
        scripts_mast_store: ScriptMastForestStore,
        acct_procedure_index_map: AccountProcedureIndexMap,
        code_tree: PartialCodeTree,
        expected_output_note_recipients: Vec<NoteRecipient>,
        ies_seal_seed: Option<IesSealSeed>,
        ies_prepared_public_keys: BTreeMap<Word, Arc<PreparedPublicKey>>,
    ) -> Result<Self, TransactionKernelError> {
        let new_public_account_code =
            (account.is_new() && account.id().is_public()).then(|| account.code().clone());

        let core_lib_handlers = {
            let mut registry = EventHandlerRegistry::new();

            let core_lib = CoreLibrary::default();
            for (event_id, handler) in core_lib.handlers() {
                registry
                    .register(event_id, handler)
                    .expect("There are no duplicates in the core library handlers");
            }

            // The key agreement advice is already provided by `on_ies_seal_requested` and
            // `on_ies_seal_preprocessed_requested`.
            registry
                .register(ECGFP5_EIDOS_SEAL_EVENT_NAME, Arc::new(NoopEventHandler))
                .expect("the core library handlers do not handle the IES seal event");
            registry
                .register(ECGFP5_EIDOS_SEAL_PREPROCESSED_EVENT_NAME, Arc::new(NoopEventHandler))
                .expect("the core library handlers do not handle the IES seal preprocessed event");

            registry
        };
        Ok(Self {
            mast_store,
            scripts_mast_store,
            initial_account_header: account.into(),
            initial_account_storage_header: account.storage().header().clone(),
            update_tracker: AccountUpdateTracker::new(account)?,
            acct_procedure_index_map,
            output_notes: BTreeMap::default(),
            logs: Vec::new(),
            input_notes,
            block_commitments,
            new_public_account_code,
            code_tree,
            code_patch: None,
            expected_output_note_recipients,
            core_lib_handlers,
            ies_seal_seed,
            ies_prepared_public_keys,
            num_ies_seal_requests: 0,
        })
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the ID of the native account.
    pub fn native_account_id(&self) -> AccountId {
        self.initial_account_header().id()
    }

    /// Returns the script with the provided root from the expected output note recipients, if any.
    pub(crate) fn expected_output_note_script(
        &self,
        script_root: NoteScriptRoot,
    ) -> Option<&NoteScript> {
        self.expected_output_note_recipients
            .iter()
            .map(NoteRecipient::script)
            .find(|script| script.root() == script_root)
    }

    /// Returns a reference to the initial account header of the native account, which represents
    /// the state at the beginning of the transaction.
    pub fn initial_account_header(&self) -> &AccountHeader {
        &self.initial_account_header
    }

    /// Returns a reference to the initial storage header of the native account, which represents
    /// the state at the beginning of the transaction.
    pub fn initial_account_storage_header(&self) -> &AccountStorageHeader {
        &self.initial_account_storage_header
    }

    /// Returns the initial storage slot of the native account identified by [`StorageSlotId`],
    /// which represents the state at the beginning of the transaction.
    pub fn initial_account_storage_slot(
        &self,
        slot_id: StorageSlotId,
    ) -> Result<&StorageSlotHeader, TransactionKernelError> {
        self.initial_account_storage_header()
            .find_slot_header_by_id(slot_id)
            .ok_or_else(|| {
                TransactionKernelError::other(format!(
                    "failed to find storage map with name {slot_id} in storage header"
                ))
            })
    }

    /// Returns a reference to the account delta tracker of this transaction host.
    pub fn account_update_tracker(&self) -> &AccountUpdateTracker {
        &self.update_tracker
    }

    /// Clones the inner [`AccountUpdateTracker`] and converts it into an [`AccountDelta`].
    pub fn build_account_delta(&self) -> AccountDelta {
        self.account_update_tracker().clone().into_delta()
    }

    /// Returns the input notes consumed in this transaction.
    pub fn input_notes(&self) -> InputNotes<InputNote> {
        self.input_notes.clone()
    }

    /// Clones the inner [`OutputNoteBuilder`]s and returns the vector of created output notes that
    /// are tracked by this host.
    pub fn build_output_notes(&self) -> Vec<RawOutputNote> {
        self.output_notes.values().cloned().map(|builder| builder.build()).collect()
    }

    /// Consumes `self` and returns the account patch, input and output notes, and transaction logs.
    pub fn into_parts(
        self,
    ) -> (
        AccountPatch,
        InputNotes<InputNote>,
        Vec<RawOutputNote>,
        TransactionLogs,
        Option<TransactionCodePatch>,
    ) {
        let output_notes = self.output_notes.into_values().map(|builder| builder.build()).collect();

        (
            self.update_tracker.into_patch(),
            self.input_notes,
            output_notes,
            TransactionLogs::new(self.logs)
                .expect("host validates transaction log limits before appending"),
            self.code_patch,
        )
    }

    /// Returns the complete transaction logs collected during execution.
    pub fn logs(&self) -> &[TransactionLog] {
        &self.logs
    }

    // MUTATORS
    // --------------------------------------------------------------------------------------------

    /// Sets the code patch that the kernel loads.
    pub(crate) fn set_code_patch(&mut self, code_patch: TransactionCodePatch) {
        self.code_patch = Some(code_patch);
    }

    /// Inserts an output note builder at the specified index.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - a note builder already exists at the given index.
    pub(super) fn insert_output_note_builder(
        &mut self,
        note_idx: usize,
        note_builder: OutputNoteBuilder,
    ) -> Result<(), TransactionKernelError> {
        if self.output_notes.contains_key(&note_idx) {
            return Err(TransactionKernelError::other(format!(
                "Attempted to create note builder for note index {} twice",
                note_idx
            )));
        }
        self.output_notes.insert(note_idx, note_builder);
        Ok(())
    }

    /// Inserts an [`OutputNoteBuilder`] into the output notes created from only the recipient
    /// digest.
    pub(super) fn output_note_from_recipient_digest(
        &mut self,
        note_idx: usize,
        metadata: PartialNoteMetadata,
        recipient_digest: Word,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let note_builder = OutputNoteBuilder::from_recipient_digest(metadata, recipient_digest)?;
        self.insert_output_note_builder(note_idx, note_builder)?;

        Ok(Vec::new())
    }

    /// Inserts an [`OutputNoteBuilder`] into the output notes created from the full
    /// [`NoteRecipient`] object.
    pub(super) fn output_note_from_recipient(
        &mut self,
        note_idx: usize,
        metadata: PartialNoteMetadata,
        recipient: NoteRecipient,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let note_builder = OutputNoteBuilder::from_recipient(metadata, recipient);
        self.insert_output_note_builder(note_idx, note_builder)?;

        Ok(Vec::new())
    }

    /// Loads the provided [`AccountCode`] into the host's [`AccountProcedureIndexMap`].
    pub fn load_foreign_account_code(&mut self, account_code: &AccountCode) {
        self.acct_procedure_index_map.insert_code(account_code)
    }

    // EVENT HANDLERS
    // --------------------------------------------------------------------------------------------

    /// Appends a transaction log emitted by the kernel.
    pub(crate) fn on_log_added(
        &mut self,
        log: TransactionLog,
    ) -> Result<(), TransactionKernelError> {
        let num_logs = self.logs.len() + 1;
        if num_logs > TransactionLogs::MAX_COUNT {
            return Err(TransactionKernelError::other_with_source(
                "invalid transaction logs",
                TransactionLogError::TooManyLogs(num_logs),
            ));
        }
        let num_words = self.logs().iter().map(TransactionLog::num_content_words).sum::<usize>()
            + log.num_content_words();
        if num_words > TransactionLogs::MAX_NUM_WORDS {
            return Err(TransactionKernelError::other_with_source(
                "invalid transaction logs",
                TransactionLogError::TooManyTotalContentWords(num_words),
            ));
        }
        self.logs.push(log);
        Ok(())
    }

    /// Pushes an input note's index and a presence flag onto the advice stack.
    ///
    /// When the note is absent, index zero is returned with a cleared presence flag. The index is
    /// an unauthenticated hint and must be validated by the VM before it is used.
    pub fn on_input_note_index_lookup(&self, note_id: NoteId) -> Vec<AdviceMutation> {
        let note_idx =
            self.input_notes.iter().position(|input_note| input_note.id() == note_id).map(
                |note_idx| {
                    u16::try_from(note_idx).expect("maximum number of input notes fits in u16")
                },
            );

        let is_found = Felt::from(note_idx.is_some() as u8);
        let note_idx = Felt::from(note_idx.unwrap_or(0));

        vec![AdviceMutation::extend_advice_stack_with([note_idx, is_found])]
    }

    /// Handles the event if the core lib event handler registry contains a handler with the emitted
    /// event ID.
    ///
    /// Returns `Some` if the event was handled, `None` otherwise.
    pub fn handle_core_lib_events(
        &self,
        process: &ProcessorState,
    ) -> Result<Option<Vec<AdviceMutation>>, EventError> {
        let event_id = EventId::from_felt(process.get_stack_item(0));
        if let Some(mutations) = self.core_lib_handlers.handle_event(event_id, process)? {
            Ok(Some(mutations))
        } else {
            Ok(None)
        }
    }

    /// Resolves an [`EventId`] to its corresponding [`EventName`], if known.
    ///
    /// First checks if the event is a core library event, then checks if it is a transaction
    /// kernel event.
    pub fn resolve_event(&self, event_id: EventId) -> Option<&EventName> {
        if let Some(name) = self.core_lib_handlers.resolve_event(event_id) {
            return Some(name);
        }

        TransactionEventId::try_from(event_id)
            .ok()
            .map(|event_id| event_id.event_name())
    }

    /// Converts the provided signature into an advice mutation that pushes it onto the advice stack
    /// as a response to an `AuthRequest` event.
    pub fn on_auth_requested(&self, signature: Vec<Felt>) -> Vec<AdviceMutation> {
        vec![AdviceMutation::extend_advice_stack_with(signature)]
    }

    /// Derives the ephemeral secret for the IES `seal` request of
    /// `miden::protocol::ies::ecgfp5_eidos::seal` in this transaction and returns the key agreement
    /// advice that the core library's `seal` consumes.
    ///
    /// The digests come from the VM, so the host does constant work per request. Code that emits
    /// the request event itself, with any digests, gets the secret of any request with the same
    /// seed, request index, recipient and digests, also in another transaction, see
    /// [`IesSealSeed`].
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the transaction already made [`MAX_IES_SEAL_REQUESTS_PER_TX`] requests.
    /// - the transaction arguments provide no IES seal seed.
    /// - the public key of the request is not a valid EcGFp5 public key.
    pub(crate) fn on_ies_seal_requested(
        &mut self,
        request: IesSealRequest,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let recipient = PublicKey::from_elements(request.public_key)
            .map_err(TransactionKernelError::IesPublicKeyInvalid)?;
        let ephemeral_secret = self.derive_ies_ephemeral_secret(
            &recipient,
            request.context_digest,
            request.plaintext_digest,
        )?;

        Ok(agreement_advice_mutations(recipient.advise(&ephemeral_secret)))
    }

    /// Derives the ephemeral secret for the IES `seal_preprocessed` request of
    /// `miden::protocol::ies::ecgfp5_eidos::seal_preprocessed` in this transaction, like
    /// [`Self::on_ies_seal_requested`] for the public key of the request's [`PreparedPublicKey`],
    /// and returns the key agreement advice that the core library's `seal_preprocessed` consumes.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the transaction already made [`MAX_IES_SEAL_REQUESTS_PER_TX`] requests.
    /// - the transaction arguments provide no IES seal seed.
    /// - the transaction arguments provide no [`PreparedPublicKey`] with the commitment of the
    ///   request.
    pub(crate) fn on_ies_seal_preprocessed_requested(
        &mut self,
        request: IesSealPreprocessedRequest,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let prepared_key = self
            .ies_prepared_public_keys
            .get(&request.prepared_key_commitment)
            .cloned()
            .ok_or(TransactionKernelError::IesPreparedPublicKeyMissing(
                request.prepared_key_commitment,
            ))?;
        let ephemeral_secret = self.derive_ies_ephemeral_secret(
            &prepared_key.public_key(),
            request.context_digest,
            request.plaintext_digest,
        )?;

        Ok(agreement_advice_mutations(prepared_key.advise(&ephemeral_secret)))
    }

    /// Returns the ephemeral secret of the next IES seal request of this transaction, which
    /// encrypts the plaintext with `plaintext_digest` under the context with `context_digest` to
    /// `recipient`, and counts the request.
    fn derive_ies_ephemeral_secret(
        &mut self,
        recipient: &PublicKey,
        context_digest: Word,
        plaintext_digest: Word,
    ) -> Result<SecretKey, TransactionKernelError> {
        if self.num_ies_seal_requests >= MAX_IES_SEAL_REQUESTS_PER_TX {
            return Err(TransactionKernelError::TooManyIesSealRequests);
        }
        let seed = self.ies_seal_seed.as_ref().ok_or(TransactionKernelError::IesSealSeedMissing)?;

        let ephemeral_secret = seed.derive_ephemeral_secret(
            self.num_ies_seal_requests,
            recipient,
            context_digest,
            plaintext_digest,
        );
        self.num_ies_seal_requests += 1;

        Ok(ephemeral_secret)
    }

    /// Adds an asset to the output note identified by the note index.
    pub fn on_note_before_add_asset(
        &mut self,
        note_idx: usize,
        asset: Asset,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let note_builder = self.output_notes.get_mut(&note_idx).ok_or_else(|| {
            TransactionKernelError::other(format!("failed to find output note {note_idx}"))
        })?;

        note_builder.add_asset(asset)?;

        Ok(Vec::new())
    }

    /// Appends an attachment to the output note identified by the note index.
    pub fn on_note_before_add_attachment(
        &mut self,
        note_idx: usize,
        attachment: NoteAttachment,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let note_builder = self.output_notes.get_mut(&note_idx).ok_or_else(|| {
            TransactionKernelError::other(format!("failed to find output note {note_idx}"))
        })?;

        note_builder.add_attachment(attachment)?;

        Ok(Vec::new())
    }

    /// Pushes the index of the procedure root in the code identified by the commitment onto the
    /// advice stack.
    pub fn on_account_push_procedure_index(
        &mut self,
        code_commitment: Word,
        procedure_root: Word,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let proc_idx =
            self.acct_procedure_index_map.get_proc_index(code_commitment, procedure_root)?;
        Ok(vec![AdviceMutation::extend_advice_stack_with([Felt::from(proc_idx)])])
    }

    /// Handles the increment nonce event by incrementing the nonce delta by one.
    pub fn on_account_after_increment_nonce(
        &mut self,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        if self.update_tracker.was_nonce_incremented() {
            return Err(TransactionKernelError::NonceCanOnlyIncrementOnce);
        }

        self.update_tracker.increment_nonce();

        Ok(Vec::new())
    }

    /// Handles the before code upgrade event by recording the new code in the update tracker and
    /// providing its procedures to the kernel through the advice map.
    ///
    /// The `code_upgrade` is taken from the advice map entry under
    /// [`AccountCodeUpgrade::advice_map_key`] when the event is extracted.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the commitment of `code_upgrade` does not match `new_code_commitment`.
    /// - the update tracker rejects the upgrade.
    pub fn on_account_before_code_upgrade(
        &mut self,
        new_code_commitment: Word,
        code_upgrade: AccountCodeUpgrade,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        if code_upgrade.commitment() != new_code_commitment {
            return Err(TransactionKernelError::AccountCodeUpgradeCommitmentMismatch {
                expected: new_code_commitment,
                actual: code_upgrade.commitment(),
            });
        }

        let procedures = code_upgrade.code().to_elements();
        self.update_tracker.record_code_upgrade(code_upgrade)?;

        Ok(vec![AdviceMutation::extend_map(AdviceMap::from_iter([(
            new_code_commitment,
            procedures,
        )]))])
    }

    // ACCOUNT STORAGE UPDATE HANDLERS
    // --------------------------------------------------------------------------------------------

    /// Tracks the insertion of an item in the account delta.
    pub fn on_account_storage_after_set_item(
        &mut self,
        slot_name: StorageSlotName,
        new_value: Word,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.update_tracker.storage().set_item(slot_name, new_value)?;

        Ok(Vec::new())
    }

    /// Tracks the insertion of a storage map item in the account delta.
    pub fn on_account_storage_after_set_map_item(
        &mut self,
        slot_name: StorageSlotName,
        key: StorageMapKey,
        old_map_value: Word,
        new_map_value: Word,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.update_tracker
            .storage()
            .set_map_item(slot_name, key, old_map_value, new_map_value)?;

        Ok(Vec::new())
    }

    // ACCOUNT VAULT UPDATE HANDLERS
    // --------------------------------------------------------------------------------------------

    /// Resets the accumulating vault delta before the kernel iterates the asset delta.
    pub fn on_account_before_asset_delta_computation(
        &mut self,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.update_tracker.reset_vault_delta();

        Ok(Vec::new())
    }

    /// Tracks the computation of an asset delta for the account delta.
    ///
    /// The kernel iterates its asset delta map once per computation, so this is called at most once
    /// per asset ID, and only after
    /// [`Self::on_account_before_asset_delta_computation`] has reset the accumulated delta.
    pub fn on_account_on_asset_delta_computation(
        &mut self,
        delta: AssetDelta,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.update_tracker.add_asset_delta(delta);

        Ok(Vec::new())
    }

    /// Pushes the number of double words in the account patch commitment body onto the advice
    /// stack.
    pub fn on_account_push_patch_commitment_body_block_count(
        &self,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let num_blocks = u32::try_from(self.update_tracker.patch_commitment_body_block_count())
            .map_err(|_| {
                TransactionKernelError::other(
                    "account patch commitment body block count exceeds u32::MAX",
                )
            })?;

        Ok(vec![AdviceMutation::extend_advice_stack_with([Felt::from(num_blocks)])])
    }

    /// Pushes the number of double words in the account delta commitment body onto the advice
    /// stack.
    pub fn on_account_push_delta_commitment_body_block_count(
        &self,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let num_blocks = u32::try_from(self.update_tracker.delta_commitment_body_block_count())
            .map_err(|_| {
                TransactionKernelError::other(
                    "account delta commitment body block count exceeds u32::MAX",
                )
            })?;

        Ok(vec![AdviceMutation::extend_advice_stack_with([Felt::from(num_blocks)])])
    }

    /// Tracks the update of an asset from the account vault in the account patch.
    pub fn on_account_vault_after_remove_asset(
        &mut self,
        patch: AssetPatch,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.update_tracker.update_asset_patch(patch)?;

        Ok(Vec::new())
    }

    // HELPER FUNCTIONS
    // --------------------------------------------------------------------------------------------

    /// Builds a [`TransactionSummary`] from the current host's state and validates it against the
    /// provided commitments.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_tx_summary(
        &self,
        account_delta_commitment: Word,
        input_notes_commitment: Word,
        output_notes_commitment: Word,
        code_patch_commitment: Word,
        metadata: TransactionSummaryMetadata,
        block_commitment: Word,
        user_params: TransactionSummaryUserParams,
        logs: TransactionLogs,
    ) -> Result<TransactionSummary, TransactionKernelError> {
        let block_number = metadata.block_number();
        let account_delta = self.build_account_delta();
        let input_notes = self.input_notes();
        let output_notes_vec = self.build_output_notes();
        let output_notes = RawOutputNotes::new(output_notes_vec).map_err(|err| {
            TransactionKernelError::TransactionSummaryConstructionFailed(Box::new(err))
        })?;

        // Validate commitments
        let actual_account_delta_commitment = account_delta.to_commitment();
        if actual_account_delta_commitment != account_delta_commitment {
            return Err(TransactionKernelError::TransactionSummaryCommitmentMismatch(
                format!(
                    "expected account delta commitment to be {actual_account_delta_commitment} but was {account_delta_commitment}"
                )
                .into(),
            ));
        }

        let actual_input_notes_commitment = input_notes.commitment();
        if actual_input_notes_commitment != input_notes_commitment {
            return Err(TransactionKernelError::TransactionSummaryCommitmentMismatch(
                format!(
                    "expected input notes commitment to be {actual_input_notes_commitment} but was {input_notes_commitment}"
                )
                .into(),
            ));
        }

        let actual_output_notes_commitment = output_notes.commitment();
        if actual_output_notes_commitment != output_notes_commitment {
            return Err(TransactionKernelError::TransactionSummaryCommitmentMismatch(
                format!(
                    "expected output notes commitment to be {actual_output_notes_commitment} but was {output_notes_commitment}"
                )
                .into(),
            ));
        }

        // The kernel loads the code patch before the auth procedure, which creates the summary.
        let code_patch = self.code_patch.clone().ok_or_else(|| {
            TransactionKernelError::TransactionSummaryConstructionFailed(
                "code patch was not loaded before the transaction summary".into(),
            )
        })?;
        let actual_code_patch_commitment = code_patch.commitment().as_word();
        if actual_code_patch_commitment != code_patch_commitment {
            return Err(TransactionKernelError::TransactionSummaryCommitmentMismatch(
                format!(
                    "expected code patch commitment to be {actual_code_patch_commitment} but was {code_patch_commitment}"
                )
                .into(),
            ));
        }

        let expected_block_commitment = self
            .block_commitments
            .get(&block_number)
            .ok_or(TransactionKernelError::TransactionSummaryUnknownBlockNumber(block_number))?;
        if *expected_block_commitment != block_commitment {
            return Err(TransactionKernelError::TransactionSummaryCommitmentMismatch(
                format!(
                    "expected block commitment to be {expected_block_commitment} but was {block_commitment}"
                )
                .into(),
            ));
        }

        Ok(TransactionSummary::new(
            account_delta,
            input_notes,
            output_notes,
            code_patch,
            block_number,
            block_commitment,
            metadata.expiration_delta(),
            user_params,
            logs,
        ))
    }

    /// Returns the underlying store of the base host.
    pub fn store(&self) -> &'store STORE {
        self.mast_store
    }

    /// Returns the store of the MAST forests of the transaction's scripts.
    pub fn scripts_mast_store(&self) -> &ScriptMastForestStore {
        &self.scripts_mast_store
    }

    // CODE WITNESSES
    // --------------------------------------------------------------------------------------------

    /// Returns the code tree of the reference block that tracks the available code witnesses.
    pub fn code_tree(&self) -> &PartialCodeTree {
        &self.code_tree
    }

    /// Adds the provided code witnesses to the available code witnesses.
    ///
    /// # Errors
    ///
    /// Returns an error if a witness does not fit the code tree of the reference block.
    pub fn add_code_witnesses(
        &mut self,
        witnesses: impl IntoIterator<Item = CodeWitness>,
    ) -> Result<(), TransactionKernelError> {
        for witness in witnesses {
            self.code_tree
                .track_procedure(witness)
                .map_err(TransactionKernelError::InvalidCodeWitness)?;
        }

        Ok(())
    }

    /// Returns the top-level procedure roots that are absent from the code tree.
    ///
    /// # Errors
    ///
    /// Returns an error if the code witness of a top-level root is not available.
    pub(crate) fn absent_top_level_roots(
        &self,
    ) -> Result<BTreeSet<ProcedureRoot>, TransactionKernelError> {
        let mut absent_roots = BTreeSet::new();
        for top_level_root in self.code_patch_top_level_roots() {
            if !code_patch::is_present(&self.code_tree, top_level_root)? {
                absent_roots.insert(top_level_root);
            }
        }

        Ok(absent_roots)
    }

    /// Returns the source of the code patch: the code of the new public account, the expected
    /// scripts of the public output notes and the provided code to register (see
    /// [`DataStore::get_code_to_register`](crate::DataStore::get_code_to_register)).
    ///
    /// The scripts of public output notes are references to their roots, so their code comes from
    /// the expected recipients with the same script root or the code to register.
    ///
    /// # Errors
    ///
    /// Returns an error if the source cannot be built (see [`CodePatchSource::new`]).
    pub(crate) fn code_patch_source(
        &self,
        code_to_register: &[Arc<MastForest>],
    ) -> Result<CodePatchSource, TransactionKernelError> {
        // Only merge the scripts of public notes that were created.
        let note_script_forests = self
            .public_output_note_scripts()
            .filter_map(|note_script| self.expected_output_note_script(note_script.root()))
            .map(NoteScript::mast);
        let mast_forests = self
            .new_public_account_code
            .iter()
            .map(AccountCode::mast)
            .chain(note_script_forests)
            .chain(code_to_register.iter().cloned())
            .collect::<Vec<_>>();

        CodePatchSource::new(mast_forests.iter().map(Arc::as_ref))
    }

    /// Builds the code patch of the top-level procedure roots, which the kernel loads.
    ///
    /// # Errors
    ///
    /// Returns an error if the patch cannot be built (see [`CodePatchSource::build_code_patch`]).
    pub(crate) fn build_code_patch(
        &self,
        source: &CodePatchSource,
    ) -> Result<TransactionCodePatch, TransactionKernelError> {
        source.build_code_patch(&self.code_patch_top_level_roots(), &self.code_tree)
    }

    /// Returns the advice that provides the code witnesses of the code patch lists to the kernel.
    ///
    /// # Errors
    ///
    /// Returns an error if a code witness that the kernel needs is not available.
    pub fn code_patch_witness_advice(
        &self,
        code_patch: &TransactionCodePatch,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let created_procedures = code_patch.created_procedures();
        let dependencies = code_patch.dependencies();
        code_witness_advice(created_procedures.iter().chain(dependencies.iter()), &self.code_tree)
    }

    /// Handles the verification of a top-level procedure root that the code patch does not create.
    ///
    /// Returns the advice that the kernel reads to verify the code witness.
    ///
    /// # Errors
    ///
    /// Returns an error if the code witness of the procedure root is not available.
    pub fn on_code_patch_before_witness_verified(
        &self,
        procedure_root: ProcedureRoot,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        code_witness_advice([&procedure_root], &self.code_tree)
    }

    /// Returns the top-level procedure roots of the code patch.
    ///
    /// These are the procedures of a new public account and the script roots of the public output
    /// notes created so far. Executor and prover call this at the same point of the execution, so
    /// that they load equal lists.
    pub(crate) fn code_patch_top_level_roots(&self) -> BTreeSet<ProcedureRoot> {
        let note_script_roots = self
            .public_output_note_scripts()
            .map(|note_script| ProcedureRoot::from(note_script.root()));

        self.new_public_account_code
            .iter()
            .flat_map(AccountCode::procedure_roots)
            .map(ProcedureRoot::from_raw)
            .chain(note_script_roots)
            .collect()
    }

    /// Returns the scripts of the public output notes created so far.
    fn public_output_note_scripts(&self) -> impl Iterator<Item = &NoteScript> {
        self.output_notes
            .values()
            .filter(|note_builder| note_builder.metadata().is_public())
            .filter_map(|note_builder| note_builder.recipient().map(NoteRecipient::script))
    }
}

// HELPERS
// ================================================================================================

/// Returns the advice mutations that provide the key agreement advice to the VM.
fn agreement_advice_mutations(advice: AgreementAdvice) -> Vec<AdviceMutation> {
    vec![
        AdviceMutation::extend_merkle_store(advice.merkle_nodes().iter().cloned()),
        AdviceMutation::extend_advice_stack_with(advice.elements()),
    ]
}
