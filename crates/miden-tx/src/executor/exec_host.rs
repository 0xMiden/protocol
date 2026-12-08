use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use miden_processor::advice::AdviceMutation;
use miden_processor::event::EventError;
use miden_processor::{
    BaseHost,
    FutureMaybeSend,
    Host,
    LoadedMastForest,
    MastForestLoadError,
    MastForestStore,
    ProcessorState,
};
use miden_protocol::Word;
use miden_protocol::account::auth::{BoundSignature, PublicKeyCommitment, SignatureKey};
use miden_protocol::account::{
    AccountId,
    AccountPatch,
    PartialAccount,
    StorageMapKey,
    StorageMapWitness,
};
use miden_protocol::assembly::debuginfo::Location;
use miden_protocol::assembly::{SourceFile, SourceManagerSync, SourceSpan};
use miden_protocol::asset::{AssetId, AssetWitness};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodePatch, CodeTreeRoot, CodeWitness, PartialCodeTree};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::merkle::smt::SmtProof;
use miden_protocol::errors::TransactionInputError;
use miden_protocol::note::{
    NoteRecipient,
    NoteScript,
    NoteScriptRoot,
    NoteStorage,
    PartialNoteMetadata,
};
use miden_protocol::transaction::{
    AccountInputs,
    IesSealSeed,
    InputNote,
    InputNotes,
    RawOutputNote,
    TransactionAdviceInputs,
    TransactionInputs,
    TransactionLogs,
    TransactionSummary,
};
use miden_protocol::vm::{AdviceMap, EventId, EventName};
use miden_standards::note::StandardNote;

use crate::auth::{SigningInputs, TransactionAuthenticator};
use crate::errors::TransactionKernelError;
use crate::host::{
    RecipientData,
    ScriptMastForestStore,
    TransactionBaseHost,
    TransactionEvent,
    TransactionProgress,
    TransactionProgressEvent,
    TxSummaryOrSignature,
    code_patch_advice,
};
use crate::{AccountProcedureIndexMap, DataStore};

// TRANSACTION EXECUTOR HOST
// ================================================================================================

/// The transaction executor host is responsible for handling [`FutureMaybeSend`] requests made by
/// the transaction kernel during execution. In particular, it responds to signature generation
/// requests by forwarding the request to the contained [`TransactionAuthenticator`].
///
/// Transaction hosts are created on a per-transaction basis. That is, a transaction host is meant
/// to support execution of a single transaction and is discarded after the transaction finishes
/// execution.
pub struct TransactionExecutorHost<'store, 'auth, STORE, AUTH>
where
    STORE: DataStore,
    AUTH: TransactionAuthenticator,
{
    /// The underlying base transaction host.
    base_host: TransactionBaseHost<'store, STORE>,

    /// Tracks the number of cycles for each of the transaction execution stages.
    ///
    /// The progress is updated event handlers.
    tx_progress: TransactionProgress,

    /// Serves signature generation requests from the transaction runtime for signatures which are
    /// not present in the advice provider.
    authenticator: Option<&'auth AUTH>,

    /// The reference block of the transaction.
    ref_block: BlockNumber,

    /// The data that was lazy loaded during transaction execution.
    lazy_loaded_data: LazyLoadedData,

    /// The code patch that the kernel loaded, or `None` before the load.
    code_patch: Option<CodePatch>,

    /// Whether execution is currently inside the authentication procedure.
    ///
    /// The epilogue wraps the auth procedure between the `EpilogueAuthProcStart` and
    /// `EpilogueAuthProcEnd` events, so this flag is `true` only while the registered auth
    /// procedure is running. It is used to reject signature *production* requested from any other
    /// context (e.g. untrusted note or transaction scripts): an `AuthRequest` with no pre-supplied
    /// signature makes the authenticator sign with the account's key and must never be honored
    /// outside the auth procedure. Verifying an externally-supplied signature does not touch the
    /// private key and is always allowed.
    in_auth_procedure: bool,

    /// The source manager to track source code file span information, improving any MASM related
    /// error messages.
    source_manager: Arc<dyn SourceManagerSync>,
}

impl<'store, 'auth, STORE, AUTH> TransactionExecutorHost<'store, 'auth, STORE, AUTH>
where
    STORE: DataStore + Sync,
    AUTH: TransactionAuthenticator + Sync,
{
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates a new [`TransactionExecutorHost`] instance from the provided inputs.
    ///
    /// # Errors
    ///
    /// Returns an error if the host cannot be created.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account: &PartialAccount,
        input_notes: InputNotes<InputNote>,
        mast_store: &'store STORE,
        scripts_mast_store: ScriptMastForestStore,
        acct_procedure_index_map: AccountProcedureIndexMap,
        authenticator: Option<&'auth AUTH>,
        ref_block: BlockNumber,
        block_commitments: BTreeMap<BlockNumber, Word>,
        code_tree_root: CodeTreeRoot,
        source_manager: Arc<dyn SourceManagerSync>,
        ies_seal_seed: Option<IesSealSeed>,
    ) -> Result<Self, TransactionKernelError> {
        let base_host = TransactionBaseHost::new(
            account,
            input_notes,
            block_commitments,
            mast_store,
            scripts_mast_store,
            acct_procedure_index_map,
            PartialCodeTree::new(code_tree_root),
            ies_seal_seed,
        )?;

        Ok(Self {
            base_host,
            tx_progress: TransactionProgress::default(),
            authenticator,
            ref_block,
            lazy_loaded_data: LazyLoadedData::default(),
            code_patch: None,
            in_auth_procedure: false,
            source_manager,
        })
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns a reference to the `tx_progress` field of this transaction host.
    pub fn tx_progress(&self) -> &TransactionProgress {
        &self.tx_progress
    }

    // EVENT HANDLERS
    // --------------------------------------------------------------------------------------------

    /// Handles a request for a foreign account by querying the data store for its account inputs.
    async fn on_foreign_account_requested(
        &mut self,
        foreign_account_id: AccountId,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let foreign_account_inputs = self
            .base_host
            .store()
            .get_foreign_account_inputs(foreign_account_id, self.ref_block)
            .await
            .map_err(|err| TransactionKernelError::GetForeignAccountInputs {
                foreign_account_id,
                ref_block: self.ref_block,
                source: err,
            })?;

        let mut tx_advice_inputs = TransactionAdviceInputs::default();
        tx_advice_inputs.add_foreign_accounts([&foreign_account_inputs]);

        self.base_host.load_foreign_account_code(foreign_account_inputs.code());
        self.lazy_loaded_data.foreign_accounts.push(foreign_account_inputs);

        Ok(tx_advice_inputs.into_advice_mutations().collect())
    }

    /// Pushes a signature to the advice stack as a response to the `AuthRequest` event.
    ///
    /// The signature is requested from the host's authenticator, unless it was already generated
    /// for an earlier request, so that the lazy loaded data holds at most one signature per key.
    pub async fn on_auth_requested(
        &mut self,
        pub_key_commitment: PublicKeyCommitment,
        tx_summary: TransactionSummary,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let signing_inputs = SigningInputs::TransactionSummary(Box::new(tx_summary));

        // get the message that will be signed by the authenticator
        let message = signing_inputs.to_commitment();
        let signature_key = SignatureKey::new(pub_key_commitment, message);

        if let Some(signature) = self
            .lazy_loaded_data
            .signatures
            .iter()
            .find(|signature| signature.key() == signature_key)
        {
            return Ok(vec![AdviceMutation::extend_advice_stack_with(
                signature.to_encoded_signature(),
            )]);
        }

        let authenticator =
            self.authenticator.ok_or(TransactionKernelError::MissingAuthenticator)?;

        let signature = authenticator
            .get_signature(pub_key_commitment, &signing_inputs)
            .await
            .map_err(TransactionKernelError::SignatureGenerationFailed)?;
        let signature = BoundSignature::new(signature_key, signature)
            .map_err(TransactionKernelError::InvalidAuthenticatorSignature)?;
        let encoded_signature = signature.to_encoded_signature();

        self.lazy_loaded_data.signatures.push(signature);

        Ok(vec![AdviceMutation::extend_advice_stack_with(encoded_signature)])
    }

    /// Handles the load of the code patch by the kernel.
    ///
    /// The host starts without code witnesses. It requests the witnesses of the top-level roots,
    /// gets the code to register of the absent ones from the data store, and then requests the
    /// witnesses of the procedures of this code.
    async fn on_code_patch_before_loaded(
        &mut self,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.fetch_code_witnesses(self.base_host.code_patch_top_level_roots()).await?;

        let absent_roots = self.base_host.absent_top_level_roots()?;
        let code_to_register = if absent_roots.is_empty() {
            Vec::new()
        } else {
            self.base_host
                .store()
                .get_code_to_register(absent_roots)
                .await
                .map_err(TransactionKernelError::GetCodeToRegister)?
        };

        let source = self.base_host.code_patch_source(&code_to_register)?;
        self.fetch_code_witnesses(source.procedure_roots()).await?;

        let code_patch = self.base_host.build_code_patch(&source)?;
        let mut advice_mutations = self.base_host.code_patch_witness_advice(&code_patch)?;
        advice_mutations.push(code_patch_advice(&code_patch));
        self.record_code_witnesses(
            code_patch.created_procedures().into_iter().chain(code_patch.dependencies()),
        )?;
        self.code_patch = Some(code_patch);

        Ok(advice_mutations)
    }

    /// Handles the verification of a top-level procedure root that the code patch does not create.
    ///
    /// The host has the witnesses of the top-level roots that it knew at the load. It does not know
    /// the script root of a note that the auth procedure creates, so it requests the witness now.
    async fn on_code_patch_before_witness_verified(
        &mut self,
        procedure_root: ProcedureRoot,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        self.fetch_code_witnesses([procedure_root]).await?;
        self.record_code_witnesses([procedure_root])?;

        self.base_host.on_code_patch_before_witness_verified(procedure_root)
    }

    /// Requests the code witnesses of the procedure roots that the host does not track yet from the
    /// data store, and adds them to the available witnesses.
    ///
    /// The host can fetch more witnesses than the kernel verifies, because it does not know which
    /// procedures the code patch reaches before it builds the patch. Only the verified witnesses go
    /// into the transaction inputs (see [`Self::record_code_witnesses`]).
    async fn fetch_code_witnesses(
        &mut self,
        procedure_roots: impl IntoIterator<Item = ProcedureRoot>,
    ) -> Result<(), TransactionKernelError> {
        let procedure_roots = procedure_roots
            .into_iter()
            .filter(|procedure_root| !self.base_host.code_tree().is_tracked(procedure_root))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if procedure_roots.is_empty() {
            return Ok(());
        }

        let code_tree_root = self.base_host.code_tree().root();
        let witnesses = self
            .base_host
            .store()
            .get_code_witnesses(code_tree_root, procedure_roots)
            .await
            .map_err(|source| TransactionKernelError::GetCodeWitnesses {
                code_tree_root,
                source,
            })?;

        self.base_host.add_code_witnesses(witnesses)?;

        Ok(())
    }

    /// Records the code witnesses of the procedure roots that the kernel verifies, so that a
    /// re-execution can build the same code patch.
    ///
    /// # Errors
    ///
    /// Returns an error if the code witness of a procedure root is not available.
    fn record_code_witnesses(
        &mut self,
        procedure_roots: impl IntoIterator<Item = ProcedureRoot>,
    ) -> Result<(), TransactionKernelError> {
        for procedure_root in procedure_roots {
            let witness = self.base_host.code_tree().open(&procedure_root).map_err(|source| {
                TransactionKernelError::MissingCodeWitness { procedure_root, source }
            })?;
            self.lazy_loaded_data.code_witnesses.insert(procedure_root, witness);
        }

        Ok(())
    }

    /// Handles a request for a storage map witness by querying the data store for a merkle path.
    ///
    /// Note that we request witnesses against the _initial_ map root of the accounts. See also
    /// [`Self::on_account_vault_asset_witness_requested`] for more on this topic.
    async fn on_account_storage_map_witness_requested(
        &mut self,
        active_account_id: AccountId,
        map_root: Word,
        map_key: StorageMapKey,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let storage_map_witness = self
            .base_host
            .store()
            .get_storage_map_witness(active_account_id, map_root, map_key)
            .await
            .map_err(|err| TransactionKernelError::GetStorageMapWitness {
                map_root,
                map_key,
                source: err,
            })?;

        self.lazy_loaded_data
            .storage_map_witnesses
            .push((active_account_id, storage_map_witness.clone()));

        // Get the nodes in the proof and insert them into the merkle store.
        let merkle_store_ext =
            AdviceMutation::extend_merkle_store(storage_map_witness.authenticated_nodes());

        let smt_proof = SmtProof::from(storage_map_witness);
        let map_ext = AdviceMutation::extend_map(AdviceMap::from_iter([(
            smt_proof.leaf().hash(),
            smt_proof.leaf().to_elements().collect::<Vec<_>>(),
        )]));

        Ok(vec![merkle_store_ext, map_ext])
    }

    /// Handles a request to an asset witness by querying the data store for a merkle path.
    ///
    /// ## Native Account
    ///
    /// For the native account we always request witnesses for the initial vault root, because the
    /// data store only has the state of the account vault at the beginning of the transaction.
    /// Since the vault root can change as the transaction progresses, this means the witnesses
    /// may become _partially_ or fully outdated. To see why they can only be _partially_ outdated,
    /// consider the following example:
    ///
    /// ```text
    ///      A               A'
    ///     / \             /  \
    ///    B   C    ->    B'    C
    ///   / \  / \       /  \  / \
    ///  D  E F   G     D   E' F  G
    /// ```
    ///
    /// Leaf E was updated to E', in turn updating nodes B and A. If we now request the merkle path
    /// to G against root A (the initial vault root), we'll get nodes F and B. F is a node in the
    /// updated tree, while B is not. We insert both into the merkle store anyway. Now, if the
    /// transaction attempts to verify the merkle path to G, it can do so because F and B' are in
    /// the merkle store. Note that B' is in the store because the transaction inserted it into the
    /// merkle store as part of updating E, not because we inserted it. B is present in the store,
    /// but is simply ignored for the purpose of verifying G's inclusion.
    ///
    /// ## Foreign Accounts
    ///
    /// Foreign accounts are read-only and so they cannot change throughout transaction execution.
    /// This means their _current_ vault root is always equivalent to their _initial_ vault root.
    /// So, for foreign accounts, just like for the native account, we also always request
    /// witnesses for the initial vault root.
    async fn on_account_vault_asset_witness_requested(
        &mut self,
        account_id: AccountId,
        vault_root: Word,
        asset_id: AssetId,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        let asset_witnesses = self
            .base_host
            .store()
            .get_vault_asset_witnesses(account_id, vault_root, BTreeSet::from_iter([asset_id]))
            .await
            .map_err(|err| TransactionKernelError::GetVaultAssetWitness {
                vault_root,
                asset_id,
                source: err,
            })?;

        self.lazy_loaded_data
            .asset_witnesses
            .extend(asset_witnesses.iter().cloned().map(|witness| (account_id, witness)));

        Ok(asset_witnesses.into_iter().flat_map(asset_witness_to_advice_mutation).collect())
    }

    /// Handles a request for a [`NoteScript`] during transaction execution when the script is not
    /// already in the advice provider.
    ///
    /// Standard note scripts (P2ID, etc.) are resolved directly from [`StandardNote`], avoiding a
    /// data store round-trip. Non-standard scripts are fetched from the [`DataStore`].
    ///
    /// The resolved script is used to build a [`NoteRecipient`], which is then used to create
    /// an [`OutputNoteBuilder`]. This function is only called for notes where the script is not
    /// already in the advice provider.
    ///
    /// # Errors
    /// Returns an error if:
    /// - The note is public and the script is not found in the data store.
    /// - Constructing the recipient with the fetched script does not match the expected recipient
    ///   digest.
    /// - The data store returns an error when fetching the script.
    async fn on_note_script_requested(
        &mut self,
        note_idx: usize,
        recipient_digest: Word,
        script_root: Word,
        metadata: PartialNoteMetadata,
        note_storage: NoteStorage,
        serial_num: Word,
    ) -> Result<Vec<AdviceMutation>, TransactionKernelError> {
        // Resolve standard note scripts directly, avoiding a data store round-trip.
        let script_root = NoteScriptRoot::from_raw(script_root);
        let note_script: Option<NoteScript> =
            if let Some(standard_note) = StandardNote::from_script_root(script_root) {
                Some(standard_note.script())
            } else {
                self.base_host.store().get_note_script(script_root).await.map_err(|err| {
                    TransactionKernelError::other_with_source(
                        "failed to retrieve note script from data store",
                        err,
                    )
                })?
            };

        match note_script {
            Some(note_script) => {
                let script_felts = note_script.to_elements();
                self.lazy_loaded_data.note_scripts.push(note_script.clone());
                let recipient = NoteRecipient::new(serial_num, note_script, note_storage);

                if recipient.digest() != recipient_digest {
                    return Err(TransactionKernelError::other(format!(
                        "recipient digest is {recipient_digest}, but recipient constructed from raw inputs has digest {}",
                        recipient.digest()
                    )));
                }

                self.base_host.output_note_from_recipient(note_idx, metadata, recipient)?;

                Ok(vec![AdviceMutation::extend_map(AdviceMap::from_iter([(
                    Word::from(script_root),
                    script_felts,
                )]))])
            },
            None if metadata.is_private() => {
                self.base_host.output_note_from_recipient_digest(
                    note_idx,
                    metadata,
                    recipient_digest,
                )?;

                Ok(Vec::new())
            },
            None => Err(TransactionKernelError::other(format!(
                "note script with root {} not found in data store for public note",
                Word::from(script_root),
            ))),
        }
    }

    /// Consumes `self` and returns the account delta, input and output notes, logs, transaction
    /// progress, and lazy loaded data.
    #[allow(clippy::type_complexity)]
    pub(crate) fn into_parts(
        self,
    ) -> (
        AccountPatch,
        InputNotes<InputNote>,
        Vec<RawOutputNote>,
        TransactionLogs,
        TransactionProgress,
        LazyLoadedData,
        CodePatch,
    ) {
        let (account_patch, input_notes, output_notes, logs) = self.base_host.into_parts();

        (
            account_patch,
            input_notes,
            output_notes,
            logs,
            self.tx_progress,
            self.lazy_loaded_data,
            self.code_patch.expect("code patch should have been built"),
        )
    }

    /// Consumes `self` and returns the transaction progress and lazy loaded data for the notes
    /// checker.
    ///
    /// The checker cannot call `into_parts` as it would panic when constructing the patch on an
    /// erroneous transaction.
    pub(crate) fn into_notes_checker_parts(self) -> (TransactionProgress, LazyLoadedData) {
        (self.tx_progress, self.lazy_loaded_data)
    }
}

// LAZY LOADED DATA
// ================================================================================================

/// The data the host loaded lazily during transaction execution.
///
/// Adding it to the [`TransactionInputs`] lets the transaction be re-executed (e.g. to prove it)
/// without fetching the data again.
#[derive(Debug, Default)]
pub(crate) struct LazyLoadedData {
    /// The foreign accounts the transaction accessed.
    foreign_accounts: Vec<AccountInputs>,

    /// The scripts of output notes whose script was not in the advice provider.
    note_scripts: Vec<NoteScript>,

    /// The signatures the authenticator generated.
    signatures: Vec<BoundSignature>,

    /// The asset witnesses, tagged with the ID of the account whose vault they belong to.
    ///
    /// They are fetched against the initial vault roots, so they fit the initial partial accounts.
    asset_witnesses: Vec<(AccountId, AssetWitness)>,

    /// The storage map witnesses, tagged with the ID of the account whose storage they belong to.
    ///
    /// They are fetched against the initial map roots, so they fit the initial partial accounts.
    storage_map_witnesses: Vec<(AccountId, StorageMapWitness)>,

    /// The code witnesses that the kernel verified.
    code_witnesses: BTreeMap<ProcedureRoot, CodeWitness>,
}

impl LazyLoadedData {
    /// Adds the lazy loaded data to the provided transaction inputs.
    ///
    /// # Errors
    ///
    /// Returns an error if the inputs reject any of the data.
    pub(crate) fn add_to(
        self,
        tx_inputs: &mut TransactionInputs,
    ) -> Result<(), TransactionInputError> {
        for foreign_account in self.foreign_accounts {
            tx_inputs.add_foreign_account(foreign_account)?;
        }
        for note_script in self.note_scripts {
            tx_inputs.add_note_script(note_script);
        }
        for signature in self.signatures {
            tx_inputs.add_signature(signature)?;
        }
        // Witnesses can belong to foreign accounts, so add witnesses after foreign accounts.
        for (account_id, witness) in self.asset_witnesses {
            tx_inputs.add_asset_witnesses(account_id, [witness])?;
        }
        for (account_id, witness) in self.storage_map_witnesses {
            tx_inputs.add_storage_map_witnesses(account_id, [witness])?;
        }
        tx_inputs.add_code_witnesses(self.code_witnesses.into_values())?;

        Ok(())
    }
}

// HOST IMPLEMENTATION
// ================================================================================================

impl<STORE, AUTH> BaseHost for TransactionExecutorHost<'_, '_, STORE, AUTH>
where
    STORE: DataStore + Sync,
    AUTH: TransactionAuthenticator + Sync,
{
    fn get_label_and_source_file(
        &self,
        location: &Location,
    ) -> (SourceSpan, Option<Arc<SourceFile>>) {
        let source_manager = self.source_manager.as_ref();
        let maybe_file = source_manager.get_by_uri(location.uri());
        let span = source_manager.location_to_span(location.clone()).unwrap_or_default();
        (span, maybe_file)
    }

    fn resolve_event(&self, event_id: EventId) -> Option<&EventName> {
        self.base_host.resolve_event(event_id)
    }
}

impl<STORE, AUTH> Host for TransactionExecutorHost<'_, '_, STORE, AUTH>
where
    STORE: DataStore + Sync,
    AUTH: TransactionAuthenticator + Sync,
{
    fn get_mast_forest(
        &self,
        node_digest: &Word,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, MastForestLoadError>> {
        let script_forest = self.base_host.scripts_mast_store().get(node_digest);
        let procedure_root = ProcedureRoot::from_raw(*node_digest);

        async move {
            if script_forest.is_some() {
                return Ok(script_forest);
            }

            self.base_host
                .store()
                .get_mast_forest(procedure_root)
                .await
                .map_err(|error| Box::new(error) as MastForestLoadError)
        }
    }

    fn on_event(
        &mut self,
        process: &ProcessorState,
    ) -> impl FutureMaybeSend<Result<Vec<AdviceMutation>, EventError>> {
        let core_lib_event_result = self.base_host.handle_core_lib_events(process);

        // If the event was handled by a core lib handler (Ok(Some)), we will return the result from
        // within the async block below. So, we only need to extract th tx event if the event was
        // not yet handled (Ok(None)).
        let tx_event_result = match core_lib_event_result {
            Ok(None) => Some(TransactionEvent::extract(&self.base_host, process)),
            _ => None,
        };

        async move {
            if let Some(mutations) = core_lib_event_result? {
                return Ok(mutations);
            }

            // The outer None means the event was handled by core lib handlers.
            let Some(tx_event_result) = tx_event_result else {
                return Ok(Vec::new());
            };
            // The inner None means the transaction event ID does not need to be handled.
            let Some(tx_event) = tx_event_result? else {
                return Ok(Vec::new());
            };

            let result = match tx_event {
                TransactionEvent::AccountBeforeForeignLoad { foreign_account_id: account_id } => {
                    self.on_foreign_account_requested(account_id).await
                },

                TransactionEvent::AccountVaultAfterAssetUpdate { patch } => {
                    self.base_host.on_account_vault_after_remove_asset(patch)
                },

                TransactionEvent::AccountBeforeAssetDeltaComputation => {
                    self.base_host.on_account_before_asset_delta_computation()
                },

                TransactionEvent::AccountOnAssetDeltaComputation { delta: update } => {
                    self.base_host.on_account_on_asset_delta_computation(update)
                },

                TransactionEvent::AccountPushPatchCommitmentBodyBlockCount => {
                    self.base_host.on_account_push_patch_commitment_body_block_count()
                },

                TransactionEvent::AccountPushDeltaCommitmentBodyBlockCount => {
                    self.base_host.on_account_push_delta_commitment_body_block_count()
                },

                TransactionEvent::AccountStorageAfterSetItem { slot_name, new_value } => {
                    self.base_host.on_account_storage_after_set_item(slot_name, new_value)
                },

                TransactionEvent::AccountStorageAfterSetMapItem {
                    slot_name,
                    key,
                    old_value: prev_map_value,
                    new_value,
                } => self.base_host.on_account_storage_after_set_map_item(
                    slot_name,
                    key,
                    prev_map_value,
                    new_value,
                ),

                TransactionEvent::AccountVaultBeforeAssetAccess {
                    account_id,
                    vault_root,
                    asset_id,
                } => {
                    self.on_account_vault_asset_witness_requested(account_id, vault_root, asset_id)
                        .await
                },

                TransactionEvent::AccountStorageBeforeMapItemAccess {
                    active_account_id,
                    map_root,
                    map_key,
                } => {
                    self.on_account_storage_map_witness_requested(
                        active_account_id,
                        map_root,
                        map_key,
                    )
                    .await
                },

                TransactionEvent::AccountAfterIncrementNonce => {
                    self.base_host.on_account_after_increment_nonce()
                },

                TransactionEvent::AccountPushProcedureIndex { code_commitment, procedure_root } => {
                    self.base_host.on_account_push_procedure_index(code_commitment, procedure_root)
                },

                TransactionEvent::AccountBeforeCodeUpgrade {
                    new_code_commitment,
                    code_upgrade,
                } => {
                    self.base_host.on_account_before_code_upgrade(new_code_commitment, code_upgrade)
                },

                TransactionEvent::NoteBeforeCreated { note_idx, metadata, recipient_data } => {
                    match recipient_data {
                        RecipientData::Digest(recipient_digest) => {
                            self.base_host.output_note_from_recipient_digest(
                                note_idx,
                                metadata,
                                recipient_digest,
                            )
                        },
                        RecipientData::Recipient(note_recipient) => self
                            .base_host
                            .output_note_from_recipient(note_idx, metadata, note_recipient),
                        RecipientData::ScriptMissing {
                            recipient_digest,
                            serial_num,
                            script_root,
                            note_storage,
                        } => {
                            self.on_note_script_requested(
                                note_idx,
                                recipient_digest,
                                script_root,
                                metadata,
                                note_storage,
                                serial_num,
                            )
                            .await
                        },
                    }
                },

                TransactionEvent::NoteBeforeAddAsset { note_idx, asset } => {
                    self.base_host.on_note_before_add_asset(note_idx, asset)
                },

                TransactionEvent::TxLogAdded(log) => {
                    self.base_host.on_log_added(log).map(|_| Vec::new())
                },

                TransactionEvent::NoteBeforeAddAttachment { note_idx, attachment } => self
                    .base_host
                    .on_note_before_add_attachment(note_idx, attachment)
                    .map(|_| Vec::new()),

                TransactionEvent::InputNoteIndexLookup { note_id } => {
                    Ok(self.base_host.on_input_note_index_lookup(note_id))
                },

                TransactionEvent::CodePatchBeforeLoaded => self.on_code_patch_before_loaded().await,

                TransactionEvent::CodePatchBeforeWitnessVerified { procedure_root } => {
                    self.on_code_patch_before_witness_verified(procedure_root).await
                },

                TransactionEvent::AuthRequest {
                    pub_key_commitment,
                    tx_summary_or_signature,
                } => match tx_summary_or_signature {
                    TxSummaryOrSignature::Signature(signature) => {
                        Ok(self.base_host.on_auth_requested(signature))
                    },
                    TxSummaryOrSignature::TxSummary(tx_summary) => {
                        if !self.in_auth_procedure {
                            Err(TransactionKernelError::AuthRequestOutsideAuthProcedure)
                        } else {
                            self.on_auth_requested(pub_key_commitment, tx_summary).await
                        }
                    },
                },

                // This always returns an error to abort the transaction.
                TransactionEvent::Unauthorized { tx_summary } => {
                    Err(TransactionKernelError::Unauthorized(Box::new(tx_summary)))
                },

                TransactionEvent::IesEcgfp5EidosSeal(request) => {
                    self.base_host.on_ies_seal_requested(request)
                },

                TransactionEvent::LinkMapSet { advice_mutation } => Ok(advice_mutation),
                TransactionEvent::LinkMapGet { advice_mutation } => Ok(advice_mutation),
                TransactionEvent::Progress(tx_progress) => match tx_progress {
                    TransactionProgressEvent::PrologueStart(clk) => {
                        self.tx_progress.start_prologue(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::PrologueEnd(clk) => {
                        self.tx_progress.end_prologue(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::NotesProcessingStart(clk) => {
                        self.tx_progress.start_notes_processing(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::NotesProcessingEnd(clk) => {
                        self.tx_progress.end_notes_processing(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::NoteExecutionStart { note_id, clk } => {
                        self.tx_progress.start_note_execution(clk, note_id);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::NoteExecutionEnd(clk) => {
                        self.tx_progress.end_note_execution(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::TxScriptProcessingStart(clk) => {
                        self.tx_progress.start_tx_script_processing(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::TxScriptProcessingEnd(clk) => {
                        self.tx_progress.end_tx_script_processing(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::EpilogueStart(clk) => {
                        self.tx_progress.start_epilogue(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::EpilogueEnd(clk) => {
                        self.tx_progress.end_epilogue(clk);
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::EpilogueAuthProcStart(clk) => {
                        self.tx_progress.start_auth_procedure(clk);
                        self.in_auth_procedure = true;
                        Ok(Vec::new())
                    },
                    TransactionProgressEvent::EpilogueAuthProcEnd(clk) => {
                        self.tx_progress.end_auth_procedure(clk);
                        self.in_auth_procedure = false;
                        Ok(Vec::new())
                    },
                },
            };

            result.map_err(EventError::from)
        }
    }
}

// HELPER FUNCTIONS
// ================================================================================================

/// Converts an [`AssetWitness`] into the set of advice mutations that need to be inserted in order
/// to access the asset.
fn asset_witness_to_advice_mutation(asset_witness: AssetWitness) -> [AdviceMutation; 2] {
    // Get the nodes in the proof and insert them into the merkle store.
    let merkle_store_ext = AdviceMutation::extend_merkle_store(asset_witness.authenticated_nodes());

    let smt_proof = SmtProof::from(asset_witness);
    let map_ext = AdviceMutation::extend_map(AdviceMap::from_iter([(
        smt_proof.leaf().hash(),
        smt_proof.leaf().to_elements().collect::<Vec<_>>(),
    )]));

    [merkle_store_ext, map_ext]
}
