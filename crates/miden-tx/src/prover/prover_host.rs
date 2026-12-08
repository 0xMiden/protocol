use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use miden_processor::advice::AdviceMutation;
use miden_processor::event::EventError;
use miden_processor::{
    BaseHost,
    LoadedMastForest,
    MastForestLoadError,
    MastForestStore,
    ProcessorState,
};
use miden_protocol::Word;
use miden_protocol::account::{AccountPatch, PartialAccount};
use miden_protocol::assembly::debuginfo::Location;
use miden_protocol::assembly::{SourceFile, SourceSpan};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::PartialCodeTree;
use miden_protocol::note::NoteRecipient;
use miden_protocol::transaction::{
    IesSealSeed,
    InputNote,
    InputNotes,
    RawOutputNote,
    TransactionCodePatch,
    TransactionLogs,
};
use miden_protocol::vm::{EventId, EventName};
use miden_prover::SyncHost;

use crate::host::{
    RecipientData,
    ScriptMastForestStore,
    TransactionBaseHost,
    TransactionEvent,
    TxSummaryOrSignature,
    code_patch_advice,
};
use crate::{AccountProcedureIndexMap, TransactionKernelError};

/// The transaction prover host is responsible for handling [`SyncHost`] requests made by the
/// transaction kernel during proving.
pub struct TransactionProverHost<'store, STORE>
where
    STORE: MastForestStore,
{
    /// The underlying base transaction host.
    base_host: TransactionBaseHost<'store, STORE>,
}

impl<'store, STORE> TransactionProverHost<'store, STORE>
where
    STORE: MastForestStore,
{
    // CONSTRUCTORS
    // --------------------------------------------------------------------------------------------

    /// Creates a new [`TransactionProverHost`] instance from the provided inputs.
    ///
    /// The code patch is the patch of the executed transaction. The expected output note recipients
    /// are the ones of the transaction arguments.
    ///
    /// # Errors
    ///
    /// Returns an error if the host cannot be created.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account: &PartialAccount,
        input_notes: InputNotes<InputNote>,
        block_commitments: BTreeMap<BlockNumber, Word>,
        mast_store: &'store STORE,
        scripts_mast_store: ScriptMastForestStore,
        acct_procedure_index_map: AccountProcedureIndexMap,
        code_tree: PartialCodeTree,
        code_patch: TransactionCodePatch,
        expected_output_note_recipients: Vec<NoteRecipient>,
        ies_seal_seed: Option<IesSealSeed>,
    ) -> Result<Self, TransactionKernelError> {
        let mut base_host = TransactionBaseHost::new(
            account,
            input_notes,
            block_commitments,
            mast_store,
            scripts_mast_store,
            acct_procedure_index_map,
            code_tree,
            expected_output_note_recipients,
            ies_seal_seed,
        )?;

        base_host.set_code_patch(code_patch);

        Ok(Self { base_host })
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Consumes `self` and returns the account patch, input and output notes and transaction logs.
    pub fn into_parts(
        self,
    ) -> (AccountPatch, InputNotes<InputNote>, Vec<RawOutputNote>, TransactionLogs) {
        let (account_patch, input_notes, output_notes, logs, _) = self.base_host.into_parts();
        (account_patch, input_notes, output_notes, logs)
    }
}

// HOST IMPLEMENTATION
// ================================================================================================

impl<STORE> BaseHost for TransactionProverHost<'_, STORE>
where
    STORE: MastForestStore,
{
    fn get_label_and_source_file(
        &self,
        _location: &Location,
    ) -> (SourceSpan, Option<Arc<SourceFile>>) {
        // For the prover, we assume that the transaction witness is a successfully executed
        // transaction and so there should be no need to provide the actual source manager, as it
        // is only used to improve error message quality which we shouldn't run into here.
        (SourceSpan::UNKNOWN, None)
    }

    fn resolve_event(&self, event_id: EventId) -> Option<&EventName> {
        self.base_host.resolve_event(event_id)
    }
}

impl<STORE> SyncHost for TransactionProverHost<'_, STORE>
where
    STORE: MastForestStore,
{
    fn get_mast_forest(
        &self,
        node_digest: &Word,
    ) -> Result<Option<LoadedMastForest>, MastForestLoadError> {
        Ok(self
            .base_host
            .scripts_mast_store()
            .get(node_digest)
            .or_else(|| self.base_host.store().get(node_digest)))
    }

    fn on_event(&mut self, process: &ProcessorState) -> Result<Vec<AdviceMutation>, EventError> {
        self.on_event_sync(process)
    }
}

impl<STORE> TransactionProverHost<'_, STORE>
where
    STORE: MastForestStore,
{
    fn on_event_sync(
        &mut self,
        process: &ProcessorState,
    ) -> Result<Vec<AdviceMutation>, EventError> {
        if let Some(advice_mutations) = self.base_host.handle_core_lib_events(process)? {
            return Ok(advice_mutations);
        }

        let tx_event =
            TransactionEvent::extract(&self.base_host, process).map_err(EventError::from)?;

        // None means the event ID does not need to be handled.
        let Some(tx_event) = tx_event else {
            return Ok(Vec::new());
        };

        let result = match tx_event {
            // Foreign account data and witnesses should be in the advice provider at
            // proving time, so there is nothing to do.
            TransactionEvent::AccountBeforeForeignLoad { .. } => Ok(Vec::new()),

            TransactionEvent::AccountVaultAfterAssetUpdate { patch } => {
                self.base_host.on_account_vault_after_remove_asset(patch)
            },

            TransactionEvent::AccountBeforeAssetDeltaComputation => {
                self.base_host.on_account_before_asset_delta_computation()
            },

            TransactionEvent::AccountOnAssetDeltaComputation { delta } => {
                self.base_host.on_account_on_asset_delta_computation(delta)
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
                old_value,
                new_value,
            } => self
                .base_host
                .on_account_storage_after_set_map_item(slot_name, key, old_value, new_value),

            // Access witnesses should be in the advice provider at proving time.
            TransactionEvent::AccountVaultBeforeAssetAccess { .. } => Ok(Vec::new()),
            TransactionEvent::AccountStorageBeforeMapItemAccess { .. } => Ok(Vec::new()),

            TransactionEvent::AccountAfterIncrementNonce => {
                self.base_host.on_account_after_increment_nonce()
            },

            TransactionEvent::AccountPushProcedureIndex { code_commitment, procedure_root } => {
                self.base_host.on_account_push_procedure_index(code_commitment, procedure_root)
            },

            TransactionEvent::AccountBeforeCodeUpgrade { new_code_commitment, code_upgrade } => {
                self.base_host.on_account_before_code_upgrade(new_code_commitment, code_upgrade)
            },

            TransactionEvent::NoteBeforeCreated { note_idx, metadata, recipient_data } => {
                match recipient_data {
                    RecipientData::Digest(recipient_digest) => self
                        .base_host
                        .output_note_from_recipient_digest(note_idx, metadata, recipient_digest),
                    RecipientData::Recipient(note_recipient) => self
                        .base_host
                        .output_note_from_recipient(note_idx, metadata, note_recipient),
                }
            },

            TransactionEvent::NoteBeforeAddAsset { note_idx, asset } => {
                self.base_host.on_note_before_add_asset(note_idx, asset).map(|_| Vec::new())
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

            // The code witnesses are in the transaction inputs at proving time.
            TransactionEvent::CodePatchBeforeLoaded => {
                let code_patch = self.base_host.code_patch().ok_or_else(|| {
                    TransactionKernelError::other("code patch should be set at construction")
                })?;
                Ok(Vec::from([code_patch_advice(code_patch)]))
            },

            TransactionEvent::CodePatchBeforeWitnessVerified { procedure_root } => {
                self.base_host.on_code_patch_before_witness_verified(procedure_root)
            },

            TransactionEvent::AuthRequest { tx_summary_or_signature, .. } => {
                if let TxSummaryOrSignature::Signature(signature) = tx_summary_or_signature {
                    Ok(self.base_host.on_auth_requested(signature))
                } else {
                    Err(TransactionKernelError::other(
                        "signatures should be in the advice provider at proving time",
                    ))
                }
            },

            TransactionEvent::Unauthorized { tx_summary } => {
                Err(TransactionKernelError::other(format!(
                    "unexpected unauthorized event during proving with tx summary commitment {}",
                    tx_summary.to_commitment()
                )))
            },

            TransactionEvent::IesEcgfp5EidosSeal(request) => {
                self.base_host.on_ies_seal_requested(request)
            },

            TransactionEvent::LinkMapSet { advice_mutation } => Ok(advice_mutation),
            TransactionEvent::LinkMapGet { advice_mutation } => Ok(advice_mutation),

            // We do not track tx progress during proving.
            TransactionEvent::Progress(_) => Ok(Vec::new()),
        };

        result.map_err(EventError::from)
    }
}
