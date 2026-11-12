use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;

use miden_core_lib::PVM_PROOF_REQUEST_EVENT_NAME;
use miden_processor::advice::AdviceMutation;
use miden_processor::event::EventError;
use miden_processor::{
    BaseHost,
    Felt,
    FutureMaybeSend,
    Host,
    LoadedMastForest,
    MastForestLoadError,
    ProcessorState,
};
use miden_protocol::transaction::TransactionEventId;
use miden_protocol::vm::{EventId, EventName};
use miden_protocol::{CoreLibrary, Word};
use miden_tx::TransactionExecutorHost;
use miden_tx::auth::UnreachableAuth;

use crate::MockTransaction;

// MOCK HOST
// ================================================================================================

/// The [`MockHost`] wraps a [`TransactionExecutorHost`] and forwards event handling requests to it,
/// with the difference that it only handles a subset of the events that the executor host handles.
///
/// Why don't we always forward requests to the executor host? In some tests, when using
/// [`MockTransaction::execute_code`], we want to test that the transaction kernel fails
/// with a certain error when given invalid inputs, but the event handler in the executor host would
/// prematurely abort the transaction due to the invalid inputs. To avoid this situation, the event
/// handler can be disabled and we can test that the transaction kernel has the expected behavior
/// (e.g. even if the transaction host was malicious).
///
/// Some event handlers, such as delta or output note tracking, will similarly interfere with
/// testing a procedure in isolation and these are also turned off in this host.
pub(crate) struct MockHost<'store> {
    /// The underlying [`TransactionExecutorHost`] that the mock host will forward requests to.
    exec_host: TransactionExecutorHost<'store, 'static, MockTransaction, UnreachableAuth>,

    /// The set of event IDs that the mock host will forward to the [`TransactionExecutorHost`].
    ///
    /// Event IDs that are not in this set are not handled. This can be useful in certain test
    /// scenarios.
    handled_events: BTreeSet<EventId>,

    /// Overrides the input-note index response for tests that exercise host-claim validation.
    input_note_index_response: Option<[Felt; 2]>,

    /// Overrides the advised patch-commitment body block count for tests that exercise kernel
    /// validation of host advice.
    patch_commitment_body_block_count_response: Option<Felt>,

    /// Overrides the advised delta-commitment body block count for tests that exercise kernel
    /// validation of host advice.
    delta_commitment_body_block_count_response: Option<Felt>,

    /// Overrides the precompile mode for kernel validation of untrusted host advice.
    precompile_handling_response: Option<Felt>,
}

impl<'store> MockHost<'store> {
    /// Returns a new [`MockHost`] instance with the provided inputs.
    pub fn new(
        exec_host: TransactionExecutorHost<'store, 'static, MockTransaction, UnreachableAuth>,
    ) -> Self {
        // CoreLibrary events are always handled.
        let core_lib_handlers = CoreLibrary::default()
            .handlers()
            .into_iter()
            .map(|(handler_event_name, _)| handler_event_name.to_event_id());
        let mut handled_events = BTreeSet::from_iter(core_lib_handlers);
        handled_events.insert(PVM_PROOF_REQUEST_EVENT_NAME.to_event_id());

        // The default set of transaction events that are always handled.
        handled_events.extend(
            [
                &TransactionEventId::AccountPushProcedureIndex,
                &TransactionEventId::AccountPushPatchCommitmentBodyBlockCount,
                &TransactionEventId::AccountPushDeltaCommitmentBodyBlockCount,
                &TransactionEventId::InputNoteIndexLookup,
                &TransactionEventId::IesEcgfp5EidosSeal,
                &TransactionEventId::LinkMapSet,
                &TransactionEventId::LinkMapGet,
                &TransactionEventId::EpiloguePrecompileHandling,
            ]
            .map(TransactionEventId::event_id),
        );

        Self {
            exec_host,
            handled_events,
            input_note_index_response: None,
            patch_commitment_body_block_count_response: None,
            delta_commitment_body_block_count_response: None,
            precompile_handling_response: None,
        }
    }

    /// Overrides the input-note index response with `[note_idx, is_found]`.
    pub fn set_input_note_index_response(&mut self, response: [Felt; 2]) {
        self.input_note_index_response = Some(response);
    }

    pub fn set_precompile_handling_response(&mut self, response: Option<Felt>) {
        self.precompile_handling_response = response;
    }

    /// Overrides the advised account patch/delta commitment body block counts.
    pub fn set_account_commitment_body_block_count_response(
        &mut self,
        patch_response: Option<Felt>,
        delta_response: Option<Felt>,
    ) {
        self.patch_commitment_body_block_count_response = patch_response;
        self.delta_commitment_body_block_count_response = delta_response;
    }

    // Adds the transaction events needed for Lazy loading to the set of handled events.
    pub fn enable_lazy_loading(&mut self) {
        self.handled_events.extend(
            [
                &TransactionEventId::AccountBeforeForeignLoad,
                &TransactionEventId::AccountBeforeCodeUpgrade,
                &TransactionEventId::AccountVaultBeforeGetAsset,
                &TransactionEventId::AccountVaultBeforeAddAsset,
                &TransactionEventId::AccountVaultBeforeRemoveAsset,
                &TransactionEventId::AccountVaultBeforeMintAsset,
                &TransactionEventId::AccountVaultBeforeBurnAsset,
                &TransactionEventId::AccountVaultAfterAddAsset,
                &TransactionEventId::AccountVaultAfterRemoveAsset,
                &TransactionEventId::AccountStorageBeforeSetMapItem,
                &TransactionEventId::AccountStorageBeforeGetMapItem,
                &TransactionEventId::AccountStorageAfterSetItem,
                &TransactionEventId::AccountStorageAfterSetMapItem,
                &TransactionEventId::AccountAfterIncrementNonce,
                &TransactionEventId::AccountBeforeAssetDeltaComputation,
                &TransactionEventId::AccountOnAssetDeltaComputation,
            ]
            .map(TransactionEventId::event_id),
        );
    }
}

impl<'store> BaseHost for MockHost<'store> {
    fn get_label_and_source_file(
        &self,
        location: &miden_protocol::assembly::debuginfo::Location,
    ) -> (
        miden_protocol::assembly::debuginfo::SourceSpan,
        Option<Arc<miden_protocol::assembly::SourceFile>>,
    ) {
        self.exec_host.get_label_and_source_file(location)
    }

    fn resolve_event(&self, event_id: EventId) -> Option<&EventName> {
        self.exec_host.resolve_event(event_id)
    }
}

impl<'store> Host for MockHost<'store> {
    fn get_mast_forest(
        &self,
        node_digest: &Word,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, MastForestLoadError>> {
        self.exec_host.get_mast_forest(node_digest)
    }

    fn on_event(
        &mut self,
        process: &ProcessorState,
    ) -> impl FutureMaybeSend<Result<Vec<AdviceMutation>, EventError>> {
        let event_id = EventId::from_felt(process.get_stack_item(0));

        async move {
            if event_id == TransactionEventId::EpiloguePrecompileHandling.event_id()
                && let Some(response) = self.precompile_handling_response
            {
                return Ok(vec![AdviceMutation::extend_advice_stack_with([response])]);
            }

            if event_id == TransactionEventId::InputNoteIndexLookup.event_id()
                && let Some(response) = self.input_note_index_response
            {
                return Ok(vec![AdviceMutation::extend_advice_stack_with(response)]);
            }

            if event_id == TransactionEventId::AccountPushPatchCommitmentBodyBlockCount.event_id()
                && let Some(response) = self.patch_commitment_body_block_count_response
            {
                return Ok(vec![AdviceMutation::extend_advice_stack(
                    [response].into_iter().collect(),
                )]);
            }

            if event_id == TransactionEventId::AccountPushDeltaCommitmentBodyBlockCount.event_id()
                && let Some(response) = self.delta_commitment_body_block_count_response
            {
                return Ok(vec![AdviceMutation::extend_advice_stack(
                    [response].into_iter().collect(),
                )]);
            }

            // If the host should handle the event, delegate to the tx executor host.
            if self.handled_events.contains(&event_id) {
                self.exec_host.on_event(process).await
            } else {
                Ok(Vec::new())
            }
        }
    }
}
