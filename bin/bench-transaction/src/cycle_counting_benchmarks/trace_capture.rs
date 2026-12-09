//! Capture per-component trace lengths alongside cycle measurements.

use anyhow::{Context as _, Result};
use miden_processor::trace::TraceLenSummary;
use miden_protocol::transaction::TransactionMeasurements;
use miden_protocol::vm::ExecutionWitness;
use miden_testing::MockTransaction;

use crate::note_labels::NoteLabels;

/// Executes the transaction and builds the trace from its execution witness to capture a
/// `TraceLenSummary`. Also resolves the stable labels of the transaction's input notes, which the
/// measurements are reported under.
pub async fn capture_measurements_and_trace_summary(
    mock_tx: MockTransaction,
) -> Result<(TransactionMeasurements, TraceLenSummary, NoteLabels)> {
    let (executed, witness) = mock_tx
        .execute_provable()
        .await
        .context("failed to execute transaction")?
        .into_parts();

    let note_labels = NoteLabels::from_inputs(executed.tx_inputs());
    let trace_summary = build_trace_summary(witness)?;
    let (_tx_inputs, _tx_outputs, _account_patch, measurements) = executed.into_parts();

    Ok((measurements, trace_summary, note_labels))
}

// TODO(#2841): integrate `TraceLenSummary` into `TransactionMeasurements`. See
// https://github.com/0xMiden/protocol/issues/2841.
fn build_trace_summary(witness: ExecutionWitness) -> Result<TraceLenSummary> {
    let (vm_witness, _precompile_witness) = witness.into_parts();
    let trace = vm_witness
        .build_trace(&miden_vm_stark::memory::default_budget())
        .context("failed to build trace from execution output")?;

    Ok(*trace.trace_len_summary())
}
