//! Batch kernel benchmarks over batches of synthetic transactions.
//!
//! The transactions are built with [`MockProvenTxBuilder`], so they carry dummy proofs and are
//! never executed. This does not change the batch kernel's work: the kernel does not yet verify
//! transaction proofs, so its cost depends only on the number of transactions and notes. Once it
//! does, these figures become a lower bound.

use core::fmt;
use std::fs::write;
use std::path::Path;

use anyhow::Context;
use miden_processor::trace::TraceLenSummary;
use miden_protocol::Word;
use miden_protocol::account::{AccountId, AccountType};
use miden_protocol::batch::ProposedBatch;
use miden_protocol::note::Note;
use miden_protocol::testing::account_id::AccountIdBuilder;
use miden_protocol::transaction::{OutputNote, RawOutputNote};
use miden_standards::testing::note::NoteBuilder;
use miden_testing::{MockChain, MockProvenTxBuilder};
use miden_tx_batch::BatchExecutor;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use serde::Serialize;
use serde_json::to_string_pretty;

use crate::cycle_counting_benchmarks::utils::TraceMeasurements;

// BATCH BENCHMARKS
// ================================================================================================

/// The shape of a benchmarked batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchBenchmark {
    /// Independent transactions, each consuming `notes_per_tx` unauthenticated notes and creating
    /// `notes_per_tx` notes.
    Independent { num_txs: usize, notes_per_tx: usize },
    /// A chain of transactions where each one consumes the note the previous one created, so every
    /// note but the last output and the first input is erased within the batch.
    ChainedErasure { num_txs: usize },
}

impl BatchBenchmark {
    /// Returns all benchmarked batch shapes.
    pub fn all() -> &'static [BatchBenchmark] {
        &[
            BatchBenchmark::Independent { num_txs: 1, notes_per_tx: 1 },
            BatchBenchmark::Independent { num_txs: 8, notes_per_tx: 2 },
            BatchBenchmark::Independent { num_txs: 32, notes_per_tx: 2 },
            BatchBenchmark::Independent { num_txs: 128, notes_per_tx: 2 },
            BatchBenchmark::Independent { num_txs: 1024, notes_per_tx: 1 },
            BatchBenchmark::ChainedErasure { num_txs: 8 },
        ]
    }

    /// Returns a stable identifier for the benchmark, used as the Criterion benchmark id.
    pub fn id(&self) -> String {
        match self {
            BatchBenchmark::Independent { num_txs, notes_per_tx } => {
                format!("{num_txs}-txs-{notes_per_tx}-notes-each")
            },
            BatchBenchmark::ChainedErasure { num_txs } => format!("{num_txs}-txs-chained-erasure"),
        }
    }

    /// Builds a proposed batch of this shape on top of a fresh mock chain.
    pub fn build(&self) -> anyhow::Result<ProposedBatch> {
        let mut chain = MockChain::builder().build().context("failed to build mock chain")?;
        chain.prove_next_block().context("failed to prove block")?;
        let reference_block = chain.block_header(0);

        let mut notes = NoteFactory::default();
        let transactions = match *self {
            BatchBenchmark::Independent { num_txs, notes_per_tx } => (0..num_txs)
                .map(|tx_index| {
                    let input_notes = notes.take(notes_per_tx);
                    let output_notes = to_output_notes(notes.take(notes_per_tx))?;
                    mock_tx(tx_index)
                        .reference_block(&reference_block)
                        .unauthenticated_notes(input_notes)
                        .output_notes(output_notes)
                        .build()
                })
                .collect::<anyhow::Result<Vec<_>>>()?,
            BatchBenchmark::ChainedErasure { num_txs } => {
                let mut consumed = notes.take(1);
                let mut transactions = Vec::with_capacity(num_txs);
                for tx_index in 0..num_txs {
                    let created = notes.take(1);
                    transactions.push(
                        mock_tx(tx_index)
                            .reference_block(&reference_block)
                            .unauthenticated_notes(consumed)
                            .output_notes(to_output_notes(created.clone())?)
                            .build()?,
                    );
                    consumed = created;
                }
                transactions
            },
        };

        chain.propose_transaction_batch(transactions).context("failed to propose batch")
    }
}

impl fmt::Display for BatchBenchmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            BatchBenchmark::Independent { num_txs, notes_per_tx } => write!(
                f,
                "{}, each consuming and creating {}",
                count(num_txs, "transaction"),
                count(notes_per_tx, "note")
            ),
            BatchBenchmark::ChainedErasure { num_txs } => write!(
                f,
                "{}, each consuming the note the previous one created",
                count(num_txs, "transaction")
            ),
        }
    }
}

/// Returns `count` followed by `noun`, pluralized unless `count` is one.
fn count(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// Returns a builder for a mock transaction against a distinct private account.
fn mock_tx(tx_index: usize) -> MockProvenTxBuilder {
    let account_id: AccountId = AccountIdBuilder::new()
        .account_type(AccountType::Private)
        .build_with_rng(&mut SmallRng::seed_from_u64(tx_index as u64));
    let state = u32::try_from(tx_index + 1).expect("transaction count should fit in a u32");
    let final_commitment = Word::from([state, 0, 0, 0]);

    MockProvenTxBuilder::with_account(account_id, Word::empty(), final_commitment)
}

/// Converts notes into full output notes.
fn to_output_notes(notes: Vec<Note>) -> anyhow::Result<Vec<OutputNote>> {
    notes
        .into_iter()
        .map(|note| RawOutputNote::Full(note).into_output_note().map_err(Into::into))
        .collect()
}

/// Creates distinct notes that share one script.
struct NoteFactory {
    next_seed: u64,
    template: Note,
}

impl Default for NoteFactory {
    fn default() -> Self {
        Self {
            next_seed: 1,
            template: Self::note(0, None),
        }
    }
}

impl NoteFactory {
    /// Returns the next `count` notes.
    fn take(&mut self, count: usize) -> Vec<Note> {
        (0..count)
            .map(|_| {
                self.next_seed += 1;
                Self::note(self.next_seed, Some(&self.template))
            })
            .collect()
    }

    fn note(seed: u64, template: Option<&Note>) -> Note {
        let sender = AccountIdBuilder::new().build_with_seed([1; 32]);
        let builder = NoteBuilder::new(sender, SmallRng::seed_from_u64(seed));
        let builder = match template {
            Some(template) => builder.script(template.script().clone()),
            None => builder,
        };
        builder.build().expect("mock note should build")
    }
}

// MEASUREMENTS
// ================================================================================================

/// Executes the batch kernel over the batch and returns the trace lengths of its execution.
pub fn measure_trace(batch: ProposedBatch) -> anyhow::Result<TraceLenSummary> {
    let provable = BatchExecutor::new().execute(batch).context("failed to execute batch")?;
    let (_proposed_batch, witness, _precompile_witnesses) = provable.into_parts();
    let trace = witness
        .build_trace(&miden_vm_stark::memory::default_budget())
        .context("failed to build trace from the batch kernel's witness")?;

    Ok(*trace.trace_len_summary())
}

/// The measurements of one benchmarked batch, as written to the JSON file.
#[derive(Debug, Clone, Serialize)]
struct BatchMeasurements {
    num_transactions: usize,
    num_input_notes: usize,
    num_output_notes: usize,
    trace: TraceMeasurements,
}

/// Builds, executes and measures every batch benchmark and writes the results to the JSON file at
/// the given path.
pub fn write_batch_bench_results(path: &Path) -> anyhow::Result<()> {
    let mut results = serde_json::Map::new();
    for bench in BatchBenchmark::all() {
        let batch = bench.build().with_context(|| format!("failed to build batch `{bench}`"))?;
        let measurements = BatchMeasurements {
            num_transactions: batch.transactions().len(),
            num_input_notes: batch
                .transactions()
                .iter()
                .map(|tx| usize::from(tx.input_notes().num_notes()))
                .sum(),
            num_output_notes: batch
                .transactions()
                .iter()
                .map(|tx| tx.output_notes().num_notes())
                .sum(),
            trace: TraceMeasurements::from(
                measure_trace(batch)
                    .with_context(|| format!("failed to measure batch `{bench}`"))?,
            ),
        };
        results.insert(bench.to_string(), serde_json::to_value(measurements)?);
    }

    let json = to_string_pretty(&results).context("failed to serialize batch benchmark results")?;
    write(path, json + "\n").context("failed to write batch benchmark results")
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Every benchmarked batch builds and executes, and the chained-erasure batch erases all
    /// notes but its first input and last output.
    #[test]
    fn batch_benchmarks_build_and_execute() -> anyhow::Result<()> {
        for bench in BatchBenchmark::all() {
            let batch = bench.build()?;
            if let BatchBenchmark::ChainedErasure { .. } = bench {
                assert_eq!(batch.input_notes().num_notes(), 1);
                assert_eq!(batch.output_notes().len(), 1);
            }
            BatchExecutor::new().execute(batch)?;
        }
        Ok(())
    }
}
