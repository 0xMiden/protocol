use miden_processor::{DefaultHost, ExecutionOptions, Processor};
use miden_protocol::block::{BlockKernel, BlockOutputs, ProposedBlock};

use crate::{BlockProverError, ExecutedBlock};

// BLOCK EXECUTOR
// ================================================================================================

/// Executes the block kernel over a [`ProposedBlock`], producing an [`ExecutedBlock`].
#[derive(Debug, Clone)]
pub struct BlockExecutor {
    execution_options: ExecutionOptions,
}

impl BlockExecutor {
    /// Creates a new [`BlockExecutor`] instance with the default [`ExecutionOptions`].
    pub fn new() -> Self {
        Self {
            execution_options: ExecutionOptions::default(),
        }
    }

    /// Sets the [`ExecutionOptions`] used while executing and returns the resulting executor.
    ///
    /// This will overwrite any previously set options.
    #[must_use]
    pub fn with_execution_options(mut self, execution_options: ExecutionOptions) -> Self {
        self.execution_options = execution_options;
        self
    }

    /// Returns the [`ExecutionOptions`] this executor uses.
    pub fn execution_options(&self) -> ExecutionOptions {
        self.execution_options.clone()
    }

    /// Runs the block kernel over the [`ProposedBlock`], returning an [`ExecutedBlock`] that can be
    /// passed to [`LocalBlockProver::prove`](crate::LocalBlockProver::prove).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the block kernel program fails to execute;
    /// - the kernel output stack fails to parse.
    pub fn execute(
        &self,
        proposed_block: ProposedBlock,
    ) -> Result<ExecutedBlock, BlockProverError> {
        let (stack_inputs, advice_inputs) = BlockKernel::prepare_inputs(&proposed_block);

        let program = BlockKernel::main();
        let witness = Processor::new(&program)
            .with_stack_inputs(stack_inputs)
            .with_advice(advice_inputs)
            .with_options(self.execution_options.clone())
            .record_witness()
            .run_sync(&mut DefaultHost::default())
            .map_err(BlockProverError::BlockKernelExecutionFailed)?
            .witness;

        // Parse and validate the output stack shape (padding cells are zero); the actual output
        // values themselves are not checked until the kernel computes them.
        let block_outputs = BlockOutputs::parse(witness.claim().stack_outputs())
            .map_err(BlockProverError::BlockKernelOutputInvalid)?;

        Ok(ExecutedBlock::new(proposed_block, witness, block_outputs))
    }
}

impl Default for BlockExecutor {
    fn default() -> Self {
        Self::new()
    }
}
