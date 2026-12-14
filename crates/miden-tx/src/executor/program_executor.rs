use miden_processor::advice::AdviceInputs;
use miden_processor::{
    ExecutionError,
    ExecutionOptions,
    ExecutionOutput,
    FutureMaybeSend,
    Host,
    PackageSourceDebugContext,
    Processor,
    Program,
    StackInputs,
};

/// An execution engine for transaction programs, view scripts, and note consumption checks.
///
/// Implement this trait to supply an executor that records coverage or supports a debugger. The
/// executor receives the same inputs and source context as ordinary execution. It must preserve
/// the source diagnostics and underlying failure in [`ExecutionError`]. Witness recording for
/// proving is independent of this trait.
pub trait ProgramExecutor {
    /// Prepares an execution and returns the future that runs it with the supplied host.
    ///
    /// Return initialization errors directly, before polling the future. The note consumption
    /// checker distinguishes these errors from failures during execution.
    fn execute<'a, H: Host + Send + 'a>(
        program: &'a Program,
        stack_inputs: StackInputs,
        advice_inputs: AdviceInputs,
        options: ExecutionOptions,
        source_context: Option<PackageSourceDebugContext<'a>>,
        host: &'a mut H,
    ) -> Result<impl FutureMaybeSend<Result<ExecutionOutput, ExecutionError>> + 'a, ExecutionError>;
}

/// The default program executor, backed by the VM's [`Processor`].
pub struct DefaultProgramExecutor;

impl ProgramExecutor for DefaultProgramExecutor {
    fn execute<'a, H: Host + Send + 'a>(
        program: &'a Program,
        stack_inputs: StackInputs,
        advice_inputs: AdviceInputs,
        options: ExecutionOptions,
        source_context: Option<PackageSourceDebugContext<'a>>,
        host: &'a mut H,
    ) -> Result<impl FutureMaybeSend<Result<ExecutionOutput, ExecutionError>> + 'a, ExecutionError>
    {
        let plan = Processor::new(program)
            .with_stack_inputs(stack_inputs)
            .with_advice(advice_inputs)
            .with_options(options)
            .with_source_context(source_context)
            .execute()
            .prepare()?;
        Ok(plan.run(host))
    }
}
