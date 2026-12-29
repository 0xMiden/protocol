use miden_verifier::ExecutionClaim;

use super::{
    ExecutedTransaction,
    InputNote,
    InputNotes,
    RawOutputNotes,
    TransactionCommitments,
    TransactionId,
    TransactionKernel,
    TransactionLogs,
};
use crate::Word;
use crate::account::AccountPatch;
use crate::block::BlockNumber;
use crate::transaction::TransactionCodePatch;

// TRANSACTION EFFECTS
// ================================================================================================

/// The effects of an executed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionEffects {
    transaction_id: TransactionId,
    initial_state_commitment: Word,
    final_state_commitment: Word,
    account_patch: AccountPatch,
    input_notes: InputNotes<InputNote>,
    output_notes: RawOutputNotes,
    ref_block_number: BlockNumber,
    ref_block_commitment: Word,
    expiration_block_num: BlockNumber,
    logs: TransactionLogs,
    code_patch: TransactionCodePatch,
}

#[bon::bon]
impl TransactionEffects {
    // CONSTRUCTOR
    // --------------------------------------------------------------------------------------------

    /// Returns new [`TransactionEffects`] instantiated from the provided data.
    ///
    /// The [`TransactionId`] is computed from the account state, note, logs and code patch
    /// commitments.
    #[builder]
    pub fn new(
        initial_state_commitment: Word,
        final_state_commitment: Word,
        account_patch: AccountPatch,
        input_notes: InputNotes<InputNote>,
        output_notes: RawOutputNotes,
        ref_block_number: BlockNumber,
        ref_block_commitment: Word,
        expiration_block_num: BlockNumber,
        logs: TransactionLogs,
        code_patch: TransactionCodePatch,
    ) -> Self {
        let transaction_id = TransactionId::new(TransactionCommitments::new(
            initial_state_commitment,
            final_state_commitment,
            input_notes.commitment(),
            output_notes.commitment(),
            logs.commitment(),
            code_patch.commitment(),
        ));

        Self {
            transaction_id,
            initial_state_commitment,
            final_state_commitment,
            account_patch,
            input_notes,
            output_notes,
            ref_block_number,
            ref_block_commitment,
            expiration_block_num,
            logs,
            code_patch,
        }
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the complete local transaction logs.
    pub fn logs(&self) -> &TransactionLogs {
        &self.logs
    }

    /// Returns the commitment included in the transaction ID and proof.
    pub fn logs_commitment(&self) -> Word {
        self.logs.commitment()
    }

    /// Returns the code patch of the transaction.
    pub fn code_patch(&self) -> &TransactionCodePatch {
        &self.code_patch
    }

    /// Returns the unique identifier of the transaction that produced these effects.
    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// Returns the commitment to the account state before the transaction was executed.
    pub fn initial_state_commitment(&self) -> Word {
        self.initial_state_commitment
    }

    /// Returns the commitment to the account state after the transaction was executed.
    pub fn final_state_commitment(&self) -> Word {
        self.final_state_commitment
    }

    /// Returns the patch describing the update from the initial to the final account state.
    pub fn account_patch(&self) -> &AccountPatch {
        &self.account_patch
    }

    /// Returns the notes consumed by the transaction.
    pub fn input_notes(&self) -> &InputNotes<InputNote> {
        &self.input_notes
    }

    /// Returns the notes created by the transaction.
    pub fn output_notes(&self) -> &RawOutputNotes {
        &self.output_notes
    }

    /// Returns the number of the block against which the transaction was executed.
    pub fn ref_block_number(&self) -> BlockNumber {
        self.ref_block_number
    }

    /// Returns the commitment to the block against which the transaction was executed.
    pub fn ref_block_commitment(&self) -> Word {
        self.ref_block_commitment
    }

    /// Returns the block number at which the transaction will expire.
    pub fn expiration_block_num(&self) -> BlockNumber {
        self.expiration_block_num
    }

    // CONVERSIONS
    // --------------------------------------------------------------------------------------------

    /// Returns the claim that executing the transaction kernel with these effects produces.
    ///
    /// The claim binds the program and the public inputs and outputs of the transaction to an
    /// execution witness.
    pub fn to_execution_claim(&self) -> ExecutionClaim {
        let stack_inputs = TransactionKernel::build_input_stack(
            self.account_patch.id(),
            self.initial_state_commitment,
            self.input_notes.commitment(),
            self.ref_block_commitment,
            self.ref_block_number,
        );
        let stack_outputs = TransactionKernel::build_output_stack(
            self.final_state_commitment,
            self.account_patch.to_commitment(),
            self.output_notes.commitment(),
            self.code_patch.commitment(),
            self.expiration_block_num,
            self.logs.commitment(),
        );

        ExecutionClaim::from_program_info(
            TransactionKernel::program_info(),
            stack_inputs,
            stack_outputs,
        )
    }

    /// Consumes self and returns the initial and final state commitments, the account patch, the
    /// input and output notes, the reference block number and commitment, the expiration block
    /// number, the logs and the code patch.
    pub fn into_parts(
        self,
    ) -> (
        Word,
        Word,
        AccountPatch,
        InputNotes<InputNote>,
        RawOutputNotes,
        BlockNumber,
        Word,
        BlockNumber,
        TransactionLogs,
        TransactionCodePatch,
    ) {
        (
            self.initial_state_commitment,
            self.final_state_commitment,
            self.account_patch,
            self.input_notes,
            self.output_notes,
            self.ref_block_number,
            self.ref_block_commitment,
            self.expiration_block_num,
            self.logs,
            self.code_patch,
        )
    }
}

impl From<ExecutedTransaction> for TransactionEffects {
    fn from(tx: ExecutedTransaction) -> Self {
        let (tx_inputs, tx_outputs, account_patch, _measurements) = tx.into_parts();
        let (initial_account, ref_block, _blockchain, input_notes, _tx_args) =
            tx_inputs.into_parts();

        let expiration_block_num = tx_outputs.expiration_block_num();
        let (final_account, output_notes, logs, code_patch) = tx_outputs.into_parts();

        Self::builder()
            .initial_state_commitment(initial_account.initial_commitment())
            .final_state_commitment(final_account.to_commitment())
            .account_patch(account_patch)
            .input_notes(input_notes)
            .output_notes(output_notes)
            .ref_block_number(ref_block.block_num())
            .ref_block_commitment(ref_block.commitment())
            .expiration_block_num(expiration_block_num)
            .logs(logs)
            .code_patch(code_patch)
            .build()
    }
}
