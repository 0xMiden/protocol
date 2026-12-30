use crate::Word;
use crate::transaction::TransactionScript;
use crate::vm::AdviceMap;

// PREPARED TRANSACTION SCRIPT
// ================================================================================================

/// A [`TransactionScript`] together with the arguments and the advice map entries it needs to
/// execute.
///
/// Keeping these together ensures that the data a script reads from the advice provider is not lost
/// on the way to the transaction. Set it on a transaction with
/// [`TransactionArgs::with_prepared_tx_script`](crate::transaction::TransactionArgs::with_prepared_tx_script).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedTransactionScript {
    script: TransactionScript,
    script_args: Word,
    advice_map: AdviceMap,
}

impl PreparedTransactionScript {
    /// Creates a new [`PreparedTransactionScript`] from the script, its arguments and the advice
    /// map entries it reads.
    pub fn new(script: TransactionScript, script_args: Word, advice_map: AdviceMap) -> Self {
        Self { script, script_args, advice_map }
    }

    /// Returns a reference to the transaction script.
    pub fn script(&self) -> &TransactionScript {
        &self.script
    }

    /// Returns the transaction script arguments.
    pub fn script_args(&self) -> Word {
        self.script_args
    }

    /// Returns a reference to the advice map entries the script reads.
    pub fn advice_map(&self) -> &AdviceMap {
        &self.advice_map
    }

    /// Consumes self and returns the script, its arguments and its advice map entries.
    pub fn into_parts(self) -> (TransactionScript, Word, AdviceMap) {
        (self.script, self.script_args, self.advice_map)
    }
}
