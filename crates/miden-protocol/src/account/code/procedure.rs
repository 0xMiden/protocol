use alloc::sync::Arc;
use core::fmt::Display;

use miden_core::mast::MastForest;
use miden_core::prettier::PrettyPrint;
use miden_crypto_derive::WordWrapper;
use miden_processor::mast::{MastNode, MastNodeExt, MastNodeId};

use crate::Word;

// ACCOUNT PROCEDURE ROOT
// ================================================================================================

/// The MAST root of a public procedure in an account's interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, WordWrapper)]
pub struct AccountProcedureRoot(Word);

impl AccountProcedureRoot {
    /// The number of field elements that represent an [`AccountProcedureRoot`] in kernel memory.
    pub const NUM_ELEMENTS: usize = 4;

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns a reference to the procedure's mast root.
    pub fn mast_root(&self) -> &Word {
        &self.0
    }
}

impl Display for AccountProcedureRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_word())
    }
}

impl From<AccountProcedureRoot> for Word {
    fn from(root: AccountProcedureRoot) -> Self {
        *root.mast_root()
    }
}

// PRINTABLE PROCEDURE
// ================================================================================================

/// A printable representation of a single account procedure.
#[derive(Debug, Clone)]
pub struct PrintableProcedure {
    mast: Arc<MastForest>,
    procedure_root: AccountProcedureRoot,
    entrypoint: MastNodeId,
}

impl PrintableProcedure {
    /// Creates a new PrintableProcedure instance from its components.
    pub(crate) fn new(
        mast: Arc<MastForest>,
        procedure_root: AccountProcedureRoot,
        entrypoint: MastNodeId,
    ) -> Self {
        Self { mast, procedure_root, entrypoint }
    }

    fn entrypoint(&self) -> &MastNode {
        &self.mast[self.entrypoint]
    }

    pub(crate) fn mast_root(&self) -> &Word {
        self.procedure_root.mast_root()
    }
}

impl PrettyPrint for PrintableProcedure {
    fn render(&self) -> miden_core::prettier::Document {
        use miden_core::prettier::*;

        indent(
            4,
            const_text("begin") + nl() + self.entrypoint().to_pretty_print(&self.mast).render(),
        ) + nl()
            + const_text("end")
    }
}
