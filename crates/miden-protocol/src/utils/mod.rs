use alloc::vec::Vec;

use miden_core::mast::{MastForestError, MastNode};
pub use miden_core::utils::*;
pub use miden_crypto::utils::{HexParseError, bytes_to_hex_string, hex_to_bytes};
pub use miden_utils_sync as sync;

use crate::assembly::mast::{ExternalNodeBuilder, MastForest, MastNodeId};
use crate::vm::AdviceMap;
use crate::{Felt, Word};

pub mod serde {
    pub use miden_crypto::utils::{
        BudgetedReader,
        ByteReader,
        ByteWriter,
        Deserializable,
        DeserializationError,
        Serializable,
        SliceReader,
    };
}

pub mod strings;

pub(crate) use strings::ShortCapitalString;

/// Extension methods for slices of [`Felt`]s.
pub trait FeltSliceExt {
    /// Returns the [`Word`]s formed by each consecutive [`Word::NUM_ELEMENTS`] elements, or `None`
    /// if the number of elements is not a multiple of [`Word::NUM_ELEMENTS`].
    fn to_words(&self) -> Option<Vec<Word>>;
}

impl FeltSliceExt for [Felt] {
    fn to_words(&self) -> Option<Vec<Word>> {
        let (words, []) = self.as_chunks::<{ Word::NUM_ELEMENTS }>() else {
            return None;
        };
        Some(words.iter().copied().map(Word::new).collect())
    }
}

/// Returns a [`MastForest`] that contains one external node per digest, each as a procedure root.
///
/// Such a forest references procedures without their MAST, so the VM must load the referenced
/// code from its [`MastForestStore`](miden_processor::MastForestStore) at runtime.
///
/// # Errors
///
/// Returns an error if the number of digests exceeds the maximum number of nodes in a forest.
pub(crate) fn create_external_node_forest(
    digests: impl IntoIterator<Item = Word>,
) -> Result<MastForest, MastForestError> {
    let mut nodes: IndexVec<MastNodeId, MastNode> = IndexVec::new();
    let mut roots = Vec::new();
    for digest in digests {
        let node_id = nodes
            .push(ExternalNodeBuilder::new(digest).build().into())
            .map_err(|_| MastForestError::TooManyNodes)?;
        roots.push(node_id);
    }

    MastForest::from_raw_parts(nodes, roots, AdviceMap::default())
}
