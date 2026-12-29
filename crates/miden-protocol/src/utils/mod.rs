use alloc::vec::Vec;

use miden_core::mast::{MastForestError, MastNode};
pub use miden_core::utils::*;
pub use miden_crypto::utils::{HexParseError, bytes_to_hex_string, hex_to_bytes};
pub use miden_utils_sync as sync;

use crate::assembly::mast::{ExternalNodeBuilder, MastForest, MastNodeId};
use crate::crypto::utils::{bytes_to_elements_with_padding, padded_elements_to_bytes};
use crate::vm::AdviceMap;
use crate::{Felt, WORD_SIZE, Word};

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

/// Packs `bytes` into field elements and pads them with zero elements to a whole number of words,
/// so that they can also be carried as words, e.g. in a note attachment.
///
/// The bytes are packed 7 per element, with a non-zero padding marker in the last packed element.
pub(crate) fn bytes_to_word_padded_elements(bytes: &[u8]) -> Vec<Felt> {
    let mut elements = bytes_to_elements_with_padding(bytes);
    elements.resize(elements.len().next_multiple_of(WORD_SIZE), Felt::ZERO);
    elements
}

/// Returns the bytes packed by [`bytes_to_word_padded_elements`], or `None` if `elements` do not
/// hold padded bytes.
pub(crate) fn word_padded_elements_to_bytes(elements: &[Felt]) -> Option<Vec<u8>> {
    // The last packed element holds a non-zero padding marker, so any trailing zero elements are
    // word padding.
    let packed_len = elements
        .iter()
        .rposition(|element| *element != Felt::ZERO)
        .map_or(0, |last_packed_idx| last_packed_idx + 1);
    padded_elements_to_bytes(&elements[..packed_len])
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
