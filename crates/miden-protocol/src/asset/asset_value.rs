use core::fmt::Display;

use miden_crypto_derive::WordWrapper;

use crate::Word;

// ASSET VALUE
// ================================================================================================

/// The value of an [`Asset`](crate::asset::Asset).
///
/// See its docs for details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, WordWrapper)]
pub struct AssetValue(Word);

impl From<AssetValue> for Word {
    fn from(value: AssetValue) -> Self {
        value.0
    }
}

impl Display for AssetValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.as_word())
    }
}
