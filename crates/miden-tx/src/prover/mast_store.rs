use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use miden_processor::{LoadedMastForest, MastForestStore};
use miden_protocol::Word;
use miden_protocol::account::AccountCode;
use miden_protocol::assembly::mast::MastForest;
use miden_protocol::package::loaded_mast_forest_from_package;
use miden_protocol::utils::sync::RwLock;
use miden_protocol::vm::Package;

// TRANSACTION MAST STORE
// ================================================================================================

/// A store for the code available during transaction execution.
///
/// Transaction MAST store contains a map between procedure MAST roots and [MastForest]s containing
/// MASTs for these procedures. The VM will request [MastForest]s from the store when it encounters
/// a procedure which it doesn't have the code for. Thus, to execute a program which makes
/// references to external procedures, the store must be loaded with [MastForest]s containing these
/// procedures.
///
/// The store keeps the debug info of its packages, so a data store should resolve code from it
/// before the code registry (see
/// [`DataStore::get_mast_forest`](crate::DataStore::get_mast_forest)). A new store is empty,
/// because loading debug info is expensive and only the user knows which packages need it. Users
/// load these packages with [`Self::insert_package`], including packages that are already
/// registered, e.g. the protocol or standards library.
#[derive(Default)]
pub struct TransactionMastStore {
    mast_forests: RwLock<BTreeMap<Word, LoadedMastForest>>,
}

impl TransactionMastStore {
    /// Returns a new, empty [`TransactionMastStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers all procedures of the provided [MastForest] with this store.
    ///
    /// This path only carries the MAST forest. If a [Package] is available, prefer
    /// [`Self::insert_package`] so package-owned debug info is preserved.
    pub fn insert(&self, mast_forest: Arc<MastForest>) {
        self.insert_loaded(LoadedMastForest::new(mast_forest));
    }

    /// Registers all procedures of the provided [Package] with this store.
    ///
    /// This preserves package-owned debug info when the package was built or read from a trusted
    /// local source.
    pub fn insert_package(&self, package: &Package) {
        self.insert_loaded(loaded_mast_forest_from_package(package));
    }

    /// Registers all procedures of the provided loaded MAST forest with this store.
    pub fn insert_loaded(&self, loaded_mast_forest: LoadedMastForest) {
        let mut mast_forests = self.mast_forests.write();

        // only register procedures that are local to this forest
        for proc_digest in loaded_mast_forest.mast_forest().local_procedure_digests() {
            mast_forests.insert(proc_digest, loaded_mast_forest.clone());
        }
    }

    /// Loads the provided account code into this store.
    pub fn load_account_code(&self, code: &AccountCode) {
        self.insert_loaded(code.loaded_mast_forest());
    }
}

// MAST FOREST STORE IMPLEMENTATION
// ================================================================================================

impl MastForestStore for TransactionMastStore {
    fn get(&self, procedure_root: &Word) -> Option<LoadedMastForest> {
        self.mast_forests.read().get(procedure_root).cloned()
    }
}

#[cfg(test)]
impl TransactionMastStore {
    /// Returns the number of procedure entries in the store (for testing only).
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.mast_forests.read().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_store_is_empty() {
        assert_eq!(TransactionMastStore::new().len(), 0);
    }
}
