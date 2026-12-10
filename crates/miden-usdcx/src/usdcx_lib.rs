use alloc::sync::Arc;

use miden_protocol::assembly::Package;
use miden_protocol::assembly::mast::MastForest;
use miden_protocol::utils::sync::LazyLock;

// CONSTANTS
// ================================================================================================

const USDCX_PACKAGE_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/assets/miden-usdcx.masp"));

static USDCX_PACKAGE: LazyLock<Arc<Package>> = LazyLock::new(|| {
    Arc::new(
        // These bytes are produced by this crate's build script and embedded in the binary.
        Package::read_from_bytes_trusted(USDCX_PACKAGE_BYTES)
            .expect("usdcx lib masp should be well-formed"),
    )
});

// MIDEN USDCX LIBRARY
// ================================================================================================

/// The shipped USDCx MASM library, including the xUSDC note scripts.
///
/// The xUSDC note scripts and account components reference this library rather than carrying
/// copies of it, so it must be registered with the MAST store of any executor that runs them.
/// `TransactionMastStore::new` preloads it; a downstream executor that supplies its own `DataStore`
/// must register it (e.g. via `TransactionMastStore::insert_package`).
#[derive(Clone)]
pub struct UsdcxLibrary(Arc<Package>);

impl UsdcxLibrary {
    /// Returns the underlying [`Arc<Package>`].
    pub fn package(&self) -> Arc<Package> {
        self.0.clone()
    }

    /// Returns a reference to the [`MastForest`] of the inner [`Package`].
    pub fn mast_forest(&self) -> &Arc<MastForest> {
        self.0.mast_forest()
    }
}

impl AsRef<Package> for UsdcxLibrary {
    fn as_ref(&self) -> &Package {
        self.0.as_ref()
    }
}

impl From<UsdcxLibrary> for Package {
    fn from(value: UsdcxLibrary) -> Self {
        Arc::unwrap_or_clone(value.0)
    }
}

impl Default for UsdcxLibrary {
    fn default() -> Self {
        Self(USDCX_PACKAGE.clone())
    }
}
