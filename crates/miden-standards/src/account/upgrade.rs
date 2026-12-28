use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{AccountComponent, AccountComponentName, AccountProcedureRoot};

use crate::account::account_component_package;
use crate::procedure_root;

// UPGRADE MANAGER COMPONENT
// ================================================================================================

account_component_package!(UPGRADE_MANAGER_PACKAGE, "miden-standards-upgrade-manager.masp");

// PROCEDURE ROOTS
// ================================================================================================

/// MASL library namespace used for procedure-root lookups. Distinct from [`UpgradeManager::NAME`],
/// which mirrors the standards-side MASM module path.
const UPGRADE_MANAGER_LIBRARY_PATH: &str = "miden::standards::components::upgrade::manager";

procedure_root!(
    UPGRADE_MANAGER_UPGRADE,
    UPGRADE_MANAGER_LIBRARY_PATH,
    UpgradeManager::UPGRADE_PROC_NAME,
    UpgradeManager::code()
);

/// Account component exposing an `upgrade` admin procedure, gated by the account-wide
/// [`crate::account::access::Authority`] component via `exec.authority::assert_authorized`.
///
/// The procedure wraps the protocol `native_account::upgrade` kernel procedure, letting an account
/// remove, add and replace its own procedures and create storage slots. The upgraded code must use
/// the storage layout that the upgrade results in. Otherwise, the account can become unusable. See
/// [`AccountCodeUpgrade`](miden_protocol::account::AccountCodeUpgrade) and
/// [`AccountStorageUpgrade`](miden_protocol::account::AccountStorageUpgrade).
///
/// The account's authority must authorize every upgrade.
///
/// `UpgradeManager` works with every standard access scheme that installs an [`Authority`]
/// component.
///
/// Companion component required:
/// - [`Authority`].
///
/// [`Authority`]: crate::account::access::Authority
#[derive(Debug, Clone, Copy, Default)]
pub struct UpgradeManager;

impl UpgradeManager {
    /// The name of the component.
    pub const NAME: &'static str = "miden::standards::upgrade::manager";

    const UPGRADE_PROC_NAME: &'static str = "upgrade";

    /// Returns the canonical [`AccountComponentName`] of this component.
    pub const fn name() -> AccountComponentName {
        AccountComponentName::from_static_str(Self::NAME)
    }

    /// Returns the [`AccountComponentCode`] of this component.
    pub fn code() -> &'static AccountComponentCode {
        &UPGRADE_MANAGER_PACKAGE.code
    }

    /// Returns the procedure root of the `upgrade` procedure exposed by this component.
    pub fn upgrade_root() -> AccountProcedureRoot {
        *UPGRADE_MANAGER_UPGRADE
    }

    /// Returns the [`AccountComponentMetadata`] for this component.
    pub fn component_metadata() -> AccountComponentMetadata {
        UPGRADE_MANAGER_PACKAGE.metadata.clone()
    }
}

impl From<UpgradeManager> for AccountComponent {
    fn from(_: UpgradeManager) -> Self {
        let metadata = UpgradeManager::component_metadata();

        AccountComponent::new(UpgradeManager::code().clone(), vec![], metadata).expect(
            "upgrade manager component should satisfy the requirements of a valid account component",
        )
    }
}
