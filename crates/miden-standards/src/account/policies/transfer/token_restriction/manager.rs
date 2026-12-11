use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{AccountComponent, AccountProcedureRoot};

use super::TokenRestrictionStorage;
use crate::account::account_component_package;
use crate::procedure_root;

account_component_package!(
    TOKEN_RESTRICTION_MANAGER_PACKAGE,
    "miden-standards-faucets-policies-transfer-token-restriction-manager.masp"
);

// PROCEDURE ROOTS
// ================================================================================================

/// MASL library namespace used for procedure-root lookups. Distinct from
/// [`TokenRestrictionManager::NAME`], which mirrors the standards-side MASM module path.
const TOKEN_RESTRICTION_MANAGER_LIBRARY_PATH: &str =
    "miden::standards::components::faucets::policies::transfer::token_restriction::manager";

procedure_root!(
    TOKEN_RESTRICTION_MANAGER_FREEZE,
    TOKEN_RESTRICTION_MANAGER_LIBRARY_PATH,
    TokenRestrictionManager::FREEZE_PROC_NAME,
    TokenRestrictionManager::code()
);

procedure_root!(
    TOKEN_RESTRICTION_MANAGER_UNFREEZE,
    TOKEN_RESTRICTION_MANAGER_LIBRARY_PATH,
    TokenRestrictionManager::UNFREEZE_PROC_NAME,
    TokenRestrictionManager::code()
);

// TOKEN RESTRICTION MANAGER
// ================================================================================================

/// Account component of a non-fungible faucet that maintains the restrictions of its tokens in the
/// [`TokenRestrictionStorage`].
///
/// The component installs the restrictions storage map and exposes `freeze` and `unfreeze` admin
/// procedures gated by the account-wide [`Authority`](crate::account::access::Authority)
/// component. It only records the restrictions: it does not stop a frozen token from being sent or
/// burned.
///
/// Companion components required:
/// - [`crate::account::access::Authority`] - provides the auth dispatch.
/// - [`crate::account::faucets::NonFungibleFaucet`] - provides the asset-status registry that
///   `freeze` reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenRestrictionManager;

impl TokenRestrictionManager {
    /// The name of the component.
    pub const NAME: &'static str =
        "miden::standards::faucets::policies::transfer::token_restriction::manager";

    const FREEZE_PROC_NAME: &'static str = "freeze";
    const UNFREEZE_PROC_NAME: &'static str = "unfreeze";

    /// Returns the [`AccountComponentCode`] of this component.
    pub fn code() -> &'static AccountComponentCode {
        &TOKEN_RESTRICTION_MANAGER_PACKAGE.code
    }

    /// Returns the procedure root of the `freeze` procedure exposed by this component.
    ///
    /// Use it to key the [`crate::account::access::Authority::RbacControlled`] role map.
    pub fn freeze_root() -> AccountProcedureRoot {
        *TOKEN_RESTRICTION_MANAGER_FREEZE
    }

    /// Returns the procedure root of the `unfreeze` procedure exposed by this component.
    ///
    /// Use it to key the [`crate::account::access::Authority::RbacControlled`] role map.
    pub fn unfreeze_root() -> AccountProcedureRoot {
        *TOKEN_RESTRICTION_MANAGER_UNFREEZE
    }

    /// Returns the [`AccountComponentMetadata`] for this component.
    pub fn component_metadata() -> AccountComponentMetadata {
        TOKEN_RESTRICTION_MANAGER_PACKAGE.metadata.clone()
    }
}

impl From<TokenRestrictionManager> for AccountComponent {
    fn from(_: TokenRestrictionManager) -> Self {
        AccountComponent::new(
            TokenRestrictionManager::code().clone(),
            vec![TokenRestrictionStorage::empty_slot()],
            TokenRestrictionManager::component_metadata(),
        )
        .expect("token restriction manager component should be valid")
    }
}
