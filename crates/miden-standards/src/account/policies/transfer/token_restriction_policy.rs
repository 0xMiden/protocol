use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{AccountComponent, AccountProcedureRoot};

use crate::account::account_component_package;
use crate::account::policies::transfer::token_restriction::TokenRestrictionStorage;
use crate::procedure_root;

account_component_package!(
    TOKEN_RESTRICTION_POLICY_PACKAGE,
    "miden-standards-faucets-policies-transfer-token-restriction-policy.masp"
);

// PROCEDURE ROOTS
// ================================================================================================

/// MASL library namespace used for procedure-root lookups. Distinct from
/// [`TokenRestrictionPolicy::NAME`], which mirrors the standards-side MASM module path.
const TOKEN_RESTRICTION_POLICY_LIBRARY_PATH: &str =
    "miden::standards::components::faucets::policies::transfer::token_restriction_policy";

procedure_root!(
    TOKEN_RESTRICTION_POLICY_SEND_ROOT,
    TOKEN_RESTRICTION_POLICY_LIBRARY_PATH,
    TokenRestrictionPolicy::SEND_PROC_NAME,
    TokenRestrictionPolicy::code()
);

// TOKEN RESTRICTION POLICY
// ================================================================================================

/// The token restriction policy account component of a non-fungible faucet.
///
/// Installs the [`TokenRestrictionStorage`] plus the `check_send_policy` predicate procedure. Pair
/// with a [`crate::account::policies::TokenPolicyManager`] whose send policy map includes
/// [`TokenRestrictionPolicy::send_root`], and with a
/// [`crate::account::policies::TokenRestrictionManager`] to freeze and unfreeze tokens.
///
/// When active, an output note holding a restricted token of the faucet cannot be created.
/// Receiving and burning tokens are never restricted: burning takes a token out of circulation,
/// which is what restricting it aims at.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenRestrictionPolicy;

impl TokenRestrictionPolicy {
    /// The name of the component.
    pub const NAME: &'static str =
        "miden::standards::faucets::policies::transfer::token_restriction_policy";

    const SEND_PROC_NAME: &'static str = "check_send_policy";

    /// Returns the [`AccountComponentCode`] of this component.
    pub fn code() -> &'static AccountComponentCode {
        &TOKEN_RESTRICTION_POLICY_PACKAGE.code
    }

    /// Returns the procedure root of the send policy procedure.
    pub fn send_root() -> AccountProcedureRoot {
        *TOKEN_RESTRICTION_POLICY_SEND_ROOT
    }

    /// Returns the [`AccountComponentMetadata`] for this component.
    pub fn component_metadata() -> AccountComponentMetadata {
        TOKEN_RESTRICTION_POLICY_PACKAGE.metadata.clone()
    }
}

impl From<TokenRestrictionPolicy> for AccountComponent {
    fn from(_: TokenRestrictionPolicy) -> Self {
        AccountComponent::new(
            TokenRestrictionPolicy::code().clone(),
            vec![TokenRestrictionStorage::empty_slot()],
            TokenRestrictionPolicy::component_metadata(),
        )
        .expect("token restriction policy component should be valid")
    }
}
