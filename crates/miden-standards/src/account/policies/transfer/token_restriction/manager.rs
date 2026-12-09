use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{AccountComponent, AccountProcedureRoot};
use miden_protocol::asset::NonFungibleAsset;
use miden_protocol::{Hasher, Word};

use crate::account::account_component_package;
use crate::{TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN, procedure_root};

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

procedure_root!(
    TOKEN_RESTRICTION_MANAGER_CONFISCATE,
    TOKEN_RESTRICTION_MANAGER_LIBRARY_PATH,
    TokenRestrictionManager::CONFISCATE_PROC_NAME,
    TokenRestrictionManager::code()
);

// TOKEN RESTRICTION MANAGER
// ================================================================================================

/// Account component of a non-fungible faucet that maintains the restrictions of its tokens in the
/// [`TokenRestrictionStorage`](super::TokenRestrictionStorage).
///
/// The component exposes `freeze`, `unfreeze` and `confiscate` admin procedures gated by the
/// account-wide [`Authority`](crate::account::access::Authority) component.
///
/// `confiscate` makes a token's restriction final and issues the token's replacement token (see
/// [`Self::replacement_token`]) to an output note, without running the faucet's mint policy.
///
/// Companion components required:
/// - [`crate::account::policies::TokenRestrictionPolicy`] - installs the restrictions storage map
///   and enforces the restrictions.
/// - [`crate::account::access::Authority`] - provides the auth dispatch.
/// - [`crate::account::faucets::NonFungibleFaucet`] - provides the asset-status registry that
///   `freeze` and `confiscate` read, and in which `confiscate` issues the replacement token.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenRestrictionManager;

impl TokenRestrictionManager {
    /// The name of the component.
    pub const NAME: &'static str =
        "miden::standards::faucets::policies::transfer::token_restriction::manager";

    const FREEZE_PROC_NAME: &'static str = "freeze";
    const UNFREEZE_PROC_NAME: &'static str = "unfreeze";
    const CONFISCATE_PROC_NAME: &'static str = "confiscate";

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

    /// Returns the procedure root of the `confiscate` procedure exposed by this component.
    ///
    /// Use it to key the [`crate::account::access::Authority::RbacControlled`] role map.
    pub fn confiscate_root() -> AccountProcedureRoot {
        *TOKEN_RESTRICTION_MANAGER_CONFISCATE
    }

    /// Returns the replacement token that confiscating `token` issues.
    ///
    /// Its asset value is the hash of the asset value of `token`, followed by an empty word, under
    /// [`TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN`]. It is issued by the faucet of `token`.
    pub fn replacement_token(token: NonFungibleAsset) -> NonFungibleAsset {
        let value = Hasher::hash_double_word_in_domain(
            &[token.to_value_word(), Word::empty()],
            TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN,
        );
        NonFungibleAsset::from_parts(token.faucet_id(), value)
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
            vec![],
            TokenRestrictionManager::component_metadata(),
        )
        .expect("token restriction manager component should be valid")
    }
}
