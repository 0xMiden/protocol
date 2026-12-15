use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{AccountComponent, AccountId, AccountProcedureRoot};
use miden_protocol::asset::{AssetClass, NonFungibleAsset};
use miden_protocol::{Felt, Hasher, Word};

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
/// `confiscate` makes a token's restriction final and issues a replacement token to an output
/// note, without running the faucet's mint policy. The replacement token is derived from the token
/// ID and a salt chosen by the authority (see [`Self::replacement_token`]), and its asset value is
/// recorded in [`TokenRestriction::Confiscated`](super::TokenRestriction::Confiscated). If the
/// derived replacement token is already issued, the confiscation fails, and the token can be
/// confiscated with another salt. Confiscation fails while the faucet is paused, since sealing the
/// output note runs the faucet's send policy callback.
///
/// Companion components required:
/// - [`crate::account::policies::TokenRestrictionPolicy`] - installs the restrictions and
///   replacements storage maps and enforces the restrictions.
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

    /// Returns the replacement token that confiscating the token with `token_id` of the faucet
    /// `faucet_id` with `salt` issues.
    ///
    /// Its asset value is the hash of `[token_id_suffix, token_id_prefix, 0, 0]` followed by
    /// `salt` under [`TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN`].
    pub fn replacement_token(
        faucet_id: AccountId,
        token_id: AssetClass,
        salt: Word,
    ) -> NonFungibleAsset {
        let token_id_word =
            Word::new([token_id.suffix(), token_id.prefix(), Felt::ZERO, Felt::ZERO]);
        let value = Hasher::hash_double_word_in_domain(
            &[token_id_word, salt],
            TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN,
        );
        NonFungibleAsset::from_parts(faucet_id, value)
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
