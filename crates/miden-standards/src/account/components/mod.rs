use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use miden_protocol::account::{AccountComponentCode, AccountProcedureRoot};
use miden_protocol::utils::sync::LazyLock;

use crate::account::ComponentPackage;
use crate::account::access::{Authority, Ownable2Step, RoleBasedAccessControl};
use crate::account::auth::{
    AuthGuardedMultisig,
    AuthHotColdGuardian,
    AuthMultisig,
    AuthMultisigSmart,
    AuthNetworkAccount,
    AuthSingleSig,
    AuthTxFeeCollector,
    NoAuth,
};
use crate::account::faucets::{FungibleFaucet, NonFungibleFaucet};
use crate::account::inspection::CodeInspection;
use crate::account::interface::AccountComponentInterface;
use crate::account::note_creator::NoteCreator;
use crate::account::wallets::BasicWallet;

// STANDARD ACCOUNT COMPONENTS
// ================================================================================================

/// The enum holding the types of standard account components defined in the `miden-standards`
/// crate.
pub enum StandardAccountComponent {
    BasicWallet,
    NoteCreator,
    FungibleFaucet,
    NonFungibleFaucet,
    CodeInspection,
    Authority,
    Ownable2Step,
    RoleBasedAccessControl,
    AuthSingleSig,
    AuthMultisig,
    AuthMultisigSmart,
    AuthGuardedMultisig,
    AuthHotColdGuardian,
    AuthNoAuth,
    AuthNetworkAccount,
    AuthTxFeeCollector,
}

impl StandardAccountComponent {
    /// Returns the iterator over the [`AccountProcedureRoot`]s of all procedures exported from
    /// the component.
    pub fn procedure_roots(&self) -> impl Iterator<Item = AccountProcedureRoot> {
        let code = match self {
            Self::BasicWallet => BasicWallet::code(),
            Self::NoteCreator => NoteCreator::code(),
            Self::FungibleFaucet => FungibleFaucet::code(),
            Self::NonFungibleFaucet => NonFungibleFaucet::code(),
            Self::CodeInspection => CodeInspection::code(),
            Self::Authority => Authority::code(),
            Self::Ownable2Step => Ownable2Step::code(),
            Self::RoleBasedAccessControl => RoleBasedAccessControl::code(),
            Self::AuthSingleSig => AuthSingleSig::code(),
            Self::AuthMultisig => AuthMultisig::code(),
            Self::AuthMultisigSmart => AuthMultisigSmart::code(),
            Self::AuthGuardedMultisig => AuthGuardedMultisig::code(),
            Self::AuthHotColdGuardian => AuthHotColdGuardian::code(),
            Self::AuthNoAuth => NoAuth::code(),
            Self::AuthNetworkAccount => AuthNetworkAccount::code(),
            Self::AuthTxFeeCollector => AuthTxFeeCollector::code(),
        };

        code.procedure_roots()
    }

    /// Checks whether procedures from the current component are present in the procedures map
    /// and if so it removes these procedures from this map and pushes the corresponding component
    /// interface to the component interface vector.
    fn extract_component(
        &self,
        procedures_set: &mut BTreeSet<AccountProcedureRoot>,
        component_interface_vec: &mut Vec<AccountComponentInterface>,
    ) {
        // Determine if this component should be extracted based on procedure matching
        if self.procedure_roots().all(|proc_root| procedures_set.contains(&proc_root)) {
            // Remove the procedure root of any matching procedure.
            self.procedure_roots().for_each(|component_procedure| {
                procedures_set.remove(&component_procedure);
            });

            // Create the appropriate component interface
            match self {
                Self::BasicWallet => {
                    component_interface_vec.push(AccountComponentInterface::BasicWallet)
                },
                Self::NoteCreator => {
                    component_interface_vec.push(AccountComponentInterface::NoteCreator)
                },
                Self::FungibleFaucet => {
                    component_interface_vec.push(AccountComponentInterface::FungibleFaucet)
                },
                Self::NonFungibleFaucet => {
                    component_interface_vec.push(AccountComponentInterface::NonFungibleFaucet)
                },
                Self::CodeInspection => {
                    component_interface_vec.push(AccountComponentInterface::CodeInspection)
                },
                Self::Authority => {
                    component_interface_vec.push(AccountComponentInterface::Authority)
                },
                Self::Ownable2Step => {
                    component_interface_vec.push(AccountComponentInterface::Ownable2Step)
                },
                Self::RoleBasedAccessControl => {
                    component_interface_vec.push(AccountComponentInterface::RoleBasedAccessControl)
                },
                Self::AuthSingleSig => {
                    component_interface_vec.push(AccountComponentInterface::AuthSingleSig)
                },
                Self::AuthMultisig => {
                    component_interface_vec.push(AccountComponentInterface::AuthMultisig)
                },
                Self::AuthMultisigSmart => {
                    component_interface_vec.push(AccountComponentInterface::AuthMultisigSmart)
                },
                Self::AuthGuardedMultisig => {
                    component_interface_vec.push(AccountComponentInterface::AuthGuardedMultisig)
                },
                Self::AuthHotColdGuardian => {
                    component_interface_vec.push(AccountComponentInterface::AuthHotColdGuardian)
                },
                Self::AuthNoAuth => {
                    component_interface_vec.push(AccountComponentInterface::AuthNoAuth)
                },
                Self::AuthNetworkAccount => {
                    component_interface_vec.push(AccountComponentInterface::AuthNetworkAccount)
                },
                Self::AuthTxFeeCollector => {
                    component_interface_vec.push(AccountComponentInterface::AuthTxFeeCollector)
                },
            }
        }
    }

    /// Gets all standard components which could be constructed from the provided procedures map
    /// and pushes them to the `component_interface_vec`.
    pub fn extract_standard_components(
        procedures_set: &mut BTreeSet<AccountProcedureRoot>,
        component_interface_vec: &mut Vec<AccountComponentInterface>,
    ) {
        Self::BasicWallet.extract_component(procedures_set, component_interface_vec);
        // Must run after `BasicWallet`: `NoteCreator`'s only procedure (`create_note`) is a subset
        // of the basic wallet's, so a full wallet must claim it first to avoid misdetection.
        Self::NoteCreator.extract_component(procedures_set, component_interface_vec);
        Self::FungibleFaucet.extract_component(procedures_set, component_interface_vec);
        Self::NonFungibleFaucet.extract_component(procedures_set, component_interface_vec);
        Self::CodeInspection.extract_component(procedures_set, component_interface_vec);
        Self::Authority.extract_component(procedures_set, component_interface_vec);
        Self::RoleBasedAccessControl.extract_component(procedures_set, component_interface_vec);
        Self::Ownable2Step.extract_component(procedures_set, component_interface_vec);
        Self::AuthSingleSig.extract_component(procedures_set, component_interface_vec);
        Self::AuthGuardedMultisig.extract_component(procedures_set, component_interface_vec);
        Self::AuthHotColdGuardian.extract_component(procedures_set, component_interface_vec);
        Self::AuthMultisig.extract_component(procedures_set, component_interface_vec);
        Self::AuthMultisigSmart.extract_component(procedures_set, component_interface_vec);
        Self::AuthNoAuth.extract_component(procedures_set, component_interface_vec);
        Self::AuthNetworkAccount.extract_component(procedures_set, component_interface_vec);
        Self::AuthTxFeeCollector.extract_component(procedures_set, component_interface_vec);
    }
}

// ALL STANDARD COMPONENTS
// ================================================================================================

include!(concat!(env!("OUT_DIR"), "/component_packages.rs"));

static STANDARD_COMPONENT_CODES: LazyLock<Vec<AccountComponentCode>> = LazyLock::new(|| {
    COMPONENT_PACKAGES
        .iter()
        .map(|bytes| ComponentPackage::from_package_bytes(bytes).code)
        .collect()
});

impl StandardAccountComponent {
    /// Returns the [`AccountComponentCode`] of every account component shipped by this crate,
    /// including those without a variant in this enum.
    ///
    /// The build script generates the underlying list from the components it compiles, so a new
    /// component is included without being listed here.
    pub fn all_codes() -> &'static [AccountComponentCode] {
        &STANDARD_COMPONENT_CODES
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The generated list holds the same code as the component types expose.
    #[test]
    fn all_codes_contain_component_code() {
        let codes = StandardAccountComponent::all_codes();

        for code in [BasicWallet::code(), AuthSingleSig::code(), FungibleFaucet::code()] {
            assert!(codes.contains(code));
        }
    }
}
