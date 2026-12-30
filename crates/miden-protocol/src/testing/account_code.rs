// ACCOUNT CODE
// ================================================================================================

use alloc::vec::Vec;

use crate::account::code::upgrade::advice_map_entries;
use crate::account::component::AccountComponentMetadata;
use crate::account::{AccountCode, AccountCodeUpgrade, AccountComponent};
use crate::testing::assembler::assemble_test_package;
use crate::testing::noop_auth_component::NoopAuthComponent;
use crate::{Felt, Word};

pub const CODE: &str = "
    @account_procedure
    pub proc foo
        push.1.2 mul
    end

    @account_procedure
    pub proc bar
        push.1.2 add
    end
";

impl AccountCode {
    /// Creates a mock [AccountCode] with default assembler and mock code
    pub fn mock() -> AccountCode {
        let package = assemble_test_package(
            "miden-testing-mock-account",
            "miden::testing::mock_account",
            CODE,
        );
        let metadata = AccountComponentMetadata::new("miden::testing::mock");
        let component = AccountComponent::new(package, vec![], metadata).unwrap();

        Self::from_components(&[NoopAuthComponent.into(), component]).unwrap()
    }
}

impl AccountCodeUpgrade {
    /// Returns the advice map entries in the layout of
    /// [`AccountCodeUpgrade::to_advice_map_entries`] for the provided `removed_roots`,
    /// `added_roots` and `new_auth_root`, with the entry under the code upgrade commitment
    /// first.
    ///
    /// Unlike [`AccountCodeUpgrade::to_advice_map_entries`], this does not validate the roots, so
    /// it is intended for tests of the validation of the transaction kernel and the host.
    pub fn advice_map_entries_unchecked(
        removed_roots: Vec<Felt>,
        added_roots: Vec<Felt>,
        new_auth_root: Word,
    ) -> [(Word, Vec<Felt>); 3] {
        advice_map_entries(removed_roots, added_roots, new_auth_root)
    }
}
