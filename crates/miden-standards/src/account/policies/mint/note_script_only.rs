use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{
    AccountComponent,
    AccountComponentName,
    AccountProcedureRoot,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::note::NoteScriptRoot;
use miden_protocol::utils::sync::LazyLock;

use crate::account::account_component_package;
use crate::procedure_root;

// NOTE-SCRIPT-ONLY MINT POLICY
// ================================================================================================

account_component_package!(
    NOTE_SCRIPT_ONLY_MINT_POLICY_PACKAGE,
    "miden-standards-faucets-policies-mint-note-script-only.masp"
);

// PROCEDURE ROOTS
// ================================================================================================

/// MASL library namespace used for procedure-root lookups. Distinct from
/// [`MintNoteScriptOnly::NAME`], which mirrors the standards-side MASM module path.
const MINT_NOTE_SCRIPT_ONLY_LIBRARY_PATH: &str =
    "miden::standards::components::faucets::policies::mint::note_script_only";

procedure_root!(
    NOTE_SCRIPT_ONLY_POLICY_ROOT,
    MINT_NOTE_SCRIPT_ONLY_LIBRARY_PATH,
    MintNoteScriptOnly::PROC_NAME,
    MintNoteScriptOnly::code()
);

static SCRIPT_ROOT_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new("miden::standards::faucets::policies::mint::note_script_only::script_root")
        .expect("storage slot name should be valid")
});

/// The `note_script_only` mint policy account component.
///
/// Pair with a [`crate::account::policies::TokenPolicyManager`] whose allowed mint-policies map
/// includes [`MintNoteScriptOnly::root`]. When active, a mint is rejected unless it happens while
/// the account consumes a note with the configured script root, which is stored in this
/// component's value slot ([`MintNoteScriptOnly::slot_name`]). A mint by a transaction script is
/// rejected as well.
///
/// The policy restricts how the faucet mints, not who creates the notes it mints through. The
/// component has no procedure that changes the script root.
#[derive(Debug, Clone, Copy)]
pub struct MintNoteScriptOnly {
    script_root: NoteScriptRoot,
}

impl MintNoteScriptOnly {
    /// The name of the component.
    pub const NAME: &'static str = "miden::standards::faucets::policies::mint::note_script_only";

    pub(crate) const PROC_NAME: &str = "check_policy";

    /// Creates a new `note_script_only` mint policy that accepts a mint only while a note with
    /// `script_root` is consumed.
    pub fn new(script_root: NoteScriptRoot) -> Self {
        Self { script_root }
    }

    /// Returns the canonical [`AccountComponentName`] of this component.
    pub const fn name() -> AccountComponentName {
        AccountComponentName::from_static_str(Self::NAME)
    }

    /// Returns the [`AccountComponentCode`] of this component.
    pub fn code() -> &'static AccountComponentCode {
        &NOTE_SCRIPT_ONLY_MINT_POLICY_PACKAGE.code
    }

    /// Returns the procedure root of the `note_script_only` mint policy procedure.
    pub fn root() -> AccountProcedureRoot {
        *NOTE_SCRIPT_ONLY_POLICY_ROOT
    }

    /// Returns the [`StorageSlotName`] where the script root is stored.
    pub fn slot_name() -> &'static StorageSlotName {
        &SCRIPT_ROOT_SLOT_NAME
    }

    /// Returns the script root of the notes that may mint.
    pub fn script_root(&self) -> NoteScriptRoot {
        self.script_root
    }

    /// Returns the [`AccountComponentMetadata`] for this component.
    pub fn component_metadata() -> AccountComponentMetadata {
        NOTE_SCRIPT_ONLY_MINT_POLICY_PACKAGE.metadata.clone()
    }
}

impl From<MintNoteScriptOnly> for AccountComponent {
    fn from(policy: MintNoteScriptOnly) -> Self {
        let storage_slot = StorageSlot::with_value(
            MintNoteScriptOnly::slot_name().clone(),
            policy.script_root.into(),
        );

        AccountComponent::new(
            MintNoteScriptOnly::code().clone(),
            vec![storage_slot],
            MintNoteScriptOnly::component_metadata(),
        )
        .expect(
            "`note_script_only` mint policy component should satisfy the requirements of a valid account component",
        )
    }
}
