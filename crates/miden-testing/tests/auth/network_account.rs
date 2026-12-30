use core::num::NonZeroU16;
use std::collections::BTreeSet;

use miden_processor::ProcessorError;
use miden_processor::operation::OperationError;
use miden_protocol::account::{
    Account,
    AccountBuilder,
    AccountCode,
    AccountCodeUpgrade,
    AccountComponent,
    AccountId,
    AccountStorageUpgrade,
    AccountType,
    AccountUpgrade,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::asset::{AssetAmount, FungibleAsset};
use miden_protocol::errors::MasmError;
use miden_protocol::note::{Note, NoteScriptRoot, NoteType, PartialNote};
use miden_protocol::testing::account_id::{ACCOUNT_ID_FEE_FAUCET, ACCOUNT_ID_SENDER};
use miden_protocol::testing::add_component::AddComponent;
use miden_protocol::transaction::{
    ExecutedTransaction,
    RawOutputNote,
    TransactionScript,
    TransactionScriptRoot,
};
use miden_protocol::{Felt, Word};
use miden_standards::account::access::AccessControl;
use miden_standards::account::auth::AuthNetworkAccount;
use miden_standards::account::fees::{BasicConstantFeePolicy, FeePolicyManager};
use miden_standards::account::upgrade::UpgradeManager;
use miden_standards::account::wallets::BasicWallet;
use miden_standards::code_builder::CodeBuilder;
use miden_standards::errors::standards::{
    ERR_NETWORK_ACCOUNT_CODE_PATCH_NOT_EMPTY,
    ERR_NETWORK_ACCOUNT_CONFIG_NOTE_IS_NOT_PUBLIC,
    ERR_NETWORK_ACCOUNT_INVALID_SPONSORSHIP_POLICY,
    ERR_NETWORK_ACCOUNT_TRANSACTION_HAS_NO_EFFECT,
    ERR_NOTE_ACTIVE_ACCOUNT_IS_NOT_NETWORK_TARGET_ACCOUNT,
    ERR_NOTE_SCRIPT_ALLOWLIST_NOTE_NOT_ALLOWED,
    ERR_SENDER_NOT_OWNER,
    ERR_TX_SCRIPT_ALLOWLIST_TX_SCRIPT_NOT_ALLOWED,
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
    ERR_UPGRADE_NOTE_IS_NOT_PUBLIC,
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
};
use miden_standards::note::config::{NetworkAccountConfig, NetworkAccountConfigNote};
use miden_standards::note::{NetworkAccountTarget, NoteExecutionHint, P2idNote, UpgradeNote};
use miden_standards::testing::account_component::MockAccountComponent;
use miden_standards::testing::note::NoteBuilder;
use miden_standards::tx_script::{ExpirationTransactionScript, SendWalletNotesTransactionScript};
use miden_testing::{MockChain, assert_transaction_executor_error};
use miden_tx::{TransactionExecutorError, TransactionKernelError};
use rstest::rstest;

use crate::{consume_note, into_private_note};

// HELPER FUNCTIONS
// ================================================================================================

/// A placeholder note script root used when a test needs an [`AuthNetworkAccount`] account whose
/// allowlist contents are not material to the test logic (e.g. an account that never consumes a
/// note). The constructor rejects empty allowlists, so tests must supply at least one root.
fn placeholder_script_root() -> Word {
    NoteScriptRoot::from_array([1, 0, 0, 0]).into()
}

/// Builds a minimal account that uses the [`AuthNetworkAccount`] auth component with the provided
/// allowlist of input-note script roots and an empty tx-script allowlist.
fn build_allowlist_account(allowed_script_roots: Vec<Word>) -> anyhow::Result<Account> {
    build_account_with_allowlists(allowed_script_roots, Vec::new())
}

/// A zero-fee `FeePolicyManager` giving a network account an active fee policy for
/// `collect_sponsored_fees`. A constant policy aborts fee estimation for note scripts without a
/// schedule entry, so every note the account can consume must be scheduled; each root in
/// `note_script_roots` is scheduled with an explicit 0 fee, keeping collection a no-op on these
/// fee-free chains.
fn zero_fee_policy_manager(
    note_script_roots: impl IntoIterator<Item = NoteScriptRoot>,
) -> anyhow::Result<FeePolicyManager> {
    let mut basic_constant_fee_policy = BasicConstantFeePolicy::new();
    for note_script in note_script_roots {
        basic_constant_fee_policy =
            basic_constant_fee_policy.with_fee(note_script, AssetAmount::ZERO);
    }

    Ok(FeePolicyManager::builder()
        .active_fee_policy(basic_constant_fee_policy.into())
        .fee_faucet_id(ACCOUNT_ID_FEE_FAUCET.try_into()?)
        .build())
}

/// Builds a minimal account that uses the [`AuthNetworkAccount`] auth component with the provided
/// note-script and tx-script allowlists.
fn build_account_with_allowlists(
    allowed_note_script_roots: Vec<Word>,
    allowed_tx_script_roots: Vec<TransactionScriptRoot>,
) -> anyhow::Result<Account> {
    // Add the config note to the allowlist (it may be consumed to update the allowlists, and the
    // auth flow needs a price for the config note, too).
    let note_roots: BTreeSet<NoteScriptRoot> = allowed_note_script_roots
        .into_iter()
        .map(NoteScriptRoot::from_raw)
        .chain([NetworkAccountConfigNote::script_root()])
        .collect();
    let fee_policy_manager = zero_fee_policy_manager(note_roots.iter().copied())?;

    let auth_component = AuthNetworkAccount::custom(note_roots, fee_policy_manager)?
        .with_allowed_tx_scripts(allowed_tx_script_roots);

    Ok(AccountBuilder::new([0; 32])
        .with_components(auth_component)
        .with_component(BasicWallet)
        .account_type(AccountType::Public)
        .build_existing()?)
}

/// Builds a default-code input note from a fixed sender. The note's script root is independent of
/// its sender, so this is a convenient way to obtain a note whose root can be allowlisted.
fn build_input_note() -> anyhow::Result<Note> {
    Ok(NoteBuilder::new(ACCOUNT_ID_SENDER.try_into()?, &mut rand::rng()).build()?)
}

/// Compiles a transaction script that sets the transaction expiration delta to `delta`. This is the
/// canonical kind of tx script a network account would allowlist (see protocol issue #3027).
fn expiration_tx_script(delta: u16) -> TransactionScript {
    let code = format!(
        "
        use miden::protocol::tx

        @transaction_script
        pub proc main
            push.{delta}
            exec.tx::update_expiration_block_delta
        end
        "
    );

    CodeBuilder::default()
        .compile_tx_script(code)
        .expect("expiration tx script should compile")
}

/// Compiles a transaction script that changes account storage through the test-only mock account
/// component without consuming an input note.
fn storage_update_tx_script(slot_name: &StorageSlotName) -> TransactionScript {
    let code = format!(
        r#"
        use mock::account

        const ACTION_SLOT = word("{slot_name}")

        @transaction_script
        pub proc main
            push.1.0.0.0
            push.ACTION_SLOT[0..2]
            call.account::set_item
            dropw dropw
        end
        "#,
    );

    CodeBuilder::with_mock_packages()
        .compile_tx_script(code)
        .expect("storage update tx script should compile")
}

// TESTS
// ================================================================================================

/// A network account transaction must consume an input note, create an output note, or change
/// account state before the auth procedure pays its fee. Otherwise, permissionless callers could
/// repeatedly submit transactions that only withdraw the transaction fee from the account's vault.
#[tokio::test]
async fn test_auth_network_account_rejects_transaction_without_effect() -> anyhow::Result<()> {
    let account = build_allowlist_account(vec![placeholder_script_root()])?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain.build_transaction(account.id()).build()?.execute().await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_TRANSACTION_HAS_NO_EFFECT);

    Ok(())
}

/// An allowlisted transaction script that only changes transaction metadata does not justify
/// charging the network account. In particular, attaching the default expiration script must not
/// let a zero-input transaction bypass the no-effect check.
#[tokio::test]
async fn test_auth_network_account_rejects_metadata_only_tx_script() -> anyhow::Result<()> {
    let tx_script = expiration_tx_script(10);
    let account =
        build_account_with_allowlists(vec![placeholder_script_root()], vec![tx_script.root()])?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_TRANSACTION_HAS_NO_EFFECT);

    Ok(())
}

/// A root-allowlisted transaction script may execute without input notes or output notes when it
/// changes the account state before authentication pays the fee. This preserves the script-only
/// network-account use case while preventing fee payment itself from satisfying the effect
/// requirement.
#[tokio::test]
async fn test_auth_network_account_accepts_state_changing_tx_script() -> anyhow::Result<()> {
    let action_slot = StorageSlotName::new("test::network_account::script_only_action")?;
    let tx_script = storage_update_tx_script(&action_slot);

    let note_roots = BTreeSet::from([NoteScriptRoot::from_raw(placeholder_script_root())]);
    let fee_policy_manager = zero_fee_policy_manager(note_roots.iter().copied())?;
    let auth_component = AuthNetworkAccount::custom(note_roots, fee_policy_manager)?
        .with_allowed_tx_scripts([tx_script.root()]);

    let account = AccountBuilder::new([0; 32])
        .with_components(auth_component)
        .with_component(MockAccountComponent::with_slots(vec![StorageSlot::with_empty_value(
            action_slot.clone(),
        )]))
        .with_component(BasicWallet)
        .account_type(AccountType::Public)
        .build_existing()?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    let mut final_account = account;
    final_account.apply_patch(executed.account_patch())?;
    let stored_action = final_account.storage().get_item(&action_slot)?;
    assert_eq!(stored_action, Word::from([0u32, 0, 0, 1]));

    Ok(())
}

/// A new network account must increment its nonce even when it consumes an input note on a
/// zero-fee chain without otherwise changing its state. The prologue replaces the empty initial
/// commitment of a new account with its actual commitment, so newness must be detected from its
/// zero nonce rather than from the initial commitment.
#[tokio::test]
async fn test_auth_network_account_increments_nonce_for_new_account() -> anyhow::Result<()> {
    let input_note = build_input_note()?;
    let note_roots = BTreeSet::from([input_note.script().root()]);
    let fee_policy_manager = zero_fee_policy_manager(note_roots.iter().copied())?;
    let auth_component = AuthNetworkAccount::custom(note_roots, fee_policy_manager)?;

    let account = AccountBuilder::new([1; 32])
        .with_components(auth_component)
        .with_component(BasicWallet)
        .account_type(AccountType::Public)
        .build()?;
    assert_eq!(account.nonce(), Felt::ZERO);

    let mut builder = MockChain::builder().verification_base_fee(0);
    builder.add_output_note(RawOutputNote::Full(input_note.clone()));
    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account)
        .unauthenticated_input_note(input_note)
        .build()?
        .execute()
        .await?;

    assert_eq!(executed.final_account().nonce(), Felt::ONE);

    Ok(())
}

/// The deployment transaction of a network account is executed locally, so it may create code,
/// e.g. register the custom code of the account.
#[tokio::test]
async fn test_auth_network_account_deployment_creates_code() -> anyhow::Result<()> {
    let action_slot = StorageSlotName::new("test::network_account::deployment_action")?;
    let tx_script = storage_update_tx_script(&action_slot);

    let note_roots = BTreeSet::from([NoteScriptRoot::from_raw(placeholder_script_root())]);
    let fee_policy_manager = zero_fee_policy_manager(note_roots.iter().copied())?;
    let auth_component = AuthNetworkAccount::custom(note_roots, fee_policy_manager)?
        .with_allowed_tx_scripts([tx_script.root()]);

    let account = AccountBuilder::new([1; 32])
        .with_components(auth_component)
        .with_component(MockAccountComponent::with_slots(vec![StorageSlot::with_empty_value(
            action_slot,
        )]))
        .account_type(AccountType::Public)
        .build()?;

    let mock_chain = MockChain::builder().build()?;

    let executed = mock_chain
        .build_transaction(account)
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    assert!(!executed.code_patch().is_empty());

    Ok(())
}

/// After deployment, a network account transaction must not create code.
#[tokio::test]
async fn test_auth_network_account_rejects_code_creation_after_deployment() -> anyhow::Result<()> {
    let account = build_account_with_allowlists(
        vec![placeholder_script_root()],
        vec![SendWalletNotesTransactionScript::script_root()],
    )?;

    // the default note script is not in the code tree, so creating the note creates code
    let output_note = NoteBuilder::new(account.id(), &mut rand::rng())
        .note_type(NoteType::Public)
        .build()?;
    let send_notes_script = SendWalletNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(output_note.clone())],
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .tx_script(send_notes_script.tx_script().clone())
        .tx_script_args(send_notes_script.tx_script_args())
        .expected_output_note(RawOutputNote::Full(output_note))
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_CODE_PATCH_NOT_EMPTY);

    Ok(())
}

/// A transaction that executes a tx script whose root is not in the tx-script allowlist must be
/// rejected by `AuthNetworkAccount`. An empty tx-script allowlist rejects every tx script.
#[tokio::test]
async fn test_auth_network_account_rejects_tx_script() -> anyhow::Result<()> {
    // Empty tx-script allowlist => no tx script is permitted.
    let account = build_allowlist_account(vec![placeholder_script_root()])?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let tx_script =
        CodeBuilder::default().compile_tx_script("@transaction_script pub proc main nop end")?;

    let result = mock_chain
        .build_transaction(account.id())
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_TX_SCRIPT_ALLOWLIST_TX_SCRIPT_NOT_ALLOWED);

    Ok(())
}

/// A transaction that executes a tx script whose root IS in the tx-script allowlist must succeed,
/// and the script's effect (setting the expiration delta) must be reflected in the transaction.
///
/// The transaction also consumes an allowlisted note, both because a network transaction does so in
/// practice and because the kernel rejects a transaction that neither changes the account state nor
/// consumes a note.
#[tokio::test]
async fn test_auth_network_account_accepts_allowlisted_tx_script() -> anyhow::Result<()> {
    const DELTA: u16 = 10;
    let tx_script = expiration_tx_script(DELTA);

    let mut builder = MockChain::builder();
    let note = build_input_note()?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    // Allowlist the note script root and the expiration tx script's root.
    let account =
        build_account_with_allowlists(vec![note.script().root().into()], vec![tx_script.root()])?;
    builder.add_account(account.clone())?;

    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    // The expiration delta script set the expiration to reference_block + DELTA.
    let reference_block = executed.block_header().block_num();
    assert_eq!(
        executed.expiration_block_num(),
        reference_block + u32::from(DELTA),
        "the allowlisted expiration script should have set the expiration block number",
    );

    Ok(())
}

/// A transaction that runs no tx script must be allowed regardless of the tx-script allowlist
/// contents: the empty-root case short-circuits before any allowlist lookup.
#[tokio::test]
async fn test_auth_network_account_allows_no_tx_script_with_non_empty_allowlist()
-> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let note = build_input_note()?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    // Non-empty tx-script allowlist, but the transaction below runs no tx script at all.
    let account = build_account_with_allowlists(
        vec![note.script().root().into()],
        vec![expiration_tx_script(10).root()],
    )?;
    builder.add_account(account.clone())?;

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await?;

    Ok(())
}

/// A non-empty tx-script allowlist must still reject a tx script whose root is not in it.
#[tokio::test]
async fn test_auth_network_account_rejects_non_allowlisted_tx_script() -> anyhow::Result<()> {
    // Allowlist the expiration script, then try to run a different (non-allowlisted) tx script.
    let allowed_script = expiration_tx_script(10);
    let account = build_account_with_allowlists(
        vec![placeholder_script_root()],
        vec![allowed_script.root()],
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let other_script =
        CodeBuilder::default().compile_tx_script("@transaction_script pub proc main nop end")?;
    assert_ne!(
        other_script.root(),
        allowed_script.root(),
        "the other script must differ from the allowlisted one",
    );

    let result = mock_chain
        .build_transaction(account.id())
        .tx_script(other_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_TX_SCRIPT_ALLOWLIST_TX_SCRIPT_NOT_ALLOWED);

    Ok(())
}

/// Allowlisting several *distinct* tx-script roots must let a transaction run any one of them. Both
/// hardcoded expiration scripts (delta 10 and delta 30) are allowlisted, and running either one
/// end-to-end succeeds and produces the corresponding expiration block number.
#[rstest]
#[case(10)]
#[case(30)]
#[tokio::test]
async fn test_auth_network_account_accepts_any_of_multiple_allowlisted_roots(
    #[case] delta: u16,
) -> anyhow::Result<()> {
    let script_10 = expiration_tx_script(10);
    let script_30 = expiration_tx_script(30);
    let tx_script = expiration_tx_script(delta);

    let mut builder = MockChain::builder();
    let note = build_input_note()?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    // Allowlist the note root and both distinct expiration script roots.
    let account = build_account_with_allowlists(
        vec![note.script().root().into()],
        vec![script_10.root(), script_30.root()],
    )?;
    builder.add_account(account.clone())?;

    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    assert_eq!(
        executed.expiration_block_num(),
        executed.block_header().block_num() + u32::from(delta),
        "running one of several allowlisted scripts should set the expiration to reference + delta",
    );

    Ok(())
}

/// An allowlisted tx script may read caller-supplied `TX_SCRIPT_ARGS`: the allowlist pins the
/// script's *code* (its root), not its arguments. Here a single expiration-delta script that takes
/// the delta from `TX_SCRIPT_ARGS` is allowlisted, and transactions supplying different arbitrary
/// deltas all run end-to-end and produce the corresponding expiration block number.
///
/// This is the input-dependent pattern the type docs caution against in general; it is acceptable
/// for the expiration delta specifically because the delta only bounds the inclusion window of the
/// caller's own transaction (it cannot touch account nonce, state, or assets) and the kernel
/// hard-caps it at `0xFFFF` blocks. Network accounts that want this (e.g. for the ntx-builder) can
/// allowlist such a script knowingly.
#[rstest]
#[case(10)]
#[case(30)]
#[case(u16::MAX)]
#[tokio::test]
async fn test_auth_network_account_accepts_allowlisted_tx_script_with_caller_args(
    #[case] delta: u16,
) -> anyhow::Result<()> {
    // Use the canonical, args-driven expiration script from miden-standards - the same script the
    // node allowlists - so this exercises the standardized root rather than a local copy.
    let script = ExpirationTransactionScript::new(
        NonZeroU16::new(delta).expect("rstest delta cases are non-zero"),
    );

    let mut builder = MockChain::builder();
    let note = build_input_note()?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    // Allowlist the note root and the single caller-parameterized expiration script.
    let account = build_account_with_allowlists(
        vec![note.script().root().into()],
        vec![ExpirationTransactionScript::script_root()],
    )?;
    builder.add_account(account.clone())?;

    let mock_chain = builder.build()?;

    let executed = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .tx_script(script.into())
        .tx_script_args(script.tx_script_args())
        .build()?
        .execute()
        .await?;

    assert_eq!(
        executed.expiration_block_num(),
        executed.block_header().block_num() + u32::from(delta),
        "the caller-supplied expiration delta should be applied",
    );

    Ok(())
}

// TESTS — POST-DEPLOYMENT ALLOWLIST MUTATION
// ================================================================================================

/// A dummy owner account ID used both as the Ownable2Step owner and as the sender of admin notes.
fn owner_id() -> AccountId {
    AccountId::builder().account_type(AccountType::Private).build_with_seed([9; 32])
}

/// Builds a network account that opts into allowlist management (its note allowlist includes the
/// standardized action-note root plus `extra_allowed_note_roots`) and whose admin procedures are
/// gated by the Ownable2Step `owner` via `Authority::OwnerControlled`.
///
/// `fee_scheduled_note_roots` are note roots that are fee-scheduled (at 0) but not allowlisted at
/// deployment, so a note whose root is added to the allowlist post-deployment can still be
/// consumed: the basic constant fee policy aborts fee estimation for note scripts without a
/// schedule entry.
fn build_owner_controlled_account(
    extra_allowed_note_roots: Vec<Word>,
    allowed_tx_script_roots: Vec<TransactionScriptRoot>,
    owner: AccountId,
    fee_scheduled_note_roots: Vec<NoteScriptRoot>,
) -> anyhow::Result<Account> {
    let note_roots: BTreeSet<NoteScriptRoot> =
        extra_allowed_note_roots.into_iter().map(NoteScriptRoot::from_raw).collect();

    // The config note is allowlisted explicitly below and may be consumed to update the
    // allowlists; the network auth flow prices every consumed note, so it needs a fee schedule
    // entry too.
    let scheduled_roots = note_roots
        .iter()
        .copied()
        .chain(fee_scheduled_note_roots)
        .chain([NetworkAccountConfigNote::script_root()]);
    let fee_policy_manager = zero_fee_policy_manager(scheduled_roots)?;

    let auth_component = AuthNetworkAccount::custom(
        note_roots
            .iter()
            .copied()
            .chain([NetworkAccountConfigNote::script_root()])
            .collect(),
        fee_policy_manager,
    )?
    .with_allowed_tx_scripts(BTreeSet::from_iter(allowed_tx_script_roots));

    Ok(AccountBuilder::new([7; 32])
        .with_components(auth_component)
        .with_components(AccessControl::Ownable2Step { owner })
        .with_component(BasicWallet)
        .account_type(AccountType::Public)
        .build_existing()?)
}

/// Builds a standardized [`NetworkAccountConfigNote`] sent by `sender` to `account` that applies
/// `config`. `serial_seed` distinguishes otherwise-identical notes.
fn build_config_note(
    sender: AccountId,
    account: AccountId,
    config: NetworkAccountConfig,
    serial_seed: u32,
) -> anyhow::Result<Note> {
    let note = NetworkAccountConfigNote::builder()
        .sender(sender)
        .target(account)
        .config(config)
        .serial_number(Word::from([serial_seed, 0, 0, 0]))
        .build()?;

    Ok(Note::from(note))
}

/// The owner can add a note script root after deployment: a note whose root was not allowlisted at
/// creation becomes consumable once the owner sends a standardized config note that adds it.
#[tokio::test]
async fn test_owner_can_add_note_script_root_after_deployment() -> anyhow::Result<()> {
    let owner = owner_id();
    let mut builder = MockChain::builder();

    // The note the account cannot consume yet.
    let new_note = build_input_note()?;
    let new_root = new_note.script().root();

    // Deploy allowlisting only the config note (via allowlist management), NOT `new_note`, but
    // fee-schedule `new_root` so the note is consumable once it is added to the allowlist.
    let account = build_owner_controlled_account(vec![], vec![], owner, vec![new_root])?;
    let admin_note = build_config_note(
        owner,
        account.id(),
        NetworkAccountConfig::AddAllowedNoteScript { script_root: new_root },
        1,
    )?;

    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(new_note.clone()));
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // The owner adds `new_root` to the note-script allowlist.
    consume_note(&mut mock_chain, account.id(), &admin_note).await?;

    // A subsequent transaction consuming `new_note` now succeeds; it would have failed against the
    // deployed allowlist.
    consume_note(&mut mock_chain, account.id(), &new_note).await?;

    Ok(())
}

/// A note sender that is not the owner cannot mutate the allowlist: the config note is allowlisted
/// (so auth passes) but the authority check rejects the non-owner sender.
#[tokio::test]
async fn test_non_owner_cannot_mutate_allowlist() -> anyhow::Result<()> {
    let owner = owner_id();
    let stranger = AccountId::builder().account_type(AccountType::Private).build_with_seed([3; 32]);
    let mut builder = MockChain::builder();

    let new_note = build_input_note()?;
    let new_root = new_note.script().root();

    let account = build_owner_controlled_account(vec![], vec![], owner, vec![])?;
    let admin_note = build_config_note(
        stranger,
        account.id(),
        NetworkAccountConfig::AddAllowedNoteScript { script_root: new_root },
        2,
    )?;

    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    let result = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(admin_note.id())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_SENDER_NOT_OWNER);

    Ok(())
}

/// The owner can remove a note script root after deployment: a previously allowlisted note becomes
/// unconsumable once the owner sends an config note that removes its root.
#[tokio::test]
async fn test_owner_can_remove_note_script_root_after_deployment() -> anyhow::Result<()> {
    let owner = owner_id();
    let mut builder = MockChain::builder();

    let target_note = build_input_note()?;
    let target_root = target_note.script().root();

    // Deploy with the target note allowlisted (plus the config note via allowlist management).
    let account = build_owner_controlled_account(vec![target_root.into()], vec![], owner, vec![])?;
    let admin_note = build_config_note(
        owner,
        account.id(),
        NetworkAccountConfig::RemoveAllowedNoteScript { script_root: target_root },
        3,
    )?;

    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(target_note.clone()));
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // The owner removes `target_root` from the note-script allowlist.
    consume_note(&mut mock_chain, account.id(), &admin_note).await?;

    // Consuming `target_note` now fails.
    let result = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(target_note.id())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NOTE_SCRIPT_ALLOWLIST_NOTE_NOT_ALLOWED);

    Ok(())
}

/// A root added within a transaction does not take effect for a note consumed in that same
/// transaction: auth reads the allowlist from the transaction's initial state. Consuming the action
/// note (which adds `new_root`) together with `new_note` in one transaction is rejected.
#[tokio::test]
async fn test_added_note_root_does_not_take_effect_in_same_transaction() -> anyhow::Result<()> {
    let owner = owner_id();
    let mut builder = MockChain::builder();

    let new_note = build_input_note()?;
    let new_root = new_note.script().root();

    let account = build_owner_controlled_account(vec![], vec![], owner, vec![])?;
    let admin_note = build_config_note(
        owner,
        account.id(),
        NetworkAccountConfig::AddAllowedNoteScript { script_root: new_root },
        4,
    )?;

    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(new_note.clone()));
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    let result = mock_chain
        .build_transaction(account.id())
        .authenticated_input_notes([admin_note.id(), new_note.id()])
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NOTE_SCRIPT_ALLOWLIST_NOTE_NOT_ALLOWED);

    Ok(())
}

/// The owner can add a tx script root after deployment: a tx script not allowlisted at creation
/// runs against the account once the owner sends an config note that adds its root.
#[tokio::test]
async fn test_owner_can_add_tx_script_root_after_deployment() -> anyhow::Result<()> {
    let owner = owner_id();
    let mut builder = MockChain::builder();

    // The tx script to allowlist post-deployment, and a plain note to consume alongside it (a
    // transaction must consume a note or change state).
    let tx_script = expiration_tx_script(10);
    let tx_root = tx_script.root();
    let plain_note = build_input_note()?;
    let plain_root = plain_note.script().root();

    // Deploy allowlisting the plain note (and the config note), but NOT the tx script.
    let account = build_owner_controlled_account(vec![plain_root.into()], vec![], owner, vec![])?;
    let admin_note = build_config_note(
        owner,
        account.id(),
        NetworkAccountConfig::AddAllowedTxScript { script_root: tx_root },
        5,
    )?;

    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(plain_note.clone()));
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // The owner adds the tx script root to the tx-script allowlist.
    consume_note(&mut mock_chain, account.id(), &admin_note).await?;

    // The tx script, now allowlisted, runs in a subsequent transaction; it would have been rejected
    // against the deployed allowlist.
    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(plain_note.id())
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    Ok(())
}

/// A network account manages its allowed fee policies through the same config note: the owner sends
/// an add/remove config note (always allowlisted, and fee-scheduled by
/// `build_owner_controlled_account`), and the account-exposed `add_allowed_fee_policy` /
/// `remove_allowed_fee_policy` runs under the owner authority. The target root is a procedure of
/// the account that is not the active policy, so both actions are permitted (the remove is a
/// no-op).
#[rstest]
#[case::add(NetworkAccountConfig::AddAllowedFeePolicy {
    policy_root: AuthNetworkAccount::get_fee_policy_root(),
})]
#[case::remove(NetworkAccountConfig::RemoveAllowedFeePolicy {
    policy_root: AuthNetworkAccount::get_fee_policy_root(),
})]
#[tokio::test]
async fn test_owner_can_manage_allowed_fee_policy_after_deployment(
    #[case] action: NetworkAccountConfig,
) -> anyhow::Result<()> {
    let owner = owner_id();
    let account = build_owner_controlled_account(vec![], vec![], owner, vec![])?;

    let admin_note = build_config_note(owner, account.id(), action, 6)?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // The network account consumes the config note; the owner-authorized fee-policy mutator runs to
    // completion.
    consume_note(&mut mock_chain, account.id(), &admin_note).await?;

    Ok(())
}

/// A config note is bound to its target account by a `NetworkAccountTarget` attachment, so a decoy
/// account cannot consume a note meant for another account. The decoy is owned by the note's sender
/// (so it passes both the note-script allowlist and the owner authority), yet consuming a note
/// targeted at a different account aborts at the target-account check before any action runs.
#[tokio::test]
async fn test_config_note_rejects_non_target_account() -> anyhow::Result<()> {
    let owner = owner_id();

    // The note's intended target. It need not be built: the note only references its ID.
    let target = AccountId::builder().account_type(AccountType::Public).build_with_seed([9; 32]);

    // The decoy account, owned by the same `owner` (so it authorizes the sender's notes) and
    // allowlisting the config note by default.
    let decoy = build_owner_controlled_account(vec![], vec![], owner, vec![])?;

    // A config note targeted at `target` (not the decoy), sent by `owner`.
    let admin_note = build_config_note(
        owner,
        target,
        NetworkAccountConfig::AddAllowedFeePolicy {
            policy_root: AuthNetworkAccount::get_fee_policy_root(),
        },
        8,
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(decoy.clone())?;
    builder.add_output_note(RawOutputNote::Full(admin_note.clone()));
    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    // The decoy consumes the note; the target-account check aborts before any action runs.
    let result = mock_chain
        .build_transaction(decoy.id())
        .authenticated_input_note(admin_note.id())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(
        result,
        ERR_NOTE_ACTIVE_ACCOUNT_IS_NOT_NETWORK_TARGET_ACCOUNT
    );

    Ok(())
}

/// A transaction that consumes a mix of allowed and disallowed input notes must be rejected: the
/// allowlist check must fail as soon as any single consumed note is not in the allowlist, even if
/// the others are.
#[tokio::test]
async fn test_auth_network_account_rejects_when_any_note_disallowed() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();

    // Allowed note: uses the default note code, so its script root is the one we allowlist.
    let note_allowed = build_input_note()?;
    let account = build_allowlist_account(vec![note_allowed.script().root().into()])?;
    builder.add_account(account.clone())?;

    // Disallowed note: distinct code => distinct script root => not in the allowlist.
    let note_disallowed = NoteBuilder::new(ACCOUNT_ID_SENDER.try_into()?, &mut rand::rng())
        .code(
            "\
        @note_script
        pub proc main
            push.1 drop
        end
        ",
        )
        .build()?;
    assert_ne!(
        note_disallowed.script().root(),
        note_allowed.script().root(),
        "disallowed note must have a different script root than the allowed one",
    );

    builder.add_output_note(RawOutputNote::Full(note_allowed.clone()));
    builder.add_output_note(RawOutputNote::Full(note_disallowed.clone()));

    let mock_chain = builder.build()?;

    let input_notes = [note_allowed, note_disallowed];
    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_notes(input_notes)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NOTE_SCRIPT_ALLOWLIST_NOTE_NOT_ALLOWED);

    Ok(())
}

/// Consuming an input note whose script root is in the allowlist must succeed.
#[tokio::test]
async fn test_auth_network_account_accepts_allowed_note() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();

    let note = build_input_note()?;
    let account = build_allowlist_account(vec![note.script().root().into()])?;
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await?;

    Ok(())
}

// UPGRADE NOTE
// ================================================================================================

/// Returns the components of an upgradeable network account: the [`AuthNetworkAccount`] auth
/// component with the given note-script allowlist, `OwnerControlled` authority (via
/// [`AccessControl::Ownable2Step`]) so the `UpgradeManager::upgrade` procedure authorizes the note
/// sender against `owner`, plus the [`UpgradeManager`] procedure itself.
fn upgradeable_network_account_components(
    owner: AccountId,
    allowed_note_script_roots: Vec<Word>,
) -> anyhow::Result<Vec<AccountComponent>> {
    let note_roots: BTreeSet<NoteScriptRoot> =
        allowed_note_script_roots.into_iter().map(NoteScriptRoot::from_raw).collect();
    let fee_policy_manager = zero_fee_policy_manager(
        note_roots.iter().copied().chain([NetworkAccountConfigNote::script_root()]),
    )?;

    let auth_component = AuthNetworkAccount::custom(note_roots, fee_policy_manager)?;

    Ok(auth_component
        .into_iter()
        .chain(AccessControl::Ownable2Step { owner })
        .chain([UpgradeManager.into()])
        .collect())
}

/// Builds an upgradeable network account from [`upgradeable_network_account_components`].
fn build_upgradeable_network_account(
    owner: AccountId,
    allowed_note_script_roots: Vec<Word>,
) -> anyhow::Result<Account> {
    Ok(AccountBuilder::new([7; 32])
        .with_components(upgradeable_network_account_components(owner, allowed_note_script_roots)?)
        .account_type(AccountType::Public)
        .build_existing()?)
}

/// Returns the code of an upgradeable network account extended with the [`BasicWallet`].
///
/// The allowlists only live in storage, so the code does not depend on them.
fn upgraded_network_account_code(owner: AccountId) -> anyhow::Result<AccountCode> {
    let mut components =
        upgradeable_network_account_components(owner, vec![placeholder_script_root()])?;
    components.push(BasicWallet.into());

    Ok(AccountCode::from_components(&components)?)
}

/// Builds an [`UpgradeNote`] from `sender` that upgrades the code of `target` from `current_code`
/// to `new_code`.
fn build_upgrade_note(
    sender: AccountId,
    target: AccountId,
    current_code: &AccountCode,
    new_code: &AccountCode,
) -> anyhow::Result<Note> {
    Ok(UpgradeNote::builder()
        .sender(sender)
        .target(target)
        .account_upgrade(AccountUpgrade::new(
            AccountCodeUpgrade::compute_diff(current_code, new_code),
            AccountStorageUpgrade::default(),
        ))
        .serial_number(Word::from([1u32, 0, 0, 0]))
        .build()?
        .into())
}

/// Consuming an allowlisted upgrade note sent by the owner upgrades the account's code, so that a
/// later transaction can call procedures that only exist in the new code.
///
/// The transaction does not provide the code upgrade, so the kernel and the host must take it from
/// the note's storage. The upgrade adds the procedures of the [`BasicWallet`], which the default
/// code registry contains.
#[tokio::test]
async fn test_auth_network_account_upgrades_code_via_authorized_note() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let upgraded_code = upgraded_network_account_code(owner)?;
    let account = build_upgradeable_network_account(
        owner,
        vec![UpgradeNote::script_root().into(), P2idNote::script_root().into()],
    )?;
    assert_ne!(account.code(), &upgraded_code);
    let upgrade_note = build_upgrade_note(owner, account.id(), account.code(), &upgraded_code)?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(upgrade_note.clone()));
    let p2id_note =
        builder.add_p2id_note(owner, account.id(), &[FungibleAsset::mock(10)], NoteType::Public)?;
    let mut mock_chain = builder.build()?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(upgrade_note.id())
        .build()?
        .execute()
        .await?;
    assert_eq!(executed_tx.final_account().code_commitment(), upgraded_code.commitment());

    mock_chain.add_pending_executed_transaction(&executed_tx)?;
    mock_chain.prove_next_block()?;
    let committed_code = mock_chain.committed_account(account.id())?.code().clone();
    assert_eq!(committed_code.commitment(), upgraded_code.commitment());

    // The P2ID note calls `receive_asset`, which only the upgraded code provides.
    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(p2id_note.id())
        .build()?
        .execute()
        .await?;

    Ok(())
}

/// An upgrade note creates value and map slots, with and without a code upgrade.
///
/// The transaction does not provide the storage upgrade, so the kernel and the host must take the
/// slots, their names and the map entries from the note's storage.
#[rstest]
#[case::storage_only(false)]
#[case::code_and_storage(true)]
#[tokio::test]
async fn test_auth_network_account_creates_slots_via_note(
    #[case] upgrades_code: bool,
) -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;
    let new_code = if upgrades_code {
        upgraded_network_account_code(owner)?
    } else {
        account.code().clone()
    };
    let map = StorageMap::with_entries([
        (
            StorageMapKey::from_raw(Word::from([1, 2, 3, 4u32])),
            Word::from([5, 6, 7, 8u32]),
        ),
        (
            StorageMapKey::from_raw(Word::from([9, 0, 0, 0u32])),
            Word::from([10, 0, 0, 0u32]),
        ),
    ])?;
    // the names have different lengths, so that they occupy different numbers of words
    let created_slots = [
        StorageSlot::with_value(StorageSlotName::new("test::value")?, Word::from([1, 2, 3, 4u32])),
        StorageSlot::with_map(
            StorageSlotName::new("miden::test::upgrade_note::created_map_with_a_long_name")?,
            map.clone(),
        ),
        // the advice map entries of both maps have the same key and value
        StorageSlot::with_map(StorageSlotName::new("miden::test::created_equal_map")?, map),
        StorageSlot::with_empty_map(StorageSlotName::new("miden::test::created_empty_map")?),
    ];

    let upgrade_note = Note::from(
        UpgradeNote::builder()
            .sender(owner)
            .target(account.id())
            .account_upgrade(AccountUpgrade::new(
                AccountCodeUpgrade::compute_diff(account.code(), &new_code),
                AccountStorageUpgrade::new(created_slots.clone())?,
            ))
            .serial_number(Word::from([1u32, 0, 0, 0]))
            .build()?,
    );

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(upgrade_note.clone()));
    let mut mock_chain = builder.build()?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(upgrade_note.id())
        .build()?
        .execute()
        .await?;
    mock_chain.add_pending_executed_transaction(&executed_tx)?;
    mock_chain.prove_next_block()?;

    let upgraded_account = mock_chain.committed_account(account.id())?;
    assert_eq!(upgraded_account.to_commitment(), executed_tx.final_account().to_commitment());
    assert_eq!(upgraded_account.code().commitment(), new_code.commitment());
    assert_eq!(
        upgraded_account.storage().slots().len(),
        account.storage().slots().len() + created_slots.len()
    );
    for slot in &created_slots {
        assert_eq!(upgraded_account.storage().get(slot.name()), Some(slot));
    }

    Ok(())
}

/// An upgrade note that removes a procedure and replaces the authentication procedure applies both
/// changes.
///
/// The upgrade makes a procedure of the account its authentication procedure and moves the current
/// authentication procedure among the other procedures, so the current code provides all the code.
#[tokio::test]
async fn test_auth_network_account_replaces_auth_procedure_via_note() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;
    let auth_procedure = account.code().procedures()[0];
    let procedure = account.code().procedures()[1];

    let upgrade_note: Note = UpgradeNote::builder()
        .sender(owner)
        .target(account.id())
        .remove_procedure(procedure)
        .add_procedure(auth_procedure)
        .replace_auth(procedure)
        .serial_number(Word::from([1u32, 0, 0, 0]))
        .build()?
        .into();

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(upgrade_note.clone()));
    let mock_chain = builder.build()?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(upgrade_note.id())
        .build()?
        .execute()
        .await?;

    // the procedures that follow the new auth procedure are sorted
    let mut other_procedures = account.code().procedures()[2..].to_vec();
    other_procedures.push(auth_procedure);
    other_procedures.sort();
    let expected_code = AccountCode::from_parts(
        account.code().mast(),
        [vec![procedure], other_procedures].concat(),
    )?;
    assert_eq!(executed_tx.final_account().code_commitment(), expected_code.commitment());

    Ok(())
}

/// A network account can only upgrade to procedures that are already registered, because an
/// upgrade that adds an absent procedure creates code, which the auth component rejects.
#[tokio::test]
async fn test_auth_network_account_rejects_upgrade_adding_absent_procedure() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;
    let mut components =
        upgradeable_network_account_components(owner, vec![placeholder_script_root()])?;
    components.push(AddComponent.into());
    let upgraded_code = AccountCode::from_components(&components)?;
    let upgrade_note = build_upgrade_note(owner, account.id(), account.code(), &upgraded_code)?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(upgrade_note.clone()));
    let mock_chain = builder.build()?;

    // The data store provides the code of the added procedure as code to register, so that the code
    // patch creates the procedure.
    let result = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(upgrade_note.id())
        .register_code(upgraded_code.mast())
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_CODE_PATCH_NOT_EMPTY);

    Ok(())
}

/// An upgrade note whose script root is not in the allowlist must be rejected by the auth
/// component, even though its sender is the owner.
#[tokio::test]
async fn test_auth_network_account_rejects_non_allowlisted_upgrade_note() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    // Allowlist a placeholder root, not the upgrade note root.
    let account = build_upgradeable_network_account(owner, vec![placeholder_script_root()])?;
    // Upgrade to the current code, so that the upgrade is a no-op and the allowlist check in the
    // auth procedure is the first to fail.
    let note = build_upgrade_note(owner, account.id(), account.code(), account.code())?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NOTE_SCRIPT_ALLOWLIST_NOTE_NOT_ALLOWED);

    Ok(())
}

/// An allowlisted upgrade note whose sender is not the owner must be rejected: the `upgrade`
/// procedure's `assert_authorized` owner check fails while the note script runs.
#[tokio::test]
async fn test_auth_network_account_rejects_unauthorized_upgrade_note() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;

    // The note sender is not the owner, so the OwnerControlled authority check must reject it.
    let not_owner = AccountId::builder().account_type(AccountType::Public).build_with_seed([3; 32]);
    let note = build_upgrade_note(
        not_owner,
        account.id(),
        account.code(),
        &upgraded_network_account_code(owner)?,
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_SENDER_NOT_OWNER);

    Ok(())
}

/// An upgrade note sent by the owner but targeting another account must be rejected by the note
/// script, even though the consuming account allowlists it.
#[tokio::test]
async fn test_auth_network_account_rejects_upgrade_note_for_other_target() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;

    let other_target =
        AccountId::builder().account_type(AccountType::Public).build_with_seed([5; 32]);
    let note = build_upgrade_note(
        owner,
        other_target,
        account.code(),
        &upgraded_network_account_code(owner)?,
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(
        result,
        ERR_NOTE_ACTIVE_ACCOUNT_IS_NOT_NETWORK_TARGET_ACCOUNT
    );

    Ok(())
}

/// A private upgrade note sent by the owner must be rejected by the note script.
#[tokio::test]
async fn test_auth_network_account_rejects_private_upgrade_note() -> anyhow::Result<()> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;
    let note = build_upgrade_note(
        owner,
        account.id(),
        account.code(),
        &upgraded_network_account_code(owner)?,
    )?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(into_private_note(note))
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_UPGRADE_NOTE_IS_NOT_PUBLIC);

    Ok(())
}

/// Returns the storage of an upgrade note with the given headers of the code and storage upgrade,
/// an empty new auth procedure root and procedure roots with the given seeds.
fn upgrade_note_storage(
    code_header: [Felt; 4],
    root_seeds: &[u32],
    storage_header: [Felt; 4],
) -> Vec<Felt> {
    code_header
        .into_iter()
        .chain(Word::empty())
        .chain(root_seeds.iter().flat_map(|seed| Word::from([*seed, 0, 0, 0])))
        .chain(storage_header)
        .collect()
}

/// Returns the storage of an upgrade note that only creates a value slot, after `modify` is applied
/// to it.
///
/// The slot data starts at [`SLOT_DATA_IDX`] and holds a name of one word.
fn created_slot_note_storage(modify: impl FnOnce(&mut Vec<Felt>)) -> anyhow::Result<Vec<Felt>> {
    let account_id =
        AccountId::builder().account_type(AccountType::Public).build_with_seed([5; 32]);
    let note = UpgradeNote::builder()
        .sender(account_id)
        .target(account_id)
        .create_slot(StorageSlot::with_empty_value(StorageSlotName::new("test::value")?))
        .serial_number(Word::empty())
        .build()?;
    let mut storage = Note::from(note).storage().items().to_vec();
    modify(&mut storage);

    Ok(storage)
}

/// The index of the slot data in the storage returned by [`created_slot_note_storage`], which
/// follows the code upgrade header, the new auth procedure root, the storage upgrade header and the
/// created slot.
const SLOT_DATA_IDX: usize = 20;

/// Executes a transaction in which an upgradeable network account consumes a note from its owner
/// that carries the upgrade note script and `storage`.
async fn consume_upgrade_note_with_storage(
    storage: Vec<Felt>,
) -> anyhow::Result<Result<ExecutedTransaction, TransactionExecutorError>> {
    let owner: AccountId = ACCOUNT_ID_SENDER.try_into()?;
    let account =
        build_upgradeable_network_account(owner, vec![UpgradeNote::script_root().into()])?;
    let note = NoteBuilder::new(owner, &mut rand::rng())
        .script(UpgradeNote::script())
        .note_storage(storage)?
        .attachment(NetworkAccountTarget::new(account.id(), NoteExecutionHint::Always)?)
        .build()?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    Ok(mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await)
}

/// A note carrying the upgrade note script whose storage header is malformed or whose storage item
/// count does not match the counts in its headers must be rejected.
#[rstest]
#[case::empty(vec![], ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS)]
#[case::missing_root(
    upgrade_note_storage([Felt::ONE, Felt::ZERO, Felt::ZERO, Felt::ZERO], &[], [Felt::ZERO; 4]),
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::extra_root(
    upgrade_note_storage([Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO], &[1, 2], [Felt::ZERO; 4]),
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::missing_created_slot(
    upgrade_note_storage(
        [Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO],
        &[1],
        [Felt::ONE, Felt::ZERO, Felt::ZERO, Felt::ZERO],
    ),
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::non_zero_code_header_padding_1(
    upgrade_note_storage([Felt::ZERO, Felt::ONE, Felt::ONE, Felt::ZERO], &[1], [Felt::ZERO; 4]),
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[case::non_zero_code_header_padding_2(
    upgrade_note_storage([Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ONE], &[1], [Felt::ZERO; 4]),
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[case::non_zero_storage_header_padding_1(
    upgrade_note_storage(
        [Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO],
        &[1],
        [Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO],
    ),
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[case::non_zero_storage_header_padding_2(
    upgrade_note_storage(
        [Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO],
        &[1],
        [Felt::ZERO, Felt::ZERO, Felt::ONE, Felt::ZERO],
    ),
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[case::non_zero_storage_header_padding_3(
    upgrade_note_storage(
        [Felt::ZERO, Felt::ONE, Felt::ZERO, Felt::ZERO],
        &[1],
        [Felt::ZERO, Felt::ZERO, Felt::ZERO, Felt::ONE],
    ),
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[case::missing_slot_data(
    created_slot_note_storage(|storage| storage.truncate(SLOT_DATA_IDX))?,
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::extra_slot_data(
    created_slot_note_storage(|storage| storage.extend(Word::empty()))?,
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::slot_name_exceeds_storage(
    created_slot_note_storage(|storage| storage[SLOT_DATA_IDX] = Felt::from(2u32))?,
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::map_entries_exceed_storage(
    created_slot_note_storage(|storage| storage[SLOT_DATA_IDX + 1] = Felt::ONE)?,
    ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS,
)]
#[case::non_zero_slot_data_padding(
    created_slot_note_storage(|storage| storage[SLOT_DATA_IDX + 2] = Felt::ONE)?,
    ERR_UPGRADE_NOTE_HEADER_PADDING_NOT_ZERO,
)]
#[tokio::test]
async fn test_auth_network_account_rejects_upgrade_note_with_malformed_storage(
    #[case] storage: Vec<Felt>,
    #[case] expected_error: MasmError,
) -> anyhow::Result<()> {
    let result = consume_upgrade_note_with_storage(storage).await?;

    assert_transaction_executor_error!(result, expected_error);

    Ok(())
}

/// A negative number of removed roots passes the count arithmetic, so the u32 guard of the note
/// script rejects it, which the VM reports as a failed u32 assertion.
#[tokio::test]
async fn test_auth_network_account_rejects_upgrade_note_with_negative_num_removed()
-> anyhow::Result<()> {
    let storage = upgrade_note_storage(
        [-Felt::ONE, Felt::from(2u32), Felt::ZERO, Felt::ZERO],
        &[1],
        [Felt::ZERO; 4],
    );
    let result = consume_upgrade_note_with_storage(storage).await?;

    let expected_error = ERR_UPGRADE_NOTE_UNEXPECTED_NUMBER_OF_STORAGE_ITEMS;
    assert_transaction_executor_error!(
        result,
        matches ProcessorError::Operation(OperationError::U32AssertionFailed { err_code, err_msg, .. })
            if err_code == expected_error.code()
                && err_msg.as_deref().is_none_or(|message| message == expected_error.message())
    );

    Ok(())
}

/// An upgrade note whose storage holds an invalid code upgrade must be rejected, even though the
/// note script does not validate it.
#[rstest]
#[case::unsorted_roots(upgrade_note_storage(
    [Felt::from(2u32), Felt::ZERO, Felt::ZERO, Felt::ZERO],
    &[2, 1],
    [Felt::ZERO; 4],
))]
#[case::duplicate_roots(upgrade_note_storage(
    [Felt::ZERO, Felt::from(2u32), Felt::ZERO, Felt::ZERO],
    &[1, 1],
    [Felt::ZERO; 4],
))]
#[tokio::test]
async fn test_auth_network_account_rejects_upgrade_note_with_invalid_code_upgrade(
    #[case] storage: Vec<Felt>,
) -> anyhow::Result<()> {
    let result = consume_upgrade_note_with_storage(storage).await?;

    assert_transaction_executor_error!(
        result,
        matches ProcessorError::Event { source: ref event_err, .. }
            if matches!(
                event_err.downcast_ref::<TransactionKernelError>(),
                Some(TransactionKernelError::AccountCodeUpgradeInvalid { .. })
            )
    );

    Ok(())
}

/// The auth procedure rejects a transaction whose sponsorship policy slot does not hold a valid
/// policy: neither an unknown discriminant nor a non-zero reserved element is accepted.
#[rstest]
#[case::unknown_discriminant(Word::from([2u32, 0, 0, 0]))]
#[case::non_zero_reserved_element(Word::from([1u32, 0, 0, 7]))]
#[tokio::test]
async fn test_auth_network_account_rejects_invalid_sponsorship_policy(
    #[case] policy: Word,
) -> anyhow::Result<()> {
    let note = build_input_note()?;
    let mut account = build_allowlist_account(vec![note.script().root().into()])?;
    account
        .storage_mut()
        .set_item(AuthNetworkAccount::sponsorship_policy_slot(), policy)?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(note)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_INVALID_SPONSORSHIP_POLICY);

    Ok(())
}

/// A private note carrying the same script and storage as a legitimate config note
/// is rejected before the allowlist changes.
#[tokio::test]
async fn test_private_config_note_cannot_mutate_allowlist() -> anyhow::Result<()> {
    let owner = owner_id();
    let mut builder = MockChain::builder();

    let new_note = build_input_note()?;
    let new_root = new_note.script().root();

    let account = build_owner_controlled_account(vec![], vec![], owner, vec![])?;
    let admin_note = build_config_note(
        owner,
        account.id(),
        NetworkAccountConfig::AddAllowedNoteScript { script_root: new_root },
        4,
    )?;

    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(into_private_note(admin_note))
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_NETWORK_ACCOUNT_CONFIG_NOTE_IS_NOT_PUBLIC);

    Ok(())
}
