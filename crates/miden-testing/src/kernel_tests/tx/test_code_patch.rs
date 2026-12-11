//! Tests the load of the code patch by the transaction kernel.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use anyhow::Context;
use miden_processor::ProcessorError;
use miden_processor::advice::AdviceInputs;
use miden_protocol::account::component::AccountComponentMetadata;
use miden_protocol::account::{
    Account,
    AccountBuilder,
    AccountCode,
    AccountCodeUpgrade,
    AccountComponent,
    AccountId,
    AccountType,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::asset::FungibleAsset;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::errors::tx_kernel::{
    ERR_ACCOUNT_PROC_NOT_AUTH_PROC,
    ERR_CODE_PATCH_TOP_LEVEL_ROOT_MISSING,
};
use miden_protocol::note::{Note, NoteScript, NoteType, PartialNote};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PRIVATE_SENDER,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::testing::add_component::AddComponent;
use miden_protocol::transaction::{RawOutputNote, TransactionScript};
use miden_protocol::vm::AdviceMap;
use miden_protocol::{CoreLibrary, Felt, ProtocolLib, Word};
use miden_standards::StandardsLib;
use miden_standards::account::wallets::BasicWallet;
use miden_standards::code_builder::CodeBuilder;
use miden_standards::note::P2idNote;
use miden_standards::testing::account_component::{IncrNonceAuthComponent, MockAccountComponent};
use miden_standards::testing::mock_account::MockAccountExt;
use miden_standards::testing::mock_account_code::MockAccountCodeExt;
use miden_standards::testing::note::NoteBuilder;
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_tx::TransactionKernelError;
use rand::SeedableRng;
use rand::rngs::SmallRng;

use crate::mock_transaction::{MockTransaction, TestTransactionBuilder};
use crate::{
    AccountState,
    Auth,
    MockChain,
    assert_execution_error,
    assert_transaction_executor_error,
};

// TESTS
// ================================================================================================

/// Absent note scripts go into the created procedures, together with the absent procedures they
/// reference. Present note scripts and scripts of private notes are not in the code patch. Repeated
/// roots do not change the code patch.
#[tokio::test]
async fn note_scripts_are_put_into_code_patch() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(20)])?;
    let mock_chain = builder.build()?;

    // The note script is compiled as a package, so that the root of its local procedure can be
    // resolved by its path.
    let custom_script_package = CodeBuilder::default()
        .compile_component_code("custom_note", LOCAL_PROCEDURE_REFERENCING_SCRIPT)?
        .into_package();
    let local_procedure = custom_script_package
        .get_procedure_root_by_path("custom_note::get_account_id")
        .map(ProcedureRoot::from_raw)
        .context("note script package should export get_account_id")?;
    let create_local_procedure_note = |seed| {
        NoteBuilder::new(account.id(), SmallRng::seed_from_u64(seed))
            .package(custom_script_package.clone())
            .build()
    };

    let p2id_note = create_p2id_note(account.id(), 1)?;
    let custom_note = create_local_procedure_note(2)?;
    let notes = [
        p2id_note.clone(),
        custom_note.clone(),
        create_p2id_note(account.id(), 3)?,
        create_local_procedure_note(4)?,
        create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Private, 5)?,
    ];
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &notes.iter().cloned().map(PartialNote::from).collect::<Vec<_>>(),
    )?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .expected_output_notes(notes.iter().cloned().map(RawOutputNote::Full).collect())
        .build()?
        .execute()
        .await?;

    let code_patch = executed_tx.code_patch();
    assert_eq!(
        code_patch.created_procedures(),
        BTreeSet::from([custom_note.script().root().into(), local_procedure])
    );
    assert_eq!(
        code_patch.dependencies(),
        BTreeSet::from([ProtocolLib::procedure_root("miden::protocol::active_account::get_id")])
    );

    Ok(())
}

/// A block inserts the created procedures of its transactions into the code tree and the code
/// registry, so that the created code is present for later transactions.
#[tokio::test]
async fn block_registers_created_procedures() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(20)])?;
    let mut mock_chain = builder.build()?;

    let custom_note = create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Public, 1)?;
    let script_root = ProcedureRoot::from(custom_note.script().root());
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(custom_note.clone())],
    )?;
    let executed_tx = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .expected_output_notes(vec![RawOutputNote::Full(custom_note)])
        .build()?
        .execute()
        .await?;
    assert!(executed_tx.code_patch().created_procedures().contains(&script_root));
    assert!(!mock_chain.code_tree().contains(&script_root));

    mock_chain.add_pending_executed_transaction(&executed_tx)?;
    let block = mock_chain.prove_next_block()?;

    assert_eq!(block.body().code_patch().mast(), executed_tx.code_patch().mast());
    assert!(mock_chain.code_tree().contains(&script_root));
    assert!(mock_chain.code_registry().procedure_roots().contains(&script_root));
    assert_eq!(block.header().code_tree_root(), mock_chain.code_tree().root());

    // The snapshot derives the code tree from the registry, so both must survive a round trip.
    let restored_chain = MockChain::try_from_bytes(&mock_chain.to_bytes())?;
    assert_eq!(restored_chain.code_registry(), mock_chain.code_registry());
    assert_eq!(restored_chain.code_tree(), mock_chain.code_tree());

    Ok(())
}

/// A public note with a registered script carries only a reference to its script, and a later
/// transaction resolves the script code from the code registry.
#[tokio::test]
async fn consumed_note_script_is_resolved_from_code_registry() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(20)])?;
    let mut mock_chain = builder.build()?;

    let custom_note = create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Public, 1)?;
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(custom_note.clone())],
    )?;
    let executed_tx = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .expected_output_notes(vec![RawOutputNote::Full(custom_note.clone())])
        .build()?
        .execute()
        .await?;
    mock_chain.add_pending_executed_transaction(&executed_tx)?;
    mock_chain.prove_next_block()?;

    let committed_note = mock_chain
        .get_public_note(&custom_note.id())
        .context("custom note should be committed")?;
    assert_eq!(
        committed_note.note().script(),
        &NoteScript::from_root(custom_note.script().root())
    );

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(custom_note.id())
        .build()?
        .execute()
        .await?;

    Ok(())
}

/// A present top-level root that an absent note script references is a dependency.
#[tokio::test]
async fn referenced_present_top_level_root_is_a_dependency() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(10)])?;
    let mock_chain = builder.build()?;

    let p2id_note = create_p2id_note(account.id(), 1)?;
    let custom_note =
        create_custom_note(account.id(), P2ID_REFERENCING_SCRIPT, NoteType::Public, 2)?;
    let notes = [custom_note.clone(), p2id_note.clone()];
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &notes.iter().cloned().map(PartialNote::from).collect::<Vec<_>>(),
    )?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .expected_output_notes(notes.iter().cloned().map(RawOutputNote::Full).collect())
        .build()?
        .execute()
        .await?;

    let code_patch = executed_tx.code_patch();
    assert_eq!(
        code_patch.created_procedures(),
        BTreeSet::from([custom_note.script().root().into()])
    );
    assert_eq!(code_patch.dependencies(), BTreeSet::from([p2id_note.script().root().into()]));

    Ok(())
}

/// An absent procedure that an absent note script references is a created procedure, and the
/// procedures that it references are also part of the code patch.
#[tokio::test]
async fn referenced_absent_procedure_is_a_created_procedure() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::IncrNonce)?;
    let mock_chain = builder.build()?;

    // The mock account procedure is absent from the genesis code tree, so the transaction must
    // provide its library as code to register.
    let mock_procedure = ProcedureRoot::from_raw(
        AccountCode::mock_account_package()
            .get_procedure_root_by_path("mock::account::get_nonce")
            .context("mock account package should export get_nonce")?,
    );
    let note = NoteBuilder::new(account.id(), SmallRng::seed_from_u64(1))
        .code(MOCK_PROCEDURE_REFERENCING_SCRIPT)
        .dynamically_linked_packages(CodeBuilder::mock_packages())
        .build()?;
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(note.clone())],
    )?;

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .expected_output_note(RawOutputNote::Full(note.clone()))
        .register_code(Arc::clone(AccountCode::mock_account_package().mast_forest()))
        .build()?
        .execute()
        .await?;

    let code_patch = executed_tx.code_patch();
    assert_eq!(
        code_patch.created_procedures(),
        BTreeSet::from([note.script().root().into(), mock_procedure])
    );
    assert_eq!(
        code_patch.dependencies(),
        BTreeSet::from([
            ProtocolLib::procedure_root("miden::protocol::active_account::get_nonce"),
            core_lib_procedure_root("miden::core::sys::truncate_stack")?,
        ])
    );

    Ok(())
}

/// The script of a public note is a reference to its root. If the expected output notes and the
/// code to register do not provide an absent script, the host cannot build the code patch.
#[tokio::test]
async fn absent_script_without_code_is_rejected() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(10)])?;
    let mock_chain = builder.build()?;

    let note = create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Public, 1)?;
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(note.clone())],
    )?;
    // Only the recipient preimage is in the advice map, so the note is not an expected output note.
    let recipient_preimage =
        AdviceInputs::default().with_map(note.recipient().to_advice_map_entries());
    let result = mock_chain
        .build_transaction(account.id())
        .send_notes_script(&script)
        .extend_advice_inputs(recipient_preimage)
        .build()?
        .execute()
        .await;

    let script_root = ProcedureRoot::from(note.script().root());
    assert_transaction_executor_error!(
        result,
        matches ProcessorError::Event { source: ref event_err, .. }
            if matches!(
                event_err.downcast_ref::<TransactionKernelError>(),
                Some(TransactionKernelError::MissingProcedureMast(root)) if *root == script_root
            )
    );

    Ok(())
}

/// The procedures of a new public account are top-level roots, while those of a new private
/// account are not. The mock account component is absent from the genesis code tree, so the absent
/// procedures of a new public account are created.
#[rstest::rstest]
#[case::public(AccountType::Public)]
#[case::private(AccountType::Private)]
#[tokio::test]
async fn new_account_procedures_are_top_level_roots_if_public(
    #[case] account_type: AccountType,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_account_from_builder(
        Auth::IncrNonce,
        Account::builder([5; 32])
            .account_type(account_type)
            .with_component(MockAccountComponent::with_empty_slots()),
        AccountState::New,
    )?;
    let mock_chain = builder.build()?;

    let executed_tx = mock_chain.build_transaction(account.clone()).build()?.execute().await?;
    let code_patch = executed_tx.code_patch();

    if account_type.is_public() {
        let absent_procedures = account
            .code()
            .procedure_roots()
            .map(ProcedureRoot::from_raw)
            .filter(|procedure_root| !mock_chain.code_tree().contains(procedure_root))
            .collect::<BTreeSet<_>>();
        assert!(!absent_procedures.is_empty());
        assert_eq!(code_patch.created_procedures(), absent_procedures);
    } else {
        assert!(code_patch.is_empty());
    }

    Ok(())
}

/// A transaction calls a procedure of a foreign public account with minimal code, which the
/// executor resolves from the code registry.
#[tokio::test]
async fn minimal_foreign_account_is_called_through_code_registry() -> anyhow::Result<()> {
    let foreign_component = AccountComponent::new(
        CodeBuilder::default()
            .compile_component_code("minimal_foreign_account", MINIMAL_FOREIGN_ACCOUNT_CODE)?,
        Vec::new(),
        AccountComponentMetadata::mock("minimal_foreign_account"),
    )?;

    let mut builder = MockChain::builder();
    let native_account =
        builder.add_existing_wallet_with_assets(Auth::IncrNonce, [FungibleAsset::mock(10)])?;
    let foreign_account = builder.add_account_from_builder(
        Auth::IncrNonce,
        Account::builder([6; 32])
            .account_type(AccountType::Public)
            .with_component(foreign_component.clone()),
        AccountState::New,
    )?;
    let mut mock_chain = builder.build()?;

    let creation_tx =
        mock_chain.build_transaction(foreign_account.clone()).build()?.execute().await?;
    mock_chain.add_pending_executed_transaction(&creation_tx)?;
    mock_chain.prove_next_block()?;

    let retrieved_foreign_code = mock_chain.committed_account(foreign_account.id())?.code();
    assert_eq!(retrieved_foreign_code, &foreign_account.code().to_minimal());
    assert!(retrieved_foreign_code.mast().local_procedure_digests().next().is_none());

    let tx_script_code = format!(
        r#"
        use miden::core::sys
        use miden::protocol::account_id
        use miden::protocol::tx

        @transaction_script
        pub proc main
            padw padw padw push.0.0.0
            # => [pad(15)]

            procref.::minimal_foreign_account::get_id
            push.{foreign_prefix} push.{foreign_suffix}
            # => [foreign_account_id_suffix, foreign_account_id_prefix, FOREIGN_PROC_ROOT, pad(15)]

            exec.tx::execute_foreign_procedure
            # => [account_id_suffix, account_id_prefix, pad(14)]

            push.{foreign_prefix} push.{foreign_suffix}
            exec.account_id::eq
            assert.err="foreign procedure should return the ID of the foreign account"
            # => [pad(14)]

            exec.sys::truncate_stack
        end
        "#,
        foreign_suffix = foreign_account.id().suffix(),
        foreign_prefix = foreign_account.id().prefix().as_felt(),
    );
    let tx_script = CodeBuilder::default()
        .with_dynamically_linked_package(foreign_component.component_code())?
        .compile_tx_script(tx_script_code)?;

    mock_chain
        .build_transaction(native_account.id())
        .foreign_accounts([mock_chain.get_foreign_account_inputs(foreign_account.id())?])
        .tx_script(tx_script)
        .build()?
        .execute()
        .await?;

    Ok(())
}

/// A dynamically executed procedure is resolved from the code registry, so it must be registered.
#[rstest::rstest]
#[case::registered(true)]
#[case::not_registered(false)]
#[tokio::test]
async fn dynamically_executed_procedure_must_be_registered(
    #[case] is_registered: bool,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::IncrNonce)?;
    let mock_chain = builder.build()?;

    let procedure_root = if is_registered {
        core_lib_procedure_root("miden::core::sys::truncate_stack")?
    } else {
        ProcedureRoot::from_raw(Word::from([1u32, 2, 3, 4]))
    };
    assert_eq!(mock_chain.code_tree().contains(&procedure_root), is_registered);

    let tx_script = CodeBuilder::default().compile_tx_script(format!(
        "
        use miden::core::sys

        const PROCEDURE_ROOT_LOC = 0

        @locals(4)
        @transaction_script
        pub proc main
            push.{procedure_root}
            loc_storew_le.PROCEDURE_ROOT_LOC dropw
            locaddr.PROCEDURE_ROOT_LOC dynexec

            exec.sys::truncate_stack
        end
        ",
        procedure_root = procedure_root.as_word(),
    ))?;

    let result = mock_chain
        .build_transaction(account.id())
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    if is_registered {
        result?;
    } else {
        assert_transaction_executor_error!(result, matches ProcessorError::ProcedureNotFound { .. });
    }

    Ok(())
}

/// The procedures that a code upgrade of a public account adds, including its new authentication
/// procedure, are top-level roots: an absent procedure is created, and the kernel verifies the
/// witness of a present procedure. The procedures that a code upgrade of a private account adds
/// are not top-level roots.
#[rstest::rstest]
#[case::public_absent(AccountType::Public, false, true)]
#[case::public_present(AccountType::Public, true, false)]
#[case::private_absent(AccountType::Private, false, false)]
#[tokio::test]
async fn upgrade_procedures_are_top_level_roots_if_public(
    #[case] account_type: AccountType,
    #[case] is_registered: bool,
    #[case] is_created: bool,
) -> anyhow::Result<()> {
    let account = AccountBuilder::new([5; 32])
        .account_type(account_type)
        .with_component(IncrNonceAuthComponent)
        .with_component(MockAccountComponent::with_empty_slots())
        .build_existing()?;
    let upgraded_code = AccountCode::from_components(&[
        absent_auth_component()?,
        MockAccountComponent::with_empty_slots().into(),
        AddComponent.into(),
    ])?;
    let code_upgrade = AccountCodeUpgrade::from_code_diff(account.code(), &upgraded_code);
    assert!(code_upgrade.new_auth_procedure().is_some());
    let added_procedures = code_upgrade
        .new_procedures()
        .map(|procedure| ProcedureRoot::from_raw(procedure.into()))
        .collect::<BTreeSet<_>>();
    assert_eq!(added_procedures.len(), 2);

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    if is_registered {
        builder.add_registered_code(upgraded_code.mast());
    }
    let mock_chain = builder.build()?;

    // The data store provides the upgraded code only for execution, so the code patch takes the
    // code of the absent procedures from the upgraded code.
    let executed_tx = mock_chain
        .build_transaction(account.clone())
        .tx_script(upgrade_tx_script(code_upgrade.commitment())?)
        .account_code_upgrade(code_upgrade)
        .add_mast_forest(upgraded_code.mast())
        .build()?
        .execute()
        .await?;

    let expected_created_procedures = if is_created {
        added_procedures.clone()
    } else {
        BTreeSet::new()
    };
    assert_eq!(executed_tx.code_patch().created_procedures(), expected_created_procedures);

    // The transaction inputs contain the witnesses that the kernel verifies.
    for procedure_root in &added_procedures {
        assert_eq!(
            executed_tx.tx_inputs().code_tree().is_tracked(procedure_root),
            account_type.is_public()
        );
    }

    Ok(())
}

/// The code tree does not store advice, so a code upgrade of a public account is rejected if its
/// upgraded code has advice map entries, like the code of a new public account.
#[tokio::test]
async fn public_upgrade_with_advice_is_rejected() -> anyhow::Result<()> {
    let account = AccountBuilder::new([5; 32])
        .account_type(AccountType::Public)
        .with_component(IncrNonceAuthComponent)
        .with_component(MockAccountComponent::with_empty_slots())
        .build_existing()?;
    let upgraded_code = AccountCode::from_components(&[
        IncrNonceAuthComponent.into(),
        MockAccountComponent::with_empty_slots().into(),
        AddComponent.into(),
    ])?;
    let code_upgrade = AccountCodeUpgrade::from_code_diff(account.code(), &upgraded_code);
    let upgraded_code_forest = upgraded_code
        .mast()
        .as_ref()
        .clone()
        .with_advice_map(AdviceMap::from_iter([(Word::from([9, 9, 9, 9u32]), vec![Felt::ONE])]));

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;

    let result = mock_chain
        .build_transaction(account.clone())
        .tx_script(upgrade_tx_script(code_upgrade.commitment())?)
        .account_code_upgrade(code_upgrade)
        .add_mast_forest(Arc::new(upgraded_code_forest))
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(
        result,
        matches ProcessorError::Event { source: ref event_err, .. }
            if matches!(
                event_err.downcast_ref::<TransactionKernelError>(),
                Some(TransactionKernelError::CodePatchAdvice)
            )
    );

    Ok(())
}

/// A code upgrade that results in the current code is a no-op, so its new authentication procedure
/// is not a top-level root, even though the kernel keeps it in memory.
///
/// The genesis code tree contains the code of the public account, so a top-level root would need a
/// witness that tracks it in the code tree of the transaction inputs.
#[tokio::test]
async fn noop_upgrade_procedures_are_not_top_level_roots() -> anyhow::Result<()> {
    let account =
        Account::mock(ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE, [IncrNonceAuthComponent]);
    let auth_procedure = account.code().procedures()[0];
    let code_upgrade =
        AccountCodeUpgrade::new(BTreeSet::new(), BTreeSet::new(), Some(auth_procedure))?;

    let mut builder = MockChain::builder();
    builder.add_account(account.clone())?;
    let mock_chain = builder.build()?;
    let auth_root = ProcedureRoot::from_raw(auth_procedure.into());
    assert!(account.id().is_public());
    assert!(mock_chain.code_tree().contains(&auth_root));

    let executed_tx = mock_chain
        .build_transaction(account.id())
        .tx_script(upgrade_tx_script(code_upgrade.commitment())?)
        .account_code_upgrade(code_upgrade)
        .build()?
        .execute()
        .await?;

    assert!(executed_tx.account_patch().code().as_code().is_none());
    assert!(executed_tx.code_patch().is_empty());
    assert!(!executed_tx.tx_inputs().code_tree().is_tracked(&auth_root));

    Ok(())
}

/// The kernel asserts that the procedures that a pending code upgrade of a public account adds are
/// created or present, even if the host does not put them into the code patch.
#[rstest::rstest]
#[case::added_procedure(1, Word::empty())]
#[case::new_auth_procedure(0, absent_procedure_root())]
#[tokio::test]
async fn absent_upgrade_procedure_outside_code_patch_is_rejected(
    #[case] num_added_roots: u32,
    #[case] new_auth_root: Word,
) -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;
    assert!(mock_tx.account().id().is_public());
    let absent_procedure_root = absent_procedure_root();

    // The code upgrade is written to the kernel memory directly, so the host does not know it. The
    // absent root is written to the added roots in both cases, but only counts if num_added_roots
    // is 1.
    let code = format!(
        "
        use miden::tx_kernel_core::code_patch
        use miden::tx_kernel_core::memory
        use miden::tx_kernel_core::prologue

        begin
            exec.prologue::prepare_transaction

            push.{absent_procedure_root}
            exec.memory::get_code_upgrade_added_roots_ptr mem_storew_le dropw
            push.{num_added_roots} exec.memory::set_code_upgrade_num_added_roots
            push.{new_auth_root} exec.memory::set_code_upgrade_new_auth_root
            push.{code_upgrade_commitment} exec.memory::set_code_upgrade_commitment

            exec.code_patch::load
        end
        ",
        code_upgrade_commitment = Word::from([1, 2, 3, 4u32]),
    );
    let result = mock_tx.execute_code(&code).await;

    assert_execution_error!(result, ERR_CODE_PATCH_TOP_LEVEL_ROOT_MISSING);

    Ok(())
}

/// A note that the authentication procedure creates needs a witness that proves its script present,
/// because the lists do not change after the load. The code patch does not change. The recipient of
/// an expected output note does not add its script to the code patch.
#[rstest::rstest]
#[case::expected(true)]
#[case::unknown(false)]
#[tokio::test]
async fn auth_note_with_present_script_is_verified_with_witness(
    #[case] is_expected: bool,
) -> anyhow::Result<()> {
    let note = create_p2id_note(ACCOUNT_ID_SENDER.try_into()?, 1)?;

    let executed_tx = auth_procedure_creating_note_tx(&note, is_expected)?.execute().await?;

    assert!(executed_tx.code_patch().is_empty());

    Ok(())
}

/// A note that the authentication procedure creates must not have an absent script, because the
/// authentication procedure cannot create code. This also applies to an expected output note.
#[rstest::rstest]
#[case::expected(true)]
#[case::unknown(false)]
#[tokio::test]
async fn auth_note_with_absent_script_is_rejected(#[case] is_expected: bool) -> anyhow::Result<()> {
    let note = create_custom_note(
        ACCOUNT_ID_SENDER.try_into()?,
        ACTIVE_ACCOUNT_SCRIPT,
        NoteType::Public,
        1,
    )?;

    let result = auth_procedure_creating_note_tx(&note, is_expected)?.execute().await;

    assert_transaction_executor_error!(result, ERR_CODE_PATCH_TOP_LEVEL_ROOT_MISSING);

    Ok(())
}

/// A note that the authentication procedure creates can have a script that an earlier note of the
/// transaction makes a created procedure, because the code patch already contains this script.
#[rstest::rstest]
#[case::expected(true)]
#[case::unknown(false)]
#[tokio::test]
async fn auth_note_with_created_script_is_accepted(
    #[case] is_expected: bool,
) -> anyhow::Result<()> {
    let auth_note = create_custom_note(
        ACCOUNT_ID_SENDER.try_into()?,
        ACTIVE_ACCOUNT_SCRIPT,
        NoteType::Public,
        1,
    )?;
    let account = note_creating_auth_account(&auth_note)?;
    let script_note = create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Public, 2)?;
    let script = SendNotesTransactionScript::new(
        &account.code_interface(),
        &[PartialNote::from(script_note.clone())],
    )?;
    let builder = TestTransactionBuilder::new(account)
        .tx_script(script.tx_script().clone())
        .tx_script_args(script.tx_script_args())
        .expected_output_note(RawOutputNote::Full(script_note.clone()));

    let executed_tx = with_auth_note(builder, &auth_note, is_expected).build()?.execute().await?;

    let code_patch = executed_tx.code_patch();
    assert_eq!(
        code_patch.created_procedures(),
        BTreeSet::from([script_note.script().root().into()])
    );
    assert_eq!(
        code_patch.dependencies(),
        BTreeSet::from([ProtocolLib::procedure_root("miden::protocol::active_account::get_id")])
    );

    Ok(())
}

/// A private note that the authentication procedure creates needs no check, so its absent script
/// does not make the transaction fail.
#[tokio::test]
async fn private_auth_note_is_not_verified() -> anyhow::Result<()> {
    let note = create_custom_note(
        ACCOUNT_ID_SENDER.try_into()?,
        ACTIVE_ACCOUNT_SCRIPT,
        NoteType::Private,
        1,
    )?;

    auth_procedure_creating_note_tx(&note, false)?.execute().await?;

    Ok(())
}

/// The authentication procedure reads the code patch commitment of the transaction.
#[rstest::rstest]
#[case::empty(false)]
#[case::non_empty(true)]
#[tokio::test]
async fn auth_procedure_reads_code_patch_commitment(
    #[case] creates_code: bool,
) -> anyhow::Result<()> {
    let slot_name = StorageSlotName::new(CODE_PATCH_COMMITMENT_SLOT)?;
    let mut account = code_patch_commitment_storing_auth_account(&slot_name)?;

    let mut builder = TestTransactionBuilder::new(account.clone());
    if creates_code {
        let note = create_custom_note(account.id(), ACTIVE_ACCOUNT_SCRIPT, NoteType::Public, 1)?;
        let script = SendNotesTransactionScript::new(
            &account.code_interface(),
            &[PartialNote::from(note.clone())],
        )?;
        builder = builder
            .tx_script(script.tx_script().clone())
            .tx_script_args(script.tx_script_args())
            .expected_output_note(RawOutputNote::Full(note));
    }
    let executed_tx = builder.build()?.execute().await?;

    assert_eq!(executed_tx.code_patch().is_empty(), !creates_code);
    account.apply_patch(executed_tx.account_patch())?;
    assert_eq!(
        account.storage().get_item(&slot_name)?,
        executed_tx.code_patch().commitment().as_word()
    );

    Ok(())
}

/// Only the authentication procedure can read the code patch commitment, because the kernel loads
/// the code patch before it.
#[tokio::test]
async fn tx_script_cannot_read_code_patch_commitment() -> anyhow::Result<()> {
    let tx_script = CodeBuilder::default().compile_tx_script(
        "
        use miden::protocol::tx

        @transaction_script
        pub proc main
            exec.tx::get_code_patch_commitment dropw
        end
        ",
    )?;

    let result = TestTransactionBuilder::with_existing_mock_account()
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_ACCOUNT_PROC_NOT_AUTH_PROC);

    Ok(())
}

// HELPERS
// ================================================================================================

/// The name of the storage slot to which the authentication procedure of
/// [`code_patch_commitment_storing_auth_account`] writes the code patch commitment.
const CODE_PATCH_COMMITMENT_SLOT: &str = "miden::testing::code_patch::commitment";

/// A note script that references a procedure of the protocol library.
const ACTIVE_ACCOUNT_SCRIPT: &str = "
    use miden::protocol::active_account

    @note_script
    pub proc main
        exec.active_account::get_id drop drop
    end
";

/// A note script that references a local procedure, which in turn references a procedure of the
/// protocol library. The local procedure also contains its own code, so that its root differs from
/// the root of the protocol procedure.
const LOCAL_PROCEDURE_REFERENCING_SCRIPT: &str = "
    use miden::protocol::active_account

    pub proc get_account_id
        push.1 drop
        exec.active_account::get_id
    end

    @note_script
    pub proc main
        exec.get_account_id drop drop
    end
";

/// A note script that references the script of the P2ID note. The script also contains its own
/// code, so that its root differs from the root of the P2ID script.
const P2ID_REFERENCING_SCRIPT: &str = "
    use miden::standards::notes::p2id

    @note_script
    pub proc main
        push.1 drop
        exec.p2id::main
    end
";

const MINIMAL_FOREIGN_ACCOUNT_CODE: &str = "
    use miden::protocol::active_account

    @account_procedure
    pub proc get_id
        exec.active_account::get_id
        # => [account_id_suffix, account_id_prefix, pad(16)]

        movup.2 drop movup.2 drop
        # => [account_id_suffix, account_id_prefix, pad(14)]
    end
";

/// A note script that references a procedure of the mock account, which in turn references a
/// procedure of the protocol library.
const MOCK_PROCEDURE_REFERENCING_SCRIPT: &str = "
    @note_script
    pub proc main
        call.::mock::account::get_nonce dropw dropw dropw dropw
    end
";

/// Returns an auth component whose procedure is absent from the genesis code tree.
fn absent_auth_component() -> anyhow::Result<AccountComponent> {
    let auth_code = CodeBuilder::default().compile_component_code(
        "mock::absent_auth",
        "
        @auth_script
        pub proc auth
            push.4006 drop
        end
        ",
    )?;

    Ok(AccountComponent::new(
        auth_code,
        vec![],
        AccountComponentMetadata::mock("mock::absent_auth"),
    )?)
}

/// Returns a procedure root that is absent from the genesis code tree.
fn absent_procedure_root() -> Word {
    Word::from([1, 0, 0, 0u32])
}

/// Returns a transaction script that initializes the code upgrade with the provided commitment
/// through the mock account component.
fn upgrade_tx_script(code_upgrades_commitment: Word) -> anyhow::Result<TransactionScript> {
    let tx_script = format!(
        "
        use mock::account as mock_account

        @transaction_script
        pub proc main
            padw push.{code_upgrades_commitment}
            # => [CODE_UPGRADES_COMMITMENT, STORAGE_UPGRADE_COMMITMENT]

            call.mock_account::upgrade
            dropw dropw
        end
        "
    );

    Ok(CodeBuilder::with_mock_packages().compile_tx_script(tx_script)?)
}

/// Returns a transaction whose authentication procedure creates the note (see [`with_auth_note`]).
fn auth_procedure_creating_note_tx(
    note: &Note,
    is_expected: bool,
) -> anyhow::Result<MockTransaction> {
    let builder = TestTransactionBuilder::new(note_creating_auth_account(note)?);

    with_auth_note(builder, note, is_expected).build()
}

/// Returns an existing account whose authentication procedure creates the note.
fn note_creating_auth_account(note: &Note) -> anyhow::Result<Account> {
    let auth_source = format!(
        "
        use miden::protocol::native_account
        use miden::protocol::output_note

        @auth_script
        pub proc auth
            push.{recipient} push.{note_type} push.{tag}
            exec.output_note::create exec.output_note::seal

            exec.native_account::incr_nonce drop
            dropw dropw dropw dropw
        end
        ",
        recipient = note.recipient().digest(),
        note_type = Felt::from(note.metadata().note_type()),
        tag = Felt::from(note.metadata().tag()),
    );
    let auth_code =
        CodeBuilder::default().compile_component_code("mock::note_creating_auth", &auth_source)?;
    let auth_component = AccountComponent::new(
        auth_code,
        vec![],
        AccountComponentMetadata::mock("mock::note_creating_auth"),
    )?;

    Ok(AccountBuilder::new([43; 32])
        .with_component(auth_component)
        .with_component(BasicWallet)
        .build_existing()?)
}

/// Returns an existing account whose authentication procedure writes the code patch commitment to
/// the storage slot.
fn code_patch_commitment_storing_auth_account(
    slot_name: &StorageSlotName,
) -> anyhow::Result<Account> {
    let auth_source = format!(
        "
        use miden::protocol::native_account
        use miden::protocol::tx

        const CODE_PATCH_COMMITMENT_SLOT = word(\"{slot_name}\")

        @auth_script
        pub proc auth
            exec.tx::get_code_patch_commitment
            push.CODE_PATCH_COMMITMENT_SLOT[0..2] exec.native_account::set_item dropw

            exec.native_account::incr_nonce drop
            dropw dropw dropw dropw
        end
        "
    );
    let auth_code = CodeBuilder::default()
        .compile_component_code("mock::code_patch_commitment_auth", &auth_source)?;
    let auth_component = AccountComponent::new(
        auth_code,
        vec![StorageSlot::with_value(slot_name.clone(), Word::empty())],
        AccountComponentMetadata::mock("mock::code_patch_commitment_auth"),
    )?;

    Ok(AccountBuilder::new([44; 32])
        .with_component(auth_component)
        .with_component(BasicWallet)
        .build_existing()?)
}

/// Provides the note that the authentication procedure creates to the transaction.
///
/// If `is_expected` is `true`, the note is an expected output note. Otherwise, only the preimage of
/// its recipient is in the advice map.
fn with_auth_note(
    builder: TestTransactionBuilder,
    note: &Note,
    is_expected: bool,
) -> TestTransactionBuilder {
    if is_expected {
        builder.expected_output_note(RawOutputNote::Full(note.clone()))
    } else {
        with_recipient_preimage(builder, note)
    }
}

/// Returns the root of the procedure of the core library with the provided path.
fn core_lib_procedure_root(path: &str) -> anyhow::Result<ProcedureRoot> {
    CoreLibrary::default()
        .package()
        .get_procedure_root_by_path(path)
        .map(ProcedureRoot::from_raw)
        .with_context(|| format!("core library should export {path}"))
}

/// Returns a public P2ID note, whose script is present in the genesis code tree.
fn create_p2id_note(sender: AccountId, seed: u32) -> anyhow::Result<Note> {
    Ok(Note::from(
        P2idNote::builder()
            .sender(sender)
            .target(ACCOUNT_ID_PRIVATE_SENDER.try_into()?)
            .serial_number(Word::from([seed, 0, 0, 0]))
            .asset(FungibleAsset::mock(10))
            .note_type(NoteType::Public)
            .build()?,
    ))
}

/// Returns a note with the provided script, which is absent from the genesis code tree.
fn create_custom_note(
    sender: AccountId,
    code: &str,
    note_type: NoteType,
    seed: u64,
) -> anyhow::Result<Note> {
    Ok(NoteBuilder::new(sender, SmallRng::seed_from_u64(seed))
        .note_type(note_type)
        .code(code)
        .dynamically_linked_packages([StandardsLib::default().package().as_ref().clone()])
        .build()?)
}

/// Adds the preimage of the recipient of the note to the advice map, without making the note an
/// expected output note. The kernel needs the preimage to read the script root.
fn with_recipient_preimage(builder: TestTransactionBuilder, note: &Note) -> TestTransactionBuilder {
    note.recipient()
        .to_advice_map_entries()
        .into_iter()
        .fold(builder, |builder, (key, elements)| builder.add_advice_map_entry(key, elements))
}
