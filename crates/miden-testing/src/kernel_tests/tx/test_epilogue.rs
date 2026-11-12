use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;
use std::borrow::ToOwned;

use anyhow::Context;
use miden_processor::operation::OperationError;
use miden_processor::{Felt, ONE, ProcessorError};
use miden_protocol::account::{
    Account,
    AccountCodePatch,
    AccountPatch,
    AccountStoragePatch,
    AccountVaultPatch,
};
use miden_protocol::asset::{Asset, FungibleAsset};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::errors::tx_kernel::{
    ERR_ACCOUNT_PATCH_NONCE_MUST_BE_INCREMENTED_IF_STATE_CHANGED,
    ERR_EPILOGUE_EXECUTED_TRANSACTION_IS_EMPTY,
    ERR_EPILOGUE_NONCE_CANNOT_BE_0,
    ERR_EPILOGUE_OUTPUT_NOTE_NOT_SEALED,
    ERR_EPILOGUE_PRECOMPILE_VERIFIER_ROOT_MISMATCH,
    ERR_EPILOGUE_SECURITY_ESTIMATOR_ROOT_MISMATCH,
    ERR_EPILOGUE_TOTAL_NUMBER_OF_ASSETS_MUST_STAY_THE_SAME,
    ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_COMMITMENT_MISMATCH,
    ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_INVALID_LENGTH,
    ERR_TX_INVALID_EXPIRATION_DELTA,
};
use miden_protocol::note::{NoteTag, NoteType};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE,
};
use miden_protocol::testing::storage::MOCK_VALUE_SLOT0;
use miden_protocol::transaction::memory::{
    NOTE_MEM_SIZE,
    OUTPUT_NOTE_ASSETS_COMMITMENT_OFFSET,
    OUTPUT_NOTE_SECTION_OFFSET,
    PRECOMPILE_VERIFIER_ROOT_PTR,
    PROOF_SECURITY_ESTIMATOR_ROOT_PTR,
    PROOF_VERIFICATION_CONFIG_PTR,
};
use miden_protocol::transaction::{
    RawOutputNote,
    RawOutputNotes,
    TransactionArgs,
    TransactionLogs,
    TransactionOutputs,
};
use miden_protocol::{Hasher, Word};
use miden_standards::code_builder::CodeBuilder;
use miden_standards::testing::mock_account::MockAccountExt;
use miden_standards::testing::note::NoteBuilder;

use crate::kernel_tests::tx::ExecutionOutputExt;
use crate::utils::{create_p2any_note, create_public_p2any_note};
use crate::{
    Auth,
    MockChain,
    TestTransactionBuilder,
    assert_execution_error,
    assert_transaction_executor_error,
};

/// Returns the logs expiration commitment of a transaction without logs that expires at the
/// provided block number.
fn logs_expiration_commitment(expiration_block_num: u32) -> Word {
    Hasher::hash_double_word(&[
        TransactionLogs::default().commitment(),
        Word::from([expiration_block_num, 0, 0, 0]),
    ])
}

/// Tests that the return values from the tx kernel main.masm program match the expected values.
#[tokio::test]
async fn test_transaction_epilogue() -> anyhow::Result<()> {
    let account = Account::mock(ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE, Auth::IncrNonce);
    let asset = FungibleAsset::mock(100);
    let output_note_1 = create_public_p2any_note(account.id(), [asset]);
    // input_note_1 is needed for maintaining cohesion of involved assets
    let input_note_1 =
        create_public_p2any_note(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(), [asset]);

    let mock_tx = TestTransactionBuilder::new(account.clone())
        .input_note(input_note_1)
        .expected_output_note(RawOutputNote::Full(output_note_1.clone()))
        .build()?;

    let code = format!(
        "
        use miden::tx_kernel_core::prologue
        use miden::tx_kernel_core::epilogue
        use miden::protocol::output_note
        use miden::core::sys

        begin
            exec.prologue::prepare_transaction

            push.{recipient}
            push.{note_type}
            push.{tag}
            call.::mock::account::create_note dup
            # => [note_idx, note_idx]

            push.{ASSET_VALUE}
            push.{ASSET_ID}
            exec.output_note::add_asset
            # => [note_idx]

            exec.output_note::seal
            # => []

            exec.epilogue::finalize_transaction

            # truncate the stack
            exec.sys::truncate_stack
        end
        ",
        recipient = output_note_1.recipient().digest(),
        note_type = Felt::from(output_note_1.metadata().note_type()),
        tag = Felt::from(output_note_1.metadata().tag()),
        ASSET_ID = asset.to_id_word(),
        ASSET_VALUE = asset.to_value_word(),
    );

    let exec_output = mock_tx.execute_code(&code).await?;
    assert_eq!(exec_output.precompile_root, Word::empty());
    assert!(exec_output.precompile_witness.is_none());

    // The final account is the initial account with the nonce incremented by one.
    let mut final_account = account.clone();
    final_account.increment_nonce(ONE)?;

    let output_notes = RawOutputNotes::new(
        mock_tx
            .expected_output_notes()
            .iter()
            .cloned()
            .map(RawOutputNote::Full)
            .collect(),
    )?;

    let account_patch_commitment = AccountPatch::new(
        mock_tx.account().id(),
        AccountStoragePatch::default(),
        AccountVaultPatch::default(),
        AccountCodePatch::default(),
        Some(final_account.nonce()),
    )?
    .to_commitment();

    let account_update_commitment =
        Hasher::hash_double_word(&[final_account.to_commitment(), account_patch_commitment]);

    assert_eq!(
        exec_output.get_stack_word(TransactionOutputs::OUTPUT_NOTES_COMMITMENT_WORD_IDX),
        output_notes.commitment()
    );
    assert_eq!(
        exec_output.get_stack_word(TransactionOutputs::ACCOUNT_UPDATE_COMMITMENT_WORD_IDX),
        account_update_commitment,
    );
    assert_eq!(
        exec_output.get_stack_word(TransactionOutputs::CODE_PATCH_COMMITMENT_WORD_IDX),
        Word::empty(),
    );

    let logs_commitment = TransactionLogs::default().commitment();
    let expiration_word = Word::from([u32::MAX, 0, 0, 0]);
    let logs_expiration_commitment =
        exec_output.get_stack_word(TransactionOutputs::LOGS_EXPIRATION_COMMITMENT_WORD_IDX);
    assert_eq!(
        logs_expiration_commitment,
        Hasher::hash_double_word(&[logs_commitment, expiration_word]),
    );

    // The advice map must contain the logs commitment and the expiration word under the logs
    // expiration commitment.
    let logs_expiration_data = exec_output
        .advice
        .get_mapped_values(&logs_expiration_commitment)
        .context("logs expiration commitment should be in the advice map")?;
    assert_eq!(
        logs_expiration_data,
        [logs_commitment.as_elements(), expiration_word.as_elements()].concat(),
    );

    assert_eq!(
        exec_output.stack.len(),
        16,
        "The stack must be truncated to 16 elements after finalize_transaction"
    );
    Ok(())
}

/// Advice cannot change the accepted verifier or policy, or append data after its fixed preimage.
#[tokio::test]
async fn proof_verification_config_is_authenticated() -> anyhow::Result<()> {
    let mut mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;
    let config = mock_tx.tx_inputs().protocol_config().proof_verification();
    let commitment = config.to_commitment();
    let elements = config.to_elements();
    let code = "
        use miden::tx_kernel_core::prologue
        begin
            exec.prologue::prepare_transaction
        end
    ";

    let output = mock_tx.execute_code(code).await?;
    for (index, expected) in elements.as_chunks::<4>().0.iter().enumerate() {
        assert_eq!(
            output.get_kernel_mem_word(PROOF_VERIFICATION_CONFIG_PTR + index as u32 * 4),
            Word::new(*expected),
        );
    }

    let mut extra_element = elements.clone();
    extra_element.push(Felt::ZERO);
    let mut different_root = elements.clone();
    different_root[0] += ONE;
    for (preimage, expected_error) in [
        (Vec::new(), ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_INVALID_LENGTH),
        (elements[..15].to_vec(), ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_INVALID_LENGTH),
        (extra_element, ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_INVALID_LENGTH),
        (different_root, ERR_PROLOGUE_PROOF_VERIFICATION_CONFIG_COMMITMENT_MISMATCH),
    ] {
        mock_tx.set_tx_args(TransactionArgs::new(BTreeMap::from([(commitment, preimage)]).into()));
        assert_execution_error!(mock_tx.execute_code(code).await, expected_error);
    }
    Ok(())
}

/// Root-context tests deliberately replace a validated root; settlement must check the actual
/// linked procedure identities before asking the host for a precompile proof.
#[tokio::test]
async fn epilogue_rejects_unsupported_verifier_and_estimator_roots() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;
    for (pointer, expected_error) in [
        (PRECOMPILE_VERIFIER_ROOT_PTR, ERR_EPILOGUE_PRECOMPILE_VERIFIER_ROOT_MISMATCH),
        (PROOF_SECURITY_ESTIMATOR_ROOT_PTR, ERR_EPILOGUE_SECURITY_ESTIMATOR_ROOT_MISMATCH),
    ] {
        let code = format!(
            "
            use miden::core::precompiles::u256
            use miden::tx_kernel_core::prologue
            use miden::tx_kernel_core::epilogue
            begin
                exec.prologue::prepare_transaction
                padw mem_storew_le.{pointer} dropw

                exec.u256::push_one_digest dupw exec.u256::add
                exec.u256::push_two_digest exec.u256::assert_eq

                exec.epilogue::finalize_transaction
            end
            "
        );
        assert_execution_error!(mock_tx.execute_code(&code).await, expected_error);
    }
    Ok(())
}

/// A transaction script runs in a child context, so it cannot bypass epilogue settlement by
/// clearing the accumulator itself.
#[tokio::test]
async fn transaction_script_cannot_clear_deferred_work() -> anyhow::Result<()> {
    let script = CodeBuilder::with_mock_packages()
        .compile_tx_script("@transaction_script pub proc main clear_deferred end")?;
    let result = TestTransactionBuilder::with_existing_mock_account()
        .tx_script(script)
        .build()?
        .execute()
        .await;
    assert_transaction_executor_error!(
        result,
        matches ProcessorError::Operation(OperationError::ClearDeferredOutsideRootContext { .. })
    );
    Ok(())
}

/// Tests that the output note memory section is correctly populated during finalize_transaction.
#[tokio::test]
async fn test_compute_output_note_details_commitment() -> anyhow::Result<()> {
    let mut rng = EidosRandomCoin::new(Word::from([3, 4, 5, 6u32]));
    let account = Account::mock(ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE, Auth::IncrNonce);
    let mut assets = account.vault().assets();
    let asset0 = assets.next().unwrap();
    let asset1 = assets.next().unwrap();

    let output_note0 = create_p2any_note(account.id(), NoteType::Private, [asset0], &mut rng);
    let output_note1 = create_p2any_note(account.id(), NoteType::Private, [asset1], &mut rng);

    let mock_tx = TestTransactionBuilder::new(account.clone())
        .expected_output_notes(vec![
            RawOutputNote::Full(output_note0.clone()),
            RawOutputNote::Full(output_note1.clone()),
        ])
        .build()?;

    let mut code = "
            use miden::tx_kernel_core::prologue
            use miden::tx_kernel_core::epilogue
            use miden::protocol::output_note
            use miden::core::sys

            begin
                exec.prologue::prepare_transaction"
        .to_owned();

    for note in mock_tx.expected_output_notes() {
        let asset = note.assets().iter().next().unwrap();

        code.push_str(&format!(
            "
        push.{recipient}
        push.{note_type}
        push.{tag}
        call.::mock::account::create_note dup
        # => [note_idx, note_idx]

        push.{ASSET_VALUE}
        push.{ASSET_ID}
        call.::miden::standards::wallets::basic::move_asset_to_note
        # => [note_idx]

        exec.output_note::seal
        # => []
        ",
            recipient = note.recipient().digest(),
            note_type = Felt::from(note.metadata().note_type()),
            tag = Felt::from(note.metadata().tag()),
            ASSET_ID = asset.to_id_word(),
            ASSET_VALUE = asset.to_value_word(),
        ));
    }

    code.push_str(
        "
            exec.epilogue::finalize_transaction

            # truncate the stack
            exec.sys::truncate_stack
        end",
    );

    let exec_output = &mock_tx.execute_code(&code).await?;

    for (i, note) in mock_tx.expected_output_notes().iter().enumerate() {
        let i = i as u32;
        assert_eq!(
            note.assets().commitment(),
            exec_output.get_kernel_mem_word(
                OUTPUT_NOTE_SECTION_OFFSET
                    + i * NOTE_MEM_SIZE
                    + OUTPUT_NOTE_ASSETS_COMMITMENT_OFFSET
            ),
            "ASSET_COMMITMENT didn't match expected value",
        );

        assert_eq!(
            note.details_commitment().as_word(),
            exec_output.get_kernel_mem_word(OUTPUT_NOTE_SECTION_OFFSET + i * NOTE_MEM_SIZE),
            "note details commitment didn't match kernel output note offset 0",
        );
    }

    Ok(())
}

/// Tests that a transaction fails when assets aren't preserved, i.e.
/// - when the input note has asset amount 100 and the output note has asset amount 200.
/// - when the input note has asset amount 200 and the output note has asset amount 100.
#[rstest::rstest]
#[case::outputs_exceed_inputs(100, 200)]
#[case::inputs_exceed_outputs(200, 100)]
#[tokio::test]
async fn epilogue_fails_when_assets_arent_preserved(
    #[case] input_amount: u64,
    #[case] output_amount: u64,
) -> anyhow::Result<()> {
    let input_asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?, input_amount)?;
    let output_asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into()?, output_amount)?;

    let mut builder = MockChain::builder();
    let account = builder.add_existing_mock_account(Auth::IncrNonce)?;
    // Add an input note that (automatically) adds its assets to the transaction's input vault, but
    // _does not_ add the asset to the account. This is just to keep the test conceptually simple -
    // there is no account involved.
    let input_note = NoteBuilder::new(account.id(), *builder.rng_mut())
        .add_assets([Asset::from(input_asset)])
        .build()?;
    builder.add_output_note(RawOutputNote::Full(input_note.clone()));
    let mock_chain = builder.build()?;

    let code = format!(
        "
      use mock::account
      use mock::util

      @transaction_script
      pub proc main
          # create a note with the output asset
          push.{OUTPUT_ASSET_VALUE}
          push.{OUTPUT_ASSET_ID}
          exec.util::create_default_note_with_asset
          # => []
      end
      ",
        OUTPUT_ASSET_ID = output_asset.to_id_word(),
        OUTPUT_ASSET_VALUE = output_asset.to_value_word(),
    );

    let builder = CodeBuilder::with_mock_packages();
    let source_manager = builder.source_manager();
    let tx_script = builder.compile_tx_script(code)?;

    let mock_tx = mock_chain
        .build_transaction(account.id())
        .unauthenticated_input_note(input_note)
        .tx_script(tx_script)
        .with_source_manager(source_manager)
        .build()?;

    let exec_output = mock_tx.execute().await;
    assert_transaction_executor_error!(
        exec_output,
        ERR_EPILOGUE_TOTAL_NUMBER_OF_ASSETS_MUST_STAY_THE_SAME
    );

    Ok(())
}

#[tokio::test]
async fn test_block_expiration_height_monotonically_decreases() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;

    let test_pairs: [(u64, u64); 3] = [(9, 12), (18, 3), (20, 20)];
    let code_template = "
        use miden::tx_kernel_core::prologue
        use miden::tx_kernel_core::tx
        use miden::tx_kernel_core::epilogue
        use miden::tx_kernel_core::account
        use miden::core::sys

        begin
            exec.prologue::prepare_transaction
            push.{value_1}
            exec.tx::update_expiration_block_delta
            push.{value_2}
            exec.tx::update_expiration_block_delta

            push.{min_value} exec.tx::get_expiration_delta assert_eq.err=\"expiration delta mismatch\"

            exec.epilogue::finalize_transaction

            # truncate the stack
            exec.sys::truncate_stack
        end
        ";

    for (v1, v2) in test_pairs {
        let code = &code_template
            .replace("{value_1}", &v1.to_string())
            .replace("{value_2}", &v2.to_string())
            .replace("{min_value}", &v2.min(v1).to_string());

        let exec_output = &mock_tx.execute_code(code).await?;

        // Expiry block should be set to transaction's block + the stored expiration delta
        // (which can only decrease, not increase)
        let expected_expiry = v1.min(v2) + mock_tx.tx_inputs().block_header().block_num().as_u64();
        assert_eq!(
            exec_output.get_stack_word(TransactionOutputs::LOGS_EXPIRATION_COMMITMENT_WORD_IDX),
            logs_expiration_commitment(u32::try_from(expected_expiry)?),
        );
    }

    Ok(())
}

#[tokio::test]
async fn test_invalid_expiration_deltas() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;

    let test_values = [0u64, u16::MAX as u64 + 1, u32::MAX as u64];
    let code_template = "
        use miden::tx_kernel_core::tx

        begin
            push.{value_1}
            exec.tx::update_expiration_block_delta
        end
        ";

    for value in test_values {
        let code = &code_template.replace("{value_1}", &value.to_string());
        let exec_output = mock_tx.execute_code(code).await;

        assert_execution_error!(exec_output, ERR_TX_INVALID_EXPIRATION_DELTA);
    }

    Ok(())
}

#[tokio::test]
async fn test_default_expiration_helper() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;

    let code = r#"
        use miden::tx_kernel_core::prologue
        use miden::protocol::tx
        use miden::standards::expiration
        use {DEFAULT_EXPIRATION_BLOCK_DELTA} from miden::standards::expiration

        begin
            exec.prologue::prepare_transaction

            exec.expiration::apply_default
            exec.tx::get_expiration_block_delta
            push.DEFAULT_EXPIRATION_BLOCK_DELTA
            assert_eq.err="expiration helper did not set the default expiration delta"
        end
    "#;

    mock_tx.execute_code(code).await?;

    Ok(())
}

#[tokio::test]
async fn test_no_expiration_delta_set() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;

    let code_template = "
    use miden::tx_kernel_core::prologue
    use miden::tx_kernel_core::epilogue
    use miden::tx_kernel_core::tx
    use miden::tx_kernel_core::account
    use miden::core::sys

    begin
        exec.prologue::prepare_transaction

        exec.tx::get_expiration_delta assertz.err=\"expiration delta should be unset\"

        exec.epilogue::finalize_transaction

        # truncate the stack
        exec.sys::truncate_stack
    end
    ";

    let exec_output = &mock_tx.execute_code(code_template).await?;

    // Default value should be equal to u32::MAX, set in the prologue
    assert_eq!(
        exec_output.get_stack_word(TransactionOutputs::LOGS_EXPIRATION_COMMITMENT_WORD_IDX),
        logs_expiration_commitment(u32::MAX),
    );

    Ok(())
}

#[tokio::test]
async fn test_epilogue_increment_nonce_success() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_existing_mock_account().build()?;

    let expected_nonce = ONE + ONE;

    let code = format!(
        r#"
        use miden::tx_kernel_core::prologue
        use mock::account
        use miden::tx_kernel_core::epilogue
        use miden::tx_kernel_core::memory
        use miden::core::sys

        const MOCK_VALUE_SLOT0 = word("{mock_value_slot0}")

        begin
            exec.prologue::prepare_transaction

            push.1.2.3.4
            push.MOCK_VALUE_SLOT0[0..2]
            call.account::set_item
            dropw

            exec.epilogue::finalize_transaction

            # truncate the stack
            exec.sys::truncate_stack

            exec.memory::get_account_nonce
            push.{expected_nonce} assert_eq.err="nonce mismatch"
        end
        "#,
        mock_value_slot0 = *MOCK_VALUE_SLOT0,
    );

    mock_tx.execute_code(code.as_str()).await?;
    Ok(())
}

/// Tests that changing the account state without incrementing the nonce results in an error.
#[tokio::test]
async fn epilogue_fails_on_account_state_change_without_nonce_increment() -> anyhow::Result<()> {
    let code = format!(
        r#"
        use mock::account

        const MOCK_VALUE_SLOT0 = word("{mock_value_slot0}")

        @transaction_script
        pub proc main
            push.91.92.93.94
            push.MOCK_VALUE_SLOT0[0..2]
            repeat.5 movup.5 drop end
            # => [slot_id_suffix, slot_id_prefix, VALUE]
            call.account::set_item
            # => [PREV_VALUE]
            dropw
        end
        "#,
        mock_value_slot0 = *MOCK_VALUE_SLOT0,
    );

    let tx_script = CodeBuilder::with_mock_packages().compile_tx_script(code)?;

    let result = TestTransactionBuilder::with_noop_auth_account()
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(
        result,
        ERR_ACCOUNT_PATCH_NONCE_MUST_BE_INCREMENTED_IF_STATE_CHANGED
    );

    Ok(())
}

#[tokio::test]
async fn epilogue_fails_when_nonce_not_incremented() -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let account = builder.create_new_mock_account(Auth::Noop)?;

    let mut mock_chain = builder.build()?;
    mock_chain.prove_next_block()?;

    let result = mock_chain.build_transaction(account).build()?.execute().await;

    assert_transaction_executor_error!(result, ERR_EPILOGUE_NONCE_CANNOT_BE_0);

    Ok(())
}

#[tokio::test]
async fn test_epilogue_execute_empty_transaction() -> anyhow::Result<()> {
    let mock_tx = TestTransactionBuilder::with_noop_auth_account().build()?;

    let result = mock_tx.execute().await;

    assert_transaction_executor_error!(result, ERR_EPILOGUE_EXECUTED_TRANSACTION_IS_EMPTY);

    Ok(())
}

#[tokio::test]
async fn test_epilogue_empty_transaction_with_empty_output_note() -> anyhow::Result<()> {
    let tag =
        NoteTag::with_account_target(ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE.try_into()?);
    let note_type = NoteType::Private;

    // create an empty output note
    let code = format!(
        r#"
        use miden::core::word
        use miden::protocol::output_note
        use miden::tx_kernel_core::prologue
        use miden::tx_kernel_core::epilogue
        use miden::tx_kernel_core::note

        begin
            exec.prologue::prepare_transaction

            # prepare the values for note creation
            push.1.2.3.4      # recipient
            push.{note_type}  # note_type
            push.{tag}        # tag
            # => [tag, note_type, RECIPIENT]

            # create the note
            call.::mock::account::create_note
            # => [note_idx]

            dup exec.output_note::seal
            # => [note_idx]

            # make sure that output note was created: compare the output note hash with an empty
            # word
            exec.note::compute_output_notes_commitment
            exec.word::eqz assertz.err="output note was created, but the output notes hash remains to be zeros"
            # => [note_idx]

            # clean the stack
            dropw dropw dropw dropw
            # => []

            exec.epilogue::finalize_transaction
        end
    "#,
        note_type = note_type as u8,
    );

    let mock_tx = TestTransactionBuilder::with_noop_auth_account().build()?;

    let result = mock_tx.execute_code(&code).await.map(|_| ());

    // assert that even if the output note was created, the transaction is considered empty
    assert_execution_error!(result, ERR_EPILOGUE_EXECUTED_TRANSACTION_IS_EMPTY);

    Ok(())
}

/// Tests that the epilogue rejects a transaction that leaves any of its output notes unsealed.
#[rstest::rstest]
#[case::first_note_unsealed("drop", "exec.output_note::seal")]
#[case::last_note_unsealed("exec.output_note::seal", "drop")]
#[tokio::test]
async fn epilogue_fails_when_output_note_is_not_sealed(
    #[case] finish_note0: &str,
    #[case] finish_note1: &str,
) -> anyhow::Result<()> {
    let code = format!(
        "
        use miden::protocol::output_note
        use mock::util

        @transaction_script
        pub proc main
            exec.util::create_default_note
            # => [note_idx]
            {finish_note0}
            # => []

            exec.util::create_default_note
            # => [note_idx]
            {finish_note1}
            # => []
        end
        "
    );

    let tx_script = CodeBuilder::with_mock_packages().compile_tx_script(code)?;

    let result = TestTransactionBuilder::with_existing_mock_account()
        .tx_script(tx_script)
        .build()?
        .execute()
        .await;

    assert_transaction_executor_error!(result, ERR_EPILOGUE_OUTPUT_NOTE_NOT_SEALED);

    Ok(())
}
