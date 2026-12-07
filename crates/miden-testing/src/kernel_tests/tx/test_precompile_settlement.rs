use alloc::borrow::ToOwned;
use alloc::string::String;

use miden_core::program::proof_request_key;
use miden_processor::ProcessorError;
use miden_processor::operation::OperationError;
use miden_protocol::errors::tx_kernel::{
    ERR_EPILOGUE_INSUFFICIENT_PRECOMPILE_PROOF_SECURITY,
    ERR_EPILOGUE_PRECOMPILE_VERIFIER_ROOT_MISMATCH,
    ERR_EPILOGUE_SECURITY_ESTIMATOR_ROOT_MISMATCH,
    ERR_PROLOGUE_INVALID_PRECOMPILE_HANDLING,
};
use miden_protocol::transaction::memory::{
    MINIMUM_PROOF_SECURITY_BITS_PTR,
    PRECOMPILE_HANDLING_PTR,
    PRECOMPILE_VERIFIER_ROOT_PTR,
    PROOF_SECURITY_ESTIMATOR_ROOT_PTR,
};
use miden_protocol::vm::AdviceInputs;
use miden_protocol::{CoreLibrary, Felt, Word};

use super::ExecutionOutputExt;
use crate::{MockTransaction, TestTransactionBuilder, assert_execution_error};

// Unused root-context memory, outside the authenticated configuration and account sections.
const SETTLED_ROOT_PTR: u32 = 2300;
const MODE_KEY: Word = Word::new([Felt::ONE; 4]);

// Supply the first advice element directly so malformed modes also reach the prologue.
fn transaction(mode: Felt) -> anyhow::Result<MockTransaction> {
    TestTransactionBuilder::with_existing_mock_account()
        .add_advice_map_entry(MODE_KEY, vec![mode])
        .build()
}

/// The prologue validates the mode before the epilogue decides whether to clear the witness.
#[tokio::test]
async fn precompile_handling_is_validated_and_preserves_deferred_work() -> anyhow::Result<()> {
    let code = settlement_program(1, "exec.epilogue::finalize_transaction");
    let output = transaction(Felt::ZERO)?.execute_code(&code).await?;
    assert_eq!(output.get_kernel_mem_element(PRECOMPILE_HANDLING_PTR), Felt::ZERO);
    let deferred_root = output.get_kernel_mem_word(SETTLED_ROOT_PTR);
    assert_ne!(deferred_root, Word::empty());
    assert_eq!(output.precompile_root, deferred_root);
    assert!(output.precompile_witness.is_some());
    assert!(!output.advice.map().contains_key(&proof_request_key(
        CoreLibrary::default().pvm_recursive_verifier_root(),
        deferred_root,
    )));

    assert_execution_error!(
        transaction(Felt::from(2u32))?.execute_code(&code).await,
        ERR_PROLOGUE_INVALID_PRECOMPILE_HANDLING,
    );
    assert_execution_error!(
        transaction(Felt::new(1u64 << 32).unwrap())?.execute_code(&code).await,
        matches ProcessorError::Operation(OperationError::U32AssertionFailed { err_code, .. })
            if err_code == ERR_PROLOGUE_INVALID_PRECOMPILE_HANDLING.code()
    );

    Ok(())
}

/// Replacing a validated root must fail before the epilogue asks the host for a proof.
#[tokio::test]
async fn epilogue_rejects_unsupported_verifier_and_estimator_roots() -> anyhow::Result<()> {
    let tx = transaction(Felt::ONE)?;
    for (pointer, expected_error) in [
        (PRECOMPILE_VERIFIER_ROOT_PTR, ERR_EPILOGUE_PRECOMPILE_VERIFIER_ROOT_MISMATCH),
        (PROOF_SECURITY_ESTIMATOR_ROOT_PTR, ERR_EPILOGUE_SECURITY_ESTIMATOR_ROOT_MISMATCH),
    ] {
        let tail =
            format!("padw mem_storew_le.{pointer} dropw exec.epilogue::finalize_transaction");
        assert_execution_error!(
            tx.execute_code(&settlement_program(1, &tail)).await,
            expected_error
        );
    }
    Ok(())
}

/// Reuse one valid PVM package to ensure rejection happens in the kernel, even when the host
/// supplies a proof under the requested key without checking its statement or security policy.
#[tokio::test]
async fn cached_precompile_proof_must_match_root_and_security_policy() -> anyhow::Result<()> {
    let mut transaction = transaction(Felt::ONE)?;
    let initial_args = transaction.tx_args().clone();

    let output = transaction
        .execute_code(&settlement_program(1, "exec.epilogue::finalize_transaction"))
        .await?;
    assert_eq!(output.get_kernel_mem_element(PRECOMPILE_HANDLING_PTR), Felt::ONE);
    let settled_root = output.get_kernel_mem_word(SETTLED_ROOT_PTR);
    assert_ne!(settled_root, Word::empty());
    assert_eq!(output.precompile_root, Word::empty());
    assert!(output.precompile_witness.is_none());

    let verifier_root = CoreLibrary::default().pvm_recursive_verifier_root();
    let request_key = proof_request_key(verifier_root, settled_root);
    let (_, map, store) = output.advice.into_parts();
    let stream = map
        .get(&request_key)
        .expect("settlement must retain its proof package")
        .to_vec();
    let cached = AdviceInputs::from(map).with_merkle_store(store);

    // Logging the same assertion twice produces a different accumulator root. This native
    // execution exports that root without settling it or generating another PVM proof.
    let other = transaction.execute_code(&settlement_program(2, "")).await?;
    let other_root = other.precompile_root;
    assert_ne!(other_root, settled_root);
    assert_ne!(other_root, Word::empty());

    let mut args = initial_args.clone();
    args.extend_advice_inputs(cached.clone());
    transaction.set_tx_args(args);
    let output = transaction
        .execute_code(&settlement_program(1, "exec.epilogue::finalize_transaction"))
        .await?;
    assert_eq!(output.precompile_root, Word::empty());

    enum Rejection {
        DifferentRoot,
        CorruptedProof,
        InsufficientSecurity,
    }

    for case in [
        Rejection::DifferentRoot,
        Rejection::CorruptedProof,
        Rejection::InsufficientSecurity,
    ] {
        let mut args = initial_args.clone();
        args.extend_advice_inputs(cached.clone());
        let (repetitions, tail) = match case {
            Rejection::DifferentRoot => {
                args.extend_advice_map([(
                    proof_request_key(verifier_root, other_root),
                    stream.clone(),
                )]);
                (2, "exec.epilogue::finalize_transaction".to_owned())
            },
            Rejection::CorruptedProof => {
                let mut corrupted = stream.clone();
                corrupted[0] += Felt::ONE;
                args.extend_advice_map([(request_key, corrupted)]);
                (1, "exec.epilogue::finalize_transaction".to_owned())
            },
            Rejection::InsufficientSecurity => {
                // A trusted test program changes only the acceptance threshold after the
                // prologue. The valid proof must fail the epilogue's security assertion.
                (
                    1,
                    format!(
                        "push.255 mem_store.{MINIMUM_PROOF_SECURITY_BITS_PTR}
                     exec.epilogue::finalize_transaction"
                    ),
                )
            },
        };
        transaction.set_tx_args(args);
        let error = transaction
            .execute_code(&settlement_program(repetitions, &tail))
            .await
            .expect_err("invalid cached settlement must fail in the kernel");
        match case {
            Rejection::InsufficientSecurity => assert!(
                ERR_EPILOGUE_INSUFFICIENT_PRECOMPILE_PROOF_SECURITY
                    .matches_execution_error(error.as_execution_error()),
                "unexpected security-policy error: {error}",
            ),
            Rejection::DifferentRoot | Rejection::CorruptedProof => assert!(
                matches!(
                    error.as_execution_error().kind(),
                    ProcessorError::Operation(_) | ProcessorError::Advice(_)
                ),
                "invalid cached proof must reach MASM verification: {error}",
            ),
        }
    }

    Ok(())
}

fn settlement_program(repetitions: u32, tail: &str) -> String {
    format!(
        "use miden::tx_kernel_core::prologue
         use miden::tx_kernel_core::epilogue
         use miden::core::precompiles::u256
         use miden::core::sys
         begin
             adv_push drop push.{MODE_KEY} adv.push_mapval dropw
             exec.prologue::prepare_transaction
             repeat.{repetitions}
                 exec.u256::push_one_digest
                 dupw exec.u256::add
                 exec.u256::push_two_digest
                 exec.u256::assert_eq
             end
             adv.push_deferred_root padw adv_loadw
             mem_storew_le.{SETTLED_ROOT_PTR} dropw
             {tail}
             exec.sys::truncate_stack
         end"
    )
}
