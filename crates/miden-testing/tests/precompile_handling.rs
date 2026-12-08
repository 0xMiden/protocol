use std::iter;
use std::sync::Arc;

use miden_core::program::proof_request_key;
use miden_objects::prost::Message;
use miden_objects::{BuildUnchecked, DecodeMessage, proto};
use miden_protocol::batch::ProposedBatch;
use miden_protocol::transaction::{
    PrecompileProofAdvice,
    TransactionKernel,
    TransactionVerifier,
    TransactionWitness,
};
use miden_protocol::vm::PrecompileStatus;
use miden_protocol::{CoreLibrary, Felt, MIN_PROOF_SECURITY_LEVEL, Word};
use miden_testing::{Auth, MockChain};
use miden_tx::PrecompileHandling::{Deferred, Recursive};
use miden_tx::{
    LocalTransactionProver,
    PrecompileHandling,
    TransactionExecutor,
    TransactionProverError,
};
use rstest::rstest;

/// Proving defaults to deferred handling even when execution already settled locally.
#[rstest]
#[case::deferred(Deferred, None, true)]
#[case::deferred_to_recursive(Deferred, Some(Recursive), true)]
#[case::recursive_to_deferred(Recursive, None, true)]
#[case::recursive_replay(Recursive, Some(Recursive), true)]
#[case::no_work(Deferred, None, false)]
#[case::no_work_recursive(Recursive, Some(Recursive), false)]
#[tokio::test]
async fn precompile_modes_preserve_effects_and_acceptance_policy(
    #[case] execution_mode: PrecompileHandling,
    #[case] proving_mode: Option<PrecompileHandling>,
    #[case] has_work: bool,
) -> anyhow::Result<()> {
    let mut builder = MockChain::builder();
    let auth = if has_work { Auth::basic_ecdsa() } else { Auth::IncrNonce };
    let account = builder.add_existing_wallet(auth)?;
    let chain = builder.build()?;
    let user_key = Word::from([1u32, 2, 3, 4]);
    let transaction = chain
        .build_transaction(account.id())
        .add_advice_map_entry(user_key, vec![Felt::ONE])
        .build()?;

    let mut executor = TransactionExecutor::new(&transaction);
    if execution_mode == Recursive {
        executor = executor.with_precompile_handling(Recursive);
    }
    let mut executor = executor.with_program_executor::<miden_tx::DefaultProgramExecutor>();
    if let Some(authenticator) = transaction.authenticator() {
        executor = executor.with_authenticator(authenticator);
    }
    let executed = executor
        .execute_transaction(
            account.id(),
            transaction.tx_inputs().ref_block(),
            transaction.input_notes().clone(),
            transaction.tx_args().clone(),
        )
        .await?;
    let expected_id = executed.id();
    assert_eq!(executed.tx_args().advice_inputs(), transaction.tx_args().advice_inputs());
    assert_eq!(
        executed.tx_inputs().precompile_proofs().advice().is_some(),
        has_work && execution_mode == Recursive,
    );
    let witness = TransactionWitness::from(executed);
    let encoded = proto::transaction::TransactionWitness::from(&witness).encode_to_vec();
    let decoded = proto::transaction::TransactionWitness::decode(encoded.as_slice())?
        .decode_fields()?
        .build_unchecked()?;
    assert_eq!(decoded, witness);

    let prover = LocalTransactionProver::default();
    let prover = match proving_mode {
        Some(mode) => prover.with_precompile_handling(mode),
        None => prover,
    };
    let mode = proving_mode.unwrap_or(Deferred);
    let (_, replay_advice) = TransactionKernel::prepare_inputs(decoded.tx_inputs(), mode);
    let replay_map = replay_advice.as_advice_inputs().map();
    assert_eq!(
        replay_map.get(&user_key),
        transaction.tx_args().advice_inputs().map().get(&user_key)
    );
    let proven = prover.prove(decoded)?;
    assert_eq!(proven.id(), expected_id);
    let outcome = TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(&proven)?;
    let deferred = has_work && mode == Deferred;
    assert_eq!(proven.precompile_witness().is_some(), deferred);
    if deferred {
        assert!(matches!(proven.proof().precompile(), PrecompileStatus::Deferred(_)));
        let root = proven.proof().vm().precompile_root;
        assert_ne!(root, Word::empty());
        assert_eq!(outcome.outstanding_precompile_root(), Some(root));
        let key = proof_request_key(CoreLibrary::default().pvm_recursive_verifier_root(), root);
        assert!(!replay_map.contains_key(&key));
        if execution_mode == Recursive {
            assert_recursive_replay_uses_cached_proof(witness, key);
        }
    } else {
        assert!(matches!(proven.proof().precompile(), PrecompileStatus::Empty));
        assert_eq!(proven.proof().vm().precompile_root, Word::empty());
        assert!(outcome.is_complete());
    }

    let (reference_block, partial_blockchain, note_proofs) =
        chain.get_batch_inputs(iter::once(proven.ref_block_num()), iter::empty())?;
    let batch = ProposedBatch::new(
        vec![Arc::new(proven)],
        reference_block,
        partial_blockchain,
        note_proofs,
        MIN_PROOF_SECURITY_LEVEL,
    )?;
    assert_eq!(batch.transactions().len(), 1);
    Ok(())
}

/// Corrupt the cached proof. Regenerating it during replay would make the transaction succeed.
fn assert_recursive_replay_uses_cached_proof(witness: TransactionWitness, key: Word) {
    let (mut inputs, account, expiration) = witness.into_parts();
    let (_, mut map, store) = inputs.precompile_proofs().advice().unwrap().clone().into_parts();
    let mut stream = map.get(&key).expect("missing cached proof stream").to_vec();
    stream[0] += Felt::ONE;
    map.insert(key, stream);
    inputs.add_precompile_proofs(PrecompileProofAdvice::new(map, store));
    let corrupt = TransactionWitness::new_unchecked(inputs, account, expiration);
    let prover = LocalTransactionProver::default().with_precompile_handling(Recursive);
    assert!(matches!(
        prover.prove(corrupt),
        Err(TransactionProverError::TransactionProgramExecutionFailed(_))
    ));
}

/// Distinct proof requests share one cache, including their Merkle nodes, across serialization.
#[test]
fn precompile_proof_packages_survive_replay() -> anyhow::Result<()> {
    use miden_protocol::crypto::merkle::NodeIndex;
    use miden_protocol::crypto::merkle::store::MerkleStore;

    let mut builder = MockChain::builder();
    let account = builder.add_existing_wallet(Auth::IncrNonce)?;
    let chain = builder.build()?;
    let transaction = chain.build_transaction(account.id()).build()?;
    let mut inputs = transaction.tx_inputs().clone();
    let verifier = CoreLibrary::default().pvm_recursive_verifier_root();
    let mut expected = Vec::new();
    for value in [Felt::ONE, Felt::from(2u32)] {
        let mut store = MerkleStore::new();
        let root = store.merge_roots(Word::new([value; 4]), Word::empty())?;
        let key = proof_request_key(verifier, root);
        let map = [(key, vec![value])].into_iter().collect();
        inputs.add_precompile_proofs(PrecompileProofAdvice::new(map, store));
        expected.push((key, root, value));
    }

    let encoded = proto::transaction::TransactionInputs::from(&inputs).encode_to_vec();
    let decoded = proto::transaction::TransactionInputs::decode(encoded.as_slice())?
        .decode_fields()?
        .build_unchecked()?;
    assert_eq!(decoded.tx_args(), transaction.tx_args());
    let (_, replay) = TransactionKernel::prepare_inputs(&decoded, Recursive);
    let advice = replay.as_advice_inputs();
    for (key, root, value) in expected {
        assert_eq!(advice.map().get(&key).unwrap().as_ref(), &[value]);
        assert_eq!(advice.store().get_node(root, NodeIndex::root())?, root);
    }
    Ok(())
}
