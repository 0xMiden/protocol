use alloc::vec::Vec;

use crate::Word;
use crate::batch::{BatchCodePatch, BatchId, OrderedBatches, ProvenBatch};
use crate::block::{BlockBody, BlockCodePatch, BlockHeader};
use crate::errors::ProvenBatchError;
use crate::testing::account_id::{
    ACCOUNT_ID_PRIVATE_SENDER,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE,
};
use crate::testing::dummy_execution_proof;
use crate::transaction::{
    InputNotes,
    OrderedTransactionHeaders,
    TransactionCodePatch,
    TransactionHeader,
    TransactionLog,
    TransactionLogError,
    TransactionLogs,
    TransactionLogsCollection,
};

fn header(seed: u32, public: bool, logs: &TransactionLogs) -> TransactionHeader {
    TransactionHeader::new(
        if public {
            ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE
        } else {
            ACCOUNT_ID_PRIVATE_SENDER
        }
        .try_into()
        .unwrap(),
        Word::from([seed; 4]),
        Word::from([seed + 1; 4]),
        InputNotes::default(),
        vec![],
        logs.commitment(),
        TransactionCodePatch::default().commitment(),
    )
    .unwrap()
}

fn headers(values: Vec<TransactionHeader>) -> OrderedTransactionHeaders {
    OrderedTransactionHeaders::new_unchecked(values)
}

fn batch(headers: OrderedTransactionHeaders) -> ProvenBatch {
    let logs = headers
        .as_slice()
        .iter()
        .map(|tx| {
            if tx.logs_commitment() == Word::empty() {
                TransactionLogs::default()
            } else {
                TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap()
            }
        })
        .collect();
    let logs = TransactionLogsCollection::new(logs).unwrap();
    logs.validate_against_headers(headers.as_slice().iter()).unwrap();
    ProvenBatch::new_unchecked(
        BatchId::from_ids(headers.as_slice().iter().map(|tx| (tx.id(), tx.account_id()))),
        Word::empty(),
        0.into(),
        Default::default(),
        InputNotes::default(),
        vec![],
        Word::empty(),
        1.into(),
        headers,
        logs,
        BatchCodePatch::default(),
        dummy_execution_proof(),
    )
    .unwrap()
}

/// Returns the logs of the transactions of all batches, in the order of the batches.
fn block_logs(batches: &OrderedBatches) -> TransactionLogsCollection {
    TransactionLogsCollection::new(
        batches
            .as_slice()
            .iter()
            .flat_map(|batch| batch.transaction_logs().as_slice())
            .cloned()
            .collect(),
    )
    .unwrap()
}

#[test]
fn transaction_logs_match_headers_of_public_and_private_accounts() {
    let log = TransactionLog::mock(1);
    let logs = TransactionLogs::new(vec![log.clone(), log]).unwrap();
    let public = header(1, true, &logs);
    let private = header(2, false, &logs);
    let empty = header(3, true, &TransactionLogs::default());
    let all = headers(vec![public, private, empty]);
    let transaction_logs =
        TransactionLogsCollection::new(vec![logs.clone(), logs, TransactionLogs::default()])
            .unwrap();
    transaction_logs.validate_against_headers(all.as_slice().iter()).unwrap();
}

#[rstest::rstest]
#[case::missing(0)]
#[case::missing_empty(1)]
#[case::reordered(2)]
#[case::missing_private_account_entry(3)]
#[case::extra_header(4)]
#[case::hash_mismatch(5)]
fn rejects_invalid_transaction_logs(#[case] mutation: u8) {
    let logs = TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap();
    let public = header(1, true, &logs);
    let private = header(2, false, &logs);
    let empty = header(3, true, &TransactionLogs::default());
    let mut transaction_logs = vec![logs.clone(), logs, TransactionLogs::default()];
    let mut all = vec![public.clone(), private, empty];
    match mutation {
        0 => transaction_logs.clear(),
        1 => {
            transaction_logs.pop();
        },
        // Logs are associated with headers by position, so reordering is caught by the commitments.
        2 => transaction_logs.swap(0, 2),
        3 => {
            transaction_logs.remove(1);
        },
        4 => all.push(public),
        5 => transaction_logs[0] = TransactionLogs::default(),
        _ => unreachable!(),
    }
    let error = TransactionLogsCollection::new(transaction_logs)
        .unwrap()
        .validate_against_headers(headers(all).as_slice().iter())
        .unwrap_err();
    if matches!(mutation, 2 | 5) {
        assert!(matches!(error, TransactionLogError::CommitmentMismatch));
    } else {
        assert!(matches!(error, TransactionLogError::TransactionCountMismatch));
    }
}

#[test]
fn transaction_uniqueness_is_enforced_by_the_owner() {
    let logs = TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap();
    let tx = header(1, true, &logs);
    let id = tx.id();
    let all = headers(vec![tx.clone(), tx]);
    let transaction_logs = TransactionLogsCollection::new(vec![logs.clone(), logs]).unwrap();
    transaction_logs.validate_against_headers(all.as_slice().iter()).unwrap();
    assert!(matches!(
        checked_batch(&BlockHeader::mock(0, None, None, &[]), all, transaction_logs),
        Err(ProvenBatchError::DuplicateTransaction(duplicate)) if duplicate == id
    ));
}

#[test]
fn block_body_preserves_transaction_logs() {
    let logs = TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap();
    let public = header(1, true, &logs);
    let private = header(2, false, &logs);
    let empty = header(3, true, &TransactionLogs::default());
    let batches = OrderedBatches::new(vec![
        batch(headers(vec![public])),
        batch(headers(vec![private, empty])),
    ]);
    let expected = vec![logs.clone(), logs, TransactionLogs::default()];
    let logs = block_logs(&batches);
    let body = BlockBody::new(
        vec![],
        vec![],
        vec![],
        batches.into_transactions(),
        logs,
        BlockCodePatch::default(),
    )
    .unwrap();
    assert_eq!(body.transaction_logs().as_slice(), expected);
    assert_eq!(body.transactions().len(), 2);
    assert_eq!(body.transactions()[0].as_slice().len(), 1);
    assert_eq!(body.transactions()[1].as_slice().len(), 2);
}

const WORD_LIMIT: usize = TransactionLogsCollection::MAX_NUM_WORDS;

fn log_limit_fixture(
    start: u32,
    count: usize,
) -> (OrderedTransactionHeaders, Vec<TransactionLogs>) {
    let mut transactions = Vec::new();
    let mut transaction_logs = Vec::new();
    let mut remaining = count;
    while remaining != 0 {
        let records = remaining.min(TransactionLogs::MAX_NUM_WORDS);
        let logs = TransactionLogs::new(vec![TransactionLog::mock(records)]).unwrap();
        transactions.push(header(start + transactions.len() as u32, true, &logs));
        transaction_logs.push(logs);
        remaining -= records;
    }
    (headers(transactions), transaction_logs)
}

fn checked_batch(
    reference: &BlockHeader,
    headers: OrderedTransactionHeaders,
    transaction_logs: TransactionLogsCollection,
) -> Result<ProvenBatch, ProvenBatchError> {
    use crate::account::{AccountPatch, AccountUpdateDetails};
    use crate::batch::BatchAccountUpdate;

    let first = &headers.as_slice()[0];
    let last = headers.as_slice().last().unwrap();
    let update = BatchAccountUpdate::new(
        first.account_id(),
        first.initial_state_commitment(),
        last.final_state_commitment(),
        AccountUpdateDetails::Public(AccountPatch::empty(first.account_id())),
    )
    .unwrap();
    ProvenBatch::new(
        reference.commitment(),
        reference.block_num(),
        [update],
        InputNotes::default(),
        vec![],
        Word::empty(),
        reference.block_num() + 2,
        headers,
        transaction_logs,
        BatchCodePatch::default(),
        dummy_execution_proof(),
    )
}

#[rstest::rstest]
#[case::exact(WORD_LIMIT)]
#[case::over(WORD_LIMIT + 1)]
fn transaction_logs_enforce_word_limit(#[case] count: usize) {
    let (headers, logs) = log_limit_fixture(1, count);
    let result = TransactionLogsCollection::new(logs);
    if count == WORD_LIMIT {
        let logs = result.unwrap();
        logs.validate_against_headers(headers.as_slice().iter()).unwrap();
        checked_batch(&BlockHeader::mock(0, None, None, &[]), headers.clone(), logs.clone())
            .unwrap();
        BlockBody::new(vec![], vec![], vec![], vec![headers], logs, BlockCodePatch::default())
            .unwrap();
    } else {
        assert!(matches!(result, Err(TransactionLogError::AggregateLimitExceeded)));
    }
}

#[test]
fn zero_content_records_consume_no_word_budget() {
    let logs =
        TransactionLogs::new(vec![TransactionLog::mock(0); TransactionLogs::MAX_COUNT]).unwrap();
    let all = headers((1..=65).map(|seed| header(seed, true, &logs)).collect());
    let transaction_logs = TransactionLogsCollection::new(vec![logs; 65]).unwrap();
    transaction_logs.validate_against_headers(all.as_slice().iter()).unwrap();
}

#[test]
fn zero_records_preserve_mixed_header_associations() {
    // More entries than the removed batch header budget, but no public records.
    let all = headers(
        (1..=1025)
            .map(|seed| header(seed, seed % 2 == 1, &TransactionLogs::default()))
            .collect(),
    );
    let logs = vec![TransactionLogs::default(); 1025];
    let validate = |logs: Vec<TransactionLogs>| {
        TransactionLogsCollection::new(logs)
            .unwrap()
            .validate_against_headers(all.as_slice().iter())
    };
    validate(logs.clone()).unwrap();

    let mut missing = logs.clone();
    missing.pop();
    assert!(matches!(validate(missing), Err(TransactionLogError::TransactionCountMismatch)));
    let mut extra = logs;
    extra.push(TransactionLogs::default());
    assert!(matches!(validate(extra), Err(TransactionLogError::TransactionCountMismatch)));
}

#[test]
fn embedded_logs_preserve_commitments() {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use crate::block::code_tree::CodeTree;
    use crate::block::{FeeParameters, ValidatorConfig};
    use crate::crypto::SequentialCommit;
    use crate::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use crate::crypto::merkle::smt::Smt;

    let logs = TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap();
    let first = headers(vec![header(1, true, &logs), header(2, false, &logs)]);
    let second = headers(vec![header(3, true, &TransactionLogs::default())]);
    let batches = OrderedBatches::new(vec![batch(first), batch(second)]);
    let body = BlockBody::new(
        vec![],
        vec![],
        vec![],
        batches.to_transactions(),
        block_logs(&batches),
        BlockCodePatch::default(),
    )
    .unwrap();
    assert_eq!(body.compute_batches_commitment().as_word(), batches.to_commitment());
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let key = SigningKey::with_rng(&mut rng);
    let block = BlockHeader::new(
        Word::empty(),
        1.into(),
        Word::empty(),
        Word::empty(),
        Word::empty(),
        CodeTree::<Smt>::default().root(),
        Word::empty(),
        body.compute_transactions_commitment(),
        ValidatorConfig::from_signers(&[key]),
        FeeParameters::new(500),
        Word::empty(),
        None,
        1234,
    );
    let actual: Vec<_> = body
        .transactions()
        .iter()
        .flat_map(OrderedTransactionHeaders::as_slice)
        .map(|tx| tx.id().to_hex())
        .chain(batches.as_slice().iter().map(|batch| batch.id().to_hex()))
        .chain(
            [
                batches.to_commitment(),
                body.compute_transactions_commitment(),
                block.commitment(),
            ]
            .map(|word| word.to_hex()),
        )
        .collect();
    // Eidos baseline includes the code-patch commitment and empty code-tree root.
    assert_eq!(
        actual,
        [
            "0xfca79a222b3ac022241037c2a9899d041b1e0ba0a6dc29292e13d00bbdb01d17",
            "0x4c61f33a964f6563f00484787814f77e20ed435ca8578807e36debca4325c357",
            "0xf3c5358a53e6cd1dbbe59b9689dac1575040d5aa6ac3d679b997cb955cc04c5c",
            "0x4cb7dbf1a093aa1a1deff4bb68fd9e1a8aa639e50376475fdba9431b828e1937",
            "0x91a95c19ca259c49ce76ed717f31457310ec2110fa851f6ed1c5d96069e7f32b",
            "0x677a39c1f1c8901f408cb3e45a0d6f17717c827b865ec649d0a4aff7908e9741",
            "0x2fe7f07ef1677c02b865d15eeeb5ba7d32ca9e99a4cb8c405991d625285a0f00",
            "0x8048b650e3cd0e21b9624f888aa206419fb0de52601871218fa40ada9a581a45"
        ]
    );
}

#[rstest::rstest]
#[case::exact(WORD_LIMIT)]
#[case::over(WORD_LIMIT + 1)]
fn block_rejects_combined_transaction_logs_over_budget(#[case] count: usize) {
    use crate::block::account_tree::{AccountIdKey, AccountTree};
    use crate::block::{BlockInputs, ProposedBlock};
    use crate::crypto::merkle::mmr::{Mmr, PartialMmr};
    use crate::crypto::merkle::smt::Smt;
    use crate::errors::ProposedBlockError;
    use crate::transaction::PartialBlockchain;

    let chain =
        PartialBlockchain::new(PartialMmr::from_peaks(Mmr::default().peaks()), vec![]).unwrap();
    let (first_headers, first_logs) = log_limit_fixture(1, WORD_LIMIT / 2);
    let initial = &first_headers.as_slice()[0];
    let id = initial.account_id();
    let tree = AccountTree::new(
        Smt::with_entries([(AccountIdKey::from(id).as_word(), initial.initial_state_commitment())])
            .unwrap(),
    )
    .unwrap();
    let template = BlockHeader::mock(0, Some(chain.peaks().hash_peaks()), None, &[]);
    let reference = BlockHeader::new(
        template.prev_block_commitment(),
        template.block_num(),
        template.chain_commitment(),
        tree.root(),
        template.nullifier_root(),
        template.code_tree_root(),
        template.note_root(),
        template.transactions_commitment(),
        template.validator_config().clone(),
        template.fee_parameters().clone(),
        template.protocol_config_commitment(),
        None,
        0,
    );
    let next_seed = first_headers.as_slice().len() as u32 + 1;
    let first_logs = TransactionLogsCollection::new(first_logs).unwrap();
    let first = checked_batch(&reference, first_headers, first_logs).unwrap();
    let (second_headers, second_logs) = log_limit_fixture(next_seed, count - WORD_LIMIT / 2);
    let second_logs = TransactionLogsCollection::new(second_logs).unwrap();
    let second = checked_batch(&reference, second_headers, second_logs).unwrap();
    let inputs = BlockInputs::new(
        reference,
        chain,
        [(id, tree.open(id))].into(),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    let result = ProposedBlock::new_at(inputs, vec![first, second], 1);
    if count == WORD_LIMIT {
        let body = BlockBody::from(result.unwrap());
        assert_eq!(
            body.transaction_logs()
                .as_slice()
                .iter()
                .map(TransactionLogs::num_content_words)
                .sum::<usize>(),
            WORD_LIMIT
        );
        body.transaction_logs()
            .validate_against_headers(
                body.transactions().iter().flat_map(OrderedTransactionHeaders::as_slice),
            )
            .unwrap();
    } else {
        assert!(
            matches!(
                result,
                Err(ProposedBlockError::TransactionLogs(
                    TransactionLogError::AggregateLimitExceeded
                ))
            ),
            "{result:?}"
        );
    }
}

#[rstest::rstest]
#[case::public(true)]
#[case::private(false)]
fn block_rejects_transaction_repeated_across_distinct_batches(#[case] public: bool) {
    use crate::account::{AccountPatch, AccountUpdateDetails};
    use crate::batch::BatchAccountUpdate;
    use crate::block::{BlockInputs, ProposedBlock};
    use crate::crypto::merkle::mmr::{Mmr, PartialMmr};
    use crate::errors::ProposedBlockError;
    use crate::transaction::PartialBlockchain;

    let chain =
        PartialBlockchain::new(PartialMmr::from_peaks(Mmr::default().peaks()), vec![]).unwrap();
    let reference = BlockHeader::mock(0, Some(chain.peaks().hash_peaks()), None, &[]);
    let timestamp = reference.timestamp().checked_add(1).unwrap();
    let id = if public {
        ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE
    } else {
        ACCOUNT_ID_PRIVATE_SENDER
    }
    .try_into()
    .unwrap();
    let state = Word::from([1u32; 4]);
    let a_logs = TransactionLogs::new(vec![TransactionLog::mock(1)]).unwrap();
    let b_logs = TransactionLogs::new(vec![TransactionLog::mock(2)]).unwrap();
    let tx = |logs: &TransactionLogs| {
        TransactionHeader::new(
            id,
            state,
            state,
            InputNotes::default(),
            vec![],
            logs.commitment(),
            TransactionCodePatch::default().commitment(),
        )
        .unwrap()
    };
    let a = tx(&a_logs);
    let b = tx(&b_logs);
    let make_batch = |transactions: Vec<TransactionHeader>, logs| {
        let headers = headers(transactions);
        ProvenBatch::new(
            reference.commitment(),
            reference.block_num(),
            [BatchAccountUpdate::new(
                id,
                state,
                state,
                if public {
                    AccountUpdateDetails::Public(AccountPatch::empty(id))
                } else {
                    AccountUpdateDetails::Private
                },
            )
            .unwrap()],
            InputNotes::default(),
            vec![],
            Word::empty(),
            2.into(),
            headers,
            TransactionLogsCollection::new(logs).unwrap(),
            BatchCodePatch::default(),
            dummy_execution_proof(),
        )
        .unwrap()
    };
    // Both batches pass their checked constructor and have different IDs, but share A.
    let first = make_batch(vec![a.clone()], vec![a_logs.clone()]);
    let second = make_batch(vec![a.clone(), b], vec![a_logs, b_logs]);
    assert_ne!(first.id(), second.id());
    let inputs = BlockInputs::new(
        reference,
        chain,
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    let result = ProposedBlock::new_at(inputs, vec![first, second], timestamp);
    assert!(
        matches!(
            result,
            Err(ProposedBlockError::DuplicateTransaction(id)) if id == a.id()
        ),
        "{result:?}"
    );
}
