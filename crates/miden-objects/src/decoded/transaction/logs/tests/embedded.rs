use alloc::vec;

use miden_protocol::batch::ProvenBatch;
use miden_protocol::block::{BlockBody, BlockCodePatch};
use miden_protocol::transaction::{TransactionLogError, TransactionLogsCollection};
use prost::Message;
use rstest::rstest;

use crate::test_utils::error_source;
use crate::{DecodeMessageExt, proto};

fn logged_owners() -> (ProvenBatch, BlockBody) {
    use miden_protocol::Word;
    use miden_protocol::account::{AccountId, AccountPatch, AccountUpdateDetails};
    use miden_protocol::batch::{BatchAccountUpdate, BatchCodePatch};
    use miden_protocol::testing::account_id::{
        ACCOUNT_ID_PRIVATE_SENDER,
        ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE,
    };
    use miden_protocol::testing::dummy_execution_proof;
    use miden_protocol::transaction::{
        InputNotes,
        OrderedTransactionHeaders,
        TransactionCodePatch,
        TransactionHeader,
        TransactionLog,
        TransactionLogs,
    };
    let public: AccountId = ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE.try_into().unwrap();
    let private: AccountId = ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap();
    let log = TransactionLog::mock(1);
    let logs = TransactionLogs::new(vec![log.clone(), log]).unwrap();
    let headers = OrderedTransactionHeaders::new_unchecked(vec![
        TransactionHeader::new(
            public,
            Word::from([1u32; 4]),
            Word::from([2u32; 4]),
            InputNotes::default(),
            vec![],
            logs.commitment(),
            TransactionCodePatch::default().commitment(),
        )
        .unwrap(),
        TransactionHeader::new(
            private,
            Word::from([4u32; 4]),
            Word::from([5u32; 4]),
            InputNotes::default(),
            vec![],
            logs.commitment(),
            TransactionCodePatch::default().commitment(),
        )
        .unwrap(),
        TransactionHeader::new(
            public,
            Word::from([2u32; 4]),
            Word::from([3u32; 4]),
            InputNotes::default(),
            vec![],
            Word::empty(),
            TransactionCodePatch::default().commitment(),
        )
        .unwrap(),
    ]);
    let transaction_logs =
        TransactionLogsCollection::new(vec![logs.clone(), logs, TransactionLogs::default()])
            .unwrap();
    let updates = vec![
        BatchAccountUpdate::new(
            public,
            Word::from([1u32; 4]),
            Word::from([3u32; 4]),
            AccountUpdateDetails::Public(AccountPatch::empty(public)),
        )
        .unwrap(),
        BatchAccountUpdate::new(
            private,
            Word::from([4u32; 4]),
            Word::from([5u32; 4]),
            AccountUpdateDetails::Private,
        )
        .unwrap(),
    ];
    let batch = ProvenBatch::new(
        Word::empty(),
        0.into(),
        updates,
        InputNotes::default(),
        vec![],
        1.into(),
        headers.clone(),
        transaction_logs.clone(),
        BatchCodePatch::default(),
        dummy_execution_proof(),
    )
    .unwrap();
    let grouped_headers = vec![
        OrderedTransactionHeaders::new_unchecked(headers.as_slice()[..2].to_vec()),
        OrderedTransactionHeaders::new_unchecked(headers.as_slice()[2..].to_vec()),
    ];
    let body = BlockBody::new(
        vec![],
        vec![],
        vec![],
        grouped_headers,
        transaction_logs,
        BlockCodePatch::default(),
    )
    .unwrap();
    (batch, body)
}

#[test]
fn embedded_logs_roundtrip_preserves_mixed_owners() {
    let (batch, body) = logged_owners();
    let wire = proto::transaction::ProvenBatch::from(&batch);
    let decoded = proto::transaction::ProvenBatch::decode(wire.encode_to_vec().as_slice())
        .unwrap()
        .decode_and_build_unchecked()
        .unwrap();
    assert_eq!(batch, decoded);
    let wire = proto::blockchain::BlockBody::from(&body);
    let decoded = proto::blockchain::BlockBody::decode(wire.encode_to_vec().as_slice())
        .unwrap()
        .decode_and_build_unchecked()
        .unwrap();
    assert_eq!(body, decoded);
    let transaction_logs = &wire.transaction_logs;
    assert_eq!(transaction_logs.len(), 3);
    assert_eq!(transaction_logs[0].logs.len(), 2);
    assert!(transaction_logs[2].logs.is_empty());
    // A transaction against a private account carries its log payload like any other.
    assert_eq!(transaction_logs[1].logs.len(), 2);
}

#[rstest]
#[case::missing(0)]
#[case::missing_empty(1)]
#[case::reordered(2)]
#[case::missing_private_account_entry(3)]
#[case::content_changed(4)]
fn tampered_embedded_logs_are_rejected(#[case] mutation: u8) {
    let (batch, body) = logged_owners();
    let mut wire_batch = proto::transaction::ProvenBatch::from(&batch);
    let transaction_logs = &mut wire_batch.transaction_logs;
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
        4 => transaction_logs[0].logs[0].content.clear(),
        _ => unreachable!(),
    }
    let mut wire_body = proto::blockchain::BlockBody::from(&body);
    wire_body.transaction_logs = wire_batch.transaction_logs.clone();
    let errors = [
        proto::transaction::ProvenBatch::decode(wire_batch.encode_to_vec().as_slice())
            .unwrap()
            .decode_and_build_unchecked()
            .unwrap_err(),
        proto::blockchain::BlockBody::decode(wire_body.encode_to_vec().as_slice())
            .unwrap()
            .decode_and_build_unchecked()
            .unwrap_err(),
    ];
    for error in errors {
        let source = error_source::<TransactionLogError>(&error).unwrap();
        if matches!(mutation, 2 | 4) {
            assert!(matches!(source, TransactionLogError::CommitmentMismatch));
        } else {
            assert!(matches!(source, TransactionLogError::TransactionCountMismatch));
        }
    }
}

#[test]
fn checked_owners_revalidate_public_log_associations() {
    use miden_protocol::errors::{BlockBodyError, ProvenBatchError};
    let (batch, body) = logged_owners();
    // An empty list is valid in isolation but not for these headers.
    let result = BlockBody::new(
        vec![],
        vec![],
        vec![],
        body.transactions().to_vec(),
        TransactionLogsCollection::default(),
        body.code_patch().clone(),
    );
    assert!(matches!(
        result,
        Err(BlockBodyError::TransactionLogs(TransactionLogError::TransactionCountMismatch))
    ));
    let result = ProvenBatch::new(
        batch.reference_block_commitment(),
        batch.reference_block_num(),
        batch.account_updates().values().cloned(),
        batch.input_notes().clone(),
        batch.output_notes().to_vec(),
        batch.batch_expiration_block_num(),
        batch.transactions().clone(),
        TransactionLogsCollection::default(),
        batch.code_patch().clone(),
        batch.proof().clone(),
    );
    assert!(matches!(
        result,
        Err(ProvenBatchError::TransactionLogs(TransactionLogError::TransactionCountMismatch))
    ));
}
