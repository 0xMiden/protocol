use alloc::vec::Vec;

use crate::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
use crate::transaction::{
    LogTopic,
    OrderedTransactionHeaders,
    TransactionHeader,
    TransactionLog,
    TransactionLogs,
    TransactionLogsCollection,
};
use crate::{Felt, Word};

impl LogTopic {
    /// Creates a topic from a suffix and prefix for testing.
    pub fn mock(suffix: u32, prefix: u32) -> Self {
        Self::new(Felt::from(suffix), Felt::from(prefix))
    }
}

impl TransactionLog {
    /// Creates a log with a fixed private emitter and topic, repeating one content word.
    ///
    /// Panics if `num_words` exceeds [`Self::MAX_NUM_WORDS`].
    pub fn mock(num_words: usize) -> Self {
        Self::new(
            ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap(),
            LogTopic::mock(1, 2),
            vec![Word::from([9u32, 10, 11, 12]); num_words],
        )
        .expect("mock log content must fit the per-log limit")
    }
}

impl TransactionLogsCollection {
    /// Builds matching headers and nonempty logs from the fixture header templates of a batch.
    ///
    /// Replaces log commitments and recomputes transaction IDs, preserving all other fields.
    /// Callers must use the returned headers.
    ///
    /// # Panics
    /// Panics if the templates contain invalid note associations or the mock logs exceed
    /// [`Self::MAX_NUM_WORDS`].
    pub fn mock_for_batch(headers: OrderedTransactionHeaders) -> (OrderedTransactionHeaders, Self) {
        let (mut batches, logs) = Self::mock_for_block(vec![headers]);
        (batches.remove(0), logs)
    }

    /// Builds matching grouped headers and nonempty logs from the fixture header templates of a
    /// block.
    ///
    /// Preserves batch grouping, order, and duplicate headers, and returns the logs of each
    /// header in the same order.
    ///
    /// # Panics
    /// Panics if the templates contain invalid note associations or the mock logs exceed
    /// [`Self::MAX_NUM_WORDS`].
    pub fn mock_for_block(
        batches: Vec<OrderedTransactionHeaders>,
    ) -> (Vec<OrderedTransactionHeaders>, Self) {
        let mock_logs = TransactionLogs::new(vec![TransactionLog::mock(1)])
            .expect("mock logs should fit the transaction limits");
        let batches: Vec<_> = batches
            .into_iter()
            .map(|batch| {
                OrderedTransactionHeaders::new_unchecked(
                    batch
                        .into_vec()
                        .into_iter()
                        .map(|header| {
                            TransactionHeader::new(
                                header.account_id(),
                                header.initial_state_commitment(),
                                header.final_state_commitment(),
                                header.input_notes().clone(),
                                header.output_notes().to_vec(),
                                mock_logs.commitment(),
                                header.code_patch_commitment(),
                            )
                            .expect("fixture headers should have valid note associations")
                        })
                        .collect(),
                )
            })
            .collect();
        let num_transactions = batches.iter().map(|batch| batch.as_slice().len()).sum();
        let logs = Self::new(vec![mock_logs; num_transactions])
            .expect("mock logs should fit the aggregate limit");
        (batches, logs)
    }
}

#[cfg(test)]
mod tests {
    use crate::Word;
    use crate::testing::account_id::ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE;
    use crate::transaction::{
        OrderedTransactionHeaders,
        TransactionHeader,
        TransactionLogsCollection,
    };

    fn public_header(seed: u32) -> TransactionHeader {
        let template = TransactionHeader::mock(seed);
        TransactionHeader::new(
            ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE.try_into().unwrap(),
            template.initial_state_commitment(),
            template.final_state_commitment(),
            template.input_notes().clone(),
            template.output_notes().to_vec(),
            Word::empty(),
            template.code_patch_commitment(),
        )
        .unwrap()
    }

    #[test]
    fn mock_transaction_logs_include_content() {
        let public = public_header(1);
        let headers = OrderedTransactionHeaders::new_unchecked(vec![public.clone()]);
        let (headers, logs) = TransactionLogsCollection::mock_for_batch(headers);
        logs.validate_against_headers(headers.as_slice().iter()).unwrap();
        assert!(!logs.as_slice()[0].is_empty());
        let rebuilt = &headers.as_slice()[0];
        assert_ne!(rebuilt.id(), public.id());
        assert_eq!(rebuilt.logs_commitment(), logs.as_slice()[0].commitment());
        assert_eq!(rebuilt.account_id(), public.account_id());
        assert_eq!(rebuilt.initial_state_commitment(), public.initial_state_commitment());
        assert_eq!(rebuilt.final_state_commitment(), public.final_state_commitment());
        assert_eq!(rebuilt.input_notes(), public.input_notes());
        assert_eq!(rebuilt.output_notes(), public.output_notes());
        assert_eq!(rebuilt.code_patch_commitment(), public.code_patch_commitment());
    }

    #[rstest::rstest]
    #[case::distinct(false)]
    #[case::duplicate(true)]
    fn mock_block_logs_preserve_grouping_and_cover_all_headers(#[case] duplicate: bool) {
        use crate::block::{BlockBody, BlockCodePatch};
        use crate::errors::BlockBodyError;

        let first = public_header(1);
        let private = TransactionHeader::mock(2);
        let second = if duplicate { first.clone() } else { public_header(3) };
        let (batches, logs) = TransactionLogsCollection::mock_for_block(vec![
            OrderedTransactionHeaders::new_unchecked(vec![first, private]),
            OrderedTransactionHeaders::new_unchecked(vec![second]),
        ]);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].as_slice().len(), 2);
        assert_eq!(batches[1].as_slice().len(), 1);
        assert_eq!(logs.as_slice().len(), 3);
        assert!(logs.as_slice().iter().all(|logs| !logs.is_empty()));
        let first_id = batches[0].as_slice()[0].id();
        if duplicate {
            assert_eq!(batches[1].as_slice()[0].id(), first_id);
            assert!(
                matches!(BlockBody::new(vec![], vec![], vec![], batches, logs, BlockCodePatch::default()),
                Err(BlockBodyError::DuplicateTransaction(id)) if id == first_id)
            );
        } else {
            logs.validate_against_headers(
                batches.iter().flat_map(OrderedTransactionHeaders::as_slice),
            )
            .unwrap();
            BlockBody::new(vec![], vec![], vec![], batches, logs, BlockCodePatch::default())
                .unwrap();
        }
    }
}
