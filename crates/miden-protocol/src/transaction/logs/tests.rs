use assert_matches::assert_matches;

use super::*;
use crate::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;

mod embedded;

#[test]
fn empty_collection() {
    let logs = TransactionLogs::default();
    assert_eq!(logs, TransactionLogs::new(vec![]).unwrap());
    assert!(logs.is_empty());
    assert_eq!(logs.num_logs(), 0);
    assert_eq!(logs.num_content_words(), 0);
    assert_eq!(logs.commitment(), Word::empty());
}

#[test]
fn empty_content_is_not_an_absent_log_or_zero_word_content() {
    let empty_content = TransactionLog::mock(0);
    assert_eq!(empty_content.content_commitment(), Hasher::hash_elements::<Felt>(&[]));

    let mut zero_word_content = empty_content.clone();
    zero_word_content.content.push(Word::empty());
    assert_ne!(zero_word_content.content_commitment(), Word::empty());
    assert_ne!(empty_content.content_commitment(), zero_word_content.content_commitment());

    let logs = TransactionLogs::new(vec![empty_content]).unwrap();
    assert!(!logs.is_empty());
    assert_ne!(logs.commitment(), Word::empty());
    assert_ne!(
        logs.commitment(),
        TransactionLogs::new(vec![zero_word_content]).unwrap().commitment()
    );
}

#[test]
fn constructors_reject_excessive_sizes() {
    assert_matches!(
        TransactionLog::new(
            ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap(),
            LogTopic::mock(0, 0),
            vec![Word::empty(); TransactionLog::MAX_NUM_WORDS + 1],
        )
        .unwrap_err(),
        TransactionLogError::TooManyContentWords(count) if count == TransactionLog::MAX_NUM_WORDS + 1
    );
    assert_matches!(
        TransactionLogs::new(vec![TransactionLog::mock(0); TransactionLogs::MAX_COUNT + 1]).unwrap_err(),
        TransactionLogError::TooManyLogs(count) if count == TransactionLogs::MAX_COUNT + 1
    );

    let mut entries = vec![
        TransactionLog::mock(TransactionLog::MAX_NUM_WORDS);
        TransactionLogs::MAX_NUM_WORDS / TransactionLog::MAX_NUM_WORDS
    ];
    entries.push(TransactionLog::mock(1));
    assert_matches!(
        TransactionLogs::new(entries).unwrap_err(),
        TransactionLogError::TooManyTotalContentWords(count) if count == TransactionLogs::MAX_NUM_WORDS + 1
    );
}
