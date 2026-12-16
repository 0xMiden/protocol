//! Transaction logs and their ordered commitment.
//!
//! Individual transaction logs and ordered collections use distinct hash domains,
//! defined by [`TRANSACTION_LOG_COMMITMENT_DOMAIN`] and
//! [`TRANSACTION_LOGS_COMMITMENT_DOMAIN`].

use alloc::vec::Vec;

use crate::account::AccountId;
use crate::crypto::SequentialCommit;
use crate::domain_registry::{
    TRANSACTION_LOG_COMMITMENT_DOMAIN,
    TRANSACTION_LOGS_COMMITMENT_DOMAIN,
};

mod topic;
pub use topic::LogTopic;

mod errors;
pub use errors::TransactionLogError;

#[cfg(test)]
mod tests;

use super::TransactionHeader;
use crate::{Felt, Hasher, Word};

// TRANSACTION LOG
// ================================================================================================

/// A transaction log emitted by an account.
///
/// Construction validates content size; the kernel authenticates the emitter account.
/// Content consists of complete words of four field elements. Applications that need a partial
/// word must encode its length and pad it before computing the content commitment.
///
/// The native account belongs to the enclosing transaction and is available through
/// [`TransactionHeader::account_id`](super::TransactionHeader::account_id). It can differ from the
/// emitter during a foreign procedure invocation. Indexers can use this transaction context to
/// query by native account without repeating it in every log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionLog {
    emitter: AccountId,
    topic: LogTopic,
    content: Vec<Word>,
}

impl TransactionLog {
    /// The maximum number of content words in a transaction log (2 KiB).
    pub const MAX_NUM_WORDS: usize = 64;

    /// Creates a transaction log with the provided emitter, topic, and content.
    ///
    /// Returns an error if the content exceeds [`TransactionLog::MAX_NUM_WORDS`].
    pub fn new(
        emitter: AccountId,
        topic: LogTopic,
        content: Vec<Word>,
    ) -> Result<Self, TransactionLogError> {
        if content.len() > Self::MAX_NUM_WORDS {
            return Err(TransactionLogError::TooManyContentWords(content.len()));
        }
        Ok(Self { emitter, topic, content })
    }

    /// Returns the account that emitted this transaction log, which may be a foreign account.
    pub fn emitter(&self) -> AccountId {
        self.emitter
    }

    /// Returns the transaction log's application defined topic.
    pub fn topic(&self) -> LogTopic {
        self.topic
    }

    /// Returns the transaction log's content words.
    pub fn content(&self) -> &[Word] {
        &self.content
    }

    /// Returns the number of words in the content.
    pub fn num_content_words(&self) -> usize {
        self.content.len()
    }

    /// Hashes the content as field elements.
    ///
    /// Empty content uses the canonical Eidos hash of an empty Felt sequence.
    pub fn content_commitment(&self) -> Word {
        Hasher::hash_elements(Word::words_as_elements(&self.content))
    }

    /// Commits to the emitter, topic, and content commitment.
    pub fn to_commitment(&self) -> Word {
        <Self as SequentialCommit>::to_commitment(self)
    }

    /// Returns the emitter and topic word followed by the content commitment.
    pub fn to_elements(&self) -> Vec<Felt> {
        <Self as SequentialCommit>::to_elements(self)
    }

    /// Consumes this transaction log and returns its emitter, topic, and content.
    pub fn into_parts(self) -> (AccountId, LogTopic, Vec<Word>) {
        (self.emitter, self.topic, self.content)
    }
}

impl SequentialCommit for TransactionLog {
    type Commitment = Word;

    fn to_elements(&self) -> Vec<Felt> {
        let mut elements = vec![
            self.emitter.suffix(),
            self.emitter.prefix().as_felt(),
            self.topic.suffix(),
            self.topic.prefix(),
        ];
        elements.extend_from_slice(self.content_commitment().as_elements());
        elements
    }

    fn to_commitment(&self) -> Word {
        Hasher::hash_elements_in_domain(&self.to_elements(), TRANSACTION_LOG_COMMITMENT_DOMAIN)
    }
}

// TRANSACTION LOGS
// ================================================================================================

/// An immutable ordered collection of transaction logs with a cached commitment.
///
/// Construction computes the commitment once. Empty lists and duplicate transaction logs are
/// allowed.
///
/// # Commitment
///
/// Uses Eidos over field elements. Each transaction log commits to its emitter, topic, and
/// content:
///
/// ```text
/// CONTENT_COMMITMENT = hash([CONTENT_WORD_0, CONTENT_WORD_1, ..., CONTENT_WORD_N])
/// METADATA = [emitter_suffix, emitter_prefix, topic_suffix, topic_prefix]
/// LOG_COMMITMENT = hash([METADATA, CONTENT_COMMITMENT], TRANSACTION_LOG_COMMITMENT_DOMAIN)
/// ```
///
/// The collection commits to these log commitments in emission order:
///
/// ```text
/// hash([LOG_COMMITMENT_0, LOG_COMMITMENT_1, ..., LOG_COMMITMENT_N],
///      TRANSACTION_LOGS_COMMITMENT_DOMAIN)
/// ```
///
/// The domains are defined by [`TRANSACTION_LOG_COMMITMENT_DOMAIN`] and
/// [`TRANSACTION_LOGS_COMMITMENT_DOMAIN`].
///
/// An empty collection has commitment [`Word::empty`]. The collection hash binds transaction log
/// order and duplicate occurrences. The content hash binds content and length.
///
/// # Visibility
///
/// Transaction logs are public. A [`ProvenTransaction`](super::ProvenTransaction) carries its
/// complete logs regardless of the native account's type, including the logs that foreign accounts
/// emit during FPI. An application that needs to keep log content private can log a salted
/// commitment to it instead.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TransactionLogs {
    logs: Vec<TransactionLog>,
    commitment: Word,
}

impl TransactionLogs {
    /// The maximum number of transaction logs emitted by a single transaction.
    pub const MAX_COUNT: usize = 64;

    /// The maximum combined content size, in words (2 KiB), excluding log metadata.
    pub const MAX_NUM_WORDS: usize = 64;

    /// Creates a collection from the provided transaction logs in emission order.
    ///
    /// Returns an error if the count exceeds [`TransactionLogs::MAX_COUNT`] or the total content
    /// size exceeds [`TransactionLogs::MAX_NUM_WORDS`].
    pub fn new(logs: Vec<TransactionLog>) -> Result<Self, TransactionLogError> {
        if logs.len() > Self::MAX_COUNT {
            return Err(TransactionLogError::TooManyLogs(logs.len()));
        }
        let num_content_words = logs.iter().map(TransactionLog::num_content_words).sum::<usize>();
        if num_content_words > Self::MAX_NUM_WORDS {
            return Err(TransactionLogError::TooManyTotalContentWords(num_content_words));
        }
        let mut result = Self { logs, commitment: Word::empty() };
        if !result.is_empty() {
            result.commitment = Hasher::hash_elements_in_domain(
                &result.to_elements(),
                TRANSACTION_LOGS_COMMITMENT_DOMAIN,
            );
        }
        Ok(result)
    }

    /// Returns the commitment to the ordered transaction logs.
    pub fn commitment(&self) -> Word {
        self.commitment
    }

    /// Returns individual log commitments as field elements, in emission order.
    pub fn to_elements(&self) -> Vec<Felt> {
        <Self as SequentialCommit>::to_elements(self)
    }

    /// Returns the number of transaction logs.
    pub fn num_logs(&self) -> usize {
        self.logs.len()
    }

    /// Returns the total number of content words, excluding transaction log metadata.
    pub fn num_content_words(&self) -> usize {
        self.logs.iter().map(TransactionLog::num_content_words).sum()
    }

    /// Returns whether the collection contains no transaction logs.
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty()
    }

    /// Returns the transaction logs in emission order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &TransactionLog> {
        self.logs.iter()
    }

    /// Consumes this collection and returns the transaction logs in emission order.
    pub fn into_vec(self) -> Vec<TransactionLog> {
        self.logs
    }
}

impl SequentialCommit for TransactionLogs {
    type Commitment = Word;

    fn to_elements(&self) -> Vec<Felt> {
        let mut elements = Vec::with_capacity(self.logs.len() * Word::NUM_ELEMENTS);
        for log in &self.logs {
            elements.extend_from_slice(log.to_commitment().as_elements());
        }
        elements
    }

    fn to_commitment(&self) -> Word {
        self.commitment
    }
}

const _: () = assert!(TransactionLogs::MAX_NUM_WORDS >= TransactionLog::MAX_NUM_WORDS);

// TRANSACTION LOGS COLLECTION
// ================================================================================================

/// The logs of the transactions in a batch or block, in transaction order.
///
/// Contains one [`TransactionLogs`] object per transaction, including empty ones. The transaction headers
/// of the batch or block commit to these logs, so the collection has no commitment of its own.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TransactionLogsCollection(Vec<TransactionLogs>);

impl TransactionLogsCollection {
    /// The maximum combined content size, in words (1 MiB), of the logs of all transactions in a
    /// batch or block, excluding log metadata.
    pub const MAX_NUM_WORDS: usize = 512 * TransactionLogs::MAX_NUM_WORDS;

    /// Creates a collection from the logs of each transaction, in transaction order.
    ///
    /// # Errors
    ///
    /// Returns an error if the logs contain more than [`Self::MAX_NUM_WORDS`] content words.
    pub fn new(logs: Vec<TransactionLogs>) -> Result<Self, TransactionLogError> {
        let mut num_content_words = 0usize;
        for logs in &logs {
            num_content_words = num_content_words
                .checked_add(logs.num_content_words())
                .ok_or(TransactionLogError::AggregateLimitExceeded)?;
            if num_content_words > Self::MAX_NUM_WORDS {
                return Err(TransactionLogError::AggregateLimitExceeded);
            }
        }
        Ok(Self(logs))
    }

    /// Returns the logs of each transaction, in transaction order.
    pub fn as_slice(&self) -> &[TransactionLogs] {
        &self.0
    }

    /// Consumes this collection and returns the logs of each transaction, in transaction order.
    pub fn into_vec(self) -> Vec<TransactionLogs> {
        self.0
    }

    /// Checks the collection against the transaction headers of its batch or block.
    ///
    /// The headers commit to the logs, so this checks that the collection is consistent with
    /// `headers`, not that the headers are authentic.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - the collection does not contain exactly one [`TransactionLogs`] per header.
    /// - the logs of a transaction do not match the logs commitment of the header at the same
    ///   position.
    pub(crate) fn validate_against_headers<'a>(
        &self,
        headers: impl Iterator<Item = &'a TransactionHeader> + Clone,
    ) -> Result<(), TransactionLogError> {
        if headers.clone().count() != self.0.len() {
            return Err(TransactionLogError::TransactionCountMismatch);
        }
        for (logs, header) in self.0.iter().zip(headers) {
            if logs.commitment() != header.logs_commitment() {
                return Err(TransactionLogError::CommitmentMismatch);
            }
        }
        Ok(())
    }
}
