use miden_protocol::transaction::{LogTopic, TransactionLog, TransactionLogs};

use crate::proto;

impl From<LogTopic> for proto::transaction::LogTopic {
    fn from(value: LogTopic) -> Self {
        Self {
            suffix: Some(value.suffix().into()),
            prefix: Some(value.prefix().into()),
        }
    }
}

impl From<&TransactionLog> for proto::transaction::TransactionLog {
    fn from(value: &TransactionLog) -> Self {
        Self {
            emitter: Some(value.emitter().into()),
            topic: Some(value.topic().into()),
            content: value.content().iter().map(Into::into).collect(),
        }
    }
}

impl From<&TransactionLogs> for proto::transaction::TransactionLogs {
    fn from(value: &TransactionLogs) -> Self {
        Self {
            logs: value.iter().map(Into::into).collect(),
        }
    }
}
