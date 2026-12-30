use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use miden_protocol::account::{
    AccountCodeUpgrade,
    AccountId,
    AccountIdVersion,
    AccountPatch,
    AccountProcedureRoot,
    AccountStorageUpgrade,
    AccountType,
    AccountUpdateDetails,
    AccountUpgrade,
    AssetCallbackFlag,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::batch::BatchAccountUpdate;
use miden_protocol::note::{Note, NoteType, PartialNote, PartialNoteMetadata};
use miden_protocol::testing::dummy_execution_proof;
use miden_protocol::transaction::{
    IesSealSeed,
    InputNoteCommitment,
    LogTopic,
    OutputNote,
    ProvenTransaction,
    PublicOutputNote,
    RawOutputNote,
    RawOutputNotes,
    TransactionArgs,
    TransactionCodePatch,
    TransactionHeader,
    TransactionLog,
    TransactionLogs,
    TxAccountUpdate,
};
use miden_protocol::vm::AdviceInputs;
use miden_protocol::{Felt, Word};
use prost::Message;
use rstest::rstest;

use crate::decoded::account::test_utils::private_account_id;
use crate::decoded::transaction::test_utils::note_id;
use crate::test_utils::dummy_word;
use crate::{BuildUnchecked, DecodeMessage, Verify, proto};

fn public_note() -> Note {
    let (assets, metadata, recipient, attachments) = Note::mock_noop(Word::empty()).into_parts();
    let metadata =
        PartialNoteMetadata::new(metadata.sender(), NoteType::Public).with_tag(metadata.tag());

    Note::with_attachments(assets, metadata, recipient, attachments)
}

fn code_upgrade() -> anyhow::Result<AccountCodeUpgrade> {
    Ok(AccountCodeUpgrade::new(
        BTreeSet::from([AccountProcedureRoot::from_raw(dummy_word(11))]),
        BTreeSet::from([AccountProcedureRoot::from_raw(dummy_word(12))]),
        Some(AccountProcedureRoot::from_raw(dummy_word(13))),
    )?)
}

fn storage_upgrade() -> anyhow::Result<AccountStorageUpgrade> {
    Ok(AccountStorageUpgrade::new([
        StorageSlot::with_value(StorageSlotName::new("miden::test::value")?, dummy_word(14)),
        StorageSlot::with_map(
            StorageSlotName::new("miden::test::map")?,
            StorageMap::with_entries([(StorageMapKey::from_raw(dummy_word(15)), dummy_word(16))])?,
        ),
    ])?)
}

#[test]
fn public_output_note_roundtrips_through_protobuf() {
    let note = PublicOutputNote::new(public_note()).unwrap();

    let encoded = proto::transaction::PublicOutputNote::from(note.clone()).encode_to_vec();
    let message = proto::transaction::PublicOutputNote::decode(encoded.as_slice()).unwrap();

    assert_eq!(message.decode_fields().unwrap().verify().unwrap(), note);
}

#[rstest]
#[case::empty(TransactionCodePatch::default())]
#[case::non_empty(TransactionCodePatch::mock())]
fn code_patch_roundtrips_through_protobuf(
    #[case] patch: TransactionCodePatch,
) -> anyhow::Result<()> {
    let bytes = proto::transaction::TransactionCodePatch::from(&patch).encode_to_vec();
    let decoded = proto::transaction::TransactionCodePatch::decode(bytes.as_slice())?;
    assert_eq!(decoded.decode_fields()?.verify()?, patch);
    Ok(())
}

#[test]
fn account_update_roundtrips_through_protobuf_bytes() {
    let update = BatchAccountUpdate::new(
        private_account_id(),
        Word::from([1_u32, 2, 3, 4]),
        Word::from([5_u32, 6, 7, 8]),
        AccountUpdateDetails::Private,
    )
    .unwrap();

    let encoded = proto::transaction::BatchAccountUpdate::from(&update).encode_to_vec();
    let message = proto::transaction::BatchAccountUpdate::decode(encoded.as_slice()).unwrap();
    assert_eq!(message.decode_fields().unwrap().verify().unwrap(), update);
}

#[rstest]
#[case::without_upgrade(AccountUpgrade::default())]
#[case::with_code_upgrade(AccountUpgrade::new(code_upgrade()?, AccountStorageUpgrade::default()))]
#[case::with_storage_upgrade(AccountUpgrade::new(AccountCodeUpgrade::default(), storage_upgrade()?))]
#[case::with_code_and_storage_upgrade(AccountUpgrade::new(code_upgrade()?, storage_upgrade()?))]
fn transaction_args_roundtrip_normalizes_note_args_order(
    #[case] account_upgrade: AccountUpgrade,
) -> anyhow::Result<()> {
    let first = note_id(1);
    let second = note_id(2);
    let args = TransactionArgs::from_parts(
        None,
        dummy_word(3),
        BTreeMap::from([(second, dummy_word(4)), (first, dummy_word(5))]),
        vec![Note::mock_noop(dummy_word(9)).recipient().clone()],
        Vec::new(),
        AdviceInputs::default().with_map([(dummy_word(6), vec![Felt::from(7_u32)])]),
        dummy_word(8),
        account_upgrade,
        Some(IesSealSeed::new([10; 32])),
    );

    let message = proto::transaction::TransactionArgs::from(&args);
    // The debug output of the message leaves the seed out.
    assert!(!alloc::format!("{message:?}").contains(&alloc::format!("{:?}", [10_u8; 32])));

    assert_eq!(
        message
            .note_args
            .iter()
            .map(|entry| entry.note_id.clone().unwrap().decode_fields().unwrap().verify().unwrap())
            .collect::<Vec<_>>(),
        vec![first, second]
    );
    let bytes = message.encode_to_vec();
    let decoded = proto::transaction::TransactionArgs::decode(bytes.as_slice())?;
    assert_eq!(decoded.decode_fields()?.verify()?, args);
    Ok(())
}

#[rstest]
#[case::public(AccountType::Public)]
#[case::private(AccountType::Private)]
fn submitted_transaction_logs_and_headers_roundtrip(#[case] account_type: AccountType) {
    let account = AccountId::dummy(
        [73; 15],
        AccountIdVersion::Version1,
        account_type,
        AssetCallbackFlag::Disabled,
    );
    let patch = AccountPatch::empty(account);
    let patch_commitment = patch.to_commitment();
    let details = if account_type.is_public() {
        AccountUpdateDetails::Public(patch)
    } else {
        AccountUpdateDetails::Private
    };
    let logs = TransactionLogs::new(vec![
        TransactionLog::new(
            account,
            LogTopic::from_name("example::updated"),
            vec![dummy_word(731)],
        )
        .unwrap(),
    ])
    .unwrap();
    let update =
        TxAccountUpdate::new(account, dummy_word(1), dummy_word(2), patch_commitment, details)
            .unwrap();
    let tx = ProvenTransaction::new(
        update,
        Vec::<InputNoteCommitment>::new(),
        Vec::<OutputNote>::new(),
        2u32.into(),
        dummy_word(3),
        3u32.into(),
        dummy_execution_proof(),
        logs,
        TransactionCodePatch::default(),
    )
    .unwrap();
    let bytes = proto::transaction::ProvenTransaction::from(&tx).encode_to_vec();
    let message = proto::transaction::ProvenTransaction::decode(bytes.as_slice()).unwrap();
    // The logs are required for every account type and cannot be omitted.
    let mut without_logs = message.clone();
    without_logs.logs = None;
    assert!(without_logs.decode_fields().is_err());
    assert_eq!(message.decode_fields().unwrap().build_unchecked().unwrap(), tx);
    let header = TransactionHeader::from(&tx);
    let header_bytes = proto::transaction::TransactionHeader::from(&header).encode_to_vec();
    let message = proto::transaction::TransactionHeader::decode(header_bytes.as_slice()).unwrap();
    assert_eq!(message.decode_fields().unwrap().build_unchecked().unwrap(), header);
}

#[test]
fn raw_output_notes_roundtrip_through_protobuf() {
    let full = RawOutputNote::Full(public_note());
    let partial = RawOutputNote::Partial(PartialNote::from(Note::mock_noop(dummy_word(7))));
    let notes = RawOutputNotes::new(vec![full, partial]).unwrap();

    let encoded = proto::transaction::RawOutputNotes::from(&notes).encode_to_vec();
    let message = proto::transaction::RawOutputNotes::decode(encoded.as_slice()).unwrap();

    assert_eq!(message.decode_fields().unwrap().verify().unwrap(), notes);
}
