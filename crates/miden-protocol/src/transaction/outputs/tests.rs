use assert_matches::assert_matches;
use rstest::rstest;

use super::{PrivateOutputNote, PublicOutputNote, RawOutputNote, RawOutputNotes};
use crate::account::{AccountHeader, AccountId};
use crate::errors::{OutputNoteError, TransactionOutputError};
use crate::note::{
    Note,
    NoteAssets,
    NoteAttachment,
    NoteAttachmentScheme,
    NoteAttachments,
    NoteDetailsCommitment,
    NoteHeader,
    NoteMetadata,
    NoteRecipient,
    NoteScript,
    NoteStorage,
    NoteTag,
    NoteType,
    PartialNoteMetadata,
};
use crate::testing::account_id::{
    ACCOUNT_ID_PRIVATE_SENDER,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE,
    ACCOUNT_ID_SENDER,
};
use crate::transaction::{
    LogTopic,
    TransactionCodePatch,
    TransactionLog,
    TransactionLogs,
    TransactionOutputs,
};
use crate::{Felt, Word};

#[rstest]
#[case::private(ACCOUNT_ID_PRIVATE_SENDER)]
#[case::public(ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE)]
fn transaction_outputs_preserve_logs(#[case] account_id: u128) {
    let account_id = account_id.try_into().unwrap();
    let account =
        AccountHeader::new(account_id, Felt::ONE, Word::empty(), Word::empty(), Word::empty());
    let log = TransactionLog::new(
        account_id,
        LogTopic::from_name("test::updated"),
        vec![Word::from([1u32, 2, 3, 4])],
    )
    .unwrap();
    for entries in [vec![], vec![log]] {
        let logs = TransactionLogs::new(entries).unwrap();
        let outputs = TransactionOutputs::new(
            account.clone(),
            Word::empty(),
            RawOutputNotes::new(vec![]).unwrap(),
            1u32.into(),
            logs.clone(),
            TransactionCodePatch::default(),
        );
        assert_eq!(outputs.logs(), &logs);
        assert_eq!(outputs.logs_commitment(), logs.commitment());
        let (final_account, output_notes, output_logs, _) = outputs.into_parts();
        assert_eq!(final_account, account);
        assert!(output_notes.is_empty());
        assert_eq!(output_logs, logs);
    }
}

#[test]
fn test_duplicate_output_notes() -> anyhow::Result<()> {
    let mock_note = Note::mock_noop(Word::empty());
    let mock_note_id = mock_note.id();
    let mock_note_clone = mock_note.clone();

    let error = RawOutputNotes::new(vec![
        RawOutputNote::Full(mock_note),
        RawOutputNote::Full(mock_note_clone),
    ])
    .expect_err("input notes creation should fail");

    assert_matches!(error, TransactionOutputError::DuplicateOutputNote(note_id) if note_id == mock_note_id);

    Ok(())
}

#[test]
fn private_output_note_rejects_attachment_header_mismatch() -> anyhow::Result<()> {
    let committed_attachments = note_attachments(1, Word::from([1, 2, 3, 4u32]));
    let provided_attachments = note_attachments(2, Word::from([1, 2, 3, 4u32]));
    let header = private_note_header(&committed_attachments);

    let error = PrivateOutputNote::new(header, provided_attachments).unwrap_err();
    assert_matches!(error, OutputNoteError::AttachmentHeadersMismatch(_));

    Ok(())
}

#[test]
fn private_output_note_rejects_attachments_commitment_mismatch() -> anyhow::Result<()> {
    let committed_attachments = note_attachments(1, Word::from([1, 2, 3, 4u32]));
    let provided_attachments = note_attachments(1, Word::from([5, 6, 7, 8u32]));
    let header = private_note_header(&committed_attachments);

    let error = PrivateOutputNote::new(header, provided_attachments).unwrap_err();
    assert_matches!(error, OutputNoteError::AttachmentsCommitmentMismatch(_));

    Ok(())
}

#[test]
fn private_output_note_from_note_keeps_header_and_attachments() -> anyhow::Result<()> {
    let attachments = note_attachments(1, Word::from([1, 2, 3, 4u32]));
    let note = mock_note_with_attachments(NoteType::Private, attachments.clone())?;

    let private_note = PrivateOutputNote::try_from(note.clone())?;

    assert_eq!(private_note.header(), note.header());
    assert_eq!(private_note.attachments(), &attachments);

    Ok(())
}

#[test]
fn output_note_from_note_rejects_wrong_note_type() -> anyhow::Result<()> {
    let public_note = mock_note_with_attachments(NoteType::Public, NoteAttachments::default())?;
    let private_note = mock_note_with_attachments(NoteType::Private, NoteAttachments::default())?;

    let error = PrivateOutputNote::try_from(public_note.clone()).unwrap_err();
    assert_matches!(error, OutputNoteError::NoteIsPublic(note_id) if note_id == public_note.id());

    let error = PublicOutputNote::try_from(private_note.clone()).unwrap_err();
    assert_matches!(error, OutputNoteError::NoteIsPrivate(note_id) if note_id == private_note.id());

    Ok(())
}

fn mock_note_with_attachments(
    note_type: NoteType,
    attachments: NoteAttachments,
) -> anyhow::Result<Note> {
    let metadata = PartialNoteMetadata::new(ACCOUNT_ID_SENDER.try_into()?, note_type);
    let recipient = NoteRecipient::new(Word::empty(), NoteScript::mock(), NoteStorage::default());
    Ok(Note::with_attachments(NoteAssets::default(), metadata, recipient, attachments))
}

fn note_attachments(scheme: u16, content: Word) -> NoteAttachments {
    let scheme = NoteAttachmentScheme::new(scheme).expect("test attachment scheme should be valid");
    NoteAttachment::with_word(scheme, content).into()
}

fn private_note_header(attachments: &NoteAttachments) -> NoteHeader {
    let sender_id = ACCOUNT_ID_SENDER.try_into().expect("test account ID should be valid");
    let partial_metadata = PartialNoteMetadata::new(sender_id, NoteType::Private);
    let metadata = NoteMetadata::new(partial_metadata, attachments);
    let details_commitment =
        NoteDetailsCommitment::from_raw_commitments(Word::empty(), Word::empty());
    NoteHeader::new(details_commitment, metadata)
}

#[test]
fn public_output_note_minimizes_script() -> anyhow::Result<()> {
    let sender_id = AccountId::try_from(ACCOUNT_ID_SENDER)?;
    let metadata = PartialNoteMetadata::new(sender_id, NoteType::Public)
        .with_tag(NoteTag::with_account_target(sender_id));
    let recipient = NoteRecipient::new(Word::empty(), NoteScript::mock(), NoteStorage::default());
    let note = Note::new(NoteAssets::default(), metadata, recipient);
    let minimal_script = NoteScript::from_root(note.script().root());
    assert_ne!(note.script(), &minimal_script);

    let public_note = PublicOutputNote::new(note.clone())?;

    assert_eq!(public_note.id(), note.id());
    assert_eq!(public_note.as_note().script(), &minimal_script);

    Ok(())
}
