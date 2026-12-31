use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use miden_protocol::Word;
use miden_protocol::account::{
    AccountId,
    AccountIdVersion,
    AccountType,
    AccountUpdateDetails,
    AssetCallbackFlag,
};
use miden_protocol::batch::{BatchCodePatch, ProposedBatch, ProvenBatch};
use miden_protocol::block::BlockHeader;
use miden_protocol::crypto::merkle::mmr::{Mmr, PartialMmr};
use miden_protocol::testing::dummy_execution_proof;
use miden_protocol::transaction::{
    InputNoteCommitment,
    OutputNote,
    PartialBlockchain,
    ProvenTransaction,
    TransactionCodePatch,
    TransactionLogError,
    TransactionLogs,
    TxAccountUpdate,
};
use prost::Message;

use crate::test_utils::error_source;
use crate::{DecodeMessage, DecodeMessageExt, VerifyWith, proto};

fn proposal() -> ProposedBatch {
    let mut mmr = Mmr::default();
    for number in 0..3 {
        mmr.add(BlockHeader::mock(number, None, None, &[]).commitment()).unwrap();
    }
    let chain = PartialBlockchain::new(PartialMmr::from_peaks(mmr.peaks()), vec![]).unwrap();
    let header = BlockHeader::mock(3, Some(chain.peaks().hash_peaks()), None, &[]);
    let account = AccountId::dummy(
        [7; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    let update = TxAccountUpdate::new(
        account,
        Word::from([1_u32; 4]),
        Word::from([2_u32; 4]),
        Word::empty(),
        AccountUpdateDetails::Private,
    )
    .unwrap();
    let transaction = ProvenTransaction::new(
        update,
        Vec::<InputNoteCommitment>::new(),
        Vec::<OutputNote>::new(),
        header.block_num(),
        header.commitment(),
        header.block_num() + 1,
        dummy_execution_proof(),
        TransactionLogs::default(),
        TransactionCodePatch::mock(),
    )
    .unwrap();
    // A dummy proof is deliberate: structural decoding must not perform proof verification.
    ProposedBatch::new_unverified(vec![Arc::new(transaction)], header, chain, BTreeMap::new())
        .unwrap()
}

fn proven(proposal: &ProposedBatch) -> ProvenBatch {
    {
        let embedded_headers = proposal.transaction_headers();
        let embedded_logs = proposal.transaction_logs().clone();
        ProvenBatch::new(
            proposal.reference_block_header().commitment(),
            proposal.reference_block_header().block_num(),
            proposal.account_updates().values().cloned(),
            proposal.input_notes().clone(),
            proposal.output_notes().to_vec(),
            proposal.batch_note_tree().root(),
            proposal.batch_expiration_block_num(),
            embedded_headers,
            embedded_logs,
            proposal.code_patch().clone(),
            dummy_execution_proof(),
        )
    }
    .unwrap()
}

#[test]
fn proposal_proofs_are_only_checked_by_explicit_verification() {
    let proposal = proposal();
    let wire: proto::transaction::ProposedBatch = (&proposal).into();
    let wire = proto::transaction::ProposedBatch::decode(wire.encode_to_vec().as_slice()).unwrap();
    let decoded = wire.decode_fields().unwrap();
    assert_eq!(decoded.transactions.as_slice().len(), 1);
    let error = decoded.verify_with(96).unwrap_err();
    assert!(
        matches!(
            error_source::<miden_protocol::errors::ProposedBatchError>(&error),
            Some(miden_protocol::errors::ProposedBatchError::TransactionVerificationFailed { .. })
        ),
        "{error}"
    );
}

#[test]
fn proven_batch_roundtrips_and_checks_proposal_agreement() {
    let proposal = proposal();
    let batch = proven(&proposal);
    let wire: proto::transaction::ProvenBatch = (&batch).into();
    let wire = proto::transaction::ProvenBatch::decode(wire.encode_to_vec().as_slice()).unwrap();
    assert_eq!(wire.clone().decode_and_build_unchecked().unwrap(), batch);
    assert_eq!(wire.decode_and_verify_with(&proposal).unwrap(), batch);
}

#[test]
fn proven_batch_rejects_changed_proposal_fields() {
    let proposal = proposal();
    let batch = proven(&proposal);
    for field in [
        "reference block number",
        "reference block commitment",
        "note tree root",
        "expiration block",
        "code patch",
    ] {
        let mut wire: proto::transaction::ProvenBatch = (&batch).into();
        match field {
            "reference block number" => wire.reference_block_num.as_mut().unwrap().block_num -= 1,
            "reference block commitment" => {
                wire.reference_block_commitment = Some(Word::empty().into())
            },
            "note tree root" => wire.batch_note_tree_root = Some(Word::empty().into()),
            "expiration block" => wire.expiration_block_num.as_mut().unwrap().block_num += 1,
            "code patch" => wire.code_patch = Some((&BatchCodePatch::default()).into()),
            _ => unreachable!(),
        }
        let error = wire.decode_and_verify_with(&proposal).unwrap_err();
        assert!(
            matches!(
                error_source::<crate::decoded::transaction::ProvenBatchError>(&error),
                Some(crate::decoded::transaction::ProvenBatchError::ProposalMismatch(actual)) if *actual == field
            ),
            "{error}"
        );
    }
}

#[test]
fn embedded_logs_roundtrip_requires_logs_of_each_transaction() {
    let proposal = proposal();
    let batch = proven(&proposal);
    let mut wire: proto::transaction::ProvenBatch = (&batch).into();
    // A transaction without logs still has an entry, including one against a private account.
    assert_eq!(wire.transaction_logs.len(), 1);
    assert!(wire.transaction_logs[0].logs.is_empty());
    assert_eq!(wire.clone().decode_and_build_unchecked().unwrap(), batch);
    wire.transaction_logs.clear();
    let error = wire.decode_and_build_unchecked().unwrap_err();
    assert!(
        matches!(
            error_source::<TransactionLogError>(&error),
            Some(TransactionLogError::TransactionCountMismatch)
        ),
        "{error}"
    );
}

#[test]
fn batch_code_patch_roundtrips_contained_dependencies() {
    let transaction_patch = TransactionCodePatch::mock();
    let created_procedure = transaction_patch.created_procedures().pop_first().unwrap();
    let code_patch =
        BatchCodePatch::new(transaction_patch.mast().clone(), [created_procedure]).unwrap();

    let wire = proto::transaction::BatchCodePatch::from(&code_patch);
    let wire = proto::transaction::BatchCodePatch::decode(wire.encode_to_vec().as_slice()).unwrap();

    assert_eq!(wire.decode_and_verify().unwrap(), code_patch);
}
