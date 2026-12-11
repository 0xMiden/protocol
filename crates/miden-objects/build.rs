use std::env;
use std::path::PathBuf;

use prost::Message;
use quote::quote;

/// Schemas that are compiled but left out of the exported descriptor set.
const UNEXPORTED_FILES: [&str; 3] = ["account_file.proto", "note_file.proto", "mock_chain.proto"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let proto_dir = manifest_dir.join("proto");
    let files = [
        "primitives.proto",
        "block_number.proto",
        "account.proto",
        "asset.proto",
        "account_state.proto",
        "protocol_config.proto",
        "note.proto",
        "transaction.proto",
        "block.proto",
        "partial_blockchain.proto",
        "transaction_inputs.proto",
        "transaction_effects.proto",
        "transaction_summary.proto",
        "transaction_witness.proto",
        "batch.proto",
        "account_file.proto",
        "note_file.proto",
        "mock_chain.proto",
    ];

    let mut compiler = protox::Compiler::new([&proto_dir])?;
    compiler.include_imports(true);
    compiler.open_files(files.iter().map(|file| proto_dir.join(file)))?;
    let descriptors = compiler.file_descriptor_set();

    // The file formats are not transport objects, and the secret key message must not reach gRPC
    // server reflection through a node that registers the exported descriptor set. Nothing in the
    // set imports them, so the remaining files stay valid without them.
    let mut exported = descriptors.clone();
    exported.file.retain(|file| !UNEXPORTED_FILES.contains(&file.name()));

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    std::fs::write(out_dir.join("miden_objects_descriptor.bin"), exported.encode_to_vec())?;

    let mut prost = prost_build::Config::new();
    prost.out_dir(out_dir);
    // The seed is secret, so its `Debug` implementation omits it.
    prost.skip_debug([".transaction.IesSealSeed"]);
    for message in [
        "primitives.Felt",
        "primitives.Word",
        "primitives.ExecutionProof",
        "primitives.ExecutionWitness",
    ] {
        prost.message_attribute(
            message,
            quote!(#[derive(::miden_protobuf::ProtoDecodeValue)]).to_string(),
        );
    }
    miden_protobuf::build::configure_proto_decode_fields(
        &mut prost,
        &descriptors,
        [
            ".primitives.MastForest",
            ".account.AccountId",
            ".account.AccountIdV1",
            ".transaction.TransactionInputs",
            ".transaction.TransactionInputsV1",
            ".transaction.ProvenBatch",
            ".transaction.ProposedBatch",
            ".transaction.ProvenTransaction",
            ".transaction.LogTopic",
            ".transaction.TransactionLog",
            ".transaction.TransactionLogs",
            ".transaction.TransactionLogDetails",
            ".transaction.PublicTransactionLogEntry",
            ".transaction.PublicTransactionLogs",
            ".blockchain.SignedBlock",
            ".blockchain.ValidatorSignature",
            ".blockchain.BlockBody",
            ".blockchain.OutputNoteBatch",
            ".blockchain.BatchTransactions",
            ".blockchain.IndexedOutputNote",
            ".blockchain.BlockAccountUpdate",
            ".transaction.BatchAccountUpdate",
            ".transaction.TxAccountUpdate",
            ".transaction.InputNotes",
            ".transaction.InputNote",
            ".transaction.AuthenticatedInputNote",
            ".transaction.OutputNote",
            ".transaction.RawOutputNote",
            ".transaction.RawOutputNotes",
            ".transaction.PublicOutputNote",
            ".note.Note",
            ".note.PartialNote",
            ".note.PartialNoteMetadata",
            ".blockchain.PartialBlockchain",
            ".blockchain.BlockHeader",
            ".blockchain.ValidatorConfig",
            ".primitives.Signature",
            ".primitives.PublicKey",
            ".account.Account",
            ".account.AccountStorage",
            ".account.StorageSlot",
            ".account.StorageMap",
            ".account.AccountVaultDelta",
            ".account.AccountDelta",
            ".asset.AssetVault",
            ".account.PartialAccount",
            ".account.PartialVault",
            ".account.PartialStorage",
            ".account.PartialStorageMap",
            ".primitives.PartialSmt",
            ".primitives.SmtOpening",
            ".primitives.IndexedSmtLeaf",
            ".primitives.SmtLeaf",
            ".account.AccountUpdateDetails",
            ".account.AccountPatch",
            ".account.AccountStoragePatch",
            ".account.StorageSlotPatch",
            ".account.StorageValuePatch",
            ".transaction.TransactionHeader",
            ".transaction.TransactionEffects",
            ".transaction.TransactionEffectsV1",
            ".transaction.TransactionSummary",
            ".transaction.TransactionSummaryV1",
            ".transaction.TransactionWitness",
            ".transaction.TransactionWitnessV1",
            ".transaction.PrivateOutputNote",
            ".transaction.InputNoteCommitment",
            ".note.NoteHeader",
            ".note.NoteDetails",
            ".note.NoteMetadata",
            ".asset.Asset",
            ".asset.AssetId",
            ".account.StorageMapPatch",
            ".account.StorageMapPatchEntries",
            ".account.AccountStorageHeader",
            ".account.AccountStorageHeader.StorageSlot",
            ".account.AccountHeader",
            ".account.PrivateAccountUpdate",
            ".note.NoteInclusionProof",
            ".transaction.AccountInputs",
            ".transaction.AuthSignature",
            ".transaction.BoundSignature",
            ".transaction.IesSealSeed",
            ".transaction.IesPublicKey",
            ".transaction.TransactionArgs",
            ".transaction.NoteArgument",
            ".transaction.TransactionScript",
            ".transaction.TransactionCodePatch",
            ".transaction.BatchCodePatch",
            ".blockchain.BlockCodePatch",
            ".account.AccountVaultPatch",
            ".account.AccountCodePatch",
            ".account.AccountVaultPatchEntry",
            ".account.AccountWitness",
            ".primitives.MmrDelta",
            ".primitives.AdviceInputs",
            ".primitives.MerkleStore",
            ".primitives.AdviceMap",
            ".note.NoteRecipient",
            ".note.NoteScript",
            ".note.NoteAttachments",
            ".note.NoteAttachment",
            ".note.NoteStorage",
            ".account.AccountCode",
            ".account.AccountCodeUpgrade",
            ".blockchain.NextProtocolConfig",
            ".note.NoteId",
            ".primitives.AdviceStack",
            ".blockchain.FeeParameters",
            ".blockchain.BlockNumber",
            ".primitives.TrackedMmrLeaf",
            ".primitives.PartialMmr",
            ".account.StorageMapEntry",
            ".primitives.AdviceMapEntry",
            ".primitives.MerkleStoreNode",
            ".primitives.SmtLeafEntryList",
            ".primitives.IndexedDigest",
            ".primitives.PartialSmtNodeLevel",
            ".primitives.PartialSmtNode",
            ".transaction.TransactionId",
            ".asset.AssetClass",
            ".account.StorageSlotId",
            ".primitives.SmtLeafEntry",
            ".primitives.SparseMerklePath",
            ".primitives.MerklePath",
            ".protocol_config.ProtocolConfig",
            ".protocol_config.ProofVerificationConfig",
            ".protocol_config.ProofSecurityPolicy",
            ".protocol_config.KernelConfig",
            ".account_file.AuthSecretKey",
            ".account_file.AccountFile",
            ".account_file.AccountFileV1",
            ".note_file.NoteSyncHint",
            ".note_file.ExpectedNote",
            ".note_file.CommittedNote",
            ".note_file.NoteFile",
            ".note_file.NoteFileV1",
            ".mock_chain.MockChain",
            ".mock_chain.MockChainV1",
            ".mock_chain.ProvenBlock",
            ".mock_chain.AccountCommitment",
            ".mock_chain.SpentNullifier",
            ".mock_chain.MockChainNote",
            ".mock_chain.AccountAuthenticator",
            ".mock_chain.Authenticator",
        ],
    )?;
    prost.field_attribute(
        ".primitives.MastForest.encoded",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::UntrustedMastForest)])
            .to_string(),
    );
    prost.field_attribute(
        ".primitives.PublicKey.key.ecdsa_k256_keccak",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".primitives.Signature.signature.ecdsa_k256_keccak",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::ecdsa_k256_keccak::Signature
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".transaction.AuthSignature.signature.ecdsa_k256_keccak",
        quote::quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::ecdsa_k256_keccak::Signature
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".transaction.AuthSignature.signature.falcon512_eidos",
        quote::quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::falcon512_eidos::Signature
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".transaction.IesSealSeed.seed",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::transaction::IesSealSeed
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".transaction.IesPublicKey.key",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::ecdh::ecgfp5::PublicKey
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".account_file.AuthSecretKey.key.ecdsa_k256_keccak",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey
        >)])
        .to_string(),
    );
    prost.field_attribute(
        ".account_file.AuthSecretKey.key.falcon512_eidos",
        quote!(#[proto_decode(bytes = crate::decoded::primitives::Canonical<
            miden_protocol::crypto::dsa::falcon512_eidos::SecretKey
        >)])
        .to_string(),
    );
    prost.compile_fds(descriptors)?;
    Ok(())
}
