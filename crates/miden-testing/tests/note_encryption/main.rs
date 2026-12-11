//! Exercises private P2ID note encryption from proof generation through recipient recovery.

use std::collections::HashSet;

use miden_core::mast::error_code_from_msg;
use miden_core_lib::CoreLibrary;
use miden_crypto::ecdh::ecgfp5::{PublicKey, SecretKey};
use miden_crypto::ies::SealingKey;
use miden_crypto::ies::ecgfp5_eidos::Envelope;
use miden_processor::advice::AdviceInputs;
use miden_processor::operation::OperationError;
use miden_processor::{
    DefaultHost,
    ExecutionError,
    ExecutionOutput,
    Processor,
    ProcessorError,
    WitnessOutput,
};
use miden_protocol::account::{AccountId, AccountIdVersion, AccountType, AssetCallbackFlag};
use miden_protocol::address::{Address, AddressInterface, RoutingParameters};
use miden_protocol::asset::{Asset, FungibleAsset, NonFungibleAsset};
use miden_protocol::note::{Note, NoteAssets, NoteId, NoteRecipient, NoteStorage, NoteType};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PRIVATE_SENDER,
    ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::transaction::TransactionKernel;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::vm::{StackInputs, StackOutputs};
use miden_protocol::{DoubleWord, Felt, Hasher, PROTOCOL_PROOF_HASH, ProtocolLib, Word};
use miden_standards::P2ID_ENCRYPTION_BATCH;
use miden_standards::note::encryption::{
    EncryptedNote,
    EncryptedNoteBatch,
    MAX_NOTES_PER_BATCH,
    NoteEncryptionError,
    p2id_note_advice,
    program,
    public_inputs,
};
use miden_standards::note::{P2idNote, P2idNoteStorage};
use miden_tx::Prover;
use miden_tx::note_encryption::{
    NoteEncryptionProverError,
    encrypt_and_prove,
    encrypt_and_prove_batch,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn prove_private_p2id_note_round_trip() {
    // The recipient publishes the sealing key in their address and keeps the secret key.
    let recipient_secret = secret_key(7);
    let recipient_key = recipient_secret.public_key();
    let p2id = p2id_note(fungible_assets([1]));
    let recipient_address = address_with_sealing_key(p2id.target(), recipient_key);
    let note = Note::from(p2id);

    // The sender submits the public header, encoded envelope, and proof.
    let rng = ChaCha20Rng::from_seed([42; 32]); // Fixed seed for the test.
    let (encrypted_note, proof) = encrypt_and_prove(&note, &recipient_address, rng).unwrap();
    let bytes = encrypted_note.to_bytes();
    let header = note.header();

    // The note transport service verifies the encryption proof before storing the encrypted note.
    let received_note = EncryptedNote::read_from_bytes(&bytes).unwrap();
    received_note.verify(header, &proof).unwrap();

    // The recipient uses the secret key to recover the original note details.
    let details = received_note.decrypt(header, &recipient_secret).unwrap();
    assert_eq!(&details, note.details());
}

fn secret_key(scalar: u8) -> SecretKey {
    let mut bytes = [0; 40];
    bytes[0] = scalar;
    SecretKey::from_bytes(&bytes).unwrap()
}

fn fungible_assets(faucets: impl IntoIterator<Item = u8>) -> Vec<Asset> {
    faucets
        .into_iter()
        .map(|seed| {
            let faucet = AccountId::dummy(
                [seed; 15],
                AccountIdVersion::Version1,
                AccountType::Public,
                AssetCallbackFlag::Disabled,
            );
            FungibleAsset::new(faucet, 1000 + u64::from(seed)).unwrap().into()
        })
        .collect()
}

fn p2id_note(assets: Vec<Asset>) -> P2idNote {
    P2idNote::builder()
        .sender(ACCOUNT_ID_SENDER.try_into().unwrap())
        .target(ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE.try_into().unwrap())
        .serial_number(Word::new([1, 2, 3, 4].map(Felt::from_u32)))
        .note_type(NoteType::Private)
        .assets(assets)
        .build()
        .unwrap()
}

fn address_with_sealing_key(target: AccountId, key: PublicKey) -> Address {
    Address::new(target).with_routing_parameters(
        RoutingParameters::new(AddressInterface::BasicWallet)
            .with_encryption_key(SealingKey::Ecgfp5Eidos(key)),
    )
}

fn execute_program(note_count: u32, advice: Vec<Felt>) -> Result<ExecutionOutput, ExecutionError> {
    let mut host = DefaultHost::default().with_library(&CoreLibrary::default()).unwrap();
    host.load_library(ProtocolLib::default().mast_forest()).unwrap();
    let inputs = StackInputs::new(&[Felt::from_u32(note_count)]).unwrap();
    Processor::new(program())
        .with_stack_inputs(inputs)
        .with_advice(AdviceInputs::default().with_stack(advice.into()))
        .execute()
        .run_sync(&mut host)
}

fn assert_rejected(result: Result<ExecutionOutput, ExecutionError>, message: &str) {
    let Err(error) = result else {
        panic!("expected assertion `{message}`");
    };
    assert!(
        matches!(
            error.kind(),
            ProcessorError::Operation(
                OperationError::FailedAssertion { err_code, .. }
                    | OperationError::U32AssertionFailed { err_code, .. }
            ) if *err_code == error_code_from_msg(message)
        ),
        "expected `{message}`, got {error:?}"
    );
}

#[test]
fn sender_rejects_unsupported_scripts_and_invalid_addresses() {
    let key = secret_key(7).public_key();
    let p2id = p2id_note(fungible_assets([1]));
    let target = p2id.target();
    let address = address_with_sealing_key(target, key);
    let note = Note::from(p2id);
    let rng = || ChaCha20Rng::from_seed([42; 32]);
    let other_script = NoteRecipient::new(
        note.recipient().serial_num(),
        miden_standards::note::StandardNote::P2IDE.script(),
        note.recipient().storage().clone(),
    );
    let unsupported =
        Note::new(note.assets().clone(), *note.metadata().partial_metadata(), other_script);
    assert!(matches!(
        encrypt_and_prove(&unsupported, &address, rng()),
        Err(NoteEncryptionProverError::UnsupportedNote)
    ));

    let other_target: AccountId = ACCOUNT_ID_SENDER.try_into().unwrap();
    for invalid_address in [Address::new(target), address_with_sealing_key(other_target, key)] {
        assert!(matches!(
            encrypt_and_prove(&note, &invalid_address, rng()),
            Err(NoteEncryptionProverError::InvalidAddress)
        ));
    }
}

#[test]
fn rejects_out_of_range_asset_counts() {
    for (count, message) in [
        (Felt::ZERO, "a P2ID note must contain at least one asset"),
        (
            Felt::from_u32(NoteAssets::MAX_NUM_ASSETS as u32 + 1),
            "number of assets exceeds the note limit",
        ),
        (Felt::try_from(1u64 << 32).unwrap(), "number of assets must fit in a u32"),
    ] {
        assert_rejected(execute_program(1, vec![count]), message);
    }
}

#[test]
fn program_validates_the_p2id_target_structure() {
    let key = secret_key(7).public_key();
    let ephemeral = secret_key(11);
    let base = p2id_note(fungible_assets([1]));
    let target = base.target();
    let base = Note::from(base);
    let suffix = target.suffix().as_canonical_u64();
    let prefix = target.prefix().as_felt().as_canonical_u64();

    // The program requires a nonzero account ID version. The Rust decoder requires version 1.
    for (suffix, prefix, program_error, decoder_rejects) in [
        (suffix, prefix ^ 0x10, None, false), // account type
        (suffix, prefix ^ 0x20, None, false), // asset callback flag
        (suffix, (prefix & !0xf) | 2, None, true),
        (
            suffix | 1,
            prefix,
            Some("least significant byte of the account ID suffix must be zero"),
            true,
        ),
        (
            suffix | 1 << 63,
            prefix,
            Some("most significant bit of the account ID suffix must be zero"),
            true,
        ),
        (suffix, prefix & !0xf, Some("account ID version must be non-zero"), true),
    ] {
        let storage = [suffix, prefix].map(|value| Felt::try_from(value).unwrap());
        assert_eq!(P2idNoteStorage::try_from(storage.as_slice()).is_err(), decoder_rejects);

        // Commit to the supplied storage even if it fails the P2ID decoder.
        let recipient = NoteRecipient::new(
            base.recipient().serial_num(),
            P2idNote::script(),
            NoteStorage::new(storage.to_vec()).unwrap(),
        );
        let note = Note::new(base.assets().clone(), *base.metadata().partial_metadata(), recipient);
        let advice = p2id_note_advice(&note, key, &ephemeral);
        if let Some(message) = program_error {
            assert_rejected(execute_program(1, advice), message);
        } else {
            execute_program(1, advice).unwrap();
        }
    }
}

#[test]
fn prove_batch_binds_order_and_received_envelopes() {
    let a = p2id_note(fungible_assets(1..=NoteAssets::MAX_NUM_ASSETS as u8));
    let b = P2idNote::builder()
        .sender(a.sender())
        .target(ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap())
        .serial_number(a.serial_number())
        .note_type(NoteType::Private)
        .assets(fungible_assets([1]))
        .build()
        .unwrap();
    let [sk_a, sk_b] = [7, 11].map(secret_key);
    let keys = [sk_a.public_key(), sk_b.public_key()];
    let addresses = [
        address_with_sealing_key(a.target(), keys[0]),
        address_with_sealing_key(b.target(), keys[1]),
    ];
    let [a, b] = [a, b].map(Note::from);
    let rng = ChaCha20Rng::from_seed([23; 32]);
    let (batch, proof) =
        encrypt_and_prove_batch(&[(&a, &addresses[0]), (&b, &addresses[1])], rng).unwrap();
    let headers = [a.header(), b.header()];
    batch.verify(&headers, &proof).unwrap();
    let [ea, eb] = batch.encrypted_notes() else {
        panic!("expected two encrypted notes");
    };
    for (note, secret, encrypted_note) in [(&a, &sk_a, ea), (&b, &sk_b, eb)] {
        assert_eq!(&encrypted_note.decrypt(note.header(), secret).unwrap(), note.details());
    }
    assert!(matches!(
        ea.decrypt(a.header(), &sk_b),
        Err(NoteEncryptionError::Authentication)
    ));
    assert!(matches!(
        ea.decrypt(b.header(), &sk_a),
        Err(NoteEncryptionError::Authentication)
    ));
    assert!(matches!(ea.verify(a.header(), &proof), Err(NoteEncryptionError::Proof(_))));
    assert!(matches!(
        batch.verify(&headers[..1], &proof),
        Err(NoteEncryptionError::HeaderCountMismatch)
    ));
    assert!(matches!(
        batch.verify(&[a.header(), a.header()], &proof),
        Err(NoteEncryptionError::DuplicateNote)
    ));
    let other_note = Note::from(p2id_note(fungible_assets([2])));
    // Change one ciphertext limb while holding the header and rest of the envelope fixed.
    let mut elements = ea.envelope().to_elements();
    let first_ciphertext_limb = elements.len() - ea.envelope().ciphertext().len();
    elements[first_ciphertext_limb] =
        Felt::try_from(elements[first_ciphertext_limb].as_canonical_u64() ^ 1).unwrap();
    let changed_ciphertext =
        EncryptedNote::try_from(Envelope::from_elements(&elements).unwrap()).unwrap();
    assert!(matches!(
        changed_ciphertext.decrypt(a.header(), &sk_a),
        Err(NoteEncryptionError::Authentication)
    ));
    for (headers, encrypted_notes) in [
        ([b.header(), a.header()], [eb, ea]),
        ([a.header(), b.header()], [eb, ea]),
        ([other_note.header(), b.header()], [ea, eb]),
        ([a.header(), b.header()], [&changed_ciphertext, eb]),
    ] {
        let changed = EncryptedNoteBatch::new(encrypted_notes.map(Clone::clone).into()).unwrap();
        assert!(matches!(changed.verify(&headers, &proof), Err(NoteEncryptionError::Proof(_))));
    }
}

#[test]
fn prove_and_reject_wrong_program() {
    let note = Note::from(p2id_note(fungible_assets([1])));
    let secret = secret_key(7);
    let key = secret.public_key();
    let envelope =
        miden_crypto::ies::ecgfp5_eidos::seal_with_scalar(&key, &[Felt::ZERO; 18], &[], &secret)
            .unwrap();
    let encrypted = EncryptedNote::try_from(envelope).unwrap();

    // Give the other program the same kernel and public stacks to isolate its program root.
    let batch = EncryptedNoteBatch::new(vec![encrypted]).unwrap();
    let expected = batch.claim(&[note.header()]).unwrap();
    let other = TransactionKernel::assembler()
        .assemble_program("echo", "begin adv_loadw end")
        .unwrap()
        .try_into_program()
        .unwrap();
    let advice = expected.stack_outputs().get_word(0).unwrap().as_elements().to_vec();
    let WitnessOutput { claim, witness, .. } = Processor::new(&other)
        .with_stack_inputs(*expected.stack_inputs())
        .with_advice(AdviceInputs::default().with_stack(advice.into()))
        .record_witness()
        .run_sync(&mut DefaultHost::default())
        .unwrap();
    assert_eq!(claim.stack_outputs(), expected.stack_outputs());
    assert_eq!(claim.kernel(), expected.kernel());
    let proof = Prover::new().with_hash_fn(PROTOCOL_PROOF_HASH).prove_full(witness).unwrap();
    assert!(matches!(
        batch.verify(&[note.header()], &proof),
        Err(NoteEncryptionError::Proof(_))
    ));
}

#[test]
fn prove_maximum_batch() {
    let max_assets = NoteAssets::MAX_NUM_ASSETS as u8;
    let mut assets = fungible_assets(1..max_assets);
    assets.push(NonFungibleAsset::mock(b"collectible"));
    // The notes share the assets and differ in their serial numbers.
    let target = ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE.try_into().unwrap();
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let notes: [Note; MAX_NOTES_PER_BATCH] = std::array::from_fn(|_| {
        P2idNote::builder()
            .sender(ACCOUNT_ID_SENDER.try_into().unwrap())
            .target(target)
            .generate_serial_number(&mut rng)
            .note_type(NoteType::Private)
            .assets(assets.clone())
            .build()
            .unwrap()
            .into()
    });
    let secret = secret_key(7);
    let key = secret.public_key();
    let address = address_with_sealing_key(target, key);
    let entries = notes.each_ref().map(|note| (note, &address));
    let rng = ChaCha20Rng::from_seed([23; 32]);
    // The sender verifies the proof against the protocol's security floor before returning it.
    let (batch, _) = encrypt_and_prove_batch(&entries, rng).unwrap();
    let encrypted_notes = batch.encrypted_notes();
    assert_eq!(encrypted_notes.len(), notes.len());
    for (note, encrypted_note) in notes.iter().zip(encrypted_notes) {
        assert_eq!(&encrypted_note.decrypt(note.header(), &secret).unwrap(), note.details());
    }
    // Each note's key agreement uses its own ephemeral key.
    let ephemeral_keys: HashSet<_> =
        encrypted_notes.iter().map(|note| note.envelope().ephemeral_key()).collect();
    assert_eq!(ephemeral_keys.len(), notes.len());
}

#[test]
fn program_encrypts_a_full_batch() {
    // Mix short and long notes to exercise buffer reuse.
    let max_assets = NoteAssets::MAX_NUM_ASSETS as u8;
    let asset_counts: [u8; MAX_NOTES_PER_BATCH] =
        [1, max_assets, 2, max_assets - 1, 3, max_assets - 2, 4, max_assets - 3];
    let senders = [ACCOUNT_ID_SENDER, ACCOUNT_ID_PRIVATE_SENDER].map(|id| id.try_into().unwrap());
    let target = ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE.try_into().unwrap();
    let mut rng = ChaCha20Rng::from_seed([42; 32]);
    let notes: [Note; MAX_NOTES_PER_BATCH] = std::array::from_fn(|i| {
        P2idNote::builder()
            .sender(senders[i % senders.len()])
            .target(target)
            .generate_serial_number(&mut rng)
            .note_type(NoteType::Private)
            .assets(fungible_assets(1..=asset_counts[i]))
            .build()
            .unwrap()
            .into()
    });
    let secret = secret_key(7);
    let key = secret.public_key();
    // Each note uses its own ephemeral key.
    let advice = notes
        .iter()
        .zip(11..)
        .flat_map(|(note, scalar)| p2id_note_advice(note, key, &secret_key(scalar)))
        .collect();
    let output = execute_program(notes.len() as u32, advice).unwrap();

    let batch_commitment = output.stack.get_word(0).unwrap();
    assert_eq!(output.stack, StackOutputs::new(batch_commitment.as_elements()).unwrap());
    let entries = output.advice.get_mapped_values(&batch_commitment).unwrap();
    assert_eq!(
        Hasher::hash_elements_in_domain(entries, P2ID_ENCRYPTION_BATCH),
        batch_commitment
    );
    let (entries, remainder) = entries.as_chunks::<{ DoubleWord::NUM_ELEMENTS }>();
    assert!(remainder.is_empty());
    assert_eq!(entries.len(), notes.len());

    for (entry, note) in entries.iter().zip(&notes) {
        let (note_id, envelope_commitment) =
            DoubleWord::try_from(entry.as_slice()).unwrap().into_tuple();
        assert_eq!(note_id, note.id().as_word());
        let envelope = output.advice.get_mapped_values(&envelope_commitment).unwrap();
        let envelope = Envelope::from_elements(envelope).unwrap();
        assert_eq!(envelope.to_commitment(), envelope_commitment);
        let encrypted_note = EncryptedNote::try_from(envelope).unwrap();
        assert_eq!(&encrypted_note.decrypt(note.header(), &secret).unwrap(), note.details());
    }
}

#[test]
fn rust_and_program_enforce_their_batch_limits() {
    let note_ids = |count| {
        (0..count).map(|i| NoteId::from_raw(Word::new([i as u32, 0, 0, 0].map(Felt::from_u32))))
    };
    let secret = secret_key(7);
    let envelope = miden_crypto::ies::ecgfp5_eidos::seal_with_scalar(
        &secret.public_key(),
        &[Felt::ZERO; 18],
        &[],
        &secret,
    )
    .unwrap();
    let encrypted = EncryptedNote::try_from(envelope).unwrap();
    for count in [0, MAX_NOTES_PER_BATCH + 1] {
        assert!(matches!(
            public_inputs(note_ids(count)),
            Err(NoteEncryptionError::InvalidBatchSize)
        ));
        assert!(matches!(
            EncryptedNoteBatch::new(vec![encrypted.clone(); count]),
            Err(NoteEncryptionError::InvalidBatchSize)
        ));
    }
    // Supply no advice to check that the program rejects invalid counts before reading it.
    for (count, error) in [
        (Felt::ZERO, "empty encryption batch"),
        (
            Felt::from_u32(MAX_NOTES_PER_BATCH as u32 + 1),
            "too many notes in encryption batch",
        ),
        (Felt::try_from(1u64 << 32).unwrap(), "number of notes must fit in a u32"),
    ] {
        let inputs = StackInputs::new(&[count]).unwrap();
        let result = Processor::new(program())
            .with_stack_inputs(inputs)
            .execute()
            .run_sync(&mut DefaultHost::default());
        assert_rejected(result, error);
    }
}
