use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use miden_processor::ProcessorState;
use miden_processor::advice::{AdviceMutation, AdviceProvider};
use miden_processor::trace::RowIndex;
use miden_protocol::account::auth::{PublicKeyCommitment, Signature, SignatureKey};
use miden_protocol::account::delta::AssetDeltaOperation;
use miden_protocol::account::{
    AccountCodeUpgrade,
    AccountId,
    AccountStorageUpgrade,
    AssetDelta,
    StorageMap,
    StorageMapKey,
    StorageMapPatch,
    StorageMapPatchEntries,
    StorageSlotId,
    StorageSlotName,
    StorageSlotPatch,
    StorageSlotType,
    StorageValuePatch,
};
use miden_protocol::asset::{Asset, AssetId, AssetVault};
use miden_protocol::block::account_tree::AccountIdKey;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::note::{
    NoteAttachment,
    NoteAttachmentContent,
    NoteAttachmentScheme,
    NoteId,
    NoteRecipient,
    NoteScript,
    NoteScriptRoot,
    NoteTag,
    NoteType,
    PartialNoteMetadata,
};
use miden_protocol::transaction::memory::{NOTE_MEM_SIZE, OUTPUT_NOTE_SECTION_OFFSET};
use miden_protocol::transaction::{
    LogTopic,
    TransactionEventId,
    TransactionLog,
    TransactionLogs,
    TransactionSummary,
};
use miden_protocol::utils::FeltSliceExt;
use miden_protocol::vm::EventId;
use miden_protocol::{Felt, Word};
use miden_standards::note::StandardNote;

use crate::host::{TransactionBaseHost, TransactionKernelProcess};
use crate::{LinkMap, TransactionKernelError};

// TRANSACTION PROGRESS EVENT
// ================================================================================================
#[derive(Debug)]
pub(crate) enum TransactionProgressEvent {
    PrologueStart(RowIndex),
    PrologueEnd(RowIndex),

    NotesProcessingStart(RowIndex),
    NotesProcessingEnd(RowIndex),

    NoteExecutionStart { note_id: NoteId, clk: RowIndex },
    NoteExecutionEnd(RowIndex),

    TxScriptProcessingStart(RowIndex),
    TxScriptProcessingEnd(RowIndex),

    EpilogueStart(RowIndex),
    EpilogueEnd(RowIndex),

    EpilogueAuthProcStart(RowIndex),
    EpilogueAuthProcEnd(RowIndex),
}

// TRANSACTION EVENT
// ================================================================================================

/// The data necessary to handle a [`TransactionEventId`].
#[derive(Debug)]
pub(crate) enum TransactionEvent {
    TxLogAdded(TransactionLog),
    /// The data necessary to request a foreign account's data from the data store.
    AccountBeforeForeignLoad {
        /// The foreign account's ID.
        foreign_account_id: AccountId,
    },

    AccountVaultAfterAssetUpdate {
        patch: AssetPatch,
    },

    AccountBeforeAssetDeltaComputation,

    AccountOnAssetDeltaComputation {
        delta: AssetDelta,
    },

    AccountPushPatchCommitmentBodyBlockCount,

    AccountPushDeltaCommitmentBodyBlockCount,

    AccountStorageAfterSetItem {
        slot_name: StorageSlotName,
        new_value: Word,
    },

    AccountStorageAfterSetMapItem {
        slot_name: StorageSlotName,
        key: StorageMapKey,
        old_value: Word,
        new_value: Word,
    },

    /// The data necessary to request a storage map witness from the data store.
    AccountStorageBeforeMapItemAccess {
        /// The account ID for whose storage a witness is requested.
        active_account_id: AccountId,
        /// The root of the storage map for which a witness is requested.
        map_root: Word,
        /// The raw map key for which a witness is requested.
        map_key: StorageMapKey,
    },

    /// The data necessary to request an asset witness from the data store.
    AccountVaultBeforeAssetAccess {
        /// The account ID for whose vault a witness is requested.
        account_id: AccountId,
        /// The vault root identifying the asset vault from which a witness is requested.
        vault_root: Word,
        /// The asset for which a witness is requested.
        asset_id: AssetId,
    },

    AccountAfterIncrementNonce,

    AccountPushProcedureIndex {
        /// The code commitment of the active account.
        code_commitment: Word,
        /// The procedure root whose index is requested.
        procedure_root: Word,
    },

    AccountBeforeCodeUpgrade {
        /// The commitment to the new code.
        new_code_commitment: Word,
        /// The code upgrade read from the advice map.
        code_upgrade: AccountCodeUpgrade,
    },

    AccountAfterStorageUpgrade {
        /// The names and `Create` patches of the slots that the storage upgrade created, read from
        /// the advice map.
        created_slots: Vec<(StorageSlotName, StorageSlotPatch)>,
    },

    NoteBeforeCreated {
        /// The note index extracted from the stack.
        note_idx: usize,
        /// The note metadata extracted from the stack.
        metadata: PartialNoteMetadata,
        /// The recipient data extracted from the advice inputs and the expected output notes.
        recipient_data: RecipientData,
    },

    NoteBeforeAddAsset {
        /// The note index to which the asset is added.
        note_idx: usize,
        /// The asset that is added to the output note.
        asset: Asset,
    },

    NoteBeforeAddAttachment {
        /// The note index to which the attachment is appended.
        note_idx: usize,
        /// The attachment that is appended to the output note.
        attachment: NoteAttachment,
    },

    /// The kernel requests the procedure roots of the code patch.
    CodePatchBeforeLoaded,

    /// The kernel requests the code witness of a top-level procedure root that the code patch
    /// does not create.
    CodePatchBeforeWitnessVerified {
        /// The top-level procedure root.
        procedure_root: ProcedureRoot,
    },

    /// A lookup that resolves an input note ID to its index through the advice provider.
    InputNoteIndexLookup {
        note_id: NoteId,
    },

    /// The data necessary to handle an auth request.
    AuthRequest {
        pub_key_commitment: PublicKeyCommitment,
        tx_summary_or_signature: TxSummaryOrSignature,
    },

    Unauthorized {
        tx_summary: TransactionSummary,
    },

    IesEcgfp5EidosSeal(IesSealRequest),

    LinkMapSet {
        advice_mutation: Vec<AdviceMutation>,
    },
    LinkMapGet {
        advice_mutation: Vec<AdviceMutation>,
    },

    Progress(TransactionProgressEvent),
}

impl TransactionEvent {
    /// Extracts the [`TransactionEventId`] from the stack as well as the data necessary to handle
    /// it.
    ///
    /// Returns `Some` if the extracted [`TransactionEventId`] resulted in an event that needs to be
    /// handled, `None` otherwise.
    pub fn extract<'store, STORE>(
        base_host: &TransactionBaseHost<'store, STORE>,
        process: &ProcessorState,
    ) -> Result<Option<TransactionEvent>, TransactionKernelError> {
        let event_id = EventId::from_felt(process.get_stack_item(0));
        let tx_event_id = TransactionEventId::try_from(event_id).map_err(|err| {
            TransactionKernelError::other_with_source(
                "failed to convert event ID into transaction event ID",
                err,
            )
        })?;

        // Privileged events must originate from the kernel.
        if tx_event_id.is_privileged() && !process.ctx().is_root() {
            return Err(
                TransactionKernelError::PrivilegedEventFromOutsideTransactionKernelContext(
                    tx_event_id,
                ),
            );
        }

        let tx_event = match tx_event_id {
            TransactionEventId::TxLogAdded => {
                Some(TransactionEvent::TxLogAdded(extract_transaction_log(process)?))
            },
            TransactionEventId::AccountBeforeForeignLoad => {
                // Expected stack state: [event, account_id_suffix, account_id_prefix]
                let account_id_suffix = process.get_stack_item(1);
                let account_id_prefix = process.get_stack_item(2);
                let account_id = AccountId::try_from_elements(account_id_suffix, account_id_prefix)
                    .map_err(|err| {
                        TransactionKernelError::other_with_source(
                            "failed to convert account ID word into account ID",
                            err,
                        )
                    })?;

                // The advice provider already has the account if the transaction inputs contain
                // it or if it was loaded before, so it is only requested from the host if it's
                // missing.
                let account_id_key = AccountIdKey::from(account_id).as_word();
                if process.advice_provider().get_mapped_values(&account_id_key).is_some() {
                    None
                } else {
                    Some(TransactionEvent::AccountBeforeForeignLoad {
                        foreign_account_id: account_id,
                    })
                }
            },
            TransactionEventId::AccountVaultBeforeAddAsset
            | TransactionEventId::AccountVaultBeforeRemoveAsset
            | TransactionEventId::AccountVaultBeforeMintAsset
            | TransactionEventId::AccountVaultBeforeBurnAsset => {
                // Expected stack state:
                // [event, ASSET_ID, ASSET_VALUE, {input,account}_vault_root_ptr]
                let asset_id = process.get_stack_word(1);
                let vault_root_ptr = process.get_stack_item(9);

                let asset_id = AssetId::try_from(asset_id).map_err(|source| {
                    TransactionKernelError::MalformedAssetInEventHandler {
                        handler: "AccountVaultBefore{Add,Remove,Mint,Burn}Asset",
                        source,
                    }
                })?;
                let current_vault_root = process.get_vault_root(vault_root_ptr)?;
                let account_id = process.get_active_account_id()?;

                on_account_vault_asset_accessed(
                    base_host,
                    process,
                    account_id,
                    asset_id,
                    current_vault_root,
                )?
            },
            TransactionEventId::AccountVaultAfterRemoveAsset
            | TransactionEventId::AccountVaultAfterAddAsset => {
                // Expected stack state:
                // [event, ASSET_ID, INITIAL_ASSET_VALUE, FINAL_ASSET_VALUE]
                let asset_id = process.get_stack_word(1);
                let initial_vault_value = process.get_stack_word(5);
                let final_vault_value = process.get_stack_word(9);

                let asset_id = AssetId::try_from(asset_id).map_err(|source| {
                    TransactionKernelError::MalformedAssetInEventHandler {
                        handler: "AccountVaultAfterRemoveAsset",
                        source,
                    }
                })?;

                let patch = AssetPatch {
                    asset_id,
                    initial_vault_value,
                    final_vault_value,
                };
                Some(TransactionEvent::AccountVaultAfterAssetUpdate { patch })
            },
            TransactionEventId::AccountBeforeAssetDeltaComputation => {
                Some(TransactionEvent::AccountBeforeAssetDeltaComputation)
            },
            TransactionEventId::AccountOnAssetDeltaComputation => Some({
                // Expected stack state:
                // [event, delta_op, ASSET_ID, DELTA_ASSET_VALUE]
                let delta_op = process.get_stack_item(1);
                let asset_id = process.get_stack_word(2);
                let delta_asset_value = process.get_stack_word(6);

                let asset_id = AssetId::try_from(asset_id).map_err(|source| {
                    TransactionKernelError::MalformedAssetInEventHandler {
                        handler: "AccountOnAssetDeltaComputation",
                        source,
                    }
                })?;
                let asset = Asset::new(asset_id, delta_asset_value).map_err(|source| {
                    TransactionKernelError::MalformedAssetInEventHandler {
                        handler: "AccountOnAssetDeltaComputation",
                        source,
                    }
                })?;
                let delta_op = AssetDeltaOperation::try_from(
                    u8::try_from(delta_op.as_canonical_u64()).map_err(|_| {
                        TransactionKernelError::other("failed to convert asset delta op to u8")
                    })?,
                )
                .map_err(|source| {
                    TransactionKernelError::other_with_source(
                        "failed to decode asset delta op",
                        source,
                    )
                })?;

                TransactionEvent::AccountOnAssetDeltaComputation {
                    delta: AssetDelta::new(delta_op, asset),
                }
            }),
            TransactionEventId::AccountPushPatchCommitmentBodyBlockCount => {
                Some(TransactionEvent::AccountPushPatchCommitmentBodyBlockCount)
            },
            TransactionEventId::AccountPushDeltaCommitmentBodyBlockCount => {
                Some(TransactionEvent::AccountPushDeltaCommitmentBodyBlockCount)
            },
            TransactionEventId::AccountVaultBeforeGetAsset => {
                // Expected stack state:
                // [event, ASSET_ID, vault_root_ptr]
                let asset_id = process.get_stack_word(1);
                let vault_root_ptr = process.get_stack_item(5);

                let asset_id = AssetId::try_from(asset_id).map_err(|source| {
                    TransactionKernelError::MalformedAssetInEventHandler {
                        handler: "AccountVaultBeforeGetAsset",
                        source,
                    }
                })?;
                let vault_root = process.get_vault_root(vault_root_ptr)?;
                let account_id = process.get_vault_account_id(vault_root_ptr)?;

                on_account_vault_asset_accessed(
                    base_host, process, account_id, asset_id, vault_root,
                )?
            },

            TransactionEventId::AccountStorageBeforeSetItem => None,

            TransactionEventId::AccountStorageAfterSetItem => {
                // Expected stack state: [event, slot_ptr, VALUE]
                let slot_ptr = process.get_stack_item(1);
                let new_value = process.get_stack_word(2);

                let (slot_id, slot_type, _old_value) = process.get_storage_slot(slot_ptr)?;

                let slot_header = base_host.initial_account_storage_slot(slot_id)?;
                let slot_name = slot_header.name().clone();

                if !slot_type.is_value() {
                    return Err(TransactionKernelError::other(format!(
                        "expected slot to be of type value, found {slot_type}"
                    )));
                }

                Some(TransactionEvent::AccountStorageAfterSetItem { slot_name, new_value })
            },

            TransactionEventId::AccountStorageBeforeGetMapItem => {
                // Expected stack state: [event, slot_ptr, KEY]
                let slot_ptr = process.get_stack_item(1);
                let map_key = process.get_stack_word(2);
                let map_key = StorageMapKey::from_raw(map_key);

                on_account_storage_map_item_accessed(base_host, process, slot_ptr, map_key)?
            },

            TransactionEventId::AccountStorageBeforeSetMapItem => {
                // Expected stack state: [event, slot_ptr, KEY]
                let slot_ptr = process.get_stack_item(1);
                let map_key = process.get_stack_word(2);
                let map_key = StorageMapKey::from_raw(map_key);

                on_account_storage_map_item_accessed(base_host, process, slot_ptr, map_key)?
            },

            TransactionEventId::AccountStorageAfterSetMapItem => {
                // Expected stack state: [event, slot_ptr, KEY, OLD_VALUE, NEW_VALUE]
                let slot_ptr = process.get_stack_item(1);
                let key = process.get_stack_word(2);
                let old_value = process.get_stack_word(6);
                let new_value = process.get_stack_word(10);

                let key = StorageMapKey::from_raw(key);
                // Resolve slot ID to slot name.
                let (slot_id, ..) = process.get_storage_slot(slot_ptr)?;
                let slot_header = base_host.initial_account_storage_slot(slot_id)?;
                let slot_name = slot_header.name().clone();

                Some(TransactionEvent::AccountStorageAfterSetMapItem {
                    slot_name,
                    key,
                    old_value,
                    new_value,
                })
            },

            TransactionEventId::AccountBeforeIncrementNonce => None,

            TransactionEventId::AccountAfterIncrementNonce => {
                Some(TransactionEvent::AccountAfterIncrementNonce)
            },

            TransactionEventId::AccountPushProcedureIndex => {
                // Expected stack state: [event, PROC_ROOT]
                let procedure_root = process.get_stack_word(1);
                let code_commitment = process.get_active_account_code_commitment()?;

                Some(TransactionEvent::AccountPushProcedureIndex {
                    code_commitment,
                    procedure_root,
                })
            },

            TransactionEventId::AccountBeforeCodeUpgrade => {
                // Expected stack state: [event, NEW_CODE_COMMITMENT, STORAGE_UPGRADE_COMMITMENT]
                let new_code_commitment = process.get_stack_word(1);

                let upgrade_key = AccountCodeUpgrade::advice_map_key(new_code_commitment);
                let upgrade_data =
                    process.advice_provider().get_mapped_values(&upgrade_key).ok_or(
                        TransactionKernelError::AccountCodeUpgradeMissing(new_code_commitment),
                    )?;
                let code_upgrade =
                    AccountCodeUpgrade::try_from_elements(upgrade_data).map_err(|source| {
                        TransactionKernelError::AccountCodeUpgradeInvalid {
                            new_code_commitment,
                            source,
                        }
                    })?;

                Some(TransactionEvent::AccountBeforeCodeUpgrade {
                    new_code_commitment,
                    code_upgrade,
                })
            },

            TransactionEventId::AccountAfterStorageUpgrade => {
                // Expected stack state: [event, STORAGE_UPGRADE_COMMITMENT]
                let storage_upgrade_commitment = process.get_stack_word(1);

                let created_slots =
                    extract_created_storage_slots(process, storage_upgrade_commitment)?;

                Some(TransactionEvent::AccountAfterStorageUpgrade { created_slots })
            },

            TransactionEventId::NoteBeforeCreated => {
                // Expected stack state:  [event, tag, note_type, RECIPIENT]
                let tag = process.get_stack_item(1);
                let note_type = process.get_stack_item(2);
                let recipient_digest = process.get_stack_word(3);

                let sender = base_host.native_account_id();
                let metadata = build_note_metadata(sender, note_type, tag)?;

                let note_idx = process.get_num_output_notes() as usize;

                // try to read the full recipient from the advice provider
                let recipient_data = if process.has_advice_map_entry(recipient_digest) {
                    let (note_storage, script_root, serial_num) =
                        process.read_note_recipient_info_from_adv_map(recipient_digest)?;

                    let script_root = NoteScriptRoot::from_raw(script_root);

                    // The script of a public note is a reference to its root, because the code
                    // patch publishes its code. The code of a private note is not guaranteed to be
                    // in the code registry, so it gets the full script if one is available.
                    let note_script = if metadata.is_public() {
                        Some(NoteScript::from_root(script_root))
                    } else {
                        base_host.expected_output_note_script(script_root).cloned().or_else(|| {
                            StandardNote::from_script_root(script_root)
                                .map(|standard_note| standard_note.script())
                        })
                    };

                    match note_script {
                        Some(note_script) => {
                            let recipient =
                                NoteRecipient::new(serial_num, note_script, note_storage);

                            if recipient.digest() != recipient_digest {
                                return Err(TransactionKernelError::other(format!(
                                    "recipient digest is {recipient_digest}, but recipient constructed from raw inputs has digest {}",
                                    recipient.digest()
                                )));
                            }

                            RecipientData::Recipient(recipient)
                        },
                        None => RecipientData::Digest(recipient_digest),
                    }
                } else {
                    RecipientData::Digest(recipient_digest)
                };

                Some(TransactionEvent::NoteBeforeCreated { note_idx, metadata, recipient_data })
            },

            TransactionEventId::NoteAfterCreated => None,

            TransactionEventId::NoteBeforeAddAsset => {
                // Expected stack state: [event, ASSET_ID, ASSET_VALUE, note_idx]
                let asset_id = process.get_stack_word(1);
                let asset_value = process.get_stack_word(5);
                let note_idx = process.get_stack_item(9);

                let asset =
                    Asset::from_id_and_value_words(asset_id, asset_value).map_err(|source| {
                        TransactionKernelError::MalformedAssetInEventHandler {
                            handler: "NoteBeforeAddAsset",
                            source,
                        }
                    })?;
                let note_idx = note_idx.as_canonical_u64() as usize;

                Some(TransactionEvent::NoteBeforeAddAsset { note_idx, asset })
            },

            TransactionEventId::NoteAfterAddAsset => None,

            TransactionEventId::NoteBeforeAddAttachment => {
                // Expected stack state: [
                //     event, num_attachments, note_ptr, attachment_scheme, ATTACHMENT_COMMITMENT
                // ]

                let note_ptr = process.get_stack_item(2);
                let attachment_scheme = process.get_stack_item(3);
                let attachment_commitment = process.get_stack_word(4);

                let (note_idx, attachment) = extract_note_attachment(
                    attachment_scheme,
                    attachment_commitment,
                    note_ptr,
                    process.advice_provider(),
                )?;

                Some(TransactionEvent::NoteBeforeAddAttachment { note_idx, attachment })
            },

            TransactionEventId::CodePatchBeforeLoaded => {
                Some(TransactionEvent::CodePatchBeforeLoaded)
            },

            TransactionEventId::CodePatchBeforeWitnessVerified => {
                // Expected stack state: [event, PROC_ROOT]
                let procedure_root = ProcedureRoot::from_raw(process.get_stack_word(1));
                Some(TransactionEvent::CodePatchBeforeWitnessVerified { procedure_root })
            },

            TransactionEventId::InputNoteIndexLookup => {
                // Expected stack state: [event, NOTE_ID]
                let note_id = NoteId::from_raw(process.get_stack_word(1));
                Some(TransactionEvent::InputNoteIndexLookup { note_id })
            },

            // TODO(block_witness_lazy_loading): provide the authentication witness of the requested
            // block so that a block which the transaction inputs do not already authenticate can be
            // read.
            TransactionEventId::TxBeforeBlockWitnessLoad => None,

            TransactionEventId::AuthRequest => {
                // Expected stack state: [event, MESSAGE, PUB_KEY]
                let message = process.get_stack_word(1);
                let pub_key_commitment = PublicKeyCommitment::from(process.get_stack_word(5));
                let signature_key =
                    SignatureKey::new(pub_key_commitment, message).to_advice_map_key();

                let tx_summary_or_signature =
                    match process.advice_provider().get_mapped_values(&signature_key) {
                        Some(encoded_signature) => TxSummaryOrSignature::from_encoded_signature(
                            signature_key,
                            encoded_signature,
                        )?,
                        None => TxSummaryOrSignature::TxSummary(extract_tx_summary(
                            base_host, process, message,
                        )?),
                    };

                Some(TransactionEvent::AuthRequest {
                    pub_key_commitment,
                    tx_summary_or_signature,
                })
            },

            TransactionEventId::Unauthorized => {
                // Expected stack state: [event, MESSAGE]
                let message = process.get_stack_word(1);
                let tx_summary = extract_tx_summary(base_host, process, message)?;

                Some(TransactionEvent::Unauthorized { tx_summary })
            },

            TransactionEventId::IesEcgfp5EidosSeal => {
                // Expected stack state: [event, PLAINTEXT_DIGEST, CONTEXT_DIGEST, public_key(5)]
                Some(TransactionEvent::IesEcgfp5EidosSeal(IesSealRequest {
                    public_key: core::array::from_fn(|idx| process.get_stack_item(9 + idx)),
                    plaintext_digest: process.get_stack_word(1),
                    context_digest: process.get_stack_word(5),
                }))
            },

            TransactionEventId::LinkMapSet => Some(TransactionEvent::LinkMapSet {
                advice_mutation: LinkMap::handle_set_event(process),
            }),
            TransactionEventId::LinkMapGet => Some(TransactionEvent::LinkMapGet {
                advice_mutation: LinkMap::handle_get_event(process),
            }),

            TransactionEventId::PrologueStart => Some(TransactionEvent::Progress(
                TransactionProgressEvent::PrologueStart(process.clock()),
            )),
            TransactionEventId::PrologueEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::PrologueEnd(process.clock()),
            )),

            TransactionEventId::NotesProcessingStart => Some(TransactionEvent::Progress(
                TransactionProgressEvent::NotesProcessingStart(process.clock()),
            )),
            TransactionEventId::NotesProcessingEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::NotesProcessingEnd(process.clock()),
            )),

            TransactionEventId::NoteExecutionStart => {
                let note_id = process.get_active_note_id()?.ok_or_else(|| TransactionKernelError::other(
                    "note execution interval measurement is incorrect: check the placement of the start and the end of the interval",
                ))?;

                Some(TransactionEvent::Progress(TransactionProgressEvent::NoteExecutionStart {
                    note_id,
                    clk: process.clock(),
                }))
            },
            TransactionEventId::NoteExecutionEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::NoteExecutionEnd(process.clock()),
            )),

            TransactionEventId::TxScriptProcessingStart => Some(TransactionEvent::Progress(
                TransactionProgressEvent::TxScriptProcessingStart(process.clock()),
            )),
            TransactionEventId::TxScriptProcessingEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::TxScriptProcessingEnd(process.clock()),
            )),

            TransactionEventId::EpilogueStart => Some(TransactionEvent::Progress(
                TransactionProgressEvent::EpilogueStart(process.clock()),
            )),
            TransactionEventId::EpilogueEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::EpilogueEnd(process.clock()),
            )),

            TransactionEventId::EpilogueAuthProcStart => Some(TransactionEvent::Progress(
                TransactionProgressEvent::EpilogueAuthProcStart(process.clock()),
            )),
            TransactionEventId::EpilogueAuthProcEnd => Some(TransactionEvent::Progress(
                TransactionProgressEvent::EpilogueAuthProcEnd(process.clock()),
            )),
        };

        Ok(tx_event)
    }
}

// TX SUMMARY OR SIGNATURE
// ================================================================================================

#[expect(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum TxSummaryOrSignature {
    TxSummary(TransactionSummary),
    Signature(Vec<Felt>),
}

impl TxSummaryOrSignature {
    /// Copies the encoded signature found in the advice map under the given key.
    ///
    /// The length is validated before the copy is made. Because any transaction can insert
    /// arbitrary entries into the advice map, an entry under a signature key is untrusted input
    /// and must not be able to make the host allocate an unbounded amount of memory.
    ///
    /// # Errors
    ///
    /// Returns an error if the encoded signature is empty or longer than any
    /// [`Signature`] variant can produce.
    fn from_encoded_signature(
        signature_key: Word,
        encoded_signature: &[Felt],
    ) -> Result<Self, TransactionKernelError> {
        if encoded_signature.is_empty()
            || encoded_signature.len() > Signature::MAX_NUM_ENCODED_SIGNATURE_FELTS
        {
            return Err(TransactionKernelError::InvalidEncodedSignatureLength {
                signature_key,
                actual: encoded_signature.len(),
            });
        }

        Ok(TxSummaryOrSignature::Signature(encoded_signature.to_vec()))
    }
}

// ASSET PATCH
// ================================================================================================

#[derive(Debug)]
pub(crate) struct AssetPatch {
    pub asset_id: AssetId,
    /// The absolute value of `asset_id` in the vault before the operation.
    pub initial_vault_value: Word,
    /// The absolute value of `asset_id` in the vault after the operation.
    pub final_vault_value: Word,
}

// RECIPIENT DATA
// ================================================================================================

/// The partial data to construct a note recipient.
#[derive(Debug)]
pub(crate) enum RecipientData {
    /// Only the recipient digest is available.
    Digest(Word),
    /// The full [`NoteRecipient`] is available.
    Recipient(NoteRecipient),
}

// IES SEAL REQUEST
// ================================================================================================

/// An IES `seal` request of `miden::protocol::ies::ecgfp5_eidos::seal`.
pub(crate) struct IesSealRequest {
    /// The encoding of the recipient public key.
    pub(super) public_key: [Felt; 5],
    /// The digest of the plaintext.
    pub(super) plaintext_digest: Word,
    /// The digest of the IES context.
    pub(super) context_digest: Word,
}

/// Leaves out the digests, which let anyone who sees them check guesses of a plaintext.
impl fmt::Debug for IesSealRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IesSealRequest").finish_non_exhaustive()
    }
}

/// Extracts a transaction log after the kernel has authenticated its emitter and content.
fn extract_transaction_log(
    process: &ProcessorState,
) -> Result<TransactionLog, TransactionKernelError> {
    // Expected stack: [event, emitter_suffix, emitter_prefix, topic_suffix, topic_prefix,
    // CONTENT_COMMITMENT].
    let emitter =
        AccountId::try_from_elements(process.get_stack_item(1), process.get_stack_item(2))
            .map_err(|err| {
                TransactionKernelError::other_with_source("invalid transaction log emitter", err)
            })?;
    let topic = LogTopic::new(process.get_stack_item(3), process.get_stack_item(4));
    let content_commitment = process.get_stack_word(5);
    let elements = process
        .advice_provider()
        .get_mapped_values(&content_commitment)
        .ok_or_else(|| TransactionKernelError::other("missing transaction log content"))?;
    // The kernel checks word alignment before emitting this event. Hash padding does not change
    // the advice map value; retain this check when decoding the host-side record as well.
    let content = elements
        .to_words()
        .filter(|words| words.len() <= TransactionLog::MAX_NUM_WORDS)
        .ok_or_else(|| TransactionKernelError::other("invalid transaction log content length"))?;
    TransactionLog::new(emitter, topic, content)
        .map_err(|err| TransactionKernelError::other_with_source("invalid transaction log", err))
}

/// Extracts the names and `Create` patches of the slots that a storage upgrade created from the
/// advice map.
///
/// The kernel has already validated the storage upgrade under the storage upgrade commitment and
/// the entries of each created map under its root.
fn extract_created_storage_slots(
    process: &ProcessorState,
    storage_upgrade_commitment: Word,
) -> Result<Vec<(StorageSlotName, StorageSlotPatch)>, TransactionKernelError> {
    // See account::upgrade_storage for the layout. The kernel does not yet accept removed slots, so
    // only the created slots are read.
    let created_slots_commitment =
        *extract_advice_map_words(process, storage_upgrade_commitment, "storage upgrade")?
            .first()
            .ok_or_else(|| TransactionKernelError::other("storage upgrade advice is empty"))?;

    extract_advice_map_words(process, created_slots_commitment, "created storage slots")?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[slot_header, value]| {
            let [_reserved, slot_type, slot_id_suffix, slot_id_prefix] =
                slot_header.into_elements();
            let slot_name = extract_created_slot_name(
                process,
                StorageSlotId::new(slot_id_suffix, slot_id_prefix),
            )?;
            let slot_type = StorageSlotType::try_from(slot_type).map_err(|err| {
                TransactionKernelError::other_with_source("invalid created storage slot type", err)
            })?;

            let slot_patch = match slot_type {
                StorageSlotType::Value => {
                    StorageSlotPatch::Value(StorageValuePatch::Create { value })
                },
                StorageSlotType::Map => {
                    // Each entry is [VALUE, KEY].
                    let entries: StorageMapPatchEntries =
                        extract_advice_map_words(process, value, "storage map")?
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&[value, key]| (StorageMapKey::new(key), value))
                            .collect();
                    StorageSlotPatch::Map(StorageMapPatch::Create { entries })
                },
            };

            Ok((slot_name, slot_patch))
        })
        .collect()
}

/// Extracts the name of the slot with `slot_id` that a storage upgrade created from the advice map.
///
/// The advice map entry is not authenticated, so the name is accepted only if it derives
/// `slot_id`.
fn extract_created_slot_name(
    process: &ProcessorState,
    slot_id: StorageSlotId,
) -> Result<StorageSlotName, TransactionKernelError> {
    let elements = process
        .advice_provider()
        .get_mapped_values(&AccountStorageUpgrade::slot_name_advice_map_key(slot_id))
        .ok_or(TransactionKernelError::AccountStorageUpgradeSlotNameMissing(slot_id))?;
    let slot_name = AccountStorageUpgrade::slot_name_from_elements(elements).map_err(|source| {
        TransactionKernelError::AccountStorageUpgradeSlotNameInvalid { slot_id, source }
    })?;

    if slot_name.id() != slot_id {
        return Err(TransactionKernelError::AccountStorageUpgradeSlotNameMismatch {
            expected: slot_id,
            actual: slot_name.id(),
        });
    }

    Ok(slot_name)
}

/// Extracts the words stored in the advice map under the provided key.
fn extract_advice_map_words(
    process: &ProcessorState,
    key: Word,
    description: &str,
) -> Result<Vec<Word>, TransactionKernelError> {
    process
        .advice_provider()
        .get_mapped_values(&key)
        .and_then(|elements| elements.to_words())
        .ok_or_else(|| {
            TransactionKernelError::other(format!(
                "missing or invalid {description} advice for key {key}"
            ))
        })
}

/// Checks if the necessary witness for accessing the asset identified by the asset ID is already
/// in the merkle store, and:
/// - If so, returns `None`.
/// - If not, returns `Some` with all necessary data for requesting it.
fn on_account_vault_asset_accessed<'store, STORE>(
    base_host: &TransactionBaseHost<'store, STORE>,
    process: &ProcessorState,
    account_id: AccountId,
    asset_id: AssetId,
    vault_root: Word,
) -> Result<Option<TransactionEvent>, TransactionKernelError> {
    let leaf_index = Felt::try_from(asset_id.hash().to_leaf_index().position())
        .expect("expected key index to be a felt");

    // For the native account we need to explicitly request the initial vault root, while for
    // foreign accounts the current vault root is always the initial one.
    let vault_root = if account_id == base_host.native_account_id() {
        base_host.initial_account_header().vault_root()
    } else {
        vault_root
    };

    // Note that we check whether a merkle path for the current vault root is present, not
    // necessarily for the root we are going to request. This is because the end goal is to
    // enable access to an asset against the current vault root, and so if this
    // condition is already satisfied, there is nothing to request.
    if process.has_merkle_path::<{ AssetVault::DEPTH }>(vault_root, leaf_index)? {
        // If the witness already exists, the event does not need to be handled.
        Ok(None)
    } else {
        Ok(Some(TransactionEvent::AccountVaultBeforeAssetAccess {
            account_id,
            vault_root,
            asset_id,
        }))
    }
}

/// Checks if the necessary witness for accessing the map item identified by the map key is already
/// in the merkle store, and:
/// - If so, returns `None`.
/// - If not, returns `Some` with all necessary data for requesting it.
fn on_account_storage_map_item_accessed<'store, STORE>(
    base_host: &TransactionBaseHost<'store, STORE>,
    process: &ProcessorState,
    slot_ptr: Felt,
    map_key: StorageMapKey,
) -> Result<Option<TransactionEvent>, TransactionKernelError> {
    let (slot_id, slot_type, current_map_root) = process.get_storage_slot(slot_ptr)?;

    if !slot_type.is_map() {
        return Err(TransactionKernelError::other(format!(
            "expected slot to be of type map, found {slot_type}"
        )));
    }

    let active_account_id = process.get_active_account_id()?;
    let leaf_index: Felt = map_key
        .hash()
        .to_leaf_index()
        .position()
        .try_into()
        .expect("expected key index to be a felt");

    // For the native account we need to explicitly request the initial map root,
    // while for foreign accounts the current map root is always the initial one.
    let map_root = if active_account_id == base_host.native_account_id() {
        // For native accounts, we have to request witnesses against the initial
        // root instead of the _current_ one, since the data
        // store only has witnesses for initial one.
        let slot_header = base_host.initial_account_storage_slot(slot_id)?;

        if slot_header.slot_type() != StorageSlotType::Map {
            return Err(TransactionKernelError::other(format!(
                "expected slot {slot_id} to be of type map"
            )));
        }
        slot_header.value()
    } else {
        current_map_root
    };

    if process.has_merkle_path::<{ StorageMap::DEPTH }>(current_map_root, leaf_index)? {
        // If the witness already exists, the event does not need to be handled.
        Ok(None)
    } else {
        Ok(Some(TransactionEvent::AccountStorageBeforeMapItemAccess {
            active_account_id,
            map_root,
            map_key,
        }))
    }
}

/// Extracts the transaction summary from the advice map using the provided `message` as the
/// key.
///
/// ```text
/// Expected advice map state: {
///     MESSAGE: [
///         [version, metadata, user_param0, user_param1],
///         [user_param2, user_param3, user_param4, user_param5],
///         ACCOUNT_DELTA_COMMITMENT, INPUT_NOTES_COMMITMENT,
///         OUTPUT_NOTES_COMMITMENT, CODE_PATCH_COMMITMENT,
///         BLOCK_COMMITMENT, LOGS_COMMITMENT
///     ]
/// }
/// ```
fn extract_tx_summary<'store, STORE>(
    base_host: &TransactionBaseHost<'store, STORE>,
    process: &ProcessorState,
    message: Word,
) -> Result<TransactionSummary, TransactionKernelError> {
    let Some(commitments) = process.advice_provider().get_mapped_values(&message) else {
        return Err(TransactionKernelError::TransactionSummaryConstructionFailed(
            "expected message to exist in advice provider".into(),
        ));
    };

    // This also validates the preimage length and the layout version, which is what makes the
    // commitment words below safe to slice out.
    let (metadata, user_params) = TransactionSummary::try_params_from_elements(commitments)
        .map_err(|source| {
            TransactionKernelError::TransactionSummaryConstructionFailed(Box::new(source))
        })?;

    let account_delta_commitment = extract_word(commitments, 8);
    let input_notes_commitment = extract_word(commitments, 12);
    let output_notes_commitment = extract_word(commitments, 16);
    let code_patch_commitment = extract_word(commitments, 20);
    let block_commitment = extract_word(commitments, 24);
    let logs_commitment = extract_word(commitments, 28);

    // Validate the metadata against the kernel state so that a summary preimage carrying
    // fabricated values is rejected rather than presented to the signer.
    let expected_expiration_delta = process.get_expiration_block_delta()?;
    if metadata.expiration_delta() != expected_expiration_delta {
        return Err(TransactionKernelError::TransactionSummaryExpirationDeltaMismatch {
            expected: expected_expiration_delta,
            actual: metadata.expiration_delta(),
        });
    }

    let logs = TransactionLogs::new(base_host.logs().to_vec())
        .expect("host validates transaction log limits before appending");
    if logs.commitment() != logs_commitment {
        return Err(TransactionKernelError::other("summary transaction logs commitment mismatch"));
    }

    // The block number itself is validated by `build_tx_summary`, which rejects a summary naming a
    // block the transaction does not authenticate and cross-checks the bound block commitment
    // against the one the host knows for that block.
    let tx_summary = base_host.build_tx_summary(
        account_delta_commitment,
        input_notes_commitment,
        output_notes_commitment,
        code_patch_commitment,
        metadata,
        block_commitment,
        user_params,
        logs,
    )?;

    if tx_summary.to_commitment() != message {
        return Err(TransactionKernelError::TransactionSummaryConstructionFailed(
            "transaction summary doesn't commit to the expected message".into(),
        ));
    }

    Ok(tx_summary)
}

// HELPER FUNCTIONS
// ================================================================================================

/// Builds the note metadata from sender, note type and tag if all inputs are valid.
fn build_note_metadata(
    sender: AccountId,
    note_type: Felt,
    tag: Felt,
) -> Result<PartialNoteMetadata, TransactionKernelError> {
    let note_type = u8::try_from(note_type.as_canonical_u64())
        .map_err(|_| TransactionKernelError::other("failed to decode note_type into u8"))
        .and_then(|note_type_byte| {
            NoteType::try_from(note_type_byte).map_err(|source| {
                TransactionKernelError::other_with_source(
                    "failed to decode note_type from u8",
                    source,
                )
            })
        })?;

    let tag = u32::try_from(tag.as_canonical_u64())
        .map_err(|_| TransactionKernelError::other("failed to decode note tag into u32"))
        .map(NoteTag::new)?;

    Ok(PartialNoteMetadata::new(sender, note_type).with_tag(tag))
}

fn extract_note_attachment(
    attachment_scheme: Felt,
    attachment_commitment: Word,
    note_ptr: Felt,
    advice_provider: &AdviceProvider,
) -> Result<(usize, NoteAttachment), TransactionKernelError> {
    let note_idx = note_ptr_to_idx(note_ptr)?;

    let attachment_scheme = u16::try_from(attachment_scheme.as_canonical_u64())
        .map_err(|_| TransactionKernelError::other("failed to convert attachment scheme to u16"))
        .and_then(|scheme| {
            NoteAttachmentScheme::try_from(scheme).map_err(|source| {
                TransactionKernelError::other_with_source(
                    "failed to convert u16 to attachment scheme",
                    source,
                )
            })
        })?;

    // Fetch the raw elements from the advice provider.
    let elements = advice_provider.get_mapped_values(&attachment_commitment).ok_or_else(|| {
        TransactionKernelError::other(
            "elements of a note attachment commitment must be present in the advice provider",
        )
    })?;

    if elements.is_empty() {
        return Err(TransactionKernelError::other(
            "num elements in attachment advice map value must not be empty",
        ));
    }

    let words = elements.to_words().ok_or_else(|| {
        TransactionKernelError::other(
            "num elements in attachment advice map value must be multiple of word size",
        )
    })?;

    let content = NoteAttachmentContent::new(words).map_err(|source| {
        TransactionKernelError::other_with_source(
            "failed to construct note attachment content",
            source,
        )
    })?;
    let attachment = NoteAttachment::new(attachment_scheme, content);

    let actual_commitment = attachment.to_commitment();

    // Check the actual commitment of the advice data matches the declared commitment.
    if actual_commitment != attachment_commitment {
        return Err(TransactionKernelError::NoteAttachmentCommitmentMismatch {
            actual: actual_commitment,
            provided: attachment_commitment,
        });
    }

    Ok((note_idx as usize, attachment))
}

/// Extracts a word from a slice of field elements.
#[inline(always)]
fn extract_word(commitments: &[Felt], start: usize) -> Word {
    Word::from([
        commitments[start],
        commitments[start + 1],
        commitments[start + 2],
        commitments[start + 3],
    ])
}

/// Converts the provided note ptr into the corresponding note index.
fn note_ptr_to_idx(note_ptr: Felt) -> Result<u32, TransactionKernelError> {
    u32::try_from(note_ptr.as_canonical_u64())
        .map_err(|_| TransactionKernelError::other("failed to convert note_ptr to u32"))
        .and_then(|note_ptr| {
            note_ptr
                .checked_sub(OUTPUT_NOTE_SECTION_OFFSET)
                .ok_or_else(|| {
                    TransactionKernelError::other("failed to calculate note_idx from note_ptr")
                })
                .map(|note_ptr| note_ptr / NOTE_MEM_SIZE)
        })
}
